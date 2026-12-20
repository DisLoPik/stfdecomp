#!/usr/bin/env python3
"""Translate the coprocessor (ADSP-21062 SHARC) program to C: src/c/copro_prog.c

Uses MAME's unidasm for the instruction decoding. The program is a command loop
at 2013B: it reads a command word from the input FIFO and calls a handler from a
table it filled in at start-up. Handlers read their parameters from the FIFO and
push results to the output FIFO. The loop itself is written by hand in copro.c.

Every register exists in the variants the code needs, and liveness decides which
ones are kept up to date:
    rN u32 / fN float     register file
    iN u32 / pN pointer   address registers (pN points into the host array)
"""
import collections, pathlib, re, struct, subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent
ROM, START, SIZE, BASE = ROOT / 'build/rom_code1.bin', 0xB6318, 0x741C, 0x20000
SETUP = (0x20367, 0x20162, 0x20154)             # called once before the loop
ERROR = 0x2016F                                 # raises the error flag and stops
CONST_M = {0: 0, 1: 1, 2: 2, 3: -3, 4: -8, 5: -11, 8: 0, 9: 1, 10: 2, 11: -3, 12: -8, 13: -11}
CONST_I = {2: 0x30000, 3: 0x30300}
DUMMY = ('DM(0x00000020, I3) = R15', 'PM(0x00021F18) = R15')    # wait-state filler
# Command 80 alternates between reading and writing, so the game may look at a result
# before the command has all its input. It is generated so that it can be suspended.
INTERACTIVE = {0x20961}
JUMPTAB = {0x20783: range(0x20774, 0x2077A)}    # JUMP (M8, I15), indexed by R0


def disassemble():
    data = ROM.read_bytes()[START:START + SIZE]
    w = struct.unpack(f'<{SIZE // 2}H', data)
    (ROOT / 'temp/sharc.bin').write_bytes(b''.join(
        struct.pack('<Q', w[i] | w[i + 1] << 16 | w[i + 2] << 32) for i in range(0, len(w), 3)))
    exe = ROOT / 'tools/mame/unidasm.exe'
    out = subprocess.run([str(exe), 'temp/sharc.bin', '-arch', 'sharc', '-basepc', hex(BASE)],
                         cwd=ROOT, capture_output=True, text=True, check=True).stdout
    code = {}
    for line in out.splitlines():
        m = re.match(r'([0-9a-f]+): [0-9a-f]+\s+(.*)', line)
        code[int(m[1], 16)] = re.sub(r'\s+', ' ', m[2]).strip()
    return code


CODE = disassemble()
R = r'([RF])(\d+)'
NUM = r'(-?(?:0x[0-9A-F]+|\d+))'


def num(s):
    return int(s, 0)


def split(s):
    """Split on commas outside parentheses."""
    parts, depth, cur = [], 0, ''
    for c in s:
        depth += (c == '(') - (c == ')')
        if c == ',' and depth == 0:
            parts.append(cur.strip())
            cur = ''
        else:
            cur += c
    return parts + [cur.strip()]


Branch = collections.namedtuple('Branch', 'kind target delayed extra')


def parse(pc):
    """-> (condition, operations, Branch or None, (count, loop end) or None)"""
    s = CODE[pc]
    m = re.match(r'LCNTR = (0x\w+), DO \((0x\w+)\) UNTIL LCE$', s)
    if m:
        return None, [], None, (num(m[1]), num(m[2]))
    cond = None
    m = re.match(r'IF (NOT SZ|\w+), (.*)', s)
    if m:
        cond, s = m[1], m[2]
    m = (re.match(r'(JUMP|CALL|RTS)(?: \((0x\w+|M8, I15)\))?( \(DB\))?(?:, (.*))?$', s)
         or re.match(r'(RTS)()() (.*)$', s))
    if m:
        target = num(m[2]) if m[2] and m[2].startswith('0x') else m[2]
        if cond in ('FLAG0_IN', 'FLAG1_IN'):            # waits for the FIFO
            assert target == pc
            return None, [], None, None
        return cond, [], Branch(m[1], target, bool(m[3]), [x for x in split(m[4] or '') if x]), None
    return cond, [x for x in split(s) if x != 'NOP' and x not in DUMMY], None, None


# -------------------------------------------------------------- operations

class Piece:
    """One of the operations an instruction performs in parallel."""
    def __init__(self):
        self.dst = None         # ('R'|'I'|'M', number)
        self.native = None      # 'r'/'f': variant expr yields; 'any'; ('move', kind, n)
        self.expr = None        # C expression, or function(variant) for 'any'
        self.reads = set()
        self.flags = None       # (zero, negative) expressions, {d} is the result
        self.sz = None          # shifter zero flag expression
        self.store = None       # (address or 'OUT', register number, text or constant)
        self.store_var = None   # variant of the stored register, see store_types()
        self.post = None        # (I register, modifier) applied afterwards
        self.effect = False     # must be kept even if the result is unused


def region(a):
    if 0x21F00 <= a < 0x22000:
        return f'copro_pm[{a - 0x21F00:#x}]'
    assert 0x30000 <= a < 0x38000, hex(a)
    return f'copro_dm[{a - 0x30000:#x}]'


def address(inner, p):
    """C pointer expression for DM(...) / PM(...); records reads and updates."""
    parts = [x.strip() for x in inner.split(',')]
    if len(parts) == 1:
        a = num(parts[0])
        return None if a < 0x20000 else f'&{region(a)}'
    if parts[0][0] == 'I':                              # post-modify
        n = int(parts[0][1:])
        assert n not in CONST_I and n not in (0, 1)
        if parts[1][0] == 'M':
            m = int(parts[1][1:])
            mod = str(CONST_M[m]) if m in CONST_M else f'm{m}'
        else:
            v = num(parts[1])
            mod = str(v - 0x40 if 0x20 <= v < 0x40 else v)
        p.reads.add(f'p{n}')
        if mod != '0':
            p.post = (n, mod)
        return f'p{n}'
    n, m = int(parts[1][1:]), None                      # pre-modify, no update
    if parts[0][0] == 'M':
        m = int(parts[0][1:])
        off = CONST_M.get(m)
        if off is None:
            p.reads.add(f'm{m}')
            if n in CONST_I:
                return f'&{region(CONST_I[n])[:-1]} + m{m}]'
    else:
        off = num(parts[0])
        off -= (off & 0x80000000) << 1
    if n in CONST_I:
        return f'&{region(CONST_I[n] + off)}'
    if off is not None and off >= 0x20000:              # the offset is the table
        p.reads.add(f'i{n}')
        return f'&{region(off)[:-1]} + i{n}]'
    p.reads.add(f'p{n}')
    if off is None:
        return f'p{n} + m{m}'
    return f'p{n}' if off == 0 else f'p{n} {"+" if off > 0 else "-"} {abs(off)}'


def deref(a):
    if a.startswith('&'):
        return a[1:]
    m = re.match(r'(p\d+) ([+-]) (\w+)$', a)
    return f'{m[1]}[{"-" if m[2] == "-" else ""}{m[3]}]' if m else f'*{a}'


UNARY = {'NOT': '~{}', 'PASS': '{}', 'ABS': 'fabsf({})', 'RECIPS': 'recips({})',
         'RSQRTS': 'rsqrts({})', 'FIX': 'fix({})', 'FLOAT': '(float)(s32){}',
         'LOGB': 'logb_({})'}


def compute(s, p):
    """ALU, multiplier and shifter operations."""
    def rd(k, n):
        p.reads.add(k.lower() + n)
        return k.lower() + n

    def result(k, n, expr, flags=True):
        p.dst, p.native, p.expr = ('R', int(n)), k.lower(), expr
        if flags:
            p.flags = (('{d} == 0', '(s32){d} < 0') if k == 'R'
                       else ('{d} == 0.0f', '{d} < 0.0f'))
        return True

    m = re.match(rf'COMP\({R}, {R}\)$', s)
    if m:
        a, b = rd(m[1], m[2]), rd(m[3], m[4])
        p.flags = (f'{a} == {b}', f'(s32){a} < (s32){b}' if m[1] == 'R' else f'{a} < {b}')
        return True
    m = re.match(rf'BTST {R} BY (?:{NUM}|{R})$', s)
    if m:
        a = rd(m[1], m[2])
        p.sz = f'!({a} >> {m[3]} & 1)' if m[3] else f'!({a} & BITV({rd(m[4], m[5])}))'
        return True
    m = re.match(rf'{R} = (.*)$', s)
    if not m:
        return False
    k, n, e = m[1], m[2], m[3]
    m = re.match(rf'{R} ([*+-]) {R}$', e)
    if m:
        a, b = rd(m[1], m[2]), rd(m[4], m[5])
        return result(k, n, f'{a} {m[3]} {b}', m[3] != '*')
    m = re.match(rf'{R} ([+-]) 1$', e)
    if m:
        return result(k, n, f'{rd(m[1], m[2])} {m[3]} 1')
    m = re.match(rf'{R} (AND|OR|XOR) {R}$', e)
    if m:
        a, b = rd(m[1], m[2]), rd(m[4], m[5])
        op = {'AND': '&', 'OR': '|', 'XOR': '^'}[m[3]]
        return result(k, n, a if a == b and op != '^' else f'{a} {op} {b}')
    m = re.match(rf'-{R}$', e)
    if m:
        return result(k, n, ('0u - ' if k == 'R' else '-') + rd(m[1], m[2]))
    m = re.match(rf'({"|".join(UNARY)}) {R}$', e)
    if m:
        assert m[1] != 'ABS' or k == 'F'
        return result(k, n, UNARY[m[1]].format(rd(m[2], m[3])))
    m = re.match(rf'CLIP {R} BY {R}$', e)
    if m:
        assert k == 'F'
        return result(k, n, f'clip({rd(m[1], m[2])}, {rd(m[3], m[4])})')
    m = re.match(rf'(LSHIFT|ASHIFT|BSET|BCLR) {R} BY (?:{NUM}|{R})$', e)
    if m:
        a = rd(m[2], m[3])
        if not m[4]:
            assert m[1] == 'BSET'
            x = f'{a} | BITV({rd(m[5], m[6])})'
        elif m[1] in ('BSET', 'BCLR'):
            bit = f'{1 << num(m[4]):#x}u'
            x = f'{a} | {bit}' if m[1] == 'BSET' else f'{a} & ~{bit}'
        elif num(m[4]) >= 0:
            x = f'{a} << {num(m[4])}'
        else:
            x = f'{"(s32)" if m[1] == "ASHIFT" else ""}{a} >> {-num(m[4])}'
        p.sz = '{d} == 0'
        return result(k, n, x, False)
    return False


def constant(v):
    def expr(kind):
        if kind == 'f':
            f = struct.unpack('<f', struct.pack('<I', v))[0]
            if f != f or f in (float('inf'), float('-inf')):
                return f'F({v:#x}u)'
            t = f'{f:.9g}'
            return (t if '.' in t or 'e' in t else t + '.0') + 'f'
        if kind == 'p':
            return f'&{region(v)}' if v < 0x40000 else f'copro_ptr({v:#x})'
        if kind == 'm' and v >> 31:
            return str(v - (1 << 32))
        return f'{v:#x}'
    return expr


def load(a):
    def expr(kind):
        x = f'LDF({a})' if kind == 'f' else deref(a)
        return f'copro_ptr({x})' if kind == 'p' else f'(s32){x}' if kind == 'm' else x
    return expr


def parse_piece(s):
    """-> Piece, or None if the operation has no effect here."""
    p = Piece()
    m = re.match(r'(?:DM|PM)\((.*?)\) = (.*)$', s)
    if m:                                               # store
        p.effect = True
        if m[1] == 'M0, I1':
            p.store = ('OUT', int(m[2][1:]))
            return p
        a = address(m[1], p)
        if a is None:                                   # on-chip control register
            return None
        if re.match(NUM + '$', m[2]):
            p.store = (a, f'{num(m[2]) & 0xFFFFFFFF:#x}')
        elif m[2][0] == 'I':
            p.store = (a, 'i' + m[2][1:])
            p.reads.add('i' + m[2][1:])
        else:
            p.store = (a, int(m[2][1:]))
        return p
    m = re.match(r'([RFIM])(\d+) = (?:DM|PM)\((.*?)\)$', s)
    if m:                                               # load
        p.dst, p.native = ('R' if m[1] in 'RF' else m[1], int(m[2])), 'any'
        if m[3] == 'M0, I0':
            p.effect, p.expr = True, None
        else:
            p.expr = load(address(m[3], p))
        return p
    m = re.match(rf'([RFIM])(\d+) = {NUM}$', s)
    if m:                                               # constant
        n = int(m[2])
        if m[1] == 'M' and n in CONST_M or m[1] == 'I' and n < 4 or m[1] == 'L':
            return None
        p.dst, p.native = ('R' if m[1] in 'RF' else m[1], n), 'any'
        p.expr = constant(num(m[3]) & 0xFFFFFFFF)
        return p
    m = re.match(r'([RFIM])(\d+) = ([RFIM])(\d+)$', s)
    if m:                                               # register move
        p.dst = ('R' if m[1] in 'RF' else m[1], int(m[2]))
        p.native = ('move', 'R' if m[3] in 'RF' else m[3], int(m[4]))
        return p
    if compute(s, p):
        return p
    raise NotImplementedError(s)


# ------------------------------------------------------------- control flow

class Node:
    def __init__(self, id, pieces=(), succ=(), kind='op', arg=None, cond=None):
        self.id, self.pieces, self.succ = id, [p for p in pieces if p], list(succ)
        self.kind, self.arg, self.cond = kind, arg, cond
        self.live_out, self.live_in = set(), set()


class Func:
    """Code reachable from an entry point. Nodes are keyed by address; delay slots
    are copied next to their branch as (address, 1), (address, 2)."""
    def __init__(self, entry, roots):
        self.entry, self.roots = entry, roots
        self.nodes, self.loops = {}, {}     # loops: end address -> start
        work = [entry]
        while work:
            pc = work.pop()
            if pc not in self.nodes:
                work += self.add(pc)

    def step(self, pc):
        """Node that follows pc, which is a loop test at the end of a DO loop."""
        if pc not in self.loops:
            return pc + 1
        id = (pc, 'loop')
        self.nodes[id] = Node(id, [], [self.loops[pc], pc + 1], 'loop', self.loops[pc])
        return id

    def add(self, pc):
        cond, parts, br, loop = parse(pc)
        if loop:
            count, end = loop
            assert end not in self.loops
            self.loops[end] = pc + 1
            self.nodes[pc] = Node(pc, [], [pc + 1], 'do', (pc + 1, count))
            return [pc + 1]
        if not br:
            self.nodes[pc] = Node(pc, map(parse_piece, parts), [self.step(pc)], 'op', None, cond)
            return [pc + 1]
        id, extra = pc, [parse_piece(x) for x in br.extra]
        assert not (extra and cond)
        if br.delayed:
            self.nodes[pc] = Node(pc, extra, [(pc, 1)], 'save' if cond else 'op', pc, cond)
            for k in (1, 2):
                c, ops, b, l = parse(pc + k)
                assert not b and not l and pc + k not in self.loops
                self.nodes[pc, k] = Node((pc, k), map(parse_piece, ops), [(pc, k + 1)], 'op', None, c)
            id, extra = (pc, 3), []
            cond = cond and ('saved', pc)
        after = pc + 3 if br.delayed else pc + 1
        more = []
        if br.kind == 'RTS':
            kind, arg, succ = 'ret', None, []
        elif br.kind == 'CALL':
            assert not cond
            kind, arg, succ, more = 'call', br.target, [self.step(after - 1)], [after]
        elif pc in JUMPTAB:
            more = [num(CODE[a].split('= ')[1]) for a in JUMPTAB[pc]]
            kind, arg, succ = 'switch', more, more
        elif br.target in self.roots and br.target != self.entry:
            kind, arg, succ = 'tail', br.target, []
        else:
            kind, arg, succ, more = 'goto', br.target, [br.target], [br.target]
        if cond:
            assert after - 1 not in self.loops
            succ, more = succ + [after], more + [after]
        self.nodes[id] = Node(id, extra, succ, kind, arg, cond)
        return more


def store_types(f):
    """Pick the variant for each stored register: the integer one if the nearest
    definition before it is an integer operation, else the float one."""
    pred = {}
    for id, nd in f.nodes.items():
        for s in nd.succ:
            pred.setdefault(s, id)
    for id, nd in f.nodes.items():
        for p in nd.pieces:
            if not p.store or not isinstance(p.store[1], int):
                continue
            kind, cur = 'f', pred.get(id)
            for _ in range(40):
                if cur is None:
                    break
                hit = [q for q in f.nodes[cur].pieces if q.dst == ('R', p.store[1])]
                if hit:
                    v = hit[0].native
                    if v == 'r' or isinstance(v, tuple) and v[1] != 'R':
                        kind = 'r'
                    break
                cur = pred.get(cur)
            p.store_var = f'{kind}{p.store[1]}'


# ----------------------------------------------------------------- liveness

COND = {'EQ': ({'z'}, 'z'), 'NE': ({'z'}, '!z'), 'LT': ({'n'}, 'n'), 'GE': ({'n'}, '!n'),
        'LE': ({'z', 'n'}, 'z || n'), 'GT': ({'z', 'n'}, '!(z || n)'),
        'SZ': ({'sz'}, 'sz'), 'NOT SZ': ({'sz'}, '!sz')}


def variants(dst):
    k, n = dst
    return {'R': [f'f{n}', f'r{n}'], 'I': [f'p{n}', f'i{n}'], 'M': [f'm{n}']}[k]


def defs(p):
    out = set(variants(p.dst)) if p.dst else set()
    if p.post:
        out |= set(variants(('I', p.post[0])))
    if p.flags:
        out |= {'z', 'n'}
    if p.sz:
        out.add('sz')
    return out


def move_source(v, k, n):
    """(variable read, expression) that produces variant v from register k n."""
    src = {'R': 'f' if v == 'f' else 'r', 'I': 'i', 'M': 'm'}[k]
    x = f'{src}{n}'
    return x, {'p': f'copro_ptr({x})'}.get(v, f'F({x})' if v == 'f' and src != 'f' else x)


def uses(p, live):
    """Registers the piece reads, given what is live after the instruction."""
    want = [v for v in variants(p.dst) if v in live] if p.dst else []
    flags = p.flags and live & {'z', 'n'} or p.sz and 'sz' in live
    use = set()
    if want or flags or p.effect:
        use |= p.reads
        if isinstance(p.native, tuple):
            use |= {move_source(v[0], *p.native[1:])[0] for v in want}
    if p.store_var:
        use.add(p.store_var)
    if p.post:
        for v in variants(('I', p.post[0])):
            if v in live:
                use.add(v)
                if p.post[1][0] == 'm':
                    use.add(p.post[1])
    return use


def solve(f, info):
    """Backward liveness; returns True if anything changed."""
    changed_any, changed = False, True
    while changed:
        changed = False
        for id in reversed(list(f.nodes)):
            nd = f.nodes[id]
            after = set().union(*(f.nodes[s].live_in for s in nd.succ)) if nd.succ else set()
            done = info[f.entry]['out'] if nd.kind in ('ret', 'tail') else set()
            live = after | done
            if nd.kind in ('call', 'tail'):
                t, beyond = info[nd.arg], after if nd.kind == 'call' else done
                new = (beyond & t['defs']) - t['out']
                if new:
                    t['out'] |= new
                    changed_any = True
                live = (beyond - t['out']) | t['in']
                if nd.kind == 'tail':
                    live |= after
            elif nd.kind == 'loop':
                live = live | {f'n_{nd.arg:x}'}
            elif nd.kind == 'do':
                live = live - {f'n_{nd.arg[0]:x}'}
            elif nd.kind == 'switch':
                live = live | {'r0'}
            elif nd.kind == 'save':
                live = live - {f'c_{nd.arg:x}'}
            if isinstance(nd.cond, tuple):
                live = live | {f'c_{nd.cond[1]:x}'}
            nd.live_out = live
            before = live
            if nd.pieces:
                skip = nd.cond and nd.kind == 'op'      # may not execute
                d = set() if skip else set().union(*map(defs, nd.pieces))
                before = (live - d).union(*(uses(p, live) for p in nd.pieces))
            if isinstance(nd.cond, str):
                before = before | COND[nd.cond][0]
            if before != nd.live_in:
                nd.live_in = before
                changed = changed_any = True
    i = info[f.entry]
    reads = {v for v in f.nodes[f.entry].live_in if not v.startswith('n_')}
    if reads != i['in']:
        i['in'], changed_any = reads, True
    return changed_any


# ---------------------------------------------------------------- C output

def ctype(v):
    if v[0] in 'fpm' and v[1:].isdigit():
        return {'f': 'float ', 'p': 'u32 *', 'm': 's32 '}[v[0]]
    return 'u32 '


def substitute(text, var, by):
    """Replace reads (not assignments) of var."""
    return re.sub(rf'(?<!\w){var}(?!\w)(?! = )', by, text)


def statements(nd):
    """C code for the parallel operations of one instruction."""
    live, items, posts = nd.live_out, [], []            # items: [text, reads, writes]
    for p in nd.pieces:
        if p.store:
            a, v = p.store
            if p.store_var:
                x = p.store_var
                text = (f'OUT({f"U({x})" if x[0] == "f" else x});' if a == 'OUT'
                        else f'STF({a}, {x});' if x[0] == 'f' else f'STI({a}, {x});')
                items.append([text, p.reads | {x}, set()])
            else:
                items.append([f'STI({a}, {v});', set(p.reads), set()])
        want = [v for v in variants(p.dst) if v in live] if p.dst else []
        zn = [(v, e) for v, e in zip('zn', p.flags or ()) if v in live]
        if p.sz and 'sz' in live:
            zn.append(('sz', p.sz))
        if p.dst is None:
            for v, e in zn:
                items.append([f'{v} = {e};', set(p.reads), {v}])
        elif p.native == 'any' and p.expr is None:      # FIFO read
            f, r = variants(p.dst)
            text = {(): 'IN();', (f,): f'{f} = F(IN());', (r,): f'{r} = IN();'}.get(
                tuple(want), f'{r} = IN(); {f} = F({r});')
            items.append([text, set(), set(want)])
        elif p.native == 'any':
            items += [[f'{v} = {p.expr(v[0])};', set(p.reads), {v}] for v in want]
        elif isinstance(p.native, tuple):
            for v in want:
                rd, x = move_source(v[0], *p.native[1:])
                items.append([f'{v} = {x};', {rd}, {v}])
        elif want or zn:
            d = f'{p.native}{p.dst[1]}'
            text = [f'{d} = {p.expr};']
            text += [f'{v} = {"F" if v[0] == "f" else "U"}({d});' for v in want if v != d]
            text += [f'{v} = {e.format(d=d)};' for v, e in zn]
            items.append([' '.join(text), set(p.reads), {d, *want} | {v for v, _ in zn}])
        if p.post:
            n, mod = p.post
            for v in variants(('I', n)):
                if v in live:
                    posts.append(f'{v}++;' if mod == '1' else
                                 f'{v} -= {mod[1:]};' if mod[0] == '-' else f'{v} += {mod};')
    # All reads happen before any write: emit readers first, copy to break cycles.
    out, temps = [], 0
    while items:
        it = next((i for i in items if not any(i[2] & o[1] for o in items if o is not i)), None)
        if it is None:
            it = items[0]
            for v in sorted(it[2]):
                readers = [o for o in items if o is not it and v in o[1]]
                if readers:
                    out.append(f'{ctype(v)}t{temps} = {v};')
                    for o in readers:
                        o[0] = substitute(o[0], v, f't{temps}')
                        o[1] = o[1] - {v}
                    temps += 1
        out.append(it[0])
        items.remove(it)
    text = ' '.join(out + posts)
    return f'{{ {text} }}' if temps else text


def args(r, info):
    if r in HANDLERS.values() or r in SETUP:
        return [], []
    return sorted(info[r]['in'] - info[r]['out']), sorted(info[r]['out'])


def signature(r, info):
    ins, outs = args(r, info)
    a = [f'{ctype(v)}{v}' for v in ins] + [f'{ctype(v)}*{v}_' for v in outs]
    return f'static void copro_{r:x}({", ".join(a) or "void"})'


def call(t, info):
    if t == ERROR:
        return 'copro_error();'
    ins, outs = args(t, info)
    return f'copro_{t:x}({", ".join(ins + ["&" + v for v in outs])});'


def emit(f, info):
    r = f.entry
    ins, outs = args(r, info)
    key = lambda x: (x, 0) if isinstance(x, int) else (x[0], 9 if x[1] == 'loop' else x[1])
    order = sorted(f.nodes, key=key)
    label = lambda x: f'L_{x:x}' if isinstance(x, int) else f'L_{x[0]:x}_{x[1]}'
    targets, lines, resume = set(), [], []
    leave = 'goto leave;' if outs else 'return;'
    cond = lambda c: f'c_{c[1]:x}' if isinstance(c, tuple) else COND[c][1]

    def go(id):
        targets.add(id)
        return f'goto {label(id)};'

    if order[0] != r:
        lines.append((None, go(r)))
    for k, id in enumerate(order):
        nd = f.nodes[id]
        nxt = order[k + 1] if k + 1 < len(order) else None
        text = statements(nd)
        if r in INTERACTIVE and 'IN()' in text:
            resume.append(f'case {id:#x}: goto R_{id:x};')
            lines.append((id, f'R_{id:x}: if (copro_suspend({id:#x})) return;'))
            lines.append((None, text))
            assert nd.kind == 'op' and nd.succ[0] == nxt and not nd.cond
            continue
        end = nd.succ[-1] if nd.succ and nd.kind not in ('switch', 'goto') else None
        if nd.kind == 'op':
            if nd.cond and text:
                text = f'if ({cond(nd.cond)}) {{ {text} }}'
        elif nd.kind == 'save':
            text += f' c_{nd.arg:x} = {cond(nd.cond)};'
        elif nd.kind == 'do':
            text = f'n_{nd.arg[0]:x} = {nd.arg[1]};'
        elif nd.kind == 'loop':
            text = f'if (--n_{nd.arg:x}) {go(nd.arg)}'
        elif nd.kind == 'switch':
            text += ' switch (r0) {' + ''.join(f' case {j}: {go(a)}' for j, a in enumerate(nd.arg)) \
                    + ' default: copro_error(); }'
        else:
            x = {'ret': lambda: leave, 'call': lambda: call(nd.arg, info),
                 'tail': lambda: f'{call(nd.arg, info)} {leave}',
                 'goto': lambda: go(nd.arg)}[nd.kind]()
            if nd.cond:
                x = f'if ({cond(nd.cond)}) {{ {x} }}'
                end = nd.succ[-1]
            text = f'{text} {x}'
        if end is not None and end != nxt:
            text += ' ' + go(end)
        lines.append((id, text.strip()))
    body = []
    for id, text in lines:
        if id in targets:
            body.append(f'{label(id)}:')
        if text:
            body.append('    ' + text)
    if body and body[-1].endswith(':'):
        body.append('    ;')
    body = '\n'.join(body)
    used = set(re.findall(r'(?<!\w)([rfpim]\d+|sz|z|n|[nc]_[0-9a-f]+)(?!\w)', body)) | set(outs)
    decl = collections.defaultdict(list)
    unset = f.nodes[r].live_in - set(ins)
    for v in sorted(used - set(ins), key=lambda v: (v[0], len(v), v)):
        # A jump to the last instruction of a loop that is not running falls through.
        init = '' if v not in unset else ' = 1' if v[:2] == 'n_' else \
            f' = *{v}_' if v in outs else ' = 0'
        t = ctype(v)
        decl[t.split()[0]].append(('*' if t.endswith('*') else '') + v + init)
    out = [signature(r, info), '{']
    static = 'static ' if resume else ''
    out += [f'    {static}{t} {", ".join(vs)};' for t, vs in decl.items()]
    if resume:
        out.append(f'    switch (copro_resume) {{ {" ".join(resume)} }}')
    out.append(body)
    if outs:
        out += ['leave:'] + [f'    *{v}_ = {v};' for v in outs]
    return '\n'.join(out + ['}'])


# --------------------------------------------------------------------- main

def handler_table():
    """The start-up code fills the table with DM(I2, M1) = address."""
    table, pc = [], 0x200A6
    while pc < 0x20131:
        m = re.match(r'DM\(I2, M1\) = (0x\w+)$', CODE[pc])
        if m:
            table.append(num(m[1]))
        m = re.match(r'LCNTR = (0x\w+), DO', CODE[pc])
        if m:
            pc += 1
            table += [num(CODE[pc].split('= ')[1])] * num(m[1])
        pc += 1
    return dict(enumerate(table))


HANDLERS = handler_table()

HEADER = '''/* Generated by scripts/recomp_sharc.py from the coprocessor program. */
#include "copro.h"
'''


def main():
    roots = set(HANDLERS.values()) | set(SETUP) | {ERROR}
    roots |= {num(m[1]) for s in CODE.values() for m in [re.match(r'CALL \((0x\w+)\)', s)] if m}
    funcs = {r: Func(r, roots) for r in sorted(roots - {ERROR})}
    info = {r: {'in': set(), 'out': set(), 'defs': set()} for r in roots}
    for f in funcs.values():
        store_types(f)
    changed = True
    while changed:                          # registers each routine may change
        changed = False
        for r, f in funcs.items():
            d = set().union(*(defs(p) for nd in f.nodes.values() for p in nd.pieces),
                            *(info[nd.arg]['defs'] for nd in f.nodes.values()
                              if nd.kind in ('call', 'tail')))
            if d != info[r]['defs']:
                info[r]['defs'], changed = d, True
    while any([solve(f, info) for f in funcs.values()]):
        pass
    for r in sorted(set(HANDLERS.values()) - {ERROR}):
        if info[r]['in']:
            print(f'handler {r:x} reads registers it never set: {sorted(info[r]["in"])}')

    out = [HEADER] + [signature(r, info) + ';' for r in funcs] + ['']
    out += [emit(f, info) + '\n' for f in funcs.values()]
    out.append(f'const u32 copro_command_count = {len(HANDLERS):#x};')
    out.append('void (*const copro_commands[])(void) = {')
    out += [f'    [{k:#x}] = {"copro_error" if h == ERROR else f"copro_{h:x}"},'
            for k, h in HANDLERS.items()]
    out.append('};\n\nvoid copro_boot(void) {')
    out.append(f'    copro_{SETUP[0]:x}();')
    for k in range(3):                          # 0, 1.0 and 2.0 at 30300, see 20133
        out.append(f'    {region(0x30300 + k)} = {CODE[0x20134 + k].split("= ")[1].lower()};')
    out += [f'    copro_{r:x}();' for r in SETUP[1:]] + ['}']
    (ROOT / 'src/c/copro_prog.c').write_text('\n'.join(out) + '\n')
    print(f'{len(CODE)} instructions, {len(funcs)} functions, '
          f'{len(set(HANDLERS.values()) - {ERROR})} command handlers')


if __name__ == '__main__':
    main()
