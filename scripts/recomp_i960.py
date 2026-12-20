#!/usr/bin/env python3
"""Translate the whole sfight i960 program to C.

Input:  temp/rom_code1.elf and src/asm/rom_code1.s (run rebuild_rom.py first)
Output: src/c/*.c, src/c/game.h, src/c/symbols.h

Shape of the generated code
---------------------------
* Every entry point (call target, interrupt handler, or code whose address is
  stored somewhere) becomes `void sf_<label>(void)`.
* i960 global registers live in cpu.g[]. Local registers are C locals, because
  `call` gives each function a fresh set.
* `bal`/`balx` does NOT give the callee fresh local registers: helper routines
  work directly on the caller's. Those become `void sf_x(Locals *L)`.
* A jump to another entry point becomes a tail call. Local registers the target
  reads are handed over in cpu.r[]. If such jumps form a loop the target is
  duplicated into the function instead, so that loops never grow the C stack.
* Backward branches contain POLL(), which is where interrupts are delivered.
"""
import bisect, collections, re, sys
from i960 import *

OUT = ROOT / 'src/c'
COND = set(COBR.values()) | BCC
CC = 32                                     # pseudo register: condition code

P = Program()
I = P.insns
ORDER = sorted(set(P.order))
P.order = ORDER


# Places where the program loads a return address by hand instead of relying on bal:
# 1D97C runs into sub_1D984 with g14 = 1DBE4, so it is really a bal that returns there.
# write_billboard_data returns through r7, to the loop that calls it.
# spanbit_ring returns through r12 = 78AFC when all bits are taken.
I[0x1D97C].op, I[0x1D97C].target = 'bal', 0x1D984
RETURN_TO = {0x1D97C: 0x1DBE4, 0x7ED20: 0x7ED14, 0x7ED4C: 0x7ED40, 0x7ED78: 0x7ED6C}
ALT_RETURN = {0x78990: 0x78AFC}


def follow(i):
    """Address execution continues at after i. Branch-and-link helpers that take
    inline data (strings, menu headers) return just past it."""
    n = RETURN_TO.get(i.addr, i.next)
    if i.op in ('bal', 'balx') and n not in I:
        n = ORDER[bisect.bisect_left(ORDER, n)]
    return n


def is_static(i):
    return i.ea[0] is None and i.ea[1] is None


def prev_insn(a):
    k = bisect.bisect_left(ORDER, a) - 1
    if k >= 0 and (I[ORDER[k]].next == a or follow(I[ORDER[k]]) == a):
        return I[ORDER[k]]
    return None


def falls_into(a):
    p = prev_insn(a)
    return p is not None and p.op not in ('b', 'ret', 'bx')


# ---------------------------------------------------------------- entry points

call_roots, bal_roots = set(), set()
for i in I.values():
    if i.op == 'call':
        call_roots.add(i.target)
    elif i.op == 'bal':
        bal_roots.add(i.target)
    elif i.op == 'callx' and is_static(i):
        call_roots.add(i.ea[3])
    elif i.op == 'balx' and is_static(i):
        bal_roots.add(i.ea[3])
call_roots |= {P.sym[n] for n in ('start_ip', 'start_again_ip', 'VsyncScr', 'VsyncObj',
                                  'Timer', 'Other')}
# Opcode 13 of the motion scripts runs native code embedded in the script.
call_roots |= {a for n, a in P.sym.items() if n.startswith('motion_code_')}


def bx_kind(a):
    """Classify an indirect jump: ('table', base, stride), ('var',) or ('link',)."""
    base, idx, _, disp = I[a].ea
    b = a
    for _ in range(14):
        j = prev_insn(b)
        if j is None:
            break
        b = j.addr
        if base in uses_defs(j)[1]:
            if j.op == 'ld':
                eb, ei, es, ed = j.ea
                if ei is not None and eb is None and ed in P.ptr:
                    return ('table', ed, 1 << es)
                if eb is None and ei is None and ed >= 0x500000:
                    return ('var',)
            break
    return ('link',)


def table_targets(base, stride):
    out = []
    while base in P.ptr:
        out.append(P.ptr[base])
        base += stride
    return list(dict.fromkeys(out))


BX = {a: bx_kind(a) for a in ORDER if I[a].op == 'bx'}
TABLE = {a: table_targets(k[1], k[2]) for a, k in BX.items() if k[0] == 'table'}

# The texture unpacker (unpack_lod_data) runs in slices: when a vblank arrives it
# saves all registers and a resume address (55007C, 5500F0 or 550164) and returns. These jumps
# take their target from that slot, or from code tables it builds in RAM.
UNPACK = [P.ptr[a] for a in range(P.sym['NUM_1_TO_7_LONGS'], P.sym['shader_fil_test'], 4)
          if a in P.ptr]
RESUME = [P.lda_code[i.addr] for i in I.values() if i.addr in P.lda_code
          and I.get(i.next) and I[i.next].op == 'st' and I[i.next].ea[3] in (0x55007C, 0x5500F0, 0x550164)]
for a, targets in {0x4BA28: UNPACK, 0x4BACC: UNPACK, 0x4A4FC: RESUME}.items():
    assert I[a].op == 'bx' and targets
    BX[a] = ('state',)
    TABLE[a] = list(dict.fromkeys(targets))
STATE = {t for a in BX if BX[a][0] == 'state' for t in TABLE[a]}
table_roots = {t for a, ts in TABLE.items() if BX[a][0] == 'table' for t in ts}

# An address stored in data or loaded with lda is an entry point unless plain
# control flow runs into it: those are small integers that the disassembler
# mistook for code labels (lda loc_3110 meaning the number 0x3110). Tables of code
# pointers are trusted, as some handlers run on into the next one.
TABLED = {t for a, t in P.ptr.items() if any(a + d in P.ptr for d in (-8, -4, 4, 8))}
# So is the idiom of a routine that stores the address of its own main part as the
# next handler to call, then runs into it.
TABLED |= {t for a, t in P.lda_code.items()
           if abs(t - a) < 0x800 and I[a].next in I and I[I[a].next].op == 'st'
           and I[I[a].next].d == I[a].d}
ptr_roots, rejected = set(), set()
for t in (set(P.ptr.values()) | set(P.lda_code.values())) - STATE:
    if t in call_roots or t in bal_roots or t in table_roots or t in TABLED:
        ptr_roots.add(t)
    elif falls_into(t):
        rejected.add(t)
    else:
        ptr_roots.add(t)


def raw_succ(a):
    i = I[a]
    if i.op == 'b':
        return [i.target]
    if i.op == 'ret':
        return []
    if i.op == 'bx':
        if a in TABLE:
            return TABLE[a]
        return [i.ea[3]] if is_static(i) else []
    if i.op in COND:
        return [follow(i), i.target]
    if a in ALT_RETURN:
        return [follow(i), ALT_RETURN[a]]
    return [follow(i)]


ROOTS = call_roots | bal_roots | ptr_roots | table_roots
NAMED = set(ROOTS)


def snippet(a):
    """Code embedded in a debug-menu table: one 8-byte load/store, or the pair
    `lda n, g0; ret`. The menu copies 8 bytes to a RAM buffer and calls that, see
    i960_run_snippet()."""
    i = I[a]
    if a in NAMED:
        return False
    if i.op == 'ret':
        p = prev_insn(a)
        return p is not None and p.op == 'lda' and snippet(p.addr)
    if i.op == 'lda' and i.size == 4 and i.d == 16 and i.next in I:
        return I[i.next].op == 'ret'
    return i.op in LOADS | STORES | {'lda'} and i.next not in I


# Code nothing refers to is still translated, so the output is complete.
def reach(starts):
    seen, work = set(), list(starts)
    while work:
        a = work.pop()
        if a in seen or a not in I:
            continue
        seen.add(a)
        work += raw_succ(a)
    return seen


covered = reach(ROOTS)
unused_roots = set()
for a in ORDER:
    if a not in covered and not snippet(a):
        unused_roots.add(a)
        covered |= reach([a])
ROOTS |= unused_roots
ROOTS = {r for r in ROOTS if not snippet(r)}

# ------------------------------------------- split the program into functions

# Entry points that reach each other by plain jumps are duplicated, not called.
def tail_edges(r):
    seen, work, out = set(), [r], set()
    while work:
        a = work.pop()
        if a in seen or a not in I:
            continue
        seen.add(a)
        for s in raw_succ(a):
            if s in ROOTS:
                out.add(s)
            else:
                work.append(s)
    return out


EDGES = {r: tail_edges(r) for r in ROOTS}


def tarjan(graph):
    index, low, on, stack, comp, n = {}, {}, set(), [], {}, [0]
    sys.setrecursionlimit(10000)

    def visit(v):
        index[v] = low[v] = n[0]
        n[0] += 1
        stack.append(v)
        on.add(v)
        for w in graph[v]:
            if w not in index:
                visit(w)
                low[v] = min(low[v], low[w])
            elif w in on:
                low[v] = min(low[v], index[w])
        if low[v] == index[v]:
            while True:
                w = stack.pop()
                on.discard(w)
                comp[w] = v
                if w == v:
                    break
    for v in sorted(graph):
        if v not in index:
            visit(v)
    return comp


SCC = tarjan(EDGES)

# Handlers of an interpreter loop (a jump table whose targets jump back to the
# dispatcher) are switch cases, not functions, unless something else refers to
# them as well.
in_tables = {base + k * stride
             for a, (kind, *rest) in BX.items() if kind == 'table'
             for base, stride in [rest] for k in range(4096 // stride)
             if base + k * stride in P.ptr and P.ptr[base + k * stride] in TABLE[a]}
named_elsewhere = ({v for at, v in P.ptr.items() if at not in in_tables}
                   | set(P.lda_code.values()) | call_roots | bal_roots)
scc_size = collections.Counter(SCC.values())
cases = {r for r in table_roots if r in ROOTS and r not in named_elsewhere
         and scc_size[SCC[r]] > 1}
if cases:
    ROOTS -= cases
    ptr_roots -= cases
    EDGES = {r: tail_edges(r) for r in ROOTS}
    SCC = tarjan(EDGES)


class Func:
    def __init__(self, entry):
        self.entry = entry
        self.body, self.tails = set(), set()
        work = [entry]
        while work:
            a = work.pop()
            if a in self.body:
                continue
            self.body.add(a)
            for s in raw_succ(a):
                if s in ROOTS and s != entry and SCC[s] != SCC[entry]:
                    self.tails.add(s)
                elif s in I:
                    work.append(s)
        self.addrs = sorted(self.body)
        self.has_ret = any(I[a].op == 'ret' for a in self.body)
        self.has_link = any(a in BX and BX[a][0] == 'link' for a in self.body)
        self.bals = {t for a in self.body for t in [bal_target(I[a])] if t}
        self.live_in = set()


def bal_target(i):
    if i.op == 'bal':
        return i.target
    if i.op == 'balx' and is_static(i):
        return i.ea[3]
    return None


FUNCS = {r: Func(r) for r in sorted(ROOTS)}

# A pointer-only entry is a branch-and-link routine if it leaves through a link
# register and never through ret, following tail calls.
def exits(r, seen=None):
    seen = seen or set()
    if r in seen:
        return set()
    seen.add(r)
    f = FUNCS[r]
    out = ({'ret'} if f.has_ret else set()) | ({'link'} if f.has_link else set())
    for t in f.tails:
        out |= exits(t, seen)
    return out


KIND = {}
for r in ROOTS:
    if r in call_roots:
        KIND[r] = 'call'
    elif r in bal_roots:
        KIND[r] = 'bal'
    else:
        KIND[r] = 'bal' if exits(r) == {'link'} else 'call'

# `ret` in a branch-and-link routine pops its caller's frame, so the caller
# returns as well. Such routines return 1 to tell the call site.
RETS = {r for r in ROOTS if KIND[r] == 'bal' and 'ret' in exits(r)}
while True:
    more = {r for r in ROOTS if KIND[r] == 'bal' and r not in RETS
            and (FUNCS[r].bals | FUNCS[r].tails) & RETS}
    if not more:
        break
    RETS |= more

# ------------------------------------------------------------ register liveness

def local_effects(i):
    use, d = uses_defs(i)
    if i.op in USES_CC:
        use.add(CC)
    if i.op in SETS_CC:
        d.add(CC)
    if i.op in ('concmpi', 'concmpo'):
        d.discard(CC)
    keep = lambda s: {r for r in s if r == CC or (r < 16 and r != SP)}
    return keep(use), keep(d)


def solve(f):
    """Backward liveness of local registers and the condition code."""
    live = {a: set() for a in f.body}
    changed = True
    while changed:
        changed = False
        for a in reversed(f.addrs):
            i = I[a]
            out = set()
            for s in raw_succ(a):
                if s in f.body and not (s in ROOTS and s != f.entry and SCC[s] != SCC[f.entry]):
                    out |= live[s]
                elif s in FUNCS:
                    out |= FUNCS[s].live_in
            t = bal_target(i)
            if t:
                out |= {r for r in FUNCS[t].live_in if r != i.d}
            use, d = local_effects(i)
            new = (out - d) | use
            if i.op == 'bx' and BX[a][0] == 'var':
                new |= VAR_LIVE
            if new != live[a]:
                live[a], changed = new, True
    f.live = live
    return live[f.entry]


VAR_LIVE = set()                            # locals read by targets of 'var' jumps
var_targets = set()


def liveness():
    global VAR_LIVE
    while True:
        changed = False
        for f in FUNCS.values():
            new = solve(f)
            if new != f.live_in:
                f.live_in, changed = new, True
        v = set()
        for r in ptr_roots - call_roots - bal_roots - table_roots:
            if KIND[r] == 'call' and r in var_targets:
                v |= FUNCS[r].live_in
        if v != VAR_LIVE:
            VAR_LIVE, changed = v, True
        if not changed:
            return


# 'var' jumps go through adv_movie_cont_ex / adv_movie_disp_ex. Their targets
# come from tables or lda; every pointer-only function reading locals qualifies.
for r in ptr_roots - call_roots - bal_roots - table_roots:
    if KIND[r] == 'call':
        var_targets.add(r)
liveness()

# ---------------------------------------------------------------- C generation

CNAME = {}
for r in sorted(ROOTS):
    base = P.names.get(r) or ('unused' if r in unused_roots else 'loc') + f'_{r:X}'
    CNAME[r] = 'sf_' + base.lstrip('_')
dups = [n for n, c in collections.Counter(CNAME.values()).items() if c > 1]
for r in CNAME:
    if CNAME[r] in dups:
        CNAME[r] += f'_{r:X}'

DATA_SYMS = {}                              # address -> macro name, filled on use


def data_name(a):
    """Symbolic name for a constant address, or None."""
    n = P.names.get(a)
    if n is None or a in I or a < 0x100:
        return None
    DATA_SYMS[a] = 'm_' + n.lstrip('_')
    return DATA_SYMS[a]


GEO, COPRO = 0x800000, 0x884000
FIXED = {26: 0x800000, 27: 0x880000, 28: 0x4000}


def signature(r):
    if KIND[r] == 'call':
        return f'void {CNAME[r]}(void)'
    return f'{"int" if r in RETS else "void"} {CNAME[r]}(Locals *L)'


class Emit:
    def __init__(self, f):
        self.f = f
        self.kind = KIND[f.entry]
        self.shared = self.kind == 'bal' or bool(f.bals) or any(
            I[a].op == 'balx' and not is_static(I[a]) for a in f.body)
        self.rets = f.entry in RETS
        self.back = 'return 0;' if self.rets else 'return;'     # through the link
        self.pre = 'L->' if self.kind == 'bal' else 'L.' if self.shared else ''
        self.locals = set()
        self.labels = set()
        self.uses_cc = False
        self.uses_sp = any(SP in uses_defs(I[a])[0] | uses_defs(I[a])[1] for a in f.body) \
            or any(I[a].op in ('bal', 'balx') and bal_target(I[a]) in RETS for a in f.body)

    def r(self, n):
        if n == SP:
            return 'cpu.sp'
        if n >= 16:
            return f'g{n - 16}'
        self.locals.add(n)
        return f'{self.pre}r{n}'

    def src(self, o):
        if o[0] == 'r':
            return self.r(o[1])
        if o[0] == 'f':
            return f'{o[1]:.1f}f'
        return str(o[1])

    def fsrc(self, o):
        return f'{o[1]:.1f}f' if o[0] == 'f' else f'F({self.r(o[1])})'

    def ssrc(self, o):
        return str(o[1]) if o[0] == 'i' else f'(s32){self.r(o[1])}'

    def ea(self, i):
        base, idx, sh, disp = i.ea
        parts = []
        if base is not None:
            parts.append(self.r(base))
        if idx is not None:
            parts.append(self.r(idx) + (f'*{1 << sh}' if sh else ''))
        if disp or not parts:
            if base is None or disp >= 0x1000 and disp < 0xFFFF0000:
                parts.insert(0, data_name(disp) or f'{disp:#x}')
            elif disp >= 0xFFFF0000:
                return ' + '.join(parts) + f' - {0x100000000 - disp:#x}'
            else:
                parts.append(f'{disp:#x}')
        return ' + '.join(parts)

    def device(self, i):
        """'copro' or 'geo' when the address is one of the two command FIFOs."""
        if i.ea[0] in (26, 27) and i.ea[1] == 28 and i.ea[2] == 0 and i.ea[3] == 0:
            return 'geo' if i.ea[0] == 26 else 'copro'
        return None

    def is_spin(self, a, frm):
        """Loop a..frm only reads memory and compares: it waits for an interrupt."""
        if frm - a > 0x40:
            return False
        bases, written, loads = set(), set(), 0
        while a <= frm:
            i = I.get(a)
            if i is None or i.op not in LOADS | COND | {'cmpo', 'cmpi', 'mov', 'and', 'b', 'lda'}:
                return False
            if i.op in LOADS:
                if self.device(i):
                    return False
                loads += 1
                bases |= {x for x in i.ea[:2] if x is not None}
            elif i.op in ('and', 'mov', 'lda'):
                bases |= uses_defs(i)[0] & {i.d}    # r = r & x changes each time round
            written |= uses_defs(i)[1]
            a = i.next
        return loads > 0 and not bases & written

    def jump(self, a, frm):
        f = self.f
        if a in ROOTS and a != f.entry and SCC[a] != SCC[f.entry]:
            return self.tail(a)
        if a not in I:
            return 'i960_bad_code(%#x);' % a
        self.labels.add(a)
        poll = ''
        if a <= frm:
            poll = 'SPIN(); ' if self.is_spin(a, frm) else 'POLL(); '
        return f'{poll}goto L_{a:X};'

    def tail(self, t):
        out = []
        if KIND[t] == 'bal':
            if self.kind == 'bal':
                if t in RETS:
                    return f'return {CNAME[t]}(L);'
                return f'{CNAME[t]}(L); {self.back}'
            return f'{CNAME[t]}(&L); goto leave;' if self.shared else \
                   f'i960_bad_code({t:#x}); goto leave;'
        for x in sorted(FUNCS[t].live_in):
            out.append(f'cpu.cc = cc;' if x == CC else f'cpu.r[{x}] = {self.r(x)};')
            self.uses_cc |= x == CC
        out.append(f'{CNAME[t]}();')
        out.append(('return 1;' if self.rets else 'return;') if self.kind == 'bal' else 'goto leave;')
        return ' '.join(out)

    def cc_live_after(self, i):
        """Is the condition code read later than instruction i?"""
        out = set()
        for s in raw_succ(i.addr):
            if s in self.f.live and not (s in ROOTS and s != self.f.entry
                                         and SCC[s] != SCC[self.f.entry]):
                out |= self.f.live[s]
            elif s in FUNCS:
                out |= FUNCS[s].live_in
        return CC in out

    REL = {'g': '>', 'e': '==', 'ge': '>=', 'l': '<', 'ne': '!=', 'le': '<='}

    def relation(self, cmp_insn, cond):
        """C expression for `cmp a,b` followed by a branch on cond."""
        op = cmp_insn.op
        if cond not in self.REL:
            return None
        if op in ('cmpr', 'cmpor'):
            if cond == 'ne':                # unordered is not "not equal" here
                return None
            return f'{self.fsrc(cmp_insn.a)} {self.REL[cond]} {self.fsrc(cmp_insn.b)}'
        if op == 'chkbit' and cond in ('e', 'ne'):
            return None
        if op not in ('cmpo', 'cmpi'):
            return None
        g = self.ssrc if op == 'cmpi' and cond not in ('e', 'ne') else self.src
        a, b = g(cmp_insn.a), g(cmp_insn.b)
        if cmp_insn.a[0] == 'i' and cmp_insn.b[0] == 'r':   # constant on the right
            flip = {'<': '>', '>': '<', '<=': '>=', '>=': '<=', '==': '==', '!=': '!='}
            return f'{b} {flip[self.REL[cond]]} {a}'
        return f'{a} {self.REL[cond]} {b}'

    def insn(self, i):
        """Statements for one non-control instruction."""
        op, A, B = i.op, i.a, i.b
        if op in LOADS:
            return self.load(i)
        if op in STORES:
            return self.store(i)
        if op == 'lda':
            if is_static(i):
                v = i.ea[3]
                if i.addr in P.lda_code and v in CNAME and v not in rejected:
                    return f'{self.r(i.d)} = {v:#x}; /* {CNAME[v]} */'
                return f'{self.r(i.d)} = {data_name(v) or hex(v)};'
            return f'{self.r(i.d)} = {self.ea(i)};'
        if op in TEST.values():
            self.uses_cc = True
            m = MASK[op[4:]]
            return f'{self.r(i.d)} = ' + ('(cc & 7) == 0;' if m == 0 else f'(cc & {m}) != 0;')
        if op in ('cmpo', 'cmpi', 'cmpr', 'cmpor'):
            self.uses_cc = True
            fn = {'cmpo': 'CMPU', 'cmpi': 'CMPS', 'cmpr': 'CMPF', 'cmpor': 'CMPF'}[op]
            g = self.fsrc if fn == 'CMPF' else self.src
            return f'cc = {fn}({g(A)}, {g(B)});'
        d = self.r(i.d) if i.d is not None else None
        bin_ops = {'and': '&', 'or': '|', 'xor': '^', 'addo': '+', 'addi': '+',
                   'subo': '-', 'subi': '-', 'mulo': '*', 'muli': '*'}
        if op in bin_ops:
            a, b = self.src(A), self.src(B)
            if op in ('subo', 'subi') and B == ('i', 0):
                return f'{d} = {-A[1] & 0xFFFFFFFF:#x};' if A[0] == 'i' else f'{d} = 0u - {a};'
            if A[0] == 'i' and B[0] == 'i':
                v = {'+': B[1] + A[1], '-': B[1] - A[1], '*': B[1] * A[1], '&': B[1] & A[1],
                     '|': B[1] | A[1], '^': B[1] ^ A[1]}[bin_ops[op]]
                return f'{d} = {v & 0xFFFFFFFF:#x};'
            if b == d:
                return f'{d} {bin_ops[op]}= {a};'
            return f'{d} = {b} {bin_ops[op]} {a};'
        if op in ('setbit', 'clrbit', 'notbit', 'alterbit'):
            b = self.src(B)
            if B[0] == 'i':
                b += 'u'
            bit = f'{1 << (A[1] & 31):#x}u' if A[0] == 'i' else f'BIT32({self.src(A)})'
            if op == 'alterbit':
                self.uses_cc = True
                return f'{d} = (cc & 2) ? ({b} | {bit}) : ({b} & ~{bit});'
            return {'setbit': f'{d} = {b} | {bit};', 'clrbit': f'{d} = {b} & ~{bit};',
                    'notbit': f'{d} = {b} ^ {bit};'}[op]
        if op in ('shlo', 'shli', 'shro', 'shri', 'shrdi', 'rotate'):
            b = self.src(B) + ('u' if B[0] == 'i' else '')
            if A[0] == 'i' and B[0] == 'i' and op in ('shlo', 'shli'):
                return f'{d} = {B[1] << A[1] & 0xFFFFFFFF:#x};'
            if A[0] == 'i' and op in ('shlo', 'shli', 'shro'):
                return f'{d} = {b} {">>" if op == "shro" else "<<"} {A[1]};'
            if A[0] == 'i' and op == 'shri':
                return f'{d} = (s32){b} >> {A[1]};'
            return f'{d} = {op.upper()}({b}, {self.src(A)});'
        simple = {'andnot': '{b} & ~{a}', 'notand': '~{b} & {a}', 'nor': '~({b} | {a})',
                  'xnor': '~({b} ^ {a})', 'ornot': '{b} | ~{a}', 'notor': '~{b} | {a}',
                  'nand': '~({b} & {a})'}
        if op in simple:
            return f'{d} = ' + simple[op].format(a=self.src(A), b=self.src(B)) + ';'
        if op == 'not':
            return f'{d} = ~{self.src(A)}{"u" if A[0] == "i" else ""};'
        if op in ('mov', 'movr'):
            return f'{d} = U({self.fsrc(A)});' if A[0] == 'f' else f'{d} = {self.src(A)};'
        if op in ('movl', 'movt', 'movq'):
            n = WIDTH[op]
            if A[0] == 'i':
                return ' '.join(f'{self.r(i.d + k)} = {A[1]};' for k in range(n))
            ks = range(n) if A[1] >= i.d else reversed(range(n))
            return ' '.join(f'{self.r(i.d + k)} = {self.r(A[1] + k)};' for k in ks)
        if op in ('addr', 'subr', 'mulr', 'divr'):
            s = {'addr': '+', 'subr': '-', 'mulr': '*', 'divr': '/'}[op]
            return f'{d} = U({self.fsrc(B)} {s} {self.fsrc(A)});'
        if op == 'sqrtr':
            return f'{d} = U(sqrtf({self.fsrc(A)}));'
        if op == 'cvtir':
            return f'{d} = U((float){self.ssrc(A)});'
        if op == 'cvtri':
            return f'{d} = CVTRI({self.fsrc(A)});'
        if op == 'cvtzri':
            return f'{d} = CVTZRI({self.fsrc(A)});'
        if op == 'cvtilr':
            return f'CVTILR({self.src(A)}, &{d}, &{self.r(i.d + 1)});'
        if op in ('divo', 'remo', 'divi', 'remi', 'modi'):
            if A[0] == 'i' and A[1] and op in ('divo', 'remo'):
                return f'{d} = {self.src(B)}{"u" if B[0] == "i" else ""} {"/" if op == "divo" else "%"} {A[1]};'
            return f'{d} = {op.upper()}({self.src(B)}, {self.src(A)});'
        if op == 'ediv':
            hi = self.r(B[1] + 1) if B[0] == 'r' else '0'
            return f'EDIV({self.src(A)}, {self.src(B)}, {hi}, &{d}, &{self.r(i.d + 1)});'
        if op in ('cmpinco', 'cmpinci', 'cmpdeco', 'cmpdeci'):
            fn = 'CMPU' if op.endswith('o') else 'CMPS'
            step = '+' if 'inc' in op else '-'
            s = f'{d} = {self.src(B)} {step} 1;'
            if self.cc_live_after(i):
                self.uses_cc = True
                s = f'cc = {fn}({self.src(A)}, {self.src(B)}); ' + s
            return s
        if op == 'chkbit':
            self.uses_cc = True
            return f'cc = ({self.src(B)} >> ({self.src(A)} & 31) & 1) << 1;'
        self.uses_cc = True
        if op in ('concmpi', 'concmpo'):
            return f'cc = {op.upper()}(cc, {self.src(A)}, {self.src(B)});'
        if op in ('spanbit', 'scanbit', 'dmovt'):
            return f'{d} = {op.upper()}({self.src(A)}, &cc);'
        if op in ('addc', 'subc'):
            return f'{d} = {op.upper()}({self.src(A)}, {self.src(B)}, &cc);'
        if op in ('synmov', 'synmovq'):
            return f'i960_{op}({self.src(A)}, {self.src(B)}); cc = 2;'
        if op == 'modac':
            return f'{d} = i960_modac({self.src(A)}, {self.src(B)});'
        if op == 'modpc':
            return f'{d} = i960_modpc({self.src(B)}, {d});'
        raise NotImplementedError(repr(i))

    def load(self, i):
        n, dev = WIDTH.get(i.op, 1), self.device(i)
        if dev:
            cast = {'ldis': '(s16)', 'ldos': '(u16)', 'ldib': '(s8)', 'ldob': '(u8)'}.get(i.op, '')
            return ' '.join(f'{self.r(i.d + k)} = {cast}{dev}_read();' for k in range(n))
        if n > 1:
            regs = ', '.join('&' + self.r(i.d + k) for k in range(n))
            return f'LD{n}({self.ea(i)}, {regs});'
        fn = {'ld': 'LD32', 'ldos': 'LDU16', 'ldob': 'LDU8', 'ldis': 'LDS16', 'ldib': 'LDS8'}[i.op]
        return f'{self.r(i.d)} = {fn}({self.ea(i)});'

    def store(self, i):
        n, dev = WIDTH.get(i.op, 1), self.device(i)
        if dev:
            return ' '.join(f'{dev}_write({self.r(i.d + k)});' for k in range(n))
        if n > 1:
            regs = ', '.join(self.r(i.d + k) for k in range(n))
            return f'ST{n}({self.ea(i)}, {regs});'
        fn = {'st': 'ST32', 'stos': 'ST16', 'stis': 'ST16', 'stob': 'ST8', 'stib': 'ST8'}[i.op]
        return f'{fn}({self.ea(i)}, {self.r(i.d)});'

    def cobr(self, i):
        op = i.op
        if op in ('bbs', 'bbc'):
            bit = f'{1 << (i.a[1] & 31):#x}' if i.a[0] == 'i' else f'BIT32({self.src(i.a)})'
            e = f'{self.src(i.b)} & {bit}'
            return e if op == 'bbs' else f'!({e})'
        sign = self.ssrc if op[3] == 'i' else self.src
        cond = op[5:]
        if cond in ('e', 'ne'):
            sign = self.src
        rel = self.REL[cond]
        a, b = sign(i.a), sign(i.b)
        if i.a[0] == 'i':
            rel = {'<': '>', '>': '<', '<=': '>=', '>=': '<=', '==': '==', '!=': '!='}[rel]
            a, b = b, a
        return f'{a} {rel} {b}'

    def cobr_cc(self, i):
        op = i.op
        if op in ('bbs', 'bbc'):
            v = f'({self.src(i.b)} >> ({self.src(i.a)} & 31) & 1)'
            return f'cc = {v} << 1;' if op == 'bbs' else f'cc = ({v} ^ 1) << 1;'
        fn = 'CMPS' if op[3] == 'i' else 'CMPU'
        return f'cc = {fn}({self.src(i.a)}, {self.src(i.b)});'

    def generate(self):
        f, out = self.f, []
        addrs = f.addrs
        pos = {a: k for k, a in enumerate(addrs)}
        succ_count = collections.Counter(s for a in addrs for s in raw_succ(a))
        lines = {}
        k = 0
        while k < len(addrs):
            a = addrs[k]
            i = I[a]
            k += 1
            s = []
            nxt = follow(i)
            op = i.op
            falls = True
            if op in ('cmpo', 'cmpi', 'cmpr', 'cmpor') and k < len(addrs) and addrs[k] == nxt \
                    and I[nxt].op in BCC and succ_count[nxt] == 1 and nxt not in ROOTS:
                # Compare and branch as one C condition.
                j = I[nxt]
                rel = self.relation(i, j.op[1:])
                if rel:
                    if self.cc_live_after(j):
                        s.append(self.insn(i))
                    s.append(f'if ({rel}) {{ {self.jump(j.target, nxt)} }}')
                    i.text += '; ' + j.text if '; ' not in i.text else ''
                    i, nxt = j, follow(j)
                    k += 1
                else:
                    s.append(self.insn(i))
            elif op == 'b':
                s.append(self.jump(i.target, a))
                falls = False
            elif op == 'ret':
                s.append('return 1;' if self.kind == 'bal' else 'goto leave;')
                falls = False
            elif op in BCC:
                self.uses_cc = True
                m = MASK[op[1:]]
                c = '(cc & 7) == 0' if m == 0 else f'cc & {m}'
                s.append(f'if ({c}) {{ {self.jump(i.target, a)} }}')
            elif op in COBR.values():
                if self.cc_live_after(i):
                    self.uses_cc = True
                    s.append(self.cobr_cc(i))
                s.append(f'if ({self.cobr(i)}) {{ {self.jump(i.target, a)} }}')
            elif op == 'call':
                s.append(f'{CNAME[i.target]}();')
            elif op == 'callx':
                s.append(f'{CNAME[i.ea[3]]}();' if is_static(i) else f'i960_call({self.ea(i)});')
            elif op in ('bal', 'balx'):
                ptr = 'L' if self.kind == 'bal' else '&L'
                s.append(f'{self.r(i.d)} = {RETURN_TO.get(a, i.next):#x};')
                if op == 'balx' and not is_static(i):
                    s.append(f'i960_bal({self.ea(i)}, {ptr});')
                elif bal_target(i) in RETS:
                    s.append(f'if ({CNAME[bal_target(i)]}({ptr})) '
                             + ('return 1;' if self.kind == 'bal' else 'goto leave;'))
                else:
                    s.append(f'{CNAME[bal_target(i)]}({ptr});')
                if a in ALT_RETURN:
                    s.append(f'if (cpu.link == {ALT_RETURN[a]:#x}) {{ {self.jump(ALT_RETURN[a], a)} }}')
                s.append(f'CHECK_LINK({nxt:#x});')
            elif op == 'bx':
                falls = False
                s += self.bx(i)
            else:
                s.append(self.insn(i))
            lines[a] = (s, i)
            if falls and (k >= len(addrs) or addrs[k] != nxt):
                s.append(self.jump(nxt, a if nxt <= a else nxt - 1))
            elif falls and nxt in ROOTS and nxt != f.entry and nxt not in f.body:
                s.append(self.jump(nxt, a))
        return self.render(lines)

    def bx(self, i):
        kind = BX[i.addr]
        if i.addr in TABLE:
            s = [f'switch ({self.ea(i)}) {{']
            for t in TABLE[i.addr]:
                s.append(f'case {t:#x}: {self.jump(t, i.addr)}')
            s.append(f'default: i960_bad_jump({i.addr:#x}, {self.ea(i)});')
            s.append('}')
            s.append(self.back if self.kind == 'bal' else 'goto leave;')
            return s
        if kind[0] == 'var':
            s = [f'cpu.r[{x}] = {self.r(x)};' for x in sorted(VAR_LIVE) if x < 16]
            return s + [f'i960_call({self.ea(i)});', 'goto leave;']
        s = [f'SET_LINK({self.ea(i)});']
        return s + [self.back if self.kind == 'bal' else 'goto leave;']

    def render(self, lines):
        f = self.f
        out = []
        entry = f.entry
        src = sorted(a for a in lines)
        tag = [] if entry not in unused_roots else ['not referenced by the program']
        c = I[entry].comment
        if c and not c.startswith(('CODE', 'DATA')):
            tag.append(c)
        tag = ' - '.join(tag).replace('*/', '* /')
        out.append(f'/* {entry:05X}{": " + tag if tag else ""} */')
        out.append(signature(entry))
        out.append('{')
        livein = sorted(x for x in f.live_in if x < 16)
        if self.kind == 'call':
            if self.shared:
                out.append('    Locals L;')
            else:
                regs = sorted(self.locals)
                if regs:
                    out.append('    u32 ' + ', '.join(f'r{x}' for x in regs) + ';')
        if self.uses_cc:
            out.append('    u32 cc = cpu.cc;' if CC in f.live_in else '    u32 cc;')
        frame = self.kind == 'call' and self.uses_sp
        if frame:
            out.append('    u32 saved_sp = cpu.sp;')
            if entry in call_roots or entry not in table_roots:
                out.append('    cpu.sp = NEW_FRAME(saved_sp);')
        if self.kind == 'call':
            for x in livein:
                out.append(f'    {self.pre}r{x} = cpu.r[{x}];')
        first = src[0]
        if first != entry:
            self.labels.add(entry)
            out.append(f'    goto L_{entry:X};')
        for a in src:
            s, i = lines[a]
            if a in self.labels:
                name = P.names.get(a)
                out.append(f'L_{a:X}:' + (f' /* {name} */' if name and not name.startswith('loc_') else ''))
            note = I[a].comment
            note = '' if note.startswith(('CODE XREF', 'DATA XREF')) else note
            text = '    ' + s[0] if s else '    ;'
            if note:
                text = f'{text:<60} /* {note.replace("*/", "* /")} */'
            out.append(text)
            out += ['    ' + x for x in s[1:]]
        uses_leave = any('goto leave;' in x for x in out)
        if uses_leave or frame:
            out.append('leave: __attribute__((unused));')
        if frame:
            out.append('    cpu.sp = saved_sp;')
        if uses_leave and not frame:
            out.append('    ;')
        out.append('}')
        return '\n'.join(out)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    chunks = collections.defaultdict(list)
    for r in sorted(ROOTS):
        chunks[r >> 14].append(Emit(FUNCS[r]).generate())
    for old in OUT.glob('code_*.c'):
        old.unlink()
    banner = '/* Generated by scripts/recomp_i960.py from src/asm/rom_code1.s. */\n'
    for c, fs in chunks.items():
        (OUT / f'code_{c << 14:05x}.c').write_text(
            banner + '#include "game.h"\n\n' + '\n\n'.join(fs) + '\n', encoding='utf-8')

    h = [banner + '#pragma once\n#include "i960_rt.h"\n#include "symbols.h"\n']
    for r in sorted(ROOTS):
        h.append(signature(r) + ';')
    (OUT / 'game.h').write_text('\n'.join(h) + '\n')

    sy = [banner + '/* Addresses in the i960 memory map. */\n#pragma once\n']
    names = collections.Counter(DATA_SYMS.values())
    for a, n in sorted(DATA_SYMS.items()):
        assert names[n] == 1, n
        sy.append(f'#define {n:<40} {a:#x}u')
    (OUT / 'symbols.h').write_text('\n'.join(sy) + '\n')

    t = [banner + '/* Maps i960 code addresses to the C functions for indirect calls. */',
         '#include "game.h"\n', 'const FuncEntry func_table[] = {']
    t += [f'    {{{r:#x}, {CNAME[r]}}},' for r in sorted(ROOTS) if KIND[r] == 'call']
    t += ['};', 'const u32 func_count = sizeof(func_table) / sizeof(func_table[0]);\n',
          'const BalEntry bal_table[] = {']
    t += [f'    {{{r:#x}, {CNAME[r]}}},' for r in sorted(ROOTS)
          if KIND[r] == 'bal' and r not in RETS]
    t += ['};', 'const u32 bal_count = sizeof(bal_table) / sizeof(bal_table[0]);']
    (OUT / 'code_table.c').write_text('\n'.join(t) + '\n')

    done = set().union(*(f.body for f in FUNCS.values()))
    skipped = [a for a in ORDER if a not in done]
    print(f'{len(ORDER)} instructions, {len(done)} translated, '
          f'{len(skipped)} debug-menu data snippets')
    total = sum(len(f.body) for f in FUNCS.values())
    print(f'{len(cases)} jump-table cases; duplication factor {total / len(done):.2f}')
    print(f'{len(ROOTS)} functions: {sum(k == "call" for k in KIND.values())} called, '
          f'{sum(k == "bal" for k in KIND.values())} branch-and-link, '
          f'{len(unused_roots)} unreferenced')
    if '-v' in sys.argv:
        members = collections.defaultdict(list)
        for r in ROOTS:
            members[SCC[r]].append(r)
        for m in sorted(members.values(), key=lambda m: -sum(len(FUNCS[r].body) for r in m))[:12]:
            print('group of', len(m), 'size', sum(len(FUNCS[r].body) for r in m),
                  [CNAME[r] for r in sorted(m)][:8])
        print('not entry points:', ' '.join(P.name(a) for a in sorted(rejected)))
        for r in sorted(ROOTS):
            f = FUNCS[r]
            if f.live_in and r in call_roots:
                print(f'reads unset registers: {CNAME[r]}',
                      [('cc' if x == CC else f'r{x}') for x in sorted(f.live_in)])
        for r in sorted(ROOTS):
            for t in sorted(FUNCS[r].tails):
                if KIND[r] == 'call' and KIND[t] == 'bal':
                    print('call routine jumps to bal routine:', CNAME[r], CNAME[t])
        for r in sorted(RETS):
            print('bal routine that can ret:', CNAME[r])
            if KIND[r] == 'call' and FUNCS[r].has_link:
                print('called function with a link exit:', CNAME[r])


if __name__ == '__main__':
    main()
