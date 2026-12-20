#!/usr/bin/env python3
"""Translate the sound program (epr-19021.31) to C: src/c/sound_prog.c.

Two programs live in that ROM:
  * the 68000 driver, which plays sequences, reacts to the commands the game sends over
    a serial line and streams samples from ROM to the sound chip's RAM;
  * the microprogram of the sound chip's effects DSP, which the driver uploads.

    py scripts/recomp_sound.py          (after scripts/build_data.py)
"""
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = 0x600000
rom = open(os.path.join(ROOT, 'build/data/audiocpu.bin'), 'rb').read()      # 16-bit words, low byte first


def r16(a):
    return struct.unpack_from('<H', rom, a - BASE)[0]


def r32(a):
    return r16(a) << 16 | r16(a + 2)


RESET, MAIN = r32(BASE + 4), 0x6041EA       # MAIN is the endless loop over the voices
IRQS = {n: r32(BASE + 4 * (24 + n)) for n in (1, 2, 3)}
CRASH = {0x60177A}                          # blinks the board's LEDs for ever
TABLES = {                                  # jmp through a table: first entry, number of entries
    0x601AB4: (0x601AB8, 16), 0x602A70: (0x602A74, 81), 0x60360C: (0x60360E, 16),
    0x60365E: (0x603660, 16), 0x603DE6: (0x603DE8, 16), 0x604780: (0x604784, 8),
}
FIXED = {5: 0x100000, 6: 0x1000}            # a5 and a6 never change after the reset code
CC = ['t', 'f', 'hi', 'ls', 'cc', 'cs', 'ne', 'eq', 'vc', 'vs', 'pl', 'mi', 'ge', 'lt', 'gt', 'le']
COND = {
    'hi': ('!c && !z', 'cz'), 'ls': ('c || z', 'cz'), 'cc': ('!c', 'c'), 'cs': ('c', 'c'), 'ne': ('!z', 'z'),
    'eq': ('z', 'z'), 'vc': ('!v', 'v'), 'vs': ('v', 'v'), 'pl': ('!n', 'n'), 'mi': ('n', 'n'),
    'ge': ('n == v', 'nv'), 'lt': ('n != v', 'nv'), 'gt': ('!z && n == v', 'nzv'), 'le': ('z || n != v', 'nzv'),
}
TYPE = {1: 'u8', 2: 'u16', 4: 'u32'}
STYPE = {1: 's8', 2: 's16', 4: 's32'}


def sext(v, bits):
    return v - (1 << bits) if v >> (bits - 1) & 1 else v


def num(v):
    return str(v) if 0 <= v < 10 else f'0x{v:x}'


class Insn:
    """One decoded instruction: op, size in bytes, operands and successors."""

    def __init__(self, a):
        self.a, self.p = a, a + 2
        self.sets = self.needs = ''
        self.target = None
        self.call = self.ends = False
        self.src = self.dst = None
        self.cc = None
        self.cycles = 0
        self.decode(r16(a))
        self.next = self.p
        self.cycles += 2 * (self.p - a)     # one bus cycle (4 clocks) per word of code

    def word(self):
        v = r16(self.p)
        self.p += 2
        return v

    def long(self):
        return self.word() << 16 | self.word()

    def ea(self, mode, reg, size, memory=1):
        if mode > 1 and memory and not (mode == 7 and reg == 4):
            self.cycles += (8 if size == 4 else 4) * memory
        if mode == 4:
            self.cycles += 2
        if mode < 5:
            return (('d', 'a', 'ind', 'inc', 'dec')[mode], reg)
        if mode == 5:
            return ('disp', reg, sext(self.word(), 16))
        if mode == 6:
            w = self.word()
            self.cycles += 2
            return ('idx', reg, 'da'[w >> 15], w >> 12 & 7, w >> 11 & 1, sext(w & 0xFF, 8))
        if reg == 0:
            return ('abs', sext(self.word(), 16) & 0xFFFFFFFF)
        if reg == 1:
            return ('abs', self.long())
        if reg == 2:
            here = self.p
            return ('abs', here + sext(self.word(), 16))
        if reg == 3:
            here, w = self.p, self.word()
            self.cycles += 2
            return ('pcidx', here + sext(w & 0xFF, 8), 'da'[w >> 15], w >> 12 & 7, w >> 11 & 1)
        if reg == 4:
            return ('imm', self.long() if size == 4 else self.word() & (0xFF if size == 1 else 0xFFFF))
        raise ValueError(f'{self.a:x}: bad addressing mode')

    def decode(self, w):
        op, mode, reg = w >> 12, w >> 3 & 7, w & 7
        reg9, opmode = w >> 9 & 7, w >> 6 & 7
        sizes = {0: 1, 1: 2, 2: 4}
        bad = ValueError(f'{self.a:x}: unknown instruction {w:04x}')

        def alu(name, size, src, dst, flags='nzvcx'):
            self.op, self.size, self.src, self.dst, self.sets = name, size, src, dst, flags

        if op == 0:
            if w & 0x100 or reg9 == 4:                              # bit operations
                if mode == 1:
                    raise bad
                bit = ('d', reg9) if w & 0x100 else ('imm', self.word() & 0xFF)
                self.op = ('btst', 'bchg', 'bclr', 'bset')[opmode & 3]
                self.size = 4 if mode == 0 else 1
                self.src, self.dst = bit, self.ea(mode, reg, self.size, 1 if self.op == 'btst' else 2)
                self.sets = 'z'
                return
            size = sizes.get(opmode & 3)
            name = {0: 'or', 1: 'and', 2: 'sub', 3: 'add', 5: 'eor', 6: 'cmp'}.get(reg9)
            if size is None or name is None or w & 0xFF == 0x7C or w & 0xFF == 0x3C:
                raise bad
            imm = ('imm', self.long() if size == 4 else self.word() & (0xFF if size == 1 else 0xFFFF))
            dst = self.ea(mode, reg, size, 1 if name == 'cmp' else 2)
            alu(name, size, imm, dst, 'nzvcx' if name in ('add', 'sub') else 'nzvc')
        elif op in (1, 2, 3):
            size = {1: 1, 2: 4, 3: 2}[op]
            src = self.ea(mode, reg, size)
            dst = self.ea(opmode, reg9, size)
            alu('movea' if opmode == 1 else 'move', size, src, dst, '' if opmode == 1 else 'nzvc')
        elif op == 4:
            if w == 0x4E71:
                self.op, self.size = 'nop', 0
            elif w == 0x4E75:
                self.op, self.size, self.ends = 'rts', 0, True
                self.cycles += 12
            elif w == 0x4E73:
                self.op, self.size, self.ends = 'rte', 0, True
                self.cycles += 16
            elif w & 0xFFC0 == 0x46C0:
                alu('tosr', 2, self.ea(mode, reg, 2), None, '')
            elif w & 0xFF80 == 0x4E80:                              # jsr, jmp
                dst = self.ea(mode, reg, 4, 0)
                self.op, self.size, self.call = ('jsr', 0, True) if not w & 0x40 else ('jmp', 0, False)
                self.ends = not self.call
                self.cycles += 8 if self.call else 4
                if dst[0] == 'abs':
                    self.target = dst[1]
                elif self.a not in TABLES:
                    raise ValueError(f'{self.a:x}: jump through an unknown table')
                self.dst = dst
            elif opmode == 7:
                self.op, self.size = 'lea', 4
                self.src, self.dst = self.ea(mode, reg, 4, 0), ('a', reg9)
            elif w & 0xFFF8 == 0x4840:
                alu('swap', 4, None, ('d', reg), 'nzvc')
            elif w & 0xFFB8 == 0x4880:
                alu('ext', 4 if w & 0x40 else 2, None, ('d', reg), 'nzvc')
            elif w & 0xFB80 == 0x4880:                              # movem
                self.size = 4 if w & 0x40 else 2
                mask = self.word()
                regs = [('d' if i < 8 else 'a', i & 7) for i in range(16)
                        if mask >> (15 - i if mode == 4 else i) & 1]
                self.op, self.regs = ('restore' if w & 0x400 else 'save'), regs
                self.dst = self.ea(mode, reg, self.size, 0)
                self.cycles += 2 * self.size * len(regs) + 4
            elif w & 0xFF00 in (0x4200, 0x4400, 0x4600, 0x4A00) and opmode & 3 != 3:
                size, name = sizes[opmode & 3], {2: 'clr', 4: 'neg', 6: 'not', 10: 'tst'}[w >> 8 & 15]
                alu(name, size, None, self.ea(mode, reg, size, 1 if name == 'tst' else 2),
                    'nzvcx' if name == 'neg' else 'nzvc')
            else:
                raise bad
        elif op == 5:
            if opmode & 3 == 3:
                if mode != 1:
                    raise bad
                self.op, self.size, self.cc, self.dst = 'dbcc', 2, CC[w >> 8 & 15], ('d', reg)
                here = self.p
                self.target = here + sext(self.word(), 16)
                self.cycles += 2
                if self.cc != 'f':
                    raise bad
            else:
                size = sizes[opmode & 3]
                name = 'sub' if w & 0x100 else 'add'
                dst = self.ea(mode, reg, size, 2)
                if mode == 1:
                    name, size = name + 'a', 4
                alu(name, size, ('imm', reg9 or 8), dst, '' if mode == 1 else 'nzvcx')
        elif op == 6:
            self.cc = CC[w >> 8 & 15]
            here = self.p
            self.target = here + (sext(w & 0xFF, 8) if w & 0xFF else sext(self.word(), 16))
            self.size = 0
            self.cycles += 4
            if self.cc == 'f':
                self.op, self.call = 'jsr', True
                self.cycles += 8
            elif self.cc == 't':
                self.op, self.ends = 'jmp', True
            else:
                self.op, self.needs = 'bcc', COND[self.cc][1]
        elif op == 7:
            alu('move', 4, ('imm', sext(w & 0xFF, 8) & 0xFFFFFFFF), ('d', reg9), 'nzvc')
        elif op in (8, 9, 11, 12, 13):
            name = {8: 'or', 9: 'sub', 11: 'cmp', 12: 'and', 13: 'add'}[op]
            if op in (8, 12) and opmode & 3 == 3:
                if op == 8:
                    alu('divs' if opmode == 7 else 'divu', 4, self.ea(mode, reg, 2), ('d', reg9), 'nzvc')
                    self.cycles += 130
                    return
                alu('muls' if opmode == 7 else 'mulu', 4, self.ea(mode, reg, 2), ('d', reg9), 'nzvc')
                self.cycles += 50
            elif opmode & 3 == 3:                                   # address register
                size = 4 if opmode == 7 else 2
                alu(name + 'a', size, self.ea(mode, reg, size), ('a', reg9), 'nzvc' if op == 11 else '')
                self.cycles += 4
            else:
                size, to_reg = sizes[opmode & 3], opmode < 4
                if not to_reg and (mode < 2 and op != 11 or mode == 1):
                    raise bad                                       # addx, abcd, exg, cmpm
                other = self.ea(mode, reg, size, 1 if to_reg else 2)
                src, dst = (other, ('d', reg9)) if to_reg else (('d', reg9), other)
                if op == 11 and not to_reg:
                    name = 'eor'
                alu(name, size, src, dst, 'nzvcx' if name in ('add', 'sub') else 'nzvc')
        elif op == 14:
            if opmode & 3 == 3:
                raise bad
            kind = ('as', 'ls', 'rox', 'ro')[w >> 3 & 3] + ('l' if w & 0x100 else 'r')
            count = ('d', reg9) if w & 0x20 else ('imm', reg9 or 8)
            alu(kind, sizes[opmode & 3], count, ('d', reg), 'nzvc' if kind[:2] == 'ro' else 'nzvcx')
            self.cycles += 2 * (count[1] if count[0] == 'imm' else 8) + 2
            if kind[:3] == 'rox':
                raise bad
        else:
            raise bad

    def successors(self):
        if self.a in TABLES:
            first, count = TABLES[self.a]
            return [first + 4 * i for i in range(count)]
        out = [] if self.ends else [self.next]
        if self.target is not None and not self.call:
            out.append(self.target)
        return out


insns = {}


def insn(a):
    if a not in insns:
        insns[a] = Insn(a)
    return insns[a]


class Function:
    """Everything reachable from one entry point without going through a call."""

    def __init__(self, entry, name, calls):
        self.entry, self.name = entry, name
        code, todo = set(), [entry]
        while todo:
            a = todo.pop()
            if a in code or self.outside(a):
                continue
            code.add(a)
            i = insn(a)
            todo += i.successors()
            if i.call:
                calls.add(i.target)
        self.code = sorted(code)
        self.labels = {t for a in self.code for t in insn(a).successors()
                       if t != insn(a).next or a in TABLES}
        self.labels |= {insn(a).next for a, b in zip(self.code, self.code[1:] + [0])
                        if insn(a).next != b and not insn(a).ends}
        self.labels.discard(None)
        self.returns = frozenset()          # flags the callers look at after the call
        self.find_live_flags()

    def find_live_flags(self):
        """Which flags does anybody look at after each instruction?"""
        live_in = {a: frozenset() for a in self.code}
        self.live = {}
        changed = True
        while changed:
            changed = False
            for a in reversed(self.code):
                i = insn(a)
                after = frozenset().union(*(live_in[s] for s in i.successors() if s in live_in))
                if i.op == 'rts':
                    after = self.returns
                self.live[a] = after
                before = (frozenset() if i.call else after - set(i.sets)) | set(i.needs)
                if before != live_in[a]:
                    live_in[a], changed = before, True
        if live_in[self.entry]:
            raise ValueError(f'{self.entry:x}: flags used before they are set')

    def outside(self, a):
        return a in CRASH or a != self.entry and a in (RESET, MAIN)

    def go(self, a):
        if a in CRASH:
            return 'sound_crash();'
        if a != self.entry and a == RESET:
            return '{ sound_restart = 1; return; }'
        if a != self.entry and a == MAIN:
            return 'return;'
        return f'goto L_{a:x};'

    def emit(self):
        out = [f'static void {self.name}(void)', '{']
        body = []
        flags = set()
        starts = set(self.labels) | {insn(a).next for a in self.code if insn(a).op in ('bcc', 'dbcc', 'jsr')}
        starts.add(self.entry)
        if self.code[0] != self.entry:
            body.append(f'    goto L_{self.entry:x};')
        for k, a in enumerate(self.code):
            if a in self.labels or a in (self.entry, MAIN):
                body.append(f'L_{a:x}:')
            if a == MAIN:
                body.append('    if (sound_cycles <= 0) return;')
            if a in starts:
                total, b = 0, k
                while True:
                    total += insn(self.code[b]).cycles
                    b += 1
                    if b == len(self.code) or self.code[b] in starts:
                        break
                body.append(f'    sound_cycles -= {total};')
            i = insn(a)
            e = Emit(self, i, self.live[a])
            body += ['    ' + x for x in e.lines]
            flags |= e.flags
            follows = self.code[k + 1] if k + 1 < len(self.code) else None
            if not i.ends and i.next != follows:
                body.append('    ' + self.go(i.next))
        if flags:
            out.append('    u32 ' + ', '.join(sorted(flags)) + ';')
        return out + body + ['}', '']


class Emit:
    def __init__(self, fn, i, live):
        self.fn, self.i, self.live = fn, i, live
        self.pre, self.post, self.flags, self.temps = [], [], set(), 0
        body = self.statement()
        lines = self.pre + body + self.post
        if self.temps:
            lines = ['{ ' + ' '.join(lines) + ' }']
        elif len(lines) > 1 and sum(map(len, lines)) < 90 and not any('goto' in x for x in lines):
            lines = [' '.join(lines)]
        self.lines = lines

    def temp(self, value, kind='u32'):
        self.temps += 1
        name = 't' if self.temps == 1 else f't{self.temps}'
        self.pre.append(f'{kind} {name} = {value};')
        return name

    def address(self, ea, size):
        """C expression for the address; constants come back as int."""
        kind = ea[0]
        if kind == 'abs':
            return ea[1]
        if kind == 'pcidx':
            return f'{num(ea[1])} + {self.index(ea[2:])}'
        reg = ea[1]
        base = FIXED.get(reg) if self.fn.name != 'sound_reset' else None
        if kind == 'ind':
            return base if base is not None else f'a{reg}'
        if kind == 'disp':
            if base is not None:
                return base + ea[2]
            return f'a{reg}' if not ea[2] else f'a{reg} {"-" if ea[2] < 0 else "+"} {num(abs(ea[2]))}'
        if kind == 'idx':
            base = (base if base is not None else 0) + ea[5]
            text = self.index(ea[2:5])
            if reg not in FIXED or self.fn.name == 'sound_reset':
                text = f'a{reg} + {text}'
            return text if not base else f'{text} {"-" if base < 0 else "+"} {num(abs(base))}'
        step = 2 if size == 1 and reg == 7 else size
        if kind == 'inc':
            t = self.temp(f'a{reg}')
            self.pre.append(f'a{reg} += {step};')
            return t
        if kind == 'dec':
            self.pre.append(f'a{reg} -= {step};')
            return f'a{reg}'
        raise ValueError(kind)

    @staticmethod
    def index(x):
        bank, reg, long = x
        return f'{bank}{reg}' if long else f'(u32)(s16){bank}{reg}'

    def read(self, ea, size):
        if ea[0] == 'imm':
            return num(ea[1])
        if ea[0] in 'da':
            return f'{ea[0]}{ea[1]}' if size == 4 else f'({TYPE[size]}){ea[0]}{ea[1]}'
        return self.load(self.address(ea, size), size)

    @staticmethod
    def load(a, size):
        return f'rd{8 * size}({num(a) if isinstance(a, int) else a})'

    def write(self, ea, size, value):
        if ea[0] == 'a':
            return f'a{ea[1]} = {value};'
        if ea[0] == 'd':
            return f'd{ea[1]} = {value};' if size == 4 else f'SET{8 * size}(d{ea[1]}, {value});'
        a = ea[1] if ea[0] == 'at' else self.address(ea, size)
        return f'wr{8 * size}({num(a) if isinstance(a, int) else a}, {value});'

    def flag(self, name, value):
        if name in self.live:
            self.flags.add(name)
            return [f'{name} = {value};']
        return []

    def nz(self, value, size):
        """Flags of a move or logic result."""
        out = self.flag('n', f'({STYPE[size]}){value} < 0' if size != 4 else f'(s32){value} < 0')
        out += self.flag('z', f'{value} == 0')
        return out

    def statement(self):
        i, size = self.i, self.i.size
        op, live = i.op, self.live
        want = live & set(i.sets)
        if op == 'nop' or op == 'tosr':         # interrupts are only taken in the main loop anyway
            return []
        if op in ('rts', 'rte'):
            self.flags |= live
            return [f'ret_{x} = {x};' for x in sorted(live)] + ['return;']
        if op == 'jsr':
            self.flags |= live
            return [f'snd_{i.target:x}();'] + [f'{x} = ret_{x};' for x in sorted(live)]
        if op == 'jmp':
            if i.a in TABLES:
                ea = i.dst
                cases = ' '.join(f'case {t:#x}: goto L_{t:x};' for t in i.successors())
                return [f'switch (a{ea[1]}) {{ {cases} default: sound_crash(); }}']
            return [self.fn.go(i.target)]
        if op == 'bcc':
            return [f'if ({COND[i.cc][0]}) {self.fn.go(i.target)}']
        if op == 'dbcc':
            r = f'd{i.dst[1]}'
            return [f'SET16({r}, {r} - 1);', f'if ((u16){r} != 0xffff) {self.fn.go(i.target)}']
        if op == 'lea':
            a = self.address(i.src, 4)
            return [f'a{i.dst[1]} = {num(a & 0xFFFFFFFF) if isinstance(a, int) else a};']
        if op in ('save', 'restore'):
            return self.movem()
        if op in ('move', 'movea'):
            return self.move()
        if op in ('adda', 'suba', 'cmpa'):
            v = self.read(i.src, size)
            if size == 2:
                v = num(sext(i.src[1], 16) & 0xFFFFFFFF) if i.src[0] == 'imm' else f'(u32)(s16){v}'
            r = f'a{i.dst[1]}'
            if op != 'cmpa':
                return [f'{r} {"+" if op == "adda" else "-"}= {v};']
            return self.subtract(r, v, 4, False)
        if op in ('btst', 'bset', 'bclr', 'bchg'):
            mask = 31 if size == 4 else 7
            bit = num(1 << (i.src[1] & mask)) if i.src[0] == 'imm' else f'(1u << (d{i.src[1]} & {mask}))'
            if op == 'btst':
                v = self.read(i.dst, size)
                return self.flag('z', f'!({v} & {bit})')
            dst = i.dst
            if dst[0] != 'd':
                a = self.address(dst, size)
                dst = ('at', a if isinstance(a, int) or a.isalnum() else self.temp(a))
                old = self.load(dst[1], size)
            else:
                old = f'd{dst[1]}'
            if 'z' in live:
                old = self.temp(old)
            new = {'bset': f'{old} | {bit}', 'bclr': f'{old} & ~{bit}', 'bchg': f'{old} ^ {bit}'}[op]
            return self.flag('z', f'!({old} & {bit})') + [self.write(dst, size, new)]
        if op == 'swap':
            r = f'd{i.dst[1]}'
            return [f'{r} = {r} << 16 | {r} >> 16;'] + self.nz(r, 4) + self.flag('v', '0') + self.flag('c', '0')
        if op == 'ext':
            r = f'd{i.dst[1]}'
            out = [f'{r} = (u32)(s16){r};' if size == 4 else f'SET16({r}, (s8){r});']
            return out + self.nz(r if size == 4 else f'(u16){r}', size) + self.flag('v', '0') + self.flag('c', '0')
        if op in ('muls', 'mulu'):
            v, r = self.read(i.src, 2), f'd{i.dst[1]}'
            t = 's16' if op == 'muls' else 'u16'
            v = v if v.startswith('(u16)') and t == 'u16' else f'({t}){v}'
            out = [f'{r} = (u32)(({"s32" if t == "s16" else "u32"})({t}){r} * {v});']
            return out + self.nz(r, 4) + self.flag('v', '0') + self.flag('c', '0')
        if op in ('divs', 'divu'):
            if want:
                raise ValueError(f'{i.a:x}: flags of a division')
            return [f'd{i.dst[1]} = {op}_(d{i.dst[1]}, {self.read(i.src, 2)});']
        # the rest reads and writes one operand
        dst, old = i.dst, None
        src = self.read(i.src, size) if i.src else None
        if dst[0] == 'd':
            old = self.read(dst, size)
        elif op != 'clr':
            a = self.address(dst, size)
            if op not in ('tst', 'cmp') and not isinstance(a, int) and not a.isalnum():
                a = self.temp(a)
            dst = ('at', a)
            old = self.load(a, size)
        if op == 'clr':
            return [self.write(dst, size, '0')] + self.flag('n', '0') + self.flag('z', '1') \
                + self.flag('v', '0') + self.flag('c', '0')
        if op == 'tst':
            if len(want & {'n', 'z'}) > 1:
                old = self.temp(old)
            return self.nz(old, size) + self.flag('v', '0') + self.flag('c', '0')
        if op == 'cmp':
            return self.subtract(old, src, size, False)
        if op == 'sub' and want:
            return self.subtract(old, src, size, True, dst)
        if op == 'neg' and want:
            return self.subtract('0', old, size, True, dst)
        t = TYPE[size]
        if op == 'add' and want & set('vcx'):
            s, d = self.temp(src), self.temp(old)
            r = self.temp(f'({t})({d} + {s})')
            return [self.write(dst, size, r)] + self.nz(r, size) \
                + self.flag('v', f'(({s} ^ {r}) & ({d} ^ {r})) >> {8 * size - 1} & 1') \
                + self.flag('c', f'{r} < {d}') + self.flag('x', f'{r} < {d}')
        if op in ('add', 'sub', 'and', 'or', 'eor', 'neg', 'not'):
            value = {'neg': f'0 - {old}', 'not': f'~{old}'}.get(op)
            if value is None:
                value = f'{old} {dict(zip(("add", "sub", "and", "or", "eor"), "+-&|^"))[op]} {src}'
            return self.store(dst, size, value, want)
        if op in ('lsl', 'lsr', 'asl', 'asr', 'rol', 'ror'):
            return self.shift(op, dst, size, src, want)
        raise ValueError(f'{i.a:x}: {op} not translated')

    def store(self, dst, size, value, want):
        if not want:
            return [self.write(dst, size, value)]
        if dst[0] == 'd':
            out, r = [self.write(dst, size, value)], self.read(dst, size)
        else:
            r = self.temp(f'({TYPE[size]})({value})')
            out = [self.write(dst, size, r)]
        return out + self.nz(r, size) + self.flag('v', '0') + self.flag('c', '0')

    def subtract(self, a, b, size, store, dst=None):
        t = TYPE[size]
        want = self.live & set(self.i.sets)
        if not store and want == {'z'}:
            return self.flag('z', f'{a} == {b}')
        if not store and want <= {'c', 'z'}:
            if len(want) > 1:
                a, b = self.temp(a), self.temp(b)
            return self.flag('c', f'{a} < {b}') + self.flag('z', f'{a} == {b}')
        d, s = self.temp(a), self.temp(b)
        r = self.temp(f'({t})({d} - {s})')
        return ([self.write(dst, size, r)] if store else []) + self.nz(r, size) \
            + self.flag('v', f'(({d} ^ {s}) & ({d} ^ {r})) >> {8 * size - 1} & 1') \
            + self.flag('c', f'{d} < {s}') + self.flag('x', f'{d} < {s}')

    def shift(self, op, dst, size, count, want):
        bits = 8 * size
        r = f'd{dst[1]}'
        old = self.read(dst, size)
        fixed = self.i.src[0] == 'imm'
        if want & set('cxv'):
            if not fixed or 'v' in want or op[:2] == 'as':
                raise ValueError(f'{self.i.a:x}: flags of a shift')
            k = self.i.src[1]
            carry = f'{old} >> {bits - k if op[-1] == "l" else k - 1} & 1'
            out = self.flag('c', carry) + self.flag('x', carry)
        else:
            out = []
        if op[:2] == 'ro':
            if not fixed:
                raise ValueError(f'{self.i.a:x}: rotate by a register')
            k = int(count, 0) % bits
            k = k if op == 'ror' else bits - k
            value = f'{old} >> {k} | {old} << {bits - k}'
        elif fixed:
            k = int(count, 0)
            old_ = f'({STYPE[size]}){r}' if op == 'asr' else old
            value = f'{old_} {"<<" if op[-1] == "l" else ">>"} {k}' if k < bits or op == 'asr' else '0'
        else:
            value = f'(u32)((u64){old} {"<<" if op[-1] == "l" else ">>"} (d{self.i.src[1]} & 63))'
            if op == 'asr':
                raise ValueError(f'{self.i.a:x}: asr by a register')
        out.append(self.write(dst, size, value))
        return out + self.nz(self.read(dst, size), size)

    def move(self):
        i, size = self.i, self.i.size
        want = self.live & set(i.sets)
        v = self.read(i.src, size)
        if i.op == 'movea':
            if size == 2:
                v = num(sext(i.src[1], 16) & 0xFFFFFFFF) if i.src[0] == 'imm' else f'(u32)(s16){v}'
            return [self.write(i.dst, 4, v)]
        if not want:
            return [self.write(i.dst, size, v)]
        if i.dst[0] == 'd':
            out, r = [self.write(i.dst, size, v)], self.read(i.dst, size)
        elif i.src[0] in ('d', 'imm'):
            out, r = [self.write(i.dst, size, v)], v
        else:
            r = self.temp(v)
            out = [self.write(i.dst, size, r)]
        return out + self.nz(r, size) + self.flag('v', '0') + self.flag('c', '0')

    def movem(self):
        i, size = self.i, self.i.size
        if size != 4:
            raise ValueError(f'{i.a:x}: movem.w')
        kind, reg = i.dst[0], i.dst[1]
        names = [b + str(r) for b, r in i.regs]
        if kind == 'dec':
            self.pre.append(f'a{reg} -= {4 * len(names)};')
        if kind not in ('ind', 'inc', 'dec'):
            raise ValueError(f'{i.a:x}: movem')
        out = []
        for k, n in enumerate(names):
            a = f'a{reg}' + (f' + {4 * k}' if k else '')
            out.append(f'{n} = rd32({a});' if i.op == 'restore' else f'wr32({a}, {n});')
        if kind == 'inc':
            out.append(f'a{reg} += {4 * len(names)};')
        return out


def local(n):
    """Name of the variable for a temporary value of the effects program."""
    return f't{n}' if n >= 0 else f't_{-n}'


def dsp():
    """The effects program: one pass of it makes one stereo sample pair. Operands are 24 bits
    wide. Follows MAME's scspdsp.cpp (BSD-3-Clause, ElSemi and R. Belmont)."""
    table = r32(BASE + 0x8018)
    image = table + r16(table + 2)
    prog = [[r16(image + 0x100 + 8 * s + 2 * k) for k in range(4)] for s in range(128)]
    last = max(s for s in range(128) if any(prog[s])) + 1
    ins = []
    for s in range(last):
        w0, w1, w2, w3 = prog[s]
        ins.append(dict(
            TRA=w0 >> 8 & 0x7F, TWT=w0 >> 7 & 1, TWA=w0 & 0x7F, XSEL=w1 >> 15, YSEL=w1 >> 13 & 3, IRA=w1 >> 6 & 0x3F,
            IWT=w1 >> 5 & 1, IWA=w1 & 0x1F, TABLE=w2 >> 15, MWT=w2 >> 14 & 1, MRD=w2 >> 13 & 1, EWT=w2 >> 12 & 1,
            EWA=w2 >> 8 & 15, ADRL=w2 >> 7 & 1, FRCL=w2 >> 6 & 1, SHIFT=w2 >> 4 & 3, YRL=w2 >> 3 & 1, NEGB=w2 >> 2 & 1,
            ZERO=w2 >> 1 & 1, BSEL=w2 & 1, NOFL=w3 >> 15, COEF=w3 >> 9 & 0x3F, MASA=w3 >> 2 & 0x1F, ADREB=w3 >> 1 & 1,
            NXADR=w3 & 1))
    # drop memory accesses on even steps, which do nothing, then see which results matter
    for s, i in enumerate(ins):
        if not s & 1:
            i['MRD'] = i['MWT'] = 0
    out = []
    n = len(ins)
    # the accumulator of step s is used by the shifter (or as B) of step s + 1
    used = [False] * (n + 1)
    for s, i in enumerate(ins):
        uses_shift = i['TWT'] or i['FRCL'] or i['MWT'] or i['EWT'] or i['ADRL'] and i['SHIFT'] == 3
        i['shift'] = uses_shift
        used[s] = bool(uses_shift or not i['ZERO'] and i['BSEL'])
    if any(i['ADREB'] for i in ins) or any(i['ADRL'] for i in ins):
        out.append('    u32 adrs = 0;')
    reads = [s for s, i in enumerate(ins) if i['MRD']]
    # Which of the stored inputs and temporary values are read before this pass has written
    # them? Temporary n becomes n + 1 in the next pass; 127, 126... are used as -1, -2...
    first = lambda n: n if n < 64 else n - 128
    reads_temp = lambda s: used[s + 1] and (not ins[s]['XSEL'] or not ins[s]['ZERO'] and not ins[s]['BSEL'])
    old_mems, old_temps, seen_mems, seen_temps = set(), set(), set(), set()
    for s, i in enumerate(ins):
        if i['IWT']:
            seen_mems.add(i['IWA'])
        if i['IRA'] < 0x20 and (used[s + 1] and i['XSEL'] or i['YRL'] or i['ADRL']) and i['IRA'] not in seen_mems:
            old_mems.add(i['IRA'])
        if reads_temp(s) and first(i['TRA']) not in seen_temps:
            old_temps.add(first(i['TRA']))
        if i['TWT']:
            seen_temps.add(first(i['TWA']))
    if old_mems:
        raise ValueError('effects program uses inputs of the pass before')

    def needed_later(n):
        while n < 64:
            n += 1
            if n in old_temps:
                return True
            if n in seen_temps:
                return False
        return False

    names, have = set(), set()
    for s, i in enumerate(ins):
        line = []
        ira = i['IRA']
        need_x = used[s + 1]
        source = f'm{ira}' if ira < 0x20 else f'SEXT24(dsp_mixs[{ira - 0x20}] << 4)' if ira < 0x30 else '0'
        if ira >= 0x32:
            raise ValueError('effects program stops half way')
        if i['IWT']:
            if i['IWA'] == ira:
                source = 'mem'
            line.append(f'm{i["IWA"]} = mem;')
            names.add(f'm{i["IWA"]}')
        needs_input = need_x and i['XSEL'] or i['YRL'] or i['ADRL'] and i['SHIFT'] != 3
        if needs_input:
            line.insert(0, f'in = {source};')
        n = first(i['TRA'])
        temp = local(n) if n in have else f't[{n}]'
        if i['shift']:
            line.append({0: 'out = SAT24(acc);', 1: 'out = SAT24(acc * 2);', 2: 'out = SEXT24(acc * 2);',
                         3: 'out = SEXT24(acc);'}[i['SHIFT']])
        if need_x:
            x = 'in' if i['XSEL'] else temp
            b = '' if i['ZERO'] else 'acc' if i['BSEL'] else temp
            if i['YSEL'] == 1:
                value = f'MUL_COEF({x}, {i["COEF"]})'
                if b and not i['NEGB']:
                    value, b = f'ADD_MUL_COEF({b}, {x}, {i["COEF"]})', ''
            else:
                value = 'MUL(%s, SEXT13(%s))' % (x, ('frc', '', 'y >> 11 & 0x1fff', 'y >> 4 & 0xfff')[i['YSEL']])
            if b:
                value = f'{b} + {value}' if not i['NEGB'] else f'{value} - {b}'
            line.append(f'acc = {value};')
        if i['YRL']:
            line.append('y = in;')
        if i['TWT']:
            n = first(i['TWA'])
            have.add(n)
            names.add(local(n))
            line.append(f'{local(n)} = out;')
            if needed_later(n):
                line.append(f't[{n}] = out;')
        if i['FRCL']:
            line.append('frc = out & 0xfff;' if i['SHIFT'] == 3 else 'frc = out >> 11 & 0x1fff;')
        if i['MRD'] or i['MWT']:
            a = f'dsp_madrs[{i["MASA"]}]'
            if not i['TABLE']:
                a += ' + dec'
            if i['ADREB']:
                a += ' + (adrs & 0xfff)'
            if i['NXADR']:
                a += ' + 1'
            a = f'dsp_ram[({a}) & {"dsp_mask" if not i["TABLE"] else "0xffff"}]'
            if i['MRD']:
                line.append(f'mem = (s32)(s16){a} << 8;' if i['NOFL'] else f'mem = dsp_unpack({a});')
            if i['MWT']:
                line.append(f'{a} = (u16)(out >> 8);' if i['NOFL'] else f'{a} = dsp_pack(out);')
        if i['ADRL']:
            line.append('adrs = (u32)out >> 12 & 0xfff;' if i['SHIFT'] == 3 else 'adrs = (u32)(in >> 16);')
        if i['EWT']:
            line.append(f'dsp_efreg[{i["EWA"]}] += out >> 8;')
        if line:
            out.append('    ' + ' '.join(line))
    written = [i['MASA'] for i in ins if i['MWT']]
    if any(i['MWT'] and (i['TABLE'] or i['ADREB'] or i['NXADR']) for i in ins):
        raise ValueError('effects program writes memory in an unexpected way')
    words = [w for s in prog for w in s]
    head = ['/* The effects program of the sound chip: %d steps, %d of them read delay memory. */' % (last, len(reads)),
            f'const u16 dsp_program[{4 * last}] = {{', ]
    for k in range(0, 4 * last, 12):
        head.append('    ' + ', '.join(f'0x{w:04x}' for w in words[k:min(k + 12, 4 * last)]) + ',')
    head += ['};', f'const u32 dsp_program_size = {4 * last};', '', '/* Places in the delay memory that it writes. */',
             f'const u8 dsp_written[] = {{{", ".join(map(str, written))}}};', f'const u32 dsp_written_count = {len(written)};', '',
             'void dsp_run(u32 dec, s32 *restrict t)', '{', '    s32 acc = 0, mem = 0, in, out;']
    if any('frc' in x for x in out):
        head.append('    s32 frc = 0;')
    if any('y = in' in x for x in out):
        head.append('    s32 y = 0;')
    names = sorted(names, key=lambda x: (x[0], len(x), x))
    head += ['    s32 ' + ', '.join(names[k:k + 16]) + ';' for k in range(0, len(names), 16)]
    return head + out + ['}', '']


def main():
    calls = set()
    functions = [Function(RESET, 'sound_reset', calls), Function(MAIN, 'sound_main', calls)]
    functions += [Function(a, f'snd_{a:x}', calls) for a in IRQS.values()]
    done = {f.entry for f in functions}
    while calls - done:
        a = min(calls - done)
        functions.append(Function(a, f'snd_{a:x}', calls))
        done.add(a)
    by_entry, changed = {f.entry: f for f in functions}, True
    while changed:
        changed = False
        for f in functions:
            for a in f.code:
                callee = by_entry[insn(a).target] if insn(a).call else None
                if callee and not f.live[a] <= callee.returns:
                    callee.returns |= f.live[a]
                    callee.find_live_flags()
                    changed = True
    returned = sorted(set().union(*(f.returns for f in functions)))
    out = ['/* Generated by scripts/recomp_sound.py from the sound program. Do not edit. */',
           '#include "sound_rt.h"', '', 'static u32 ' + ', '.join(f'd{i}' for i in range(8)) + ';',
           'static u32 ' + ', '.join(f'a{i}' for i in range(8)) + ';',
           'static u32 ' + ', '.join(f'ret_{x}' for x in returned) + ';     /* flags returned by subroutines */', '']
    out += [f'static void {f.name}(void);' for f in functions] + ['']
    for f in functions:
        out += f.emit()
    out += ['/* Run the driver until its time is used up. */', 'void sound_driver_run(void)', '{', '    sound_main();',
            '}', '', 'void sound_driver_reset(void)', '{', f'    a7 = {num(r32(BASE))};', '    sound_reset();', '}', '',
            'void sound_driver_irq(u32 level)', '{', '    switch (level) {']
    out += [f'    case {n}: snd_{a:x}(); break;' for n, a in IRQS.items()] + ['    }', '}', '']
    out += dsp()
    path = os.path.join(ROOT, 'src/c/sound_prog.c')
    with open(path, 'w', newline='\n') as f:
        f.write('\n'.join(out))
    code = {a for f in functions for a in f.code}
    print(f'{len(code)} instructions, {len(functions)} functions')


if __name__ == '__main__':
    sys.exit(main())
