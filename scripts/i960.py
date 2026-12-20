"""Front end for the i960 -> C translator: loads the program built by
rebuild_rom.py, decodes every instruction and describes its register and
condition-code effects.

Which addresses are code and which are data comes from the assembly source (via
an assembler listing), not from guessing.
"""
import pathlib, re, struct, subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent
TEMP = ROOT / 'temp'
BIN = ROOT / 'tools/i960-elf/bin'

TEXT_END = 0x8E3CC

# Register numbering follows the hardware: 0-15 local, 16-31 global.
PFP, SP, RIP, G14, FP = 0, 1, 2, 30, 31


def reg_name(r):
    return {0: 'pfp', 1: 'sp', 2: 'rip', 31: 'fp'}.get(r, f'r{r}' if r < 16 else f'g{r - 16}')


def run(tool, *args):
    exe = BIN / f'i960-elf-{tool}.exe'
    if not exe.exists():
        exe = BIN / f'i960-elf-{tool}'
    return subprocess.run([str(exe), *args], cwd=ROOT, check=True,
                          capture_output=True, text=True, encoding='utf-8').stdout


class Insn:
    __slots__ = ('addr', 'size', 'op', 'a', 'b', 'd', 'ea', 'target', 'text', 'comment')

    def __init__(self, addr, size, op):
        self.addr, self.size, self.op = addr, size, op
        self.a = self.b = self.d = self.ea = self.target = None
        self.text = self.comment = ''

    @property
    def next(self):
        return self.addr + self.size

    def __repr__(self):
        return f'{self.addr:05x} {self.op} {self.text}'


# Operands: ('r', n) register, ('i', v) integer literal, ('f', v) float literal.
# Effective address: (base_reg | None, index_reg | None, scale_shift, displacement)

CTRL = {0x08: 'b', 0x09: 'call', 0x0A: 'ret', 0x0B: 'bal',
        0x10: 'bno', 0x11: 'bg', 0x12: 'be', 0x13: 'bge',
        0x14: 'bl', 0x15: 'bne', 0x16: 'ble', 0x17: 'bo'}
TEST = {0x20: 'testno', 0x21: 'testg', 0x22: 'teste', 0x23: 'testge',
        0x24: 'testl', 0x25: 'testne', 0x26: 'testle', 0x27: 'testo'}
COBR = {0x30: 'bbc', 0x31: 'cmpobg', 0x32: 'cmpobe', 0x33: 'cmpobge', 0x34: 'cmpobl',
        0x35: 'cmpobne', 0x36: 'cmpoble', 0x37: 'bbs', 0x38: 'cmpibno', 0x39: 'cmpibg',
        0x3A: 'cmpibe', 0x3B: 'cmpibge', 0x3C: 'cmpibl', 0x3D: 'cmpibne', 0x3E: 'cmpible',
        0x3F: 'cmpibo'}
MEM = {0x80: 'ldob', 0x82: 'stob', 0x84: 'bx', 0x85: 'balx', 0x86: 'callx',
       0x88: 'ldos', 0x8A: 'stos', 0x8C: 'lda', 0x90: 'ld', 0x92: 'st',
       0x98: 'ldl', 0x9A: 'stl', 0xA0: 'ldt', 0xA2: 'stt', 0xB0: 'ldq', 0xB2: 'stq',
       0xC0: 'ldib', 0xC2: 'stib', 0xC8: 'ldis', 0xCA: 'stis'}
REG = {
    0x580: 'notbit', 0x581: 'and', 0x582: 'andnot', 0x583: 'setbit', 0x584: 'notand',
    0x586: 'xor', 0x587: 'or', 0x588: 'nor', 0x589: 'xnor', 0x58A: 'not', 0x58B: 'ornot',
    0x58C: 'clrbit', 0x58D: 'notor', 0x58E: 'nand', 0x58F: 'alterbit',
    0x590: 'addo', 0x591: 'addi', 0x592: 'subo', 0x593: 'subi', 0x598: 'shro',
    0x59A: 'shrdi', 0x59B: 'shri', 0x59C: 'shlo', 0x59D: 'rotate', 0x59E: 'shli',
    0x5A0: 'cmpo', 0x5A1: 'cmpi', 0x5A2: 'concmpo', 0x5A3: 'concmpi', 0x5A4: 'cmpinco',
    0x5A5: 'cmpinci', 0x5A6: 'cmpdeco', 0x5A7: 'cmpdeci', 0x5AC: 'scanbyte', 0x5AE: 'chkbit',
    0x5B0: 'addc', 0x5B2: 'subc', 0x5CC: 'mov', 0x5DC: 'movl', 0x5EC: 'movt', 0x5FC: 'movq',
    0x600: 'synmov', 0x601: 'synmovl', 0x602: 'synmovq',
    0x640: 'spanbit', 0x641: 'scanbit', 0x644: 'dmovt', 0x645: 'modac', 0x655: 'modpc',
    0x670: 'emul', 0x671: 'ediv', 0x674: 'cvtir', 0x675: 'cvtilr',
    0x685: 'cmpr', 0x684: 'cmpor', 0x688: 'sqrtr', 0x68B: 'roundr',
    0x6C0: 'cvtri', 0x6C2: 'cvtzri', 0x6C9: 'movr',
    0x701: 'mulo', 0x708: 'remo', 0x70B: 'divo',
    0x741: 'muli', 0x748: 'remi', 0x749: 'modi', 0x74B: 'divi',
    0x78B: 'divr', 0x78C: 'mulr', 0x78D: 'subr', 0x78F: 'addr',
}
FLOAT_SRC = {'cmpr', 'cmpor', 'sqrtr', 'roundr', 'cvtri', 'cvtzri', 'movr',
             'divr', 'mulr', 'subr', 'addr'}
CMP_CTRL = {'cmpo', 'cmpi', 'concmpo', 'concmpi', 'chkbit', 'cmpr', 'cmpor', 'scanbyte'}
ONE_SRC = {'not', 'mov', 'movl', 'movt', 'movq', 'spanbit', 'scanbit', 'dmovt', 'cvtir',
           'cvtilr', 'sqrtr', 'roundr', 'cvtri', 'cvtzri', 'movr'}
WIDTH = {'ldl': 2, 'ldt': 3, 'ldq': 4, 'stl': 2, 'stt': 3, 'stq': 4,
         'movl': 2, 'movt': 3, 'movq': 4}
LOADS = {'ldob', 'ldos', 'ld', 'ldl', 'ldt', 'ldq', 'ldib', 'ldis'}
STORES = {'stob', 'stos', 'st', 'stl', 'stt', 'stq', 'stib', 'stis'}
BCC = {'bno', 'bg', 'be', 'bge', 'bl', 'bne', 'ble', 'bo'}

# Bit masks tested by the conditional branches: 4 = less, 2 = equal, 1 = greater.
MASK = {'no': 0, 'g': 1, 'e': 2, 'ge': 3, 'l': 4, 'ne': 5, 'le': 6, 'o': 7}


def sext(v, bits):
    return v - (1 << bits) if v >> (bits - 1) & 1 else v


def decode(code, addr):
    w = struct.unpack_from('<I', code, addr)[0]
    top = w >> 24
    if top in CTRL:
        i = Insn(addr, 4, CTRL[top])
        if i.op != 'ret':
            i.target = (addr + sext(w & 0xFFFFFC, 24)) & 0xFFFFFFFF
        if i.op == 'bal':
            i.d = G14
        return i
    if top in TEST:
        i = Insn(addr, 4, TEST[top])
        i.d = w >> 19 & 31
        return i
    if top in COBR:
        i = Insn(addr, 4, COBR[top])
        i.a = ('i' if w >> 13 & 1 else 'r', w >> 19 & 31)
        i.b = ('r', w >> 14 & 31)
        i.target = addr + sext(w & 0x1FFC, 13)
        return i
    if top in MEM:
        i = Insn(addr, 4, MEM[top])
        i.d = w >> 19 & 31
        base = w >> 14 & 31
        if not w >> 12 & 1:
            i.ea = (base if w >> 13 & 1 else None, None, 0, w & 0xFFF)
            return i
        mode, index, scale = w >> 10 & 15, w & 31, w >> 7 & 7
        disp = 0
        if mode in (5, 12, 13, 14, 15):
            disp = struct.unpack_from('<I', code, addr + 4)[0]
            i.size = 8
        i.ea = {4: (base, None, 0, 0), 5: (None, None, 0, addr + 8 + disp & 0xFFFFFFFF),
                7: (base, index, scale, 0), 12: (None, None, 0, disp),
                13: (base, None, 0, disp), 14: (None, index, scale, disp),
                15: (base, index, scale, disp)}[mode]
        return i
    key = (w >> 20 & 0xFF0) | (w >> 7 & 15)
    if key not in REG:
        raise ValueError(f'{addr:#x}: unknown instruction {w:#010x}')
    i = Insn(addr, 4, REG[key])
    flt = i.op in FLOAT_SRC

    def src(n, literal):
        if not literal:
            return ('r', n)
        if flt:
            if n not in (0x10, 0x16):
                raise ValueError(f'{addr:#x}: float register operand {n:#x}')
            return ('f', 1.0 if n == 0x16 else 0.0)
        return ('i', n)
    i.a = src(w & 31, w >> 11 & 1)
    if i.op not in ONE_SRC:
        i.b = src(w >> 14 & 31, w >> 12 & 1)
    if i.op not in CMP_CTRL and not i.op.startswith('synmov'):
        if w >> 13 & 1:
            raise ValueError(f'{addr:#x}: literal destination')
        i.d = w >> 19 & 31
    return i


def uses_defs(i):
    """Registers read and written by one instruction (calls handled by caller)."""
    op, use, d = i.op, set(), set()
    n = WIDTH.get(op, 1)
    for o in (i.a, i.b):
        if o and o[0] == 'r':
            use.update(range(o[1], o[1] + (n if op.startswith('mov') else 1)))
    if op == 'ediv':
        if i.b[0] == 'r':
            use.add(i.b[1] + 1)
        d.add(i.d + 1)
    if op == 'cvtilr':
        d.add(i.d + 1)
    if i.ea:
        use.update(x for x in i.ea[:2] if x is not None)
    if op in STORES:
        use.update(range(i.d, i.d + n))
    elif op in LOADS or op == 'lda':
        d.update(range(i.d, i.d + n))
    elif op in ('bal', 'balx'):
        d.add(i.d)
    elif op in ('bx', 'callx'):
        pass
    elif i.d is not None:
        d.update(range(i.d, i.d + (n if op.startswith('mov') else 1)))
        if op == 'modpc':
            use.add(i.d)
    return use, d


SETS_CC = CMP_CTRL | set(COBR.values()) | {
    'cmpinco', 'cmpinci', 'cmpdeco', 'cmpdeci', 'spanbit', 'scanbit', 'dmovt',
    'addc', 'subc', 'synmov', 'synmovq', 'synmovl'}
USES_CC = BCC | set(TEST.values()) | {'alterbit', 'concmpo', 'concmpi', 'addc', 'subc'}


class Program:
    def __init__(self):
        self.rom = (ROOT / 'build/rom_code1.bin').read_bytes()
        self._symbols()
        self._listing()
        self._code_pointers()

    def word(self, a):
        return struct.unpack_from('<I', self.rom, a)[0]

    def _symbols(self):
        self.sym = {}                       # name -> address
        self.names = {}                     # address -> preferred name
        for line in run('nm', 'temp/rom_code1.elf').splitlines():
            addr, kind, name = line.split()
            self.sym[name] = int(addr, 16)
        def rank(n):
            return (bool(re.match(r'(loc|sub|unk|off|dword|byte|word|short|flt)_', n)),
                    n.startswith('_uk'), len(n), n)
        for name, a in self.sym.items():
            if a not in self.names or rank(name) < rank(self.names[a]):
                self.names[a] = name

    def _listing(self):
        """Read addresses, instructions and comments out of an assembler listing."""
        lst = TEMP / 'code1.lst'
        run('as', '-AKB', '-aln=temp/code1.lst', '--listing-lhs-width=2',
            '--listing-rhs-width=400', '-o', 'temp/listing.o', 'src/asm/rom_code1.s')
        self.insns, self.line_at, self.order = {}, {}, []
        label = re.compile(r'\s*[A-Za-z_]\w*:')
        for line in lst.read_text(encoding='utf-8').splitlines():
            m = re.match(r'\s*\d+ ([0-9a-f]{4,}) [0-9A-F]{2,8}[ 0-9A-F]*\t(.*)$', line)
            if not m:
                continue
            src = label.sub('', m.group(2), count=1)
            code, _, comment = src.partition('#')
            code = ' '.join(code.split())
            # A few instructions GNU as cannot express are kept as raw words with
            # the disassembly in a comment: ".long 0x785D958D  # divr r13,+1.0,r11"
            raw = re.match(r'\.long 0x[0-9A-F]+$', code)
            if raw and comment:
                addr = int(m.group(1), 16)
                try:
                    i = decode(self.rom, addr)
                except (ValueError, KeyError):
                    i = None
                if i and comment.split()[0] == i.op:
                    i.text = ' '.join(comment.split())
                    self.insns[addr] = i
                    self.order.append(addr)
                continue
            if not code or code.startswith('.') or not re.match(r'[a-z]', code):
                continue
            addr = int(m.group(1), 16)
            if addr < 0xB0:
                continue
            i = decode(self.rom, addr)
            i.text, i.comment = code, comment.strip()
            mn = code.split()[0]
            if mn != i.op:
                raise ValueError(f'{addr:#x}: source says {code!r}, decoded {i.op}')
            self.insns[addr] = i
            self.order.append(addr)

    def _code_pointers(self):
        """Every place that stores the address of an instruction."""
        self.ptr = {}                       # data address -> code address
        base = {}
        for line in run('nm', 'temp/rom_code1.elf').splitlines():
            addr, _, name = line.split()
            base[name] = int(addr, 16)
        offs = {'rom_code1': 0, 'rom_code2': TEXT_END, 'rom_code3': 0xBD734,
                'rom_code4': 0xC2058}
        for obj, off in offs.items():
            for line in run('objdump', '-r', f'temp/{obj}.o').splitlines():
                m = re.match(r'([0-9a-f]{8}) R_960_32\s', line)
                if m:
                    at = int(m.group(1), 16) + off
                    if at + 4 <= len(self.rom):
                        v = self.word(at)
                        if v in self.insns:
                            self.ptr[at] = v
        # Words that belong to instructions (lda/call displacements) are not data.
        self.lda_code = {}
        for i in self.insns.values():
            if i.size == 8:
                self.ptr.pop(i.addr + 4, None)
            if i.op == 'lda' and i.ea[0] is None and i.ea[1] is None and i.ea[3] in self.insns \
                    and i.ea[3] >= 0xB0 and i.addr + 4 not in self.ptr:
                self.lda_code[i.addr] = i.ea[3]

    def name(self, a):
        return self.names.get(a) or f'loc_{a:X}'
