#!/usr/bin/env python3
"""Rebuild the sfight program ROM from src/asm and check it against the original.

Assembles with the GNU i960 tools in tools/i960-elf (see build_binutils.sh),
links with src/lib/rom_code1.ld, and compares the result byte for byte with the
two program EPROMs in rom/sfight.zip.

Outputs: temp/rom_code1.elf   linked program with symbols (input to recomp_i960.py)
         build/rom_code1.bin  1 MiB program image
         build/split/*        the two EPROM images
"""
import hashlib, pathlib, re, subprocess, sys, zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
BIN = ROOT / 'tools/i960-elf/bin'
TEMP, BUILD = ROOT / 'temp', ROOT / 'build'
ROMS = [('epr-19001.15', '744e46113217fc92c21ee9a4b16ed138'),
        ('epr-19002.16', '155bb4a50609a41e86f275fdba55211e')]
SIZE = 0x100000
# Coprocessor programs. They are Sega's binaries, so they come from the ROM at
# build time and are not stored in the repository.
CPRES = [('cpres1', '_cpres_data', 0xB6318, 0x741C),
         ('cpres2', '_cpres_data2', 0xBD748, 0x490E)]


def gnu_linker_script():
    """src/lib/rom_code1.ld uses CTOOLS constructs that crash GNU ld, so take its
    symbol assignments (the real content) and wrap them in a plain GNU layout."""
    text = (ROOT / 'src/lib/rom_code1.ld').read_text()
    text = re.sub(r'/\*.*?\*/', '', text, flags=re.S)
    syms = re.findall(r'^\s*([A-Za-z_]\w*)\s*=\s*(0x[0-9A-Fa-f]+)\s*;', text, flags=re.M)
    checksum = re.search(r'^cs1\s*=.*;', text, flags=re.M).group(0)
    lines = ['SECTIONS {', '  .text 0 : { *(.text) }', '  .data : { *(.data) }', '}']
    lines += [f'{name} = {value};' for name, value in syms] + [checksum]
    path = TEMP / 'rom_code1.gnu.ld'
    path.write_text('\n'.join(lines) + '\n')
    return path


def tool(name, *args):
    exe = BIN / f'i960-elf-{name}.exe'
    if not exe.exists():
        exe = BIN / f'i960-elf-{name}'
    # Relative paths, because an MSYS Python would pass /d/... to a native .exe.
    args = [a.relative_to(ROOT).as_posix() if isinstance(a, pathlib.Path) else a for a in args]
    subprocess.run([str(exe), *args], cwd=ROOT, check=True)


def original():
    with zipfile.ZipFile(ROOT / 'rom/sfight.zip') as z:
        lo, hi = (z.read(n) for n, _ in ROMS)
    for (name, md5), data in zip(ROMS, (lo, hi)):
        if hashlib.md5(data).hexdigest() != md5:
            sys.exit(f'{name}: unexpected MD5, this is not the supported ROM revision')
    out = bytearray(SIZE)
    out[0::4], out[1::4], out[2::4], out[3::4] = lo[0::2], lo[1::2], hi[0::2], hi[1::2]
    return bytes(out)


def main():
    for d in (TEMP, BUILD / 'split'):
        d.mkdir(parents=True, exist_ok=True)
    rom = original()

    objs = []
    def assemble(src, name):
        obj = TEMP / f'{name}.o'
        tool('as', '-AKB', '-o', obj, src)
        objs.append(obj)

    for name, sym, off, length in CPRES:
        (TEMP / f'{name}.bin').write_bytes(rom[off:off + length])
        (TEMP / f'{name}.s').write_text(
            f'\t.data\n\t.global {sym}\n{sym}:\n\t.incbin "temp/{name}.bin"\n\t.align 2\n')
    assemble('src/asm/rom_code1.s', 'rom_code1')
    assemble('src/asm/rom_code2.s', 'rom_code2')
    assemble('temp/cpres1.s', 'cpres1')
    assemble('src/asm/rom_code3.s', 'rom_code3')
    assemble('temp/cpres2.s', 'cpres2')
    assemble('src/asm/rom_code4.s', 'rom_code4')

    elf, image = TEMP / 'rom_code1.elf', BUILD / 'rom_code1.bin'
    tool('ld', '-e', 'start_ip', '-T', gnu_linker_script(), '-o', elf, *objs)
    tool('objcopy', '-O', 'binary', '-j', '.text', '-j', '.data',
         '--gap-fill', '0xff', '--pad-to', hex(SIZE), elf, image)

    data = image.read_bytes()
    bad = [i for i in range(min(len(data), SIZE)) if data[i] != rom[i]]
    if len(data) != SIZE or bad:
        print(f'MISMATCH: size {len(data):#x}, {len(bad)} differing bytes')
        for i in bad[:16]:
            print(f'  {i:06x}: built {data[i]:02x} original {rom[i]:02x}')
        sys.exit(1)

    for (name, md5), phase in zip(ROMS, (0, 2)):
        part = bytearray(SIZE // 2)
        part[0::2], part[1::2] = data[phase::4], data[phase + 1::4]
        (BUILD / 'split' / name).write_bytes(part)
        assert hashlib.md5(part).hexdigest() == md5
        print(f'{name}: OK {md5}')
    print('rom_code1.bin matches the original ROM')


if __name__ == '__main__':
    main()
