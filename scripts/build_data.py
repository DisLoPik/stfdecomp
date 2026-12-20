#!/usr/bin/env python3
"""Unpack the user's own sfight.zip into flat files.

usage: build_data.py [rom/sfight.zip] [build/data]

No game data is stored in this repository. Every chip is checked against its
known CRC, then the 16-bit pairs are interleaved the way the board wires them.
"""
import pathlib, sys, zipfile, zlib
from array import array

ROOT = pathlib.Path(__file__).resolve().parent.parent

# output file: [(low half, crc, high half, crc, size of each)] or single chips
PAIRS = {
    'maincpu.bin': [('epr-19001.15', 0x9b088511, 'epr-19002.16', 0x46f510da)],
    'maindata.bin': [('mpr-19007.11', 0x8b8ff751, 'mpr-19008.12', 0xa94654f5),
                     ('mpr-19005.9', 0x98cd1127, 'mpr-19006.10', 0xe79f0a26),
                     ('epr-19003.7', 0x63bae5c5, 'epr-19004.8', 0xc10c9f39)],
    'copro.bin': [('mpr-19015.29', 0xc74d99e3, 'mpr-19016.30', 0x746ae931)],
    'polygons.bin': [('mpr-19009.17', 0xfd410350, 'mpr-19012.21', 0x9bb7b5b6),
                     ('mpr-19010.18', 0x6fd94187, 'mpr-19013.22', 0x9e232fe5)],
    'textures.bin': [('mpr-19019.27', 0x59121896, 'mpr-19017.25', 0x7b298379),
                     ('mpr-19020.28', 0x9540dba0, 'mpr-19018.26', 0x3b7e7a12)],
}
SINGLE = {
    'audiocpu.bin': [('epr-19021.31', 0x0b9f7583)],
    'samples.bin': [('mpr-19022.32', 0x4381869b), ('mpr-19023.33', 0x07c67f88),
                    ('mpr-19024.34', 0x15ff76d3), ('mpr-19025.35', 0x6ad8fb70)],
}


def main():
    src = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / 'rom/sfight.zip'
    out = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else ROOT / 'build/data'
    out.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(src) as z:
        by_crc = {i.CRC: i for i in z.infolist()}

        def chip(name, crc):
            if crc not in by_crc:
                sys.exit(f'{src} does not contain {name} (CRC {crc:08x})')
            data = z.read(by_crc[crc])
            assert zlib.crc32(data) == crc, name
            return data

        for name, pairs in PAIRS.items():
            blob = bytearray()
            for lo, lc, hi, hc in pairs:
                a, b = array('H', chip(lo, lc)), array('H', chip(hi, hc))
                both = array('H', bytes(4 * len(a)))
                both[0::2], both[1::2] = a, b
                blob += both.tobytes()
            (out / name).write_bytes(blob)
            print(f'{name:14} {len(blob):#x}')
        for name, chips in SINGLE.items():
            # 68000 side: stored byte-swapped, so that words read as little endian
            blob = b''.join(chip(*c) for c in chips)
            (out / name).write_bytes(blob)
            print(f'{name:14} {len(blob):#x}')


if __name__ == '__main__':
    main()
