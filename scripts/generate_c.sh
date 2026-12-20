#!/bin/sh
# From the assembly source and the user's rom/sfight.zip to the C code in src/c, which
# the SF-3DS-Port repository builds (its scripts/import_c.sh runs this script).
# Needs tools/i960-elf (build_binutils.sh) and tools/mame (for unidasm).
set -e
cd "$(dirname "$0")/.."
PY=python3
command -v py >/dev/null 2>&1 && PY=py
$PY scripts/rebuild_rom.py      # program ROM, checked against the original
$PY scripts/build_data.py       # ROM images, for recomp_sound.py and the port's PC version
$PY scripts/recomp_i960.py      # main program
$PY scripts/recomp_sharc.py     # geometry coprocessor
$PY scripts/recomp_sound.py     # sound program and effects
