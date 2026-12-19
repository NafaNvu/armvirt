#!/bin/sh
# Disassembles the beacon kernel ArmBox ships, with LLVM, so its AArch64 machine code can be checked
# independently of ArmBox's own assembler. Needs llvm-mc (aarch64 target) only.
set -eu
ARMBOX=${ARMBOX:-./target/release/armbox}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
$ARMBOX beacon "$T/b.Image"
# skip the 64-byte arm64 Image header, then take code up to the first ASCII marker string
python3 - "$T/b.Image" "$T/code.hex" <<'PY'
import sys,struct
d=open(sys.argv[1],'rb').read()
assert d[56:60]==b'ARM\x64', 'not an arm64 Image'
print('header ok: magic ARM\\x64, image_size=%d (file %d)'%(struct.unpack_from('<Q',d,16)[0],len(d)))
end=d.index(b'ARMBOX-BEACON')
open(sys.argv[2],'w').write(' '.join('0x%02x'%x for x in d[64:end-end%4]))
PY
llvm-mc -triple=aarch64 -disassemble < "$T/code.hex"
