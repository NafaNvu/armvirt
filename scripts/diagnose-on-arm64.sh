#!/bin/sh
# Run this ON YOUR ARM64 MACHINE (with qemu-system-aarch64 and/or crosvm installed) and send the output.
# It is how the 0.2 backends get verified for real: nothing in it is simulated.
set -u
ARMBOX=${ARMBOX:-./target/release/armbox}
OUT=${1:-armbox-diagnose-report.txt}
{ echo "# $(date -u)"; uname -a; $ARMBOX probe; echo; $ARMBOX diagnose; echo "exit=$?"; echo; $ARMBOX diagnose --json; echo; $ARMBOX bench -n 5; } 2>&1 | tee "$OUT"
echo "report written to $OUT"
