#!/bin/sh
# Real-boot smoke test + boot-time benchmark. Needs qemu-system-aarch64 (and edk2 firmware for ISOs).
# usage: scripts/boot-smoke.sh <image> [marker]   e.g. raspios-arm64.img "login:"
set -eu
IMG=${1:?usage: boot-smoke.sh <image> [marker]}; MARK=${2:-login:}
ARMBOX=${ARMBOX:-./target/release/armbox}
export ARMBOX_HOME=$(mktemp -d)
$ARMBOX doctor || true
$ARMBOX inspect "$IMG" || true
$ARMBOX create smoke --image "$IMG" --mem 1024
START=$(date +%s)
$ARMBOX boot smoke --until "$MARK" --timeout "${TIMEOUT:-600}" && echo "BOOT OK: marker '$MARK' after $(( $(date +%s) - START ))s" || echo "BOOT FAILED / TIMED OUT"
echo "--- last serial lines"; tail -n 20 "$ARMBOX_HOME/vms/smoke/serial.log" || true
echo "--- log: $ARMBOX_HOME/vms/smoke/armbox.log"
