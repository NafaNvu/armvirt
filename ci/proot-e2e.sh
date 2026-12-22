#!/bin/sh
# End-to-end test of `armbox proot` with a real proot and a real (Buildroot) rootfs.
# usage: proot-e2e.sh ARMBOX_BINARY ROOTFS_TAR EXPECTED_GUEST_ARCH
set -eu
BIN=$1; TAR=$2; WANT=${3:-aarch64}
export ARMBOX_HOME=$(mktemp -d)
fail() { echo "E2E FAIL: $*"; exit 1; }
step() { echo; echo "=== $*"; }

step "modes / which"
"$BIN" modes
"$BIN" proot which || fail "proot not found"

step "import"
"$BIN" proot import br "$TAR"
"$BIN" proot info br
"$BIN" proot list | grep -q "^br" || fail "list"

step "check (built-in self test)"
if ! "$BIN" proot check br; then
  echo "--- diagnostics"
  proot --version 2>&1 | head -3 || true
  uname -a; cat /proc/sys/kernel/yama/ptrace_scope 2>&1 || true
  R="$ARMBOX_HOME/rootfs/br/root"
  for v in "" "PROOT_NO_SECCOMP=1" "PROOT_VERBOSE=2"; do
    echo "--- proot with [$v]"
    env $v proot -r "$R" -0 -b /dev -b /proc -b /sys /bin/uname -m 2>&1 | tail -15; echo "rc=$?"
  done
  fail "check"
fi

step "uname -m reports the guest architecture"
M=$("$BIN" proot run br -- /bin/uname -m)
echo "uname -m = $M"
[ "$M" = "$WANT" ] || fail "uname -m is '$M', wanted '$WANT'"

step "guest is Buildroot"
"$BIN" proot run br -- /bin/cat /etc/os-release | tee /dev/stderr | grep -qi buildroot || fail "os-release"

step "fake root"
[ "$("$BIN" proot run br -- /usr/bin/id -u)" = "0" ] || fail "id -u"

step "exit code and stdout/stderr"
set +e
"$BIN" proot run br -- /bin/sh -c 'echo to-out; echo to-err >&2; exit 9' >o.txt 2>e.txt
RC=$?
set -e
[ "$RC" = 9 ] || fail "exit code $RC"
grep -q to-out o.txt && grep -q to-err e.txt || fail "streams"

step "bind mount (host dir visible in the guest, guest writes land on the host)"
mkdir -p hostdir && echo from-host > hostdir/in.txt
"$BIN" proot run br --bind "$PWD/hostdir:/mnt/h" -- /bin/sh -c 'cat /mnt/h/in.txt; echo from-guest > /mnt/h/out.txt'
grep -q from-guest hostdir/out.txt || fail "bind write"

step "guest tools work (busybox applets, pipes, files)"
"$BIN" proot run br -- /bin/sh -c 'echo abc | tr a-c A-C | grep -q ABC && mkdir -p /tmp/x && echo ok > /tmp/x/f && cat /tmp/x/f'

step "timeout"
set +e
"$BIN" proot run br --timeout 2 -- /bin/sleep 30
RC=$?
set -e
[ "$RC" = 124 ] || fail "timeout rc $RC"

step "boot straight from the rootfs file (imports once, then runs)"
"$BIN" proot boot "$TAR" --name booted -- /bin/sh -c 'echo booted-ok; uname -m' | tee boot.txt
grep -q booted-ok boot.txt || fail "boot"
"$BIN" proot boot "$TAR" --name booted -- /bin/true 2>&1 | tee boot2.txt
grep -q "already imported" boot2.txt || fail "boot reuse"

step "interactive shell over pipes (pseudo-terminal)"
set +e
printf 'tty\necho sum=$((20+22))\nstty size\nexit 4\n' | "$BIN" proot shell br --size 90x30 > shell.txt 2>&1
RC=$?
set -e
cat shell.txt
[ "$RC" = 4 ] || fail "shell exit code $RC"
grep -q "sum=42" shell.txt || fail "shell command output"
grep -q "/dev/pts" shell.txt || fail "no tty inside the guest"
grep -q "30 90" shell.txt || fail "window size"

step "config and export/import roundtrip"
"$BIN" proot config br env=ARMBOX_X=hello shell=/bin/sh
[ "$("$BIN" proot run br -- /bin/sh -c 'echo $ARMBOX_X')" = hello ] || fail "config env"
"$BIN" proot export br out.tar.gz --gzip
"$BIN" proot import br2 out.tar.gz
[ "$("$BIN" proot run br2 -- /bin/uname -m)" = "$WANT" ] || fail "re-imported export"

step "every rootfs format: re-pack the same Buildroot rootfs and run it under real proot"
SRC="$ARMBOX_HOME/rootfs/br/root"
F=$(mktemp -d)
tested=""
try_fmt() { # name file
  "$BIN" proot import fmt "$2" --force || fail "import $1"
  [ "$("$BIN" proot run fmt -- /bin/uname -m)" = "$WANT" ] || fail "$1: uname -m"
  "$BIN" proot run fmt -- /bin/cat /etc/os-release | grep -qi buildroot || fail "$1: os-release"
  [ "$("$BIN" proot run fmt -- /bin/ls -l /bin/sh | grep -c -- '->')" = 1 ] || fail "$1: /bin/sh is not a symlink"
  tested="$tested $1"; echo "format ok: $1"
}
have() { command -v "$1" >/dev/null 2>&1; }
try_fmt tar "$TAR"
have gzip  && { gzip -kc "$TAR" > "$F/r.tar.gz"; try_fmt tar.gz "$F/r.tar.gz"; cp "$F/r.tar.gz" "$F/noext"; try_fmt tar.gz-no-extension "$F/noext"; }
have xz    && { xz -kc "$TAR" > "$F/r.tar.xz"; try_fmt tar.xz "$F/r.tar.xz"; }
have bzip2 && { bzip2 -kc "$TAR" > "$F/r.tar.bz2"; try_fmt tar.bz2 "$F/r.tar.bz2"; }
have zstd  && { zstd -q -c "$TAR" > "$F/r.tar.zst"; try_fmt tar.zst "$F/r.tar.zst"; }
have zip   && { (cd "$SRC" && zip -qry "$F/r.zip" .); try_fmt zip "$F/r.zip"; }
have cpio  && { (cd "$SRC" && find . | cpio -o -H newc --quiet > "$F/r.cpio"); try_fmt cpio "$F/r.cpio"; gzip -kc "$F/r.cpio" > "$F/r.cpio.gz"; try_fmt cpio.gz "$F/r.cpio.gz"; }
if have mke2fs; then
  truncate -s 256M "$F/r.ext4"; mke2fs -q -F -t ext4 -d "$SRC" "$F/r.ext4"; try_fmt ext4 "$F/r.ext4"
  have xz && { xz -kc "$F/r.ext4" > "$F/r.ext4.xz"; try_fmt ext4.xz "$F/r.ext4.xz"; }
  # a partitioned raw disk: 1 MiB gap, one ext4 partition (MBR written with python)
  python3 - "$F/r.ext4" "$F/disk.img" <<'PY'
import sys,struct
data=open(sys.argv[1],'rb').read()
mbr=bytearray(512)
mbr[446+4]=0x83
struct.pack_into('<II',mbr,446+8,2048,(len(data)+511)//512)
mbr[510:512]=b'\x55\xaa'
open(sys.argv[2],'wb').write(bytes(mbr)+b'\0'*(2048*512-512)+data)
PY
  try_fmt raw-disk-mbr "$F/disk.img"
fi
if have mksquashfs; then
  mksquashfs "$SRC" "$F/r.squashfs" -noappend -no-xattrs -quiet >/dev/null && try_fmt squashfs-gzip "$F/r.squashfs"
  mksquashfs "$SRC" "$F/r2.squashfs" -noappend -no-xattrs -comp xz -quiet >/dev/null && try_fmt squashfs-xz "$F/r2.squashfs"
fi
if have qemu-img && [ -f "$F/disk.img" ]; then
  qemu-img convert -f raw -O qcow2 "$F/disk.img" "$F/r.qcow2" && try_fmt qcow2 "$F/r.qcow2"
  qemu-img convert -f raw -O vpc "$F/disk.img" "$F/r.vhd" && try_fmt vhd "$F/r.vhd"
  qemu-img convert -f raw -O vhdx "$F/disk.img" "$F/r.vhdx" && try_fmt vhdx "$F/r.vhdx"
  qemu-img convert -f raw -O vmdk -o subformat=monolithicSparse "$F/disk.img" "$F/r.vmdk" && try_fmt vmdk "$F/r.vmdk"
fi
# Docker "save" style image (classic layout) holding the rootfs as one layer
mkdir -p "$F/dk/l1" && cp "$TAR" "$F/dk/l1/layer.tar"
echo '[{"Config":"c.json","RepoTags":["t:1"],"Layers":["l1/layer.tar"]}]' > "$F/dk/manifest.json"; echo '{}' > "$F/dk/c.json"
(cd "$F/dk" && tar -cf "$F/docker.tar" .); try_fmt docker-save "$F/docker.tar"
echo "formats exercised with real proot:$tested"
"$BIN" proot rm fmt
rm -rf "$F"

step "network self-test (informational: runners normally have internet)"
"$BIN" net || echo "net test failed on this runner (informational)"

step "pi mode: info, plan, up"
"$BIN" pi info || [ $? = 2 ] || fail "pi info"   # exit 2 = not a Raspberry Pi (CI runners are not)
"$BIN" pi plan "$TAR" | tee pi-plan.txt
grep -q "Guest arch: aarch64" pi-plan.txt || fail "pi plan arch"
if [ "$(uname -m)" = "aarch64" ]; then
  OUT=$("$BIN" pi up "$TAR" --name piup -- /bin/uname -m 2>pi-up.err | tr -d '\r') || { cat pi-up.err; fail "pi up"; }
  [ "$OUT" = "aarch64" ] || fail "pi up printed '$OUT'"
  grep -q "userland route: native" pi-up.err || fail "pi up route"
  "$BIN" proot rm piup
else
  if "$BIN" pi up "$TAR" --name piup 2>pi-up.err; then fail "pi up should refuse on a non-ARM host"; fi
  grep -q "cannot run this as userland here" pi-up.err || fail "pi up refusal message"
fi

step "re-import with --force and remove"
"$BIN" proot import br "$TAR" --force
"$BIN" proot rm br
echo; echo "E2E PASS ($WANT guest)"
