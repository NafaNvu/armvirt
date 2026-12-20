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

step "re-import with --force and remove"
"$BIN" proot import br "$TAR" --force
"$BIN" proot rm br
echo; echo "E2E PASS ($WANT guest)"
