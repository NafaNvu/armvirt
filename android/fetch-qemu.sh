#!/bin/sh
# Best-effort: fetches the Termux build of qemu-system-aarch64 with its whole dependency closure and places it in
# jniLibs/arm64-v8a so the APK can boot ISOs / disk images (software emulation; phones have no KVM for apps).
# Android only lets an app execute files from nativeLibraryDir, hence lib*.so names: libqemu-system-aarch64.so (the
# program) and every shared library it needs, renamed to an unversioned lib*.so with NEEDED/SONAME patched to match.
# QEMU's data files (keymaps, option ROMs) go to assets/qemu-data. Never fails the build: without it the QEMU mode just
# reports that qemu is missing.
# usage: fetch-qemu.sh            (arm64-v8a only)
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT="$ROOT/android/app/src/main/jniLibs/arm64-v8a"
ASSETS="$ROOT/android/app/src/main/assets/qemu-data"
W=$(mktemp -d)
mkdir -p "$OUT" "$ASSETS"
warn() { echo "WARNING: qemu NOT bundled: $*"; exit 0; }

python3 - "$W" <<'PY' || warn "download failed"
import sys, urllib.request, os, subprocess, re
w = sys.argv[1]
base = "https://packages.termux.dev/apt/termux-main/"
idx = urllib.request.urlopen(base + "dists/stable/main/binary-aarch64/Packages", timeout=180).read().decode()
pk = {}
for blk in idx.split("\n\n"):
    d = {}
    for l in blk.splitlines():
        if ": " in l and not l.startswith(" "):
            k, v = l.split(": ", 1)
            d[k] = v
    if "Package" in d:
        pk[d["Package"]] = d
print("qemu-ish packages:", sorted(n for n in pk if re.search(r"qemu|edk2|ovmf|aavmf", n)))
root = next((n for n in ("qemu-system-aarch64-headless", "qemu-system-aarch64") if n in pk), None)
if not root:
    print("no qemu-system-aarch64 package in the Termux index"); sys.exit(1)
skip = {"python", "bash", "dash", "coreutils", "termux-tools", "termux-exec", "termux-licenses", "ca-certificates", "libc++"}
need, seen = [], set()
def want(n):
    if n in seen or n in skip or n not in pk:
        return
    seen.add(n)
    for dep in pk[n].get("Depends", "").split(","):
        dep = dep.split("|")[0].split("(")[0].strip()
        if dep:
            want(dep)
    need.append(n)
want(root)
print("root:", root, pk[root].get("Version"), "closure:", need)
for n in need:
    fn = pk[n]["Filename"]
    path = os.path.join(w, os.path.basename(fn))
    urllib.request.urlretrieve(base + fn, path)
    subprocess.check_call(["sh", "-c", "cd '%s' && ar x '%s' && tar -xf data.tar.* && rm -f data.tar.* control.tar.* debian-binary '%s'" % (w, path, path)])
PY

P="$W/data/data/com.termux/files/usr"
BIN="$P/bin/qemu-system-aarch64"
[ -f "$BIN" ] || warn "no bin/qemu-system-aarch64 in the Termux packages"

python3 - "$P" "$OUT" <<'PY' || warn "library packaging failed"
import sys, os, re, subprocess, shutil
P, OUT = sys.argv[1:3]
SYSTEM = {"libc.so", "libm.so", "libdl.so", "liblog.so", "libandroid.so", "libstdc++.so", "libEGL.so", "libGLESv2.so", "libvulkan.so"}
def is_elf(p):
    try:
        with open(p, "rb") as f: return f.read(4) == b"\x7fELF"
    except OSError: return False
def dyn(p, what):
    out = subprocess.run(["readelf", "-d", p], capture_output=True, text=True).stdout
    return re.findall(r"%s[^\[]*\[(.*?)\]" % what, out)
libdir = os.path.join(P, "lib")
files = {}   # soname -> real path
for dp, dn, fn in os.walk(libdir):
    for f in fn:
        p = os.path.join(dp, f)
        if os.path.islink(p) or not is_elf(p) or ".so" not in f: continue
        so = (dyn(p, "Library soname") or [f])[0]
        files[so] = p
        files.setdefault(f, p)
names = {}   # soname/filename -> unversioned name
for so, p in files.items():
    names[so] = re.sub(r"\.so.*$", ".so", os.path.basename(p))
# resolve symlink-style NEEDED names too
def target(need):
    if need in SYSTEM: return None
    if need in names: return names[need]
    return None
shutil.copy2(os.path.join(P, "bin", "qemu-system-aarch64"), os.path.join(OUT, "libqemu-system-aarch64.so"))
done = {}
for so, p in files.items():
    n = names[so]
    if n in done or n in SYSTEM: continue
    shutil.copy2(p, os.path.join(OUT, n)); done[n] = so
allf = [os.path.join(OUT, "libqemu-system-aarch64.so")] + [os.path.join(OUT, n) for n in done]
missing = set()
for f in allf:
    cmd = ["patchelf", "--set-rpath", "$ORIGIN"]
    for need in dyn(f, "Shared library"):
        t = target(need)
        if t and t != need: cmd += ["--replace-needed", need, t]
        elif not t and need not in SYSTEM: missing.add(need)
    if os.path.basename(f) != "libqemu-system-aarch64.so": cmd += ["--set-soname", os.path.basename(f)]
    subprocess.check_call(cmd + [f])
    os.chmod(f, 0o755)
print("bundled libs:", len(done), "missing NEEDED (not in any package):", sorted(missing))
PY

# strip (NDK llvm-strip) to keep the APK small
S=$(ls "$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin/llvm-strip 2>/dev/null | head -n1)
[ -n "$S" ] && for f in "$OUT"/libqemu-system-aarch64.so; do "$S" --strip-unneeded "$f" 2>/dev/null || true; done
echo "--- dynamic section of qemu:"; readelf -d "$OUT/libqemu-system-aarch64.so" | grep -E "NEEDED|RUNPATH|RPATH"
# data files: keymaps, option ROMs (not the multi-MB edk2 blobs: firmware comes from the AAVMF package)
if [ -d "$P/share/qemu" ]; then
    (cd "$P/share/qemu" && find . -type f ! -name 'edk2-*' ! -name '*.fd' -size -4M | while read -r f; do mkdir -p "$ASSETS/$(dirname "$f")"; cp -L "$f" "$ASSETS/$f"; done)
fi
echo "--- sizes"; du -sh "$OUT" "$ASSETS"; ls -l "$OUT" | head -80
