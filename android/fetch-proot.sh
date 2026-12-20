#!/bin/sh
# Best-effort: fetches the Termux build of proot (+ libtalloc) for one ABI and places it in jniLibs so the APK can run
# `armbox proot ...`. Android only lets an app execute files from nativeLibraryDir, hence the lib*.so names:
#   libproot.so (the proot program)  libproot-loader.so / libproot-loader32.so  libtalloc.so
# Never fails the build: without proot the app still works, `proot` just reports that it is missing.
# usage: fetch-proot.sh <android-abi> <termux-arch>     e.g.  fetch-proot.sh arm64-v8a aarch64
ABI=${1:?abi}; TA=${2:?termux arch}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT="$ROOT/android/app/src/main/jniLibs/$ABI"
W=$(mktemp -d)
mkdir -p "$OUT"
warn() { echo "WARNING ($ABI): proot NOT bundled: $*"; exit 0; }

python3 - "$TA" "$W" <<'PY' || warn "download failed"
import sys, urllib.request, os, subprocess
ta, w = sys.argv[1:3]
base = "https://packages.termux.dev/apt/termux-main/"
idx = urllib.request.urlopen(base + "dists/stable/main/binary-%s/Packages" % ta, timeout=120).read().decode()
pk = {}
for blk in idx.split("\n\n"):
    d = {}
    for l in blk.splitlines():
        if ": " in l and not l.startswith(" "):
            k, v = l.split(": ", 1)
            d[k] = v
    if "Package" in d:
        pk[d["Package"]] = d
need, seen = [], set()
def want(n):
    if n in seen or n not in pk:
        return
    seen.add(n)
    for dep in pk[n].get("Depends", "").split(","):
        dep = dep.split("|")[0].split("(")[0].strip()
        if dep.startswith("lib") and dep != "libc++":
            want(dep)
    need.append(n)
want("proot")
print("termux packages:", need, "proot version", pk["proot"].get("Version"))
for n in need:
    fn = pk[n]["Filename"]
    path = os.path.join(w, os.path.basename(fn))
    urllib.request.urlretrieve(base + fn, path)
    subprocess.check_call(["sh", "-c", "cd '%s' && ar x '%s' && tar -xf data.tar.* && rm -f data.tar.* control.tar.* debian-binary" % (w, path)])
PY

P="$W/data/data/com.termux/files/usr"
[ -f "$P/bin/proot" ] || warn "no bin/proot in the Termux package"
cp "$P/bin/proot" "$OUT/libproot.so"
[ -f "$P/libexec/proot/loader" ] && cp "$P/libexec/proot/loader" "$OUT/libproot-loader.so"
[ -f "$P/libexec/proot/loader32" ] && cp "$P/libexec/proot/loader32" "$OUT/libproot-loader32.so"
chmod 755 "$OUT"/libproot*.so
echo "--- dynamic section of proot:"; readelf -d "$OUT/libproot.so" | grep -E "NEEDED|RUNPATH|RPATH"
# bundle every non-system library proot needs (normally just libtalloc) under an unversioned lib*.so name
for need in $(readelf -d "$OUT/libproot.so" | sed -n 's/.*Shared library: \[\(.*\)\]/\1/p'); do
    case "$need" in libc.so|libdl.so|libm.so|liblog.so|libc++_shared.so) continue;; esac
    f="$P/lib/$need"
    [ -e "$f" ] || { echo "note: $need not found in the package"; continue; }
    base=$(echo "$need" | sed 's/\.so.*/.so/')
    cp -L "$f" "$OUT/$base" && chmod 755 "$OUT/$base"
    patchelf --replace-needed "$need" "$base" "$OUT/libproot.so" || warn "patchelf failed"
    echo "bundled $need as $base"
done
patchelf --set-rpath '$ORIGIN' "$OUT/libproot.so" || warn "patchelf rpath failed"
ls -l "$OUT"
