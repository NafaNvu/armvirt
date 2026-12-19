#!/bin/sh
# Cross-compiles the `armbox` executable for Android and places it where Gradle packages it
# (app/src/main/jniLibs/<abi>/libarmbox.so). Needs: rustup, the Android NDK (ANDROID_NDK_HOME) and
# the Rust targets below. UNTESTED in the ArmBox development environment (no NDK / Android targets there).
set -eu
: "${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to your NDK directory}"
API=${API:-24}
HOST_TAG=$(ls "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt" | head -n1)
BIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$HOST_TAG/bin"
ROOT=$(cd "$(dirname "$0")/.." && pwd)
for pair in "aarch64-linux-android:arm64-v8a:aarch64-linux-android" "armv7-linux-androideabi:armeabi-v7a:armv7a-linux-androideabi"; do
    triple=${pair%%:*}; rest=${pair#*:}; abi=${rest%%:*}; clang=${rest#*:}
    rustup target add "$triple"
    var=$(echo "$triple" | tr 'a-z-' 'A-Z_')
    export "CARGO_TARGET_${var}_LINKER=$BIN/${clang}${API}-clang"
    ( cd "$ROOT" && cargo build --release --target "$triple" )
    mkdir -p "$(dirname "$0")/app/src/main/jniLibs/$abi"
    cp "$ROOT/target/$triple/release/armbox" "$(dirname "$0")/app/src/main/jniLibs/$abi/libarmbox.so"
    echo "built $abi"
done
