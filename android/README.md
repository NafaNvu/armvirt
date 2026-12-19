# ArmBox Android front end (0.6.2)

A small debug APK that bundles the native `armbox` executable and shows the output of `version`, `hw`, `validate`,
`compat`, `list` and `bench integ`. **It was written without an Android SDK/NDK and has never been built or run.**
Expect to fix small build errors; send the log.

What it is not: no virtualization happens in Java. Android does not let apps open `/dev/kvm`, so there is no KVM
here; this APK does not bundle QEMU, so it cannot start guests on its own. It is a diagnostics and control surface
for the ArmBox binary (useful to see what your phone's CPU/kernel/SELinux allow).

## Build (on a PC or in Termux with the SDK)
1. Install Android Studio (or the SDK + NDK), Rust (`rustup`), and set `ANDROID_NDK_HOME`.
2. `./build-armbox.sh`  — cross-compiles `armbox` for arm64-v8a and armeabi-v7a (C shim is skipped when cross-compiling; the pure-Rust fallback is used).
3. `gradle wrapper` once (or open the folder in Android Studio), then `./gradlew assembleDebug`.
4. APK: `app/build/outputs/apk/debug/app-debug.apk` (signed with the auto-generated debug key). `adb install -r` it.

## Why the binary is named libarmbox.so
Android 10+ forbids executing files from app-writable storage. Files packaged as `lib/<abi>/lib*.so` are extracted to
`nativeLibraryDir`, which is executable; `extractNativeLibs=true` and `useLegacyPackaging=true` make sure it is extracted.

## Build on GitHub (no local SDK needed)
Push this repository to GitHub, open **Actions → android-debug-apk → Run workflow**. When it finishes, download the
`armbox-debug-apk` artifact (a zip containing `app-debug.apk`). The workflow is `.github/workflows/android.yml`;
it has never run yet, so the first run may need a small fix: send the log.

## 0.6.2 app changes
- "Full report" button: device diagnostics (model, Android, ABIs, kernel, /dev/kvm, SELinux) + `version`, `hw`, `validate`, `compat`, `bench integ`.
- "Share result" / "Copy result": send the output text back (this is how real-device results can be checked).
- Status: 0.6.1 was installed and run on a real phone (`version` -> exit 0). The 0.6.2 buttons are built by CI but not yet seen on a device.
