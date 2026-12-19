//! Compiles the optional C shim (c/armbox_hw.c) when a C compiler and `ar` exist and the build is not a
//! cross-compile. Otherwise the pure-Rust fallback in src/sys.rs is used. No external crates.
use std::process::Command;

fn main() {
    println!("cargo:rustc-check-cfg=cfg(armbox_c)");
    println!("cargo:rerun-if-changed=c/armbox_hw.c");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=ARMBOX_NO_C");
    println!("cargo:rerun-if-env-changed=CC");
    if std::env::var_os("ARMBOX_NO_C").is_some() {
        return;
    }
    let (host, target) = (std::env::var("HOST").unwrap_or_default(), std::env::var("TARGET").unwrap_or_default());
    if host != target {
        println!("cargo:warning=armbox: cross-compiling, C shim skipped (pure-Rust fallback used)");
        return;
    }
    let out = std::env::var("OUT_DIR").unwrap();
    let cc = std::env::var("CC").unwrap_or_else(|_| "gcc".into());
    let obj = format!("{}/armbox_hw.o", out);
    let lib = format!("{}/libarmbox_hw.a", out);
    let ok = Command::new(&cc).args(["-O2", "-fPIC", "-Wall", "-c", "c/armbox_hw.c", "-o", &obj]).status().map(|s| s.success()).unwrap_or(false)
        && Command::new("ar").args(["crs", &lib, &obj]).status().map(|s| s.success()).unwrap_or(false);
    if ok {
        println!("cargo:rustc-link-search=native={}", out);
        println!("cargo:rustc-link-lib=static=armbox_hw");
        println!("cargo:rustc-cfg=armbox_c");
    } else {
        println!("cargo:warning=armbox: no usable C compiler/ar, pure-Rust fallback used");
    }
}
