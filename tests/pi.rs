//! ArmBox 0.8 `armbox pi`: driven through the real binary. This sandbox is an x86_64 machine, not a Pi, so the Pi-specific
//! decisions are unit-tested with fixture boards (src/pi.rs) and the CLI behaviour here is what an unsupported host sees.
//! The positive `pi up` path (aarch64 host + real proot) runs in CI on a native ARM64 runner (ci/proot-e2e.sh).
mod common;
use common::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("armbox-pi-test-{}-{}", std::process::id(), tag));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn armbox(home: &Path, args: &[&str], envs: &[(&str, &Path)]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_armbox"));
    c.args(args).env("ARMBOX_HOME", home).env("PATH", "/nonexistent").env_remove("ARMBOX_PROOT");
    for (k, v) in envs {
        c.env(k, v);
    }
    c.output().unwrap()
}
fn out(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

fn tar_rootfs(d: &Path) -> PathBuf {
    let tree = d.join("tree");
    fs::create_dir_all(tree.join("bin")).unwrap();
    let mut elf = vec![0u8; 64];
    elf[..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[18] = 0xB7;
    fs::write(tree.join("bin/sh"), elf).unwrap();
    fs::create_dir_all(tree.join("etc")).unwrap();
    let t = d.join("rootfs.tar");
    assert!(Command::new("tar").arg("-C").arg(&tree).arg("-cf").arg(&t).arg(".").status().unwrap().success());
    t
}

#[test]
fn info_reports_the_board_and_exits_2_when_not_a_pi() {
    let d = tmp("info");
    let o = armbox(&d.join("h"), &["pi", "info"], &[]);
    let t = out(&o);
    assert_eq!(o.status.code(), Some(2), "{}", t);
    for n in ["== Board ==", "KVM", "== What this board can run ==", "does not identify as a Raspberry Pi"] {
        assert!(t.contains(n), "missing {:?}\n{}", n, t);
    }
}

#[test]
fn plan_and_up_explain_instead_of_failing_silently() {
    let d = tmp("plan");
    let t = tar_rootfs(&d);
    let o = armbox(&d.join("h"), &["pi", "plan", t.to_str().unwrap()], &[]);
    let s = out(&o);
    assert_eq!(o.status.code(), Some(0), "{}", s);
    assert!(s.contains("Guest arch: aarch64") && s.contains("userland (proot)") && s.contains("proot not found"), "{}", s);
    // up (userland) on this x86 host: refuses with the reason
    let o = armbox(&d.join("h"), &["pi", "up", t.to_str().unwrap()], &[]);
    assert_ne!(o.status.code(), Some(0));
    assert!(out(&o).contains("cannot run this as userland here"), "{}", out(&o));
    // up --vm on a rootfs tar: not a bootable image
    let o = armbox(&d.join("h"), &["pi", "up", t.to_str().unwrap(), "--vm"], &[]);
    assert!(out(&o).contains("not a bootable disk image"), "{}", out(&o));
    // missing file
    let o = armbox(&d.join("h"), &["pi", "up", "/no/such/file"], &[]);
    assert!(out(&o).contains("no such file"), "{}", out(&o));
    // usage
    assert!(out(&armbox(&d.join("h"), &["pi"], &[])).contains("usage: armbox pi"));
    assert!(out(&armbox(&d.join("h"), &["pi", "bogus"], &[])).contains("usage: armbox pi"));
}

#[test]
fn up_vm_creates_and_plans_a_boot_from_a_pi_image() {
    let d = tmp("vm");
    let img = d.join("raspios-arm64.img");
    pi_image(&img, true);
    let qemu = d.join("qemu-system-aarch64");
    fs::write(&qemu, "#!/bin/sh\ncase \"$1\" in\n  --version) echo \"QEMU emulator version 9.9.9 (armbox-test-stub)\"; exit 0;;\n  -accel) echo \"Accelerators supported in QEMU binary:\"; echo tcg; exit 0;;\nesac\nexit 0\n").unwrap();
    fs::set_permissions(&qemu, fs::Permissions::from_mode(0o755)).unwrap();
    let envs: [(&str, &Path); 1] = [("ARMBOX_QEMU", &qemu)];
    // no qemu in PATH and ARMBOX_QEMU unset: explained
    let o = armbox(&d.join("h"), &["pi", "up", img.to_str().unwrap(), "--vm", "--name", "pi1"], &[]);
    assert!(out(&o).contains("qemu-system not found"), "{}", out(&o));
    // with the stub: create + boot --dry-run prints the qemu command; TCG on this host, said honestly
    let o = armbox(&d.join("h"), &["pi", "up", img.to_str().unwrap(), "--vm", "--name", "pi1", "--dry-run"], &envs);
    let s = out(&o);
    assert_eq!(o.status.code(), Some(0), "{}", s);
    assert!(s.contains("VM route: TCG (slow)") && s.contains("created VM 'pi1'") && s.contains("-machine virt,accel=tcg") && s.contains("-kernel"), "{}", s);
}
