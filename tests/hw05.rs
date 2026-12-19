//! ArmBox 0.5 integration tests. The QEMU here is the PROTOCOL FAKE (tests/fake/fake_qemu.py): it executes no
//! guest code. These tests prove ArmBox's plumbing (backend selection, accelerator honesty, checksum
//! verification, report generation), never that a guest runs or that KVM works.
use armbox::bench;
use std::path::PathBuf;

fn have_python() -> bool {
    std::process::Command::new("python3").arg("--version").output().map(|o| o.status.success()).unwrap_or(false)
}

#[test]
fn guest_bench_plumbing_against_fake_qemu() {
    if !have_python() {
        eprintln!("SKIPPED: python3 not available");
        return;
    }
    let fake = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fake/fake_qemu.py");
    std::env::set_var("ARMBOX_QEMU", &fake);
    std::env::set_var("ARMBOX_CROSVM", "/nonexistent/crosvm");
    std::env::set_var("FAKE_QEMU_MODE", "ok");
    let iters = 5_000u64;
    let good = bench::reference(iters);
    // correct checksum: result ok, QEMU confirmed it is NOT running KVM for the tcg mode
    std::env::set_var("FAKE_BENCH_ACC", good.to_string());
    std::env::set_var("FAKE_BENCH_TICKS", "62500");
    let mut ver = String::new();
    let r = bench::run_guest("tcg", iters, 3, Some("qemu"), &mut ver);
    assert_eq!(r.status, "ok", "{:?}", r);
    assert!(r.checksum_ok && r.accel_confirmed == Some(true), "{:?}", r);
    assert_eq!(r.rates.len(), 3);
    assert!((r.rates[0] - iters as f64 / 0.001).abs() < 1.0, "62500 ticks at 62.5 MHz = 1 ms: {:?}", r.rates);
    assert!(ver.contains("QEMU"));
    // a guest that printed a wrong checksum must be flagged, never reported as a clean result
    std::env::set_var("FAKE_BENCH_ACC", (good ^ 1).to_string());
    let r = bench::run_guest("tcg", iters, 1, Some("qemu"), &mut ver);
    assert!(!r.checksum_ok, "{:?}", r);
    // KVM on this x86 host: unavailable, with the reason, and no silent fall back to TCG
    let r = bench::run_guest("kvm", iters, 1, Some("qemu"), &mut ver);
    assert_eq!(r.status, "unavailable", "{:?}", r);
    assert!(r.detail.contains("kvm") || r.detail.contains("KVM"), "{}", r.detail);
    assert!(r.rates.is_empty());
    // full report
    std::env::set_var("FAKE_BENCH_ACC", good.to_string());
    let rep = bench::run_all(&["native", "kvm", "tcg"], Some(iters), 2, None, Some("qemu")).unwrap();
    assert_eq!(rep.modes.iter().map(|m| (m.mode.as_str(), m.status.as_str())).collect::<Vec<_>>(), vec![("native", "ok"), ("kvm", "unavailable"), ("tcg", "ok")]);
    let j = rep.to_json();
    assert!(j.contains("\"mode\": \"tcg\"") && j.contains("\"checksum_ok\": true"), "{}", j);
    assert!(bench::run_all(&["quantum"], None, 1, None, None).is_err());
}

#[test]
fn validate_plumbing_against_fake_qemu() {
    use armbox::validate::{self, Outcome};
    if !have_python() {
        eprintln!("SKIPPED: python3 not available");
        return;
    }
    let fake = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fake/fake_qemu.py");
    std::env::set_var("ARMBOX_QEMU", &fake);
    std::env::set_var("ARMBOX_CROSVM", "/nonexistent/crosvm");
    std::env::set_var("FAKE_QEMU_MODE", "ok");
    let o = validate::Opts { only: vec!["guest".into(), "balloon.qmp".into(), "integ.devices".into(), "storage.profiles".into(), "affinity.biglittle".into(), "kvm.host".into()], backend: Some("qemu".into()), timeout_s: 30 };
    let v = validate::run(&o);
    let get = |id: &str| v.iter().find(|c| c.id == id).unwrap_or_else(|| panic!("missing {}", id));
    // 32-bit and 64-bit beacons all reach the marker through the fake (plumbing only: the fake prints it)
    for id in ["guest.aarch64.virt.tcg", "guest.armv7.virt.tcg", "guest.armv7.raspi2b.tcg", "guest.armv6.raspi0.tcg"] {
        assert_eq!(get(id).outcome, Outcome::Pass, "{}: {}", id, get(id).detail);
        assert!(get(id).detail.contains("confirmed by QMP"), "{}", get(id).detail);
    }
    // KVM on this x86 host must be SKIP with a reason, never a PASS and never a silent TCG run
    for id in ["kvm.host", "guest.aarch64.virt.kvm", "guest.armv7.virt.kvm"] {
        assert_eq!(get(id).outcome, Outcome::Skip, "{}: {}", id, get(id).detail);
        assert!(!get(id).detail.is_empty());
    }
    assert_eq!(get("balloon.qmp").outcome, Outcome::Pass, "{}", get("balloon.qmp").detail);
    assert!(get("balloon.qmp").limits.contains("NOT tested"));
    assert_eq!(get("integ.devices").outcome, Outcome::Pass, "{}", get("integ.devices").detail);
    assert!(get("integ.devices").limits.contains("does NOT prove"));
    assert_eq!(get("storage.profiles").outcome, Outcome::Pass, "{}", get("storage.profiles").detail);
    assert_eq!(get("affinity.biglittle").outcome, Outcome::Skip);
    assert_eq!(validate::exit_code(&v), 0);
    let j = validate::to_json(&v);
    assert!(j.contains("\"schema\":\"armbox-validate/1\"") && j.contains("\"not_proven\""), "{}", j);
    let t = validate::to_text(&v);
    assert!(t.contains("SKIP means the check could not run"), "{}", t);
    // a guest that never prints the marker must FAIL
    std::env::set_var("FAKE_QEMU_MODE", "silent");
    let v = validate::run(&validate::Opts { only: vec!["guest.aarch64.virt.tcg".into()], backend: Some("qemu".into()), timeout_s: 3 });
    assert_eq!(v[0].outcome, Outcome::Fail, "{}", v[0].detail);
    assert_eq!(validate::exit_code(&v), 1);
    std::env::set_var("FAKE_QEMU_MODE", "ok");
}
