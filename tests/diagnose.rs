//! Diagnostics / verification tests against a PROTOCOL FAKE of QEMU (tests/fake/fake_qemu.py).
//! The fake is not QEMU and executes no AArch64 code: these tests prove ArmBox's own logic
//! (capability parsing, `-S` validation, QMP client, serial supervision, failure classification,
//! CPU/RAM comparison, benchmark machinery) - NOT that a real guest boots.
use armbox::diag::{self, DiagOpts, St};
use armbox::store::Store;
use armbox::vm::{self, BootOpts, CreateOpts};
use std::path::PathBuf;

fn have_python() -> bool {
    std::process::Command::new("python3").arg("--version").output().map(|o| o.status.success()).unwrap_or(false)
}

fn st<'a>(r: &'a diag::BackendReport, name: &str) -> &'a diag::Check {
    r.checks.iter().find(|c| c.name == name).unwrap_or_else(|| panic!("no check {} in {:?}", name, r.checks))
}

#[test]
fn diagnostics_against_protocol_fake() {
    if !have_python() {
        eprintln!("SKIPPED: python3 not available");
        return;
    }
    let fake = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fake/fake_qemu.py");
    let root = std::env::temp_dir().join(format!("armbox-test-{}-diag", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::env::set_var("ARMBOX_QEMU", &fake);
    std::env::set_var("ARMBOX_CROSVM", root.join("absent-crosvm"));
    std::env::remove_var("ARMBOX_QEMU_IMG");
    let o = DiagOpts { backend: Some("qemu".into()), timeout_s: Some(5), ..Default::default() };

    // ---- healthy
    std::env::set_var("FAKE_QEMU_MODE", "ok");
    let r = diag::diagnose(&o).unwrap();
    let q = &r.backends[0];
    for n in ["binary", "capabilities", "command line", "cpu/ram", "beacon boot"] {
        assert_eq!(st(q, n).st, St::Pass, "{}: {}", n, st(q, n).detail);
    }
    assert!(q.ready && r.any_ready());
    assert!(r.to_json().contains("\"ready\":true") && r.to_text().contains("READY"));

    // ---- the VMM gives the guest the wrong amount of RAM
    std::env::set_var("FAKE_QEMU_MODE", "mem-lie");
    let q = &diag::diagnose(&o).unwrap().backends[0];
    assert_eq!(st(q, "cpu/ram").st, St::Fail);
    assert!(st(q, "cpu/ram").detail.contains("128 MiB") || st(q, "cpu/ram").detail.contains("RAM"));
    assert!(!q.ready);
    assert_eq!(st(q, "beacon boot").st, St::Skip, "no boot attempted after a failed resource check");

    // ---- KVM failure is classified
    std::env::set_var("FAKE_QEMU_MODE", "kvm-fail");
    let q = &diag::diagnose(&o).unwrap().backends[0];
    assert_eq!(st(q, "command line").st, St::Fail);
    assert!(st(q, "command line").detail.contains("KVM"), "{}", st(q, "command line").detail);

    // ---- rejected command line
    std::env::set_var("FAKE_QEMU_MODE", "bad-arg");
    let q = &diag::diagnose(&o).unwrap().backends[0];
    assert!(st(q, "command line").detail.contains("rejected"), "{}", st(q, "command line").detail);

    // ---- missing machine type is reported by the capability stage
    std::env::set_var("FAKE_QEMU_MODE", "no-virt");
    let q = &diag::diagnose(&o).unwrap().backends[0];
    assert_eq!(st(q, "capabilities").st, St::Fail);
    assert!(st(q, "capabilities").detail.contains("machine virt"));

    // ---- guest that never prints: honest FAIL, not a pass
    std::env::set_var("FAKE_QEMU_MODE", "silent");
    let o2 = DiagOpts { timeout_s: Some(1), ..o.clone() };
    let q = &diag::diagnose(&o2).unwrap().backends[0];
    assert_eq!(st(q, "command line").st, St::Pass);
    assert_eq!(st(q, "beacon boot").st, St::Fail);
    assert!(st(q, "beacon boot").detail.contains("no UART output"));
    assert!(!q.ready);

    // ---- absent backend binary => FAIL + SKIPs, never PASS
    let o3 = DiagOpts { backend: Some("crosvm".into()), ..Default::default() };
    let q = &diag::diagnose(&o3).unwrap().backends[0];
    assert_eq!(st(q, "binary").st, St::Fail);
    assert!(q.checks.iter().skip(1).all(|c| c.st == St::Skip));

    // ---- --no-boot never launches the guest
    std::env::set_var("FAKE_QEMU_MODE", "ok");
    let q = &diag::diagnose(&DiagOpts { no_boot: true, ..o.clone() }).unwrap().backends[0];
    assert_eq!(st(q, "beacon boot").st, St::Skip);
    assert!(!q.ready, "ready requires a real beacon boot");

    // ---- benchmark machinery
    let b = diag::bench(3, Some("qemu")).unwrap();
    assert_eq!(b.times_ms.len(), 3);
    assert!(b.to_text().contains("time-to-beacon"));

    // ---- boot --verify through the full VM path: QMP facts + guest log analysis
    let store = Store::at(root.join("home")).unwrap();
    let kimg = root.join("Image");
    std::fs::write(&kimg, armbox::beacon::build(&armbox::beacon::Target::qemu_virt(512))).unwrap();
    let c = vm::create(&store, &CreateOpts { name: "bk".into(), image: kimg.clone(), backend: "qemu".into(), accel: "tcg".into(), cpus: Some(2), memory_mb: Some(512), ..Default::default() }).unwrap();
    assert_eq!(c.machine, "virt");
    let rep = vm::boot(&store, "bk", &BootOpts { until: Some(armbox::beacon::MARKER_OK.into()), timeout: Some(10), verify: true, ..Default::default() }).unwrap();
    assert!(rep.matched_at.is_some());
    let f = rep.qmp.expect("QMP facts");
    assert_eq!((f.cpus, f.base_memory), (2, Some(512 << 20)));
    assert!(rep.resource_mismatch.is_empty(), "{:?}", rep.resource_mismatch);
    // verification must catch a lying VMM
    std::env::set_var("FAKE_QEMU_MODE", "mem-lie");
    let rep = vm::boot(&store, "bk", &BootOpts { until: Some(armbox::beacon::MARKER_OK.into()), timeout: Some(10), verify: true, ..Default::default() }).unwrap();
    assert!(rep.resource_mismatch.iter().any(|m| m.contains("MiB")), "{:?}", rep.resource_mismatch);
    // --verify without a stop condition is refused
    assert!(vm::boot(&store, "bk", &BootOpts { verify: true, ..Default::default() }).unwrap_err().contains("--until"));

    // ---- guest-log analysis on a Linux-like log (fake prints kernel lines for non-beacon kernels)
    std::env::set_var("FAKE_QEMU_MODE", "ok");
    let k2 = root.join("Image2");
    std::fs::write(&k2, { let mut d = vec![0u8; 4096]; d[56..60].copy_from_slice(b"ARM\x64"); d }).unwrap();
    vm::create(&store, &CreateOpts { name: "lin".into(), image: k2, backend: "qemu".into(), accel: "tcg".into(), cpus: Some(2), memory_mb: Some(1024), ..Default::default() }).unwrap();
    let rep = vm::boot(&store, "lin", &BootOpts { until: Some("login:".into()), timeout: Some(10), ..Default::default() }).unwrap();
    let g = rep.guest.unwrap();
    assert_eq!(g.kernel_version.as_deref().map(|v| v.starts_with("6.6.0")), Some(true));
    assert!(rep.resource_mismatch.is_empty(), "consistent fake guest must not be flagged: {:?}", rep.resource_mismatch);
    std::env::set_var("FAKE_QEMU_MODE", "mem-lie");
    let rep = vm::boot(&store, "lin", &BootOpts { until: Some("login:".into()), timeout: Some(10), ..Default::default() }).unwrap();
    assert!(rep.resource_mismatch.iter().any(|m| m.contains("guest reports")), "guest seeing half the RAM must be flagged: {:?}", rep.resource_mismatch);
    let _ = std::fs::remove_dir_all(&root);
}
