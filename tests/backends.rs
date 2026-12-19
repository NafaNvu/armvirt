//! Backend command-line generation: raspi3b profile, pflash, QMP/-S, crosvm help adaptation, preflight.
use armbox::backend::{crosvm::Crosvm, qemu::Qemu, preflight, Backend, PlanOpts, Status};
use armbox::config::VmConfig;
use armbox::soc::HostInfo;
use std::path::{Path, PathBuf};

fn cfg() -> VmConfig {
    VmConfig::parse("name=t\nbackend=auto\naccel=auto\ncpus=2\nmemory_mb=1024\ncpu_model=auto\ngraphics=false\nnet=user\nboot_mode=kernel\nimage=/i\nimage_sha256=x\ndisk_format=raw\nkernel=/k\ncmdline=console=ttyAMA0\n").unwrap()
}
fn status(name: &'static str, accel: &[&str], flags: &[&str]) -> Status {
    Status { name, binary: Some(PathBuf::from("/bin/true")), version: None, usable_accel: accel.iter().map(|s| s.to_string()).collect(), notes: vec![], flags: flags.iter().map(|s| s.to_string()).collect(), verified_cmdline: false }
}

#[test]
fn raspi3b_command_line() {
    let mut c = cfg();
    c.machine = "raspi3b".into();
    c.cpus = 4;
    c.memory_mb = 1024;
    c.dtb = Some("/d/machine.dtb".into());
    c.disk = Some("/d/disk.raw".into());
    c.cmdline = "root=/dev/mmcblk0p2 console=ttyAMA0,115200".into();
    c.validate().unwrap();
    let p = Qemu.plan_with(&c, &HostInfo::default(), &status("qemu", &["tcg"], &[]), Path::new("/vm"), &PlanOpts::default()).unwrap();
    let l = p.command_line();
    for n in ["raspi3b,accel=tcg", "-m 1024", "-dtb /d/machine.dtb", "if=sd,format=raw", "usb-net", "serial-uart1.log", "-append 'root=/dev/mmcblk0p2"] {
        assert!(l.contains(n), "missing {} in {}", n, l);
    }
    assert!(!l.contains("virtio") && !l.contains("-smp") && p.accel == "tcg");
    assert!(p.warnings.iter().any(|w| w.contains("TCG-only")));
    // never pretends KVM works for raspi3b
    c.accel = "kvm".into();
    assert!(Qemu.plan_with(&c, &HostInfo::default(), &status("qemu", &["tcg"], &[]), Path::new("/vm"), &PlanOpts::default()).is_err());
}

#[test]
fn qmp_and_paused_flags() {
    let po = PlanOpts { qmp: Some("/s/q.sock".into()), paused: true };
    let p = Qemu.plan_with(&cfg(), &HostInfo::default(), &status("qemu", &["tcg"], &[]), Path::new("/vm"), &po).unwrap();
    let l = p.command_line();
    assert!(l.contains("-qmp unix:/s/q.sock,server,nowait") && l.contains(" -S"), "{}", l);
    assert_eq!(p.qmp_socket.as_deref(), Some(Path::new("/s/q.sock")));
    assert!(!Qemu.plan(&cfg(), &HostInfo::default(), &status("qemu", &["tcg"], &[]), Path::new("/vm")).unwrap().command_line().contains("-qmp"));
}

#[test]
fn crosvm_adapts_to_help_output() {
    let mut c = cfg();
    c.disk = Some("/d/disk.raw".into());
    let mut host = HostInfo::default();
    host.cpu.arch = "aarch64".into();
    host.kvm.present = true;
    host.kvm.accessible = true;
    host.kvm.api_version = Some(12);
    let base = ["--cpus", "--mem", "--serial", "--params"];
    let mut f: Vec<&str> = base.to_vec();
    f.push("--block");
    let p = Crosvm.plan(&c, &host, &status("crosvm", &["kvm"], &f), Path::new("/vm")).unwrap();
    assert!(p.command_line().contains("--block path=/d/disk.raw"));
    let mut f2: Vec<&str> = base.to_vec();
    f2.push("--disk");
    let p = Crosvm.plan(&c, &host, &status("crosvm", &["kvm"], &f2), Path::new("/vm")).unwrap();
    assert!(p.command_line().contains("--disk path=/d/disk.raw") && !p.command_line().contains("--block"));
    // a crosvm that lacks a required flag is rejected with the flag named
    let e = Crosvm.plan(&c, &host, &status("crosvm", &["kvm"], &["--cpus", "--mem", "--block"]), Path::new("/vm")).unwrap_err();
    assert!(e.contains("--serial") && e.contains("--params"), "{}", e);
    // raspi machine is not a crosvm thing
    c.machine = "raspi3b".into();
    assert!(Crosvm.plan(&c, &host, &status("crosvm", &["kvm"], &f), Path::new("/vm")).is_err());
}

#[test]
fn preflight_checks() {
    let mut host = HostInfo::default();
    host.mem.total_mb = 2048;
    host.mem.available_mb = 512;
    host.cpu.logical_cores = 2;
    let mut c = cfg();
    c.memory_mb = 4096;
    assert!(preflight(&c, &host, "tcg").iter().any(|i| i.error && i.msg.contains("total RAM")));
    c.memory_mb = 1024;
    let v = preflight(&c, &host, "tcg");
    assert!(v.iter().any(|i| !i.error && i.msg.contains("available host RAM")));
    host.kvm.max_vcpus = Some(1);
    assert!(preflight(&c, &host, "kvm").iter().any(|i| i.error && i.msg.contains("at most 1")));
    c.cpus = 16;
    assert!(preflight(&c, &host, "kvm").iter().any(|i| i.msg.contains("GICv2")));
}

// ---------------------------------------------------------------- 0.3: 32-bit ARM
fn cfg32(arch: &str, machine: &str) -> VmConfig {
    let mut c = cfg();
    c.arch = arch.into();
    c.machine = machine.into();
    if let Some(r) = armbox::resources::raspi_spec(machine) {
        c.cpus = r.cpus;
        c.memory_mb = r.mem_mb;
        c.dtb = Some("/d/board.dtb".into());
        c.disk = Some("/d/disk.raw".into());
    }
    c.validate().unwrap();
    c
}

#[test]
fn pi_board_command_lines() {
    for (m, arch, mem, cpus) in [("raspi0", "armv6", "512", 1), ("raspi1ap", "armv6", "512", 1), ("raspi2b", "armv7", "1024", 4), ("raspi3ap", "aarch64", "512", 4), ("raspi3b", "aarch64", "1024", 4)] {
        let c = cfg32(arch, m);
        let p = Qemu.plan(&c, &HostInfo::default(), &status("qemu", &["tcg"], &[]), Path::new("/vm")).unwrap();
        let l = p.command_line();
        assert!(l.contains(&format!("-machine {},accel=tcg", m)) && l.contains(&format!("-m {}", mem)) && l.contains("-dtb /d/board.dtb") && l.contains("if=sd"), "{}: {}", m, l);
        assert!(!l.contains("-smp") && !l.contains("virtio") && p.accel == "tcg", "{}: {}", m, l);
        assert_eq!(c.cpus, cpus);
        // board models never claim KVM
        let mut k = c.clone();
        k.accel = "kvm".into();
        assert!(Qemu.plan(&k, &HostInfo::default(), &status("qemu", &["tcg", "kvm"], &[]), Path::new("/vm")).is_err(), "{}", m);
    }
}

#[test]
fn armv7_virt_tcg_and_kvm() {
    let c = cfg32("armv7", "virt");
    let p = Qemu.plan(&c, &HostInfo::default(), &status("qemu", &["tcg"], &[]), Path::new("/vm")).unwrap();
    let l = p.command_line();
    assert!(l.contains("virt,accel=tcg,gic-version=2") && l.contains("-cpu cortex-a15") && l.contains("virtio-blk-pci") || c.disk.is_none(), "{}", l);
    assert!(l.contains("gic-version=2") && l.contains("-cpu cortex-a15"), "{}", l);
    assert!(p.warnings.iter().any(|w| w.contains("32-bit ARM guest") && w.contains("not been run")), "{:?}", p.warnings);
    // AArch64 host, KVM, cores known to run AArch32 at EL1 (Cortex-A72): -cpu host,aarch64=off
    let mut h = HostInfo::default();
    h.cpu.arch = "aarch64".into();
    h.cpu.core_types = vec!["Cortex-A72".into(); 4];
    h.kvm.present = true;
    h.kvm.accessible = true;
    let st = status("qemu", &["tcg", "kvm"], &[]);
    let p = Qemu.plan(&c, &h, &st, Path::new("/vm")).unwrap();
    assert_eq!(p.accel, "kvm");
    assert!(p.command_line().contains("-cpu host,aarch64=off") && p.command_line().contains("gic-version=2"), "{}", p.command_line());
    // cores without AArch32 at EL1 (Cortex-A76): auto falls back to TCG, explicit kvm is refused
    h.cpu.core_types = vec!["Cortex-A76".into(); 4];
    assert_eq!(Qemu.plan(&c, &h, &st, Path::new("/vm")).unwrap().accel, "tcg");
    let mut k = c.clone();
    k.accel = "kvm".into();
    let e = Qemu.plan(&k, &h, &st, Path::new("/vm")).unwrap_err();
    assert!(e.contains("AArch32 at EL1"), "{}", e);
    // unknown cores: auto does not gamble, explicit kvm is allowed with a warning
    h.cpu.core_types = vec!["Mystery-Core".into()];
    assert_eq!(Qemu.plan(&c, &h, &st, Path::new("/vm")).unwrap().accel, "tcg");
    let p = Qemu.plan(&k, &h, &st, Path::new("/vm")).unwrap();
    assert_eq!(p.accel, "kvm");
    assert!(p.warnings.iter().any(|w| w.contains("unconfirmed")));
}

#[test]
fn qemu_arm_binary_choice() {
    use armbox::backend::qemu::binary_for;
    let a64 = Path::new("/usr/bin/qemu-system-aarch64");
    assert_eq!(binary_for("aarch64", a64), a64);
    // without qemu-system-arm in PATH the AArch64 binary (a superset) drives 32-bit guests
    if armbox::util::find_in_path("qemu-system-arm").is_none() && std::env::var_os("ARMBOX_QEMU_ARM").is_none() {
        assert_eq!(binary_for("armv7", a64), a64);
    }
}
