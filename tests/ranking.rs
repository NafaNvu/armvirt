//! 0.3 backend ranking (native > KVM > lightweight > emulation; smaller VMM first). Own process: it sets env vars.
use armbox::backend::rank;
use armbox::config::VmConfig;
use armbox::exec::Tier;
use armbox::soc::HostInfo;
use std::os::unix::fs::PermissionsExt;

fn script(p: &std::path::Path, body: &str) {
    std::fs::write(p, format!("#!/bin/sh\n{}\n", body)).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
}
fn cfg(net: &str, arch: &str) -> VmConfig {
    VmConfig::parse(&format!("name=t\nbackend=auto\naccel=auto\ncpus=2\nmemory_mb=512\ncpu_model=auto\ngraphics=false\nnet={}\nboot_mode=kernel\nimage=/i\nimage_sha256=x\ndisk_format=raw\nkernel=/k\ncmdline=x\narch={}\n", net, arch)).unwrap()
}
fn kvm_host(core: &str) -> HostInfo {
    let mut h = HostInfo::default();
    h.cpu.arch = "aarch64".into();
    h.cpu.logical_cores = 4;
    h.cpu.core_types = vec![core.into(); 4];
    h.kvm.present = true;
    h.kvm.accessible = true;
    h
}

#[test]
fn ranking() {
    let d = std::env::temp_dir().join(format!("armbox-rank-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let q = d.join("qemu-system-aarch64");
    script(&q, r#"case "$1" in --version) echo "QEMU emulator version 9.0.0";; -accel) printf 'Accelerators supported in QEMU binary:\ntcg\nkvm\n';; esac"#);
    let c = d.join("crosvm");
    script(&c, r#"case "$1" in --version) echo "crosvm 1";; run) echo "--cpus --mem --serial --params --block";; esac"#);
    std::env::set_var("ARMBOX_QEMU", &q);
    std::env::set_var("ARMBOX_CROSVM", &c);
    std::env::remove_var("ARMBOX_BACKEND_ORDER");
    let names = |v: &[armbox::backend::Candidate]| v.iter().map(|c| format!("{}:{}", c.name, if c.usable { "ok" } else { "no" })).collect::<Vec<_>>().join(",");

    // AArch64 + KVM, no network needed: the lightweight crosvm comes first, QEMU second
    let h = kvm_host("Cortex-A72");
    let r = rank("auto", &cfg("none", "aarch64"), &h);
    assert_eq!(names(&r), "crosvm:ok,qemu:ok", "{:?}", r);
    assert!(r.iter().all(|c| c.tier == Tier::Kvm));
    // user-mode networking is a QEMU feature: auto never silently drops it
    let r = rank("auto", &cfg("user", "aarch64"), &h);
    assert_eq!(names(&r), "qemu:ok,crosvm:no");
    assert!(r[1].why.contains("no user-mode networking"), "{}", r[1].why);
    // explicit crosvm is honoured even with net=user (plan warns that there is no network)
    assert_eq!(names(&rank("crosvm", &cfg("user", "aarch64"), &h)), "crosvm:ok");
    // the order inside a tier can be changed
    std::env::set_var("ARMBOX_BACKEND_ORDER", "qemu,crosvm");
    assert_eq!(names(&rank("auto", &cfg("none", "aarch64"), &h)), "qemu:ok,crosvm:ok");
    std::env::remove_var("ARMBOX_BACKEND_ORDER");
    // x86 host: crosvm cannot emulate; QEMU is the software-emulation tier
    let x = HostInfo::default();
    let r = rank("auto", &cfg("none", "aarch64"), &x);
    assert_eq!(names(&r), "qemu:ok,crosvm:no");
    assert_eq!(r[0].tier, Tier::Emulation);
    // 32-bit guests: crosvm is out; KVM tier only on cores that run AArch32 at EL1
    let r = rank("auto", &cfg("none", "armv7"), &h);
    assert_eq!((names(&r).as_str(), r[0].tier), ("qemu:ok,crosvm:no", Tier::Kvm));
    assert!(r[1].why.contains("32-bit"));
    assert_eq!(rank("auto", &cfg("none", "armv7"), &kvm_host("Cortex-A76"))[0].tier, Tier::Emulation);
    let _ = std::fs::remove_dir_all(&d);
}
