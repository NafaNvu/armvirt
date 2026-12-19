//! End-to-end lifecycle tests: create -> dry-run plan -> launch.
//! The launch path is exercised against a STUB qemu (shell script) because this
//! test environment has no qemu-system-aarch64. These tests prove ArmBox's own logic
//! (import/hash/overlay/cmdline/accelerator honesty/process supervision), NOT that a
//! guest OS boots. See README "Test results" for what was and was not verified.
mod common;
use armbox::backend::{self, Backend};
use armbox::soc::HostInfo;
use armbox::store::Store;
use armbox::vm::{self, BootOpts, CreateOpts};
use common::*;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn script(path: &Path, body: &str) {
    std::fs::write(path, format!("#!/bin/sh\n{}\n", body)).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn opts(name: &str, image: &Path) -> CreateOpts {
    CreateOpts { name: name.into(), image: image.into(), backend: "auto".into(), accel: "auto".into(), ..Default::default() }
}

#[test]
fn lifecycle() {
    let root: PathBuf = std::env::temp_dir().join(format!("armbox-test-{}-life", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let store = Store::at(root.join("home")).unwrap();

    // ---- stub qemu: answers --version / -accel help, otherwise "boots": writes a login prompt
    // to the chardev logfile and then runs until killed.
    let qemu = root.join("qemu-system-aarch64");
    script(&qemu, r#"
case "$1" in
  --version) echo "QEMU emulator version 9.9.9 (armbox-test-stub)"; exit 0;;
  -accel) echo "Accelerators supported in QEMU binary:"; for a in $STUB_ACCELS; do echo $a; done; exit 0;;
esac
echo "$@" > "$STUB_OUT"
for a in "$@"; do case "$a" in *logfile=*) f=${a##*logfile=}; f=${f%%,*}; printf 'stub kernel boot...\nstub login: ' > "$f";; esac; done
exec /bin/sleep 30
"#);
    std::env::set_var("ARMBOX_QEMU", &qemu);
    std::env::set_var("STUB_ACCELS", "tcg");
    std::env::set_var("STUB_OUT", root.join("qemu-args.txt"));
    std::env::remove_var("ARMBOX_QEMU_IMG");
    std::env::set_var("PATH", ""); // make sure no real qemu-img/crosvm leak in
    let fw = root.join("fw.fd");
    // 0.2 validates firmware: first instruction must be an AArch64 branch (edk2 ArmVirt images are)
    let mut fwb = vec![0u8; 4096];
    fwb[3] = 0x14;
    std::fs::write(&fw, &fwb).unwrap();
    std::env::set_var("ARMBOX_FIRMWARE", &fw);

    // ---- originals are preserved byte-for-byte
    let pi = root.join("raspios-arm64.img");
    pi_image(&pi, true);
    let before = armbox::sha256::hex_of_file(&pi).unwrap();
    let mtime_before = std::fs::metadata(&pi).unwrap().modified().unwrap();

    // ---- create Raspberry Pi OS VM (no qemu-img => full writable copy, warned)
    let cfg = vm::create(&store, &opts("pi", &pi)).unwrap();
    assert_eq!(cfg.boot_mode, "kernel");
    assert_eq!(cfg.cmdline, "root=/dev/vda2 console=ttyAMA0,115200 console=tty1 rootfstype=ext4 fsck.repair=yes rootwait");
    assert_eq!(cfg.disk_format, "raw");
    assert_eq!(std::fs::read(cfg.kernel.as_ref().unwrap()).unwrap(), arm64_kernel(), "kernel extracted byte-exact");
    let imported = &cfg.image;
    assert_ne!(imported, &pi);
    assert_eq!(std::fs::metadata(imported).unwrap().permissions().mode() & 0o222, 0, "imported image is read-only");
    assert_eq!(armbox::sha256::hex_of_file(imported).unwrap(), before);
    assert!(vm::verify(&store, "pi").unwrap());
    // the VM's disk is writable and separate: scribbling on it must not alter the import
    let mut d = std::fs::read(cfg.disk.as_ref().unwrap()).unwrap();
    d[100] ^= 0xff;
    std::fs::write(cfg.disk.as_ref().unwrap(), d).unwrap();
    assert!(vm::verify(&store, "pi").unwrap());
    assert_eq!(armbox::sha256::hex_of_file(&pi).unwrap(), before, "original untouched");
    assert_eq!(std::fs::metadata(&pi).unwrap().modified().unwrap(), mtime_before);

    // ---- dry run on this (x86_64, no KVM) host: honest TCG fallback, never kvm
    let r = vm::boot(&store, "pi", &BootOpts { dry_run: true, ..Default::default() }).unwrap();
    assert!(!r.launched);
    assert_eq!(r.plan.accel, "tcg");
    let cl = r.plan.command_line();
    for needle in ["-machine virt,accel=tcg", "-cpu cortex-a72", "-kernel", "root=/dev/vda2", "virtio-blk-pci", "-nodefaults", "logfile="] {
        assert!(cl.contains(needle), "missing {:?} in {}", needle, cl);
    }
    assert!(!cl.contains("kvm"));
    assert!(r.plan.warnings.iter().any(|w| w.contains("software emulation")));

    // ---- requesting KVM on a host without it is an error, not a silent downgrade
    let e = vm::boot(&store, "pi", &BootOpts { dry_run: true, accel: Some("kvm".into()), ..Default::default() }).unwrap_err();
    assert!(e.contains("accel=kvm requested but unavailable"), "{}", e);
    // ---- crosvm is not installed / cannot emulate
    let e = vm::boot(&store, "pi", &BootOpts { dry_run: true, backend: Some("crosvm".into()), ..Default::default() }).unwrap_err();
    assert!(e.contains("crosvm"), "{}", e);

    // ---- real launch of the stub: supervision, serial capture, --until marker, kill
    let r = vm::boot(&store, "pi", &BootOpts { until: Some("login:".into()), timeout: Some(20), ..Default::default() }).unwrap();
    assert!(r.launched && r.matched_at.is_some() && !r.timed_out, "{:?}", r);
    let serial = std::fs::read_to_string(store.vm_dir("pi").join("serial.log")).unwrap();
    assert!(serial.contains("stub login:"));
    let args = std::fs::read_to_string(root.join("qemu-args.txt")).unwrap();
    assert!(args.contains("-kernel") && args.contains("-append root=/dev/vda2"));
    let log = std::fs::read_to_string(store.vm_dir("pi").join("armbox.log")).unwrap();
    assert!(log.contains("command: ") && log.contains("started pid") && log.contains("marker 'login:' seen"), "{}", log);

    // ---- timeout path
    let r = vm::boot(&store, "pi", &BootOpts { until: Some("never-appears".into()), timeout: Some(1), ..Default::default() }).unwrap();
    assert!(r.timed_out && r.matched_at.is_none());

    // ---- qcow2 overlay when qemu-img exists (stub): original never opened for writing
    let qimg = root.join("qemu-img");
    script(&qimg, r#"for last; do :; done; case "$*" in *"-b"*) out=""; prev=""; for a in "$@"; do case "$prev" in -F) ;; esac; prev=$a; done; for a in "$@"; do case "$a" in *.qcow2) out=$a;; esac; done; echo "$@" > "$out";; esac"#);
    std::env::set_var("ARMBOX_QEMU_IMG", &qimg);
    let c2 = vm::create(&store, &opts("pi-cow", &pi)).unwrap();
    assert_eq!(c2.disk_format, "qcow2");
    assert!(std::fs::read_to_string(c2.disk.as_ref().unwrap()).unwrap().contains("-b"), "overlay references backing file");
    assert!(std::fs::metadata(c2.disk.as_ref().unwrap()).unwrap().len() < 1024, "overlay has negligible storage cost");
    assert_eq!(c2.image, cfg.image, "same image imported once (dedup by hash)");
    let cl = vm::boot(&store, "pi-cow", &BootOpts { dry_run: true, ..Default::default() }).unwrap().plan.command_line();
    assert!(cl.contains("format=qcow2"));
    let e = vm::boot(&store, "pi-cow", &BootOpts { dry_run: true, backend: Some("crosvm".into()), ..Default::default() }).unwrap_err();
    assert!(e.contains("crosvm"));

    // ---- ISO install flow: firmware boot, cdrom read-only, blank sparse disk
    let isop = root.join("fedora-aarch64.iso");
    iso(&isop, &IsoSpec { label: "Fedora-S-dvd-aarch64-40", efi_name: Some("BOOTAA64.EFI"), efi_machine: 0xAA64, disk_info: None, platform: 0xEF });
    let mut o = opts("fed", &isop);
    o.disk_gb = Some(8);
    o.cpus = Some(4);
    o.memory_mb = Some(3072);
    o.ssh_port = Some(2222);
    let c3 = vm::create(&store, &o).unwrap();
    assert_eq!((c3.boot_mode.as_str(), c3.cpus, c3.memory_mb), ("firmware", 4, 3072));
    let disk = std::fs::metadata(c3.disk.as_ref().unwrap()).unwrap();
    assert_eq!(disk.len(), 8 << 30);
    use std::os::unix::fs::MetadataExt;
    assert!(disk.blocks() * 512 < (1 << 20), "disk is sparse (uses {} bytes on disk)", disk.blocks() * 512);
    let cl = vm::boot(&store, "fed", &BootOpts { dry_run: true, ..Default::default() }).unwrap().plan.command_line();
    for needle in ["if=pflash", "unit=0", "unit=1", "efi-code.fd", "efi-vars.fd", "scsi-cd", "readonly=on", "-smp 4", "-m 3072", "hostfwd=tcp::2222-:22", "virtio-net-pci", "-display none"] {
        assert!(cl.contains(needle), "missing {:?} in {}", needle, cl);
    }
    assert!(!cl.contains("-bios"), "0.2 uses persistent pflash NVRAM by default");
    // 0.1 behaviour stays available: firmware_mode=bios
    let mut ob = opts("fed-bios", &isop);
    ob.firmware_mode = Some("bios".into());
    vm::create(&store, &ob).unwrap();
    let clb = vm::boot(&store, "fed-bios", &BootOpts { dry_run: true, ..Default::default() }).unwrap().plan.command_line();
    assert!(clb.contains("-bios") && clb.contains("fw.fd") && !clb.contains("if=pflash"), "{}", clb);
    // x86 firmware is rejected instead of silently producing a VM that cannot boot
    let xfw = root.join("x86.fd");
    std::fs::write(&xfw, vec![0xEAu8; 4096]).unwrap();
    std::env::set_var("ARMBOX_FIRMWARE", &xfw);
    let ex = vm::boot(&store, "fed", &BootOpts { dry_run: true, ..Default::default() }).unwrap_err();
    assert!(ex.contains("AArch64"), "{}", ex);
    std::env::set_var("ARMBOX_FIRMWARE", &fw);
    // firmware boot without firmware = clear error
    std::env::set_var("ARMBOX_FIRMWARE", root.join("missing.fd"));
    let e = vm::boot(&store, "fed", &BootOpts { dry_run: true, ..Default::default() });
    // (falls back to well-known system paths; none exist here)
    assert!(e.is_err() && e.unwrap_err().contains("UEFI firmware not found"));
    std::env::set_var("ARMBOX_FIRMWARE", &fw);

    // ---- rejections never create a VM directory
    let x86 = root.join("debian-amd64.iso");
    iso(&x86, &IsoSpec { label: "Debian amd64", efi_name: Some("BOOTX64.EFI"), efi_machine: 0x8664, disk_info: Some("Debian amd64"), platform: 0xEF });
    assert!(vm::create(&store, &opts("bad1", &x86)).unwrap_err().contains("not supported"));
    let pi32 = root.join("pi32.img");
    pi_image(&pi32, false);
    // 0.3: a 32-bit Pi image is no longer rejected: it is an ARMv7 guest on the raspi2b board model
    // (this synthetic image carries only a Pi 4 device tree, which no 32-bit board model can use: explained)
    let e32 = vm::create(&store, &opts("pi32", &pi32)).unwrap_err();
    assert!(e32.contains("raspi2b") && e32.contains("bcm2709-rpi-2-b.dtb") && e32.contains("--dtb"), "{}", e32);
    let dtb2 = root.join("rpi2.dtb");
    std::fs::write(&dtb2, b"dtb").unwrap();
    let mut o32 = opts("pi32", &pi32);
    o32.dtb = Some(dtb2.clone());
    let c32 = vm::create(&store, &o32).unwrap();
    assert_eq!((c32.arch.as_str(), c32.machine.as_str(), c32.cpus, c32.memory_mb, c32.boot_mode.as_str()), ("armv7", "raspi2b", 4, 1024, "kernel"));
    assert_eq!(std::fs::read(c32.kernel.as_ref().unwrap()).unwrap(), vec![0u8; 1024], "kernel7.img extracted");
    assert!(c32.cmdline.contains("root=/dev/mmcblk0p2"), "{}", c32.cmdline);
    let l32 = vm::boot(&store, "pi32", &BootOpts { dry_run: true, ..Default::default() }).unwrap().plan.command_line();
    for needle in ["-machine raspi2b,accel=tcg", "-m 1024", "-dtb", "if=sd", "-kernel"] {
        assert!(l32.contains(needle), "missing {:?} in {}", needle, l32);
    }
    assert!(!l32.contains("-smp") && !l32.contains("virtio-blk"), "{}", l32);
    // ARMv6 on the same image needs a bcm2708 device tree, which this image lacks: explained, nothing created
    let mut o6 = opts("pi6", &pi32);
    o6.arch = Some("armv6".into());
    let e6 = vm::create(&store, &o6).unwrap_err();
    assert!(e6.contains("raspi0") && e6.contains("bcm2708"), "{}", e6);
    let dtb6 = root.join("zero.dtb");
    std::fs::write(&dtb6, b"dtb").unwrap();
    o6.dtb = Some(dtb6);
    let c6 = vm::create(&store, &o6).unwrap();
    assert_eq!((c6.arch.as_str(), c6.machine.as_str(), c6.cpus, c6.memory_mb), ("armv6", "raspi0", 1, 512));
    assert_eq!(std::fs::read(c6.kernel.as_ref().unwrap()).unwrap().len(), 1024);
    assert!(vm::boot(&store, "pi6", &BootOpts { dry_run: true, ..Default::default() }).unwrap().plan.command_line().contains("raspi0,accel=tcg"));
    // explicit CPU/RAM that the fixed board cannot have is an error, not a silent change
    let mut ob = opts("pi32x", &pi32);
    ob.dtb = Some(dtb2);
    ob.cpus = Some(2);
    assert!(vm::create(&store, &ob).unwrap_err().contains("fixed hardware"));
    // a 32-bit guest can never use crosvm
    assert!(vm::boot(&store, "pi32", &BootOpts { dry_run: true, backend: Some("crosvm".into()), ..Default::default() }).is_err());
    store.delete_vm("pi32").unwrap();
    store.delete_vm("pi6").unwrap();
    let junk = root.join("junk.bin");
    std::fs::write(&junk, vec![7u8; 4096]).unwrap();
    assert!(vm::create(&store, &opts("bad3", &junk)).unwrap_err().contains("--force"));
    assert!(vm::create(&store, &opts("fed", &isop)).unwrap_err().contains("already exists"));
    assert!(vm::create(&store, &opts("../evil", &isop)).is_err());
    assert!(store.list_vms().iter().all(|n| !n.starts_with("bad")));
    assert_eq!(store.list_vms(), vec!["fed", "fed-bios", "pi", "pi-cow"]);

    // ---- bare kernel + initrd direct boot
    let k = root.join("Image");
    std::fs::write(&k, arm64_kernel()).unwrap();
    let mut o = opts("bare", &k);
    o.cmdline = Some("console=ttyAMA0 root=/dev/ram0".into());
    let c = vm::create(&store, &o).unwrap();
    assert!(c.disk.is_none());
    let cl = vm::boot(&store, "bare", &BootOpts { dry_run: true, ..Default::default() }).unwrap().plan.command_line();
    assert!(cl.contains("-kernel") && cl.contains("root=/dev/ram0") && !cl.contains("virtio-blk"));

    // ---- KVM branch on a (synthetic) AArch64 host with a working /dev/kvm
    std::env::set_var("STUB_ACCELS", "tcg kvm");
    let mut host = HostInfo::default();
    host.cpu.arch = "aarch64".into();
    host.kvm.present = true;
    host.kvm.accessible = true;
    let q = backend::qemu::Qemu;
    let st = q.probe(&host);
    assert!(st.usable_accel.contains(&"kvm".to_string()));
    let cfgb = vm::load(&store, "bare").unwrap();
    let plan = q.plan(&cfgb, &host, &st, &store.vm_dir("bare")).unwrap();
    let cl = plan.command_line();
    assert!(cl.contains("virt,accel=kvm") && cl.contains("-cpu host"), "{}", cl);
    assert_eq!(plan.accel, "kvm");
    // ...but an x86 host with /dev/kvm must NOT be treated as able to accelerate an aarch64 guest
    let mut x86host = host.clone();
    x86host.cpu.arch = "x86_64".into();
    let st = q.probe(&x86host);
    assert!(!st.usable_accel.contains(&"kvm".to_string()));
    assert!(q.plan(&cfgb, &x86host, &st, &store.vm_dir("bare")).unwrap().accel == "tcg");

    // ---- delete keeps imported images
    store.delete_vm("pi-cow").unwrap();
    assert!(cfg.image.is_file());
    let _ = std::fs::remove_dir_all(&root);
}
