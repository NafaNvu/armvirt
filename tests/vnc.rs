//! ArmBox 0.9 `--vnc`: the guest screen on a local VNC server. Command-line construction is tested against a stub qemu
//! (no real QEMU here); whether a real QEMU serves the VNC display is checked on the device / by the app.
mod common;
use armbox::store::Store;
use armbox::vm::{self, BootOpts, CreateOpts};
use common::*;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

#[test]
fn vnc_display_on_the_command_line_and_in_vm_conf() {
    let root: PathBuf = std::env::temp_dir().join(format!("armbox-vnc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let store = Store::at(root.join("home")).unwrap();
    let qemu = root.join("qemu-system-aarch64");
    std::fs::write(&qemu, "#!/bin/sh\ncase \"$1\" in\n  --version) echo \"QEMU emulator version 9.9.9 (stub)\"; exit 0;;\n  -accel) echo \"Accelerators supported in QEMU binary:\"; echo tcg; exit 0;;\nesac\nexit 0\n").unwrap();
    std::fs::set_permissions(&qemu, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::env::set_var("ARMBOX_QEMU", &qemu);
    std::env::set_var("PATH", "");
    let data = root.join("qemu-data");
    std::fs::create_dir_all(&data).unwrap();
    std::env::set_var("ARMBOX_QEMU_DATA", &data);
    std::env::set_var("ARMBOX_QEMU_NOROM", "1");
    let pi = root.join("raspios-arm64.img");
    pi_image(&pi, true);

    // validation
    let e = vm::create(&store, &CreateOpts { name: "bad".into(), image: pi.clone(), vnc: Some(80), ..Default::default() }).unwrap_err();
    assert!(e.contains("5900"), "{}", e);

    // create --vnc 5901: graphics on, VNC display :1, no window
    let cfg = vm::create(&store, &CreateOpts { name: "g".into(), image: pi.clone(), vnc: Some(5901), ..Default::default() }).unwrap();
    assert_eq!(cfg.extras.vnc, Some(5901));
    assert!(cfg.graphics);
    let r = vm::boot(&store, "g", &BootOpts { dry_run: true, ..Default::default() }).unwrap();
    let cl = r.plan.command_line();
    for needle in ["-display none", "-vnc 127.0.0.1:1", "virtio-gpu-pci", "usb-kbd", "usb-tablet", &format!("-L {}", data.display()), "virtio-net-pci,netdev=net0,romfile="] {
        assert!(cl.contains(needle), "missing {:?} in {}", needle, cl);
    }
    assert!(!cl.contains("-display gtk") && !cl.contains("-display sdl"));
    // persisted in vm.conf and reloaded
    let again = vm::load(&store, "g").unwrap();
    assert_eq!(again.extras.vnc, Some(5901));

    // a VM without --vnc is unchanged: headless, no -vnc
    let cfg2 = vm::create(&store, &CreateOpts { name: "h".into(), image: pi, ..Default::default() }).unwrap();
    assert_eq!(cfg2.extras.vnc, None);
    let cl2 = vm::boot(&store, "h", &BootOpts { dry_run: true, ..Default::default() }).unwrap().plan.command_line();
    assert!(!cl2.contains(" -vnc ") && cl2.contains("-display none"), "{}", cl2);
    let _ = std::fs::remove_dir_all(root);
}
