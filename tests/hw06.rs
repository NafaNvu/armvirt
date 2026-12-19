//! ArmBox 0.6 integration tests. QEMU here is a STUB script or the protocol fakes in tests/fake: they prove
//! ArmBox's command-line planning, configuration handling, QGA client and VM file operations, never that a guest
//! mounts a share, runs an agent, or that any device works on real hardware.
mod common;
use armbox::store::Store;
use armbox::vm::{self, BootOpts};
use common::*;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

static ENV: Mutex<()> = Mutex::new(());

fn script(path: &Path, body: &str) {
    std::fs::write(path, format!("#!/bin/sh\n{}\n", body)).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn stub(root: &Path, devices: &[&str], spice: bool) -> PathBuf {
    let q = root.join("qemu-system-aarch64");
    let dev: String = devices.iter().map(|d| format!("echo 'name \"{}\", bus PCI'; ", d)).collect();
    let help = if spice { "echo '-spice [port=port][,tls-port=secure-port]'" } else { "echo '-name'" };
    script(
        &q,
        &format!(
            r#"case "$1" in
  --version) echo "QEMU emulator version 9.0.0 (armbox-test-stub)"; exit 0;;
  -accel) echo "Accelerators supported in QEMU binary:"; echo tcg; exit 0;;
  -device) {dev} exit 0;;
  -display) echo "Available display backend types:"; echo none; exit 0;;
  -machine) echo "Supported machines are:"; echo "virt QEMU virt"; exit 0;;
  -cpu) echo "Available CPUs:"; echo "  cortex-a72 x"; exit 0;;
  -help) {help}; exit 0;;
esac
exit 0"#
        ),
    );
    q
}

const ALL_DEVS: [&str; 14] = ["virtio-blk-pci", "virtio-net-pci", "virtio-rng-pci", "virtio-gpu-pci", "virtio-9p-pci", "virtio-serial-pci", "virtserialport", "virtconsole", "qemu-xhci", "usb-host", "usb-kbd", "ich9-intel-hda", "hda-duplex", "virtio-balloon-pci"];

fn setup(tag: &str) -> (PathBuf, Store) {
    let root = std::env::temp_dir().join(format!("armbox-hw06-{}-{}", std::process::id(), tag));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let store = Store::at(root.join("home")).unwrap();
    std::env::set_var("PATH", "");
    std::env::remove_var("DISPLAY");
    std::env::remove_var("WAYLAND_DISPLAY");
    (root, store)
}

fn mkvm(root: &Path, store: &Store, name: &str, graphics: bool) -> armbox::config::VmConfig {
    let img = root.join(format!("{}.img", name));
    pi_image(&img, true);
    vm::create(store, &vm::CreateOpts { name: name.into(), image: img, backend: "auto".into(), accel: "auto".into(), graphics, ..Default::default() }).unwrap()
}

fn dry(store: &Store, name: &str) -> Result<armbox::backend::LaunchPlan, String> {
    vm::boot(store, name, &BootOpts { dry_run: true, ..Default::default() }).map(|r| r.plan)
}

fn cli(root: &Path, args: &[&str]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_armbox")).args(args).env("ARMBOX_HOME", root.join("home")).env("ARMBOX_QEMU", std::env::var("ARMBOX_QEMU").unwrap_or_default()).env("PATH", "/usr/bin:/bin").output().unwrap();
    (o.status.success(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
}

/// A 0.5-era vm.conf (no 0.6 key) produces exactly the same command line as the same VM with explicit defaults.
#[test]
fn legacy_config_is_unchanged_and_defaults_add_nothing() {
    let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let (root, store) = setup("legacy");
    std::env::set_var("ARMBOX_QEMU", stub(&root, &ALL_DEVS, true));
    mkvm(&root, &store, "old", false);
    let before = dry(&store, "old").unwrap().command_line();
    let t = std::fs::read_to_string(store.vm_dir("old").join("vm.conf")).unwrap();
    for k in ["share.", "forward.", "agent", "clipboard", "usb", "audio", "serial2", "display", "mac"] {
        assert!(!t.lines().any(|l| l.starts_with(&format!("{} =", k)) || l.starts_with(&format!("{}.", k.trim_end_matches('.'))) && k.ends_with('.')), "default VM must not write 0.6 key {}: {}", k, t);
    }
    assert!(!before.contains("9p") && !before.contains("virtio-serial") && !before.contains("xhci") && !before.contains("audiodev"), "{}", before);
    // re-saving through the config round trip changes nothing
    let c = vm::load(&store, "old").unwrap();
    assert_eq!(armbox::config::VmConfig::parse(&c.to_text()).unwrap(), c);
}

#[test]
fn devices_command_plans_every_feature_and_refuses_unsupported() {
    let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let (root, store) = setup("dev");
    let q = stub(&root, &ALL_DEVS, true);
    std::env::set_var("ARMBOX_QEMU", &q);
    mkvm(&root, &store, "d", true);
    let share = root.join("shared");
    std::fs::create_dir_all(&share).unwrap();
    let (ok, out) = cli(
        &root,
        &["devices", "d", "--add-share", &format!("{}:docs:ro", share.display()), "--add-forward", "tcp:8080:80", "--agent", "on", "--clipboard", "on", "--usb", "on", "--add-usb-host", "1d6b:0002", "--audio", "null", "--serial2", "tcp:5555", "--display", "1280x720", "--mac", "auto", "--net", "user"],
    );
    assert!(ok, "{}", out);
    assert!(out.contains("share") && out.contains("docs") && out.contains("1280x720"), "{}", out);
    let p = dry(&store, "d").unwrap();
    let cl = p.command_line();
    for needle in ["-fsdev local,id=fs0", "readonly=on", "virtio-9p-pci,fsdev=fs0,mount_tag=docs", "org.qemu.guest_agent.0", "qga.sock", "-spice unix=on", "com.redhat.spice.0", "virtconsole,chardev=ser2", "host=127.0.0.1,port=5555", "qemu-xhci,id=usb0", "usb-host,bus=usb0.0,vendorid=0x1d6b,productid=0x0002", "-audiodev none,id=armbox-snd", "hostfwd=tcp:127.0.0.1:8080-:80", "mac=52:54:00:"] {
        assert!(cl.contains(needle), "missing {:?}\n{}", needle, cl);
    }
    assert!(cl.contains("virtio-gpu-pci,xres=1280,yres=720"), "{}", cl);
    // removing things works and the plan follows
    let (ok, out) = cli(&root, &["devices", "d", "--remove-share", "docs", "--remove-forward", "8080", "--clipboard", "off", "--serial2", "off", "--audio", "off"]);
    assert!(ok, "{}", out);
    let cl = dry(&store, "d").unwrap().command_line();
    assert!(!cl.contains("9p") && !cl.contains("hostfwd=tcp:127") && !cl.contains("spice") && !cl.contains("hda") && cl.contains("qga.sock"), "{}", cl);
    // validation errors are reported and nothing is saved
    let (ok, out) = cli(&root, &["devices", "d", "--add-forward", "tcp:9000:22", "--add-forward", "tcp:9000:23"]);
    assert!(!ok && out.contains("twice"), "{}", out);
    let (ok, out) = cli(&root, &["devices", "d", "--add-share", "/nonexistent-armbox-dir"]);
    assert!(!ok, "{}", out);
    let (ok, out) = cli(&root, &["devices", "d", "--agent", "maybe"]);
    assert!(!ok && out.contains("on|off"), "{}", out);
    // QEMU without the 9p device: refused with the device name
    std::env::set_var("ARMBOX_QEMU", stub(&root, &ALL_DEVS.iter().copied().filter(|d| *d != "virtio-9p-pci").collect::<Vec<_>>(), true));
    let (ok, _) = cli(&root, &["devices", "d", "--add-share", &format!("{}:s", share.display())]);
    assert!(ok);
    let e = dry(&store, "d").unwrap_err();
    assert!(e.contains("virtio-9p-pci"), "{}", e);
    // QEMU without SPICE: clipboard refused
    std::env::set_var("ARMBOX_QEMU", stub(&root, &ALL_DEVS, false));
    let (ok, _) = cli(&root, &["devices", "d", "--remove-share", "s", "--clipboard", "on"]);
    assert!(ok);
    let e = dry(&store, "d").unwrap_err();
    assert!(e.contains("SPICE"), "{}", e);
}

#[test]
fn raspberry_pi_machines_refuse_virtio_features_but_allow_nat_forwards() {
    let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let (root, store) = setup("raspi");
    std::env::set_var("ARMBOX_QEMU", stub(&root, &ALL_DEVS, true));
    mkvm(&root, &store, "p", false);
    let conf = store.vm_dir("p").join("vm.conf");
    let t = std::fs::read_to_string(&conf).unwrap();
    let t: String = t.lines().map(|l| if l.starts_with("machine =") { "machine = raspi3b\n".to_string() } else if l.starts_with("balloon =") { "balloon = false\n".to_string() } else if l.starts_with("cpus =") { "cpus = 4\n".to_string() } else { format!("{}\n", l) }).collect();
    std::fs::write(&conf, t).unwrap();
    let (ok, out) = cli(&root, &["devices", "p", "--agent", "on"]);
    assert!(!ok && out.contains("virt"), "{}", out);
    let (ok, out) = cli(&root, &["devices", "p", "--add-forward", "tcp:9000:9", "--mac", "52:54:00:aa:bb:cc"]);
    assert!(ok, "{}", out);
    let cl = dry(&store, "p").unwrap().command_line();
    assert!(cl.contains("usb-net,netdev=net0,mac=52:54:00:aa:bb:cc") && cl.contains("hostfwd=tcp:127.0.0.1:9000-:9"), "{}", cl);
}

#[test]
fn crosvm_backend_refuses_integration_features() {
    let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let (root, store) = setup("crosvm");
    std::env::set_var("ARMBOX_QEMU", stub(&root, &ALL_DEVS, true));
    mkvm(&root, &store, "c", false);
    let conf = store.vm_dir("c").join("vm.conf");
    let t = std::fs::read_to_string(&conf).unwrap();
    let t: String = t.lines().map(|l| if l.starts_with("backend =") { "backend = crosvm\n".to_string() } else { format!("{}\n", l) }).collect();
    std::fs::write(&conf, t).unwrap();
    let (ok, out) = cli(&root, &["devices", "c", "--agent", "on"]);
    assert!(!ok && out.contains("qemu backend only"), "{}", out);
}

fn start_fake_qga(dir: &Path) -> std::process::Child {
    let fake = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fake/fake_qga.py");
    let sandbox = dir.join("guestfs");
    std::fs::create_dir_all(&sandbox).unwrap();
    let mut ch = Command::new("/usr/bin/python3").arg(&fake).arg(dir.join("qga.sock")).arg(&sandbox).stdout(Stdio::piped()).spawn().expect("python3");
    use std::io::BufRead;
    let mut l = String::new();
    std::io::BufReader::new(ch.stdout.take().unwrap()).read_line(&mut l).unwrap();
    assert!(l.contains("ready"));
    ch
}

#[test]
fn guest_agent_client_against_protocol_fake() {
    use armbox::qga::Qga;
    use std::time::Duration;
    let dir = std::env::temp_dir().join(format!("armbox-hw06-{}-qga", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut fake = start_fake_qga(&dir);
    let mut q = Qga::connect(&dir.join("qga.sock"), Duration::from_secs(10)).unwrap();
    q.ping().unwrap();
    let i = q.info().unwrap();
    assert_eq!(i.agent_version.as_deref(), Some("9.0.0"));
    assert_eq!((i.os_pretty.as_deref(), i.kernel.as_deref(), i.machine.as_deref(), i.hostname.as_deref()), (Some("Fake Linux 1.0"), Some("6.6.0-fake"), Some("armv7l"), Some("fakehost")));
    assert_eq!(i.interfaces, vec![("lo".into(), vec!["127.0.0.1".into()]), ("eth0".into(), vec!["10.0.2.15".into()])]);
    assert_eq!(i.time_ns, Some(1700000000123456789));
    // file transfer: odd size spanning several chunks, binary content, round trip bit-exact
    let data: Vec<u8> = (0..(armbox::qga::CHUNK * 2 + 12345)).map(|i| (i * 31 + i / 7) as u8).collect();
    let sent = q.push(&mut &data[..], "/tmp/blob.bin").unwrap();
    assert_eq!(sent, data.len() as u64);
    let mut back = Vec::new();
    assert_eq!(q.pull("/tmp/blob.bin", &mut back).unwrap(), data.len() as u64);
    assert!(back == data, "round trip differs");
    // empty file
    q.push(&mut &b""[..], "/tmp/empty").unwrap();
    let mut e = Vec::new();
    assert_eq!(q.pull("/tmp/empty", &mut e).unwrap(), 0);
    // exec
    let r = q.exec("/bin/echo", &["hello".into(), "arm".into()], Duration::from_secs(5)).unwrap();
    assert_eq!((r.exit_code, r.stdout.as_slice()), (0, &b"hello arm\n"[..]));
    assert_eq!(q.exec("/bin/nope", &[], Duration::from_secs(5)).unwrap().exit_code, 127);
    // agent-side error is surfaced, not swallowed
    let err = q.pull("/does/not/exist", &mut Vec::new()).unwrap_err();
    assert!(err.contains("guest-file-open"), "{}", err);
    // dead socket -> helpful message
    drop(q);
    let _ = fake.kill();
    let _ = fake.wait();
    let e = Qga::connect(&dir.join("qga.sock"), Duration::from_secs(1)).err().unwrap();
    assert!(e.contains("agent=true") || e.contains("cannot connect"), "{}", e);
}

#[test]
fn guest_cli_ping_info_push_pull_verify() {
    let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let (root, store) = setup("guestcli");
    std::env::set_var("ARMBOX_QEMU", stub(&root, &ALL_DEVS, true));
    mkvm(&root, &store, "g", false);
    // without the agent channel: refused with the fix
    let (ok, out) = cli(&root, &["guest", "g", "ping"]);
    assert!(!ok && out.contains("--agent on"), "{}", out);
    assert!(cli(&root, &["devices", "g", "--agent", "on"]).0);
    // channel configured but nothing listening: clear error
    let (ok, out) = cli(&root, &["guest", "g", "ping"]);
    assert!(!ok && out.contains("qga.sock"), "{}", out);
    let dir = store.vm_dir("g");
    let mut fake = start_fake_qga(&dir);
    let (ok, out) = cli(&root, &["guest", "g", "ping"]);
    assert!(ok && out.contains("answers"), "{}", out);
    let (ok, out) = cli(&root, &["guest", "g", "info"]);
    assert!(ok && out.contains("Fake Linux 1.0") && out.contains("10.0.2.15") && out.contains("fakehost"), "{}", out);
    let src = root.join("up.bin");
    std::fs::write(&src, vec![7u8; 700_000]).unwrap();
    let (ok, out) = cli(&root, &["guest", "g", "push", src.to_str().unwrap(), "/data/up.bin", "--verify"]);
    assert!(ok && out.contains("sent 700000") && out.contains("verified"), "{}", out);
    let dst = root.join("down.bin");
    let (ok, out) = cli(&root, &["guest", "g", "pull", "/data/up.bin", dst.to_str().unwrap()]);
    assert!(ok && out.contains("received 700000"), "{}", out);
    assert_eq!(std::fs::read(&dst).unwrap(), std::fs::read(&src).unwrap());
    // failed pull leaves no partial file behind
    let miss = root.join("miss.bin");
    let (ok, _) = cli(&root, &["guest", "g", "pull", "/no/such", miss.to_str().unwrap()]);
    assert!(!ok && !miss.exists() && !root.join("miss.bin.armbox-part").exists());
    let (ok, out) = cli(&root, &["guest", "g", "exec", "--", "/bin/echo", "hi"]);
    assert!(ok && out.contains("hi"), "{}", out);
    let _ = fake.kill();
    let _ = fake.wait();
}

// ------------------------------------------------------------------ VM lifecycle operations

fn vm_with_disk(root: &Path, store: &Store, name: &str, mb: usize) -> PathBuf {
    mkvm(root, store, name, false);
    let d = store.vm_dir(name).join("disk.raw");
    // sparse disk with some data at the start, middle and end
    let f = std::fs::File::create(&d).unwrap();
    f.set_len((mb as u64) << 20).unwrap();
    use std::os::unix::fs::FileExt;
    f.write_at(b"HEAD-DATA", 0).unwrap();
    f.write_at(b"MIDDLE", ((mb as u64) << 20) / 2 + 12345).unwrap();
    f.write_at(b"TAIL", ((mb as u64) << 20) - 4).unwrap();
    let conf = store.vm_dir(name).join("vm.conf");
    let t = std::fs::read_to_string(&conf).unwrap();
    let mut t: String = t.lines().filter(|l| !l.starts_with("disk ") && !l.starts_with("disk_format")).map(|l| format!("{}\n", l)).collect();
    t.push_str(&format!("disk = {}\ndisk_format = raw\n", d.display()));
    std::fs::write(conf, t).unwrap();
    d
}

#[test]
fn snapshot_restore_clone_are_exact_and_sparse() {
    use std::os::unix::fs::MetadataExt;
    let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let (root, store) = setup("snap");
    let disk = vm_with_disk(&root, &store, "base", 64);
    let original = std::fs::read(&disk).unwrap();
    let s = armbox::vmops::snapshot_create(&store, "base", "clean").unwrap();
    assert!(s.bytes >= 64 << 20);
    // the snapshot copy is sparse: far fewer blocks than its apparent size
    let copy = store.vm_dir("base").join("snapshots/clean/disk.raw");
    assert_eq!(std::fs::metadata(&copy).unwrap().len(), 64 << 20);
    assert!(std::fs::metadata(&copy).unwrap().blocks() * 512 < 8 << 20, "snapshot not sparse");
    assert!(armbox::vmops::snapshot_create(&store, "base", "clean").unwrap_err().contains("already exists"));
    assert!(armbox::vmops::snapshot_create(&store, "base", "bad name").is_err());
    // damage the disk and add a stray file, then restore
    use std::os::unix::fs::FileExt;
    std::fs::OpenOptions::new().write(true).open(&disk).unwrap().write_at(b"CORRUPTED!", 0).unwrap();
    std::fs::write(store.vm_dir("base").join("extra.bin"), b"x").unwrap();
    assert_ne!(std::fs::read(&disk).unwrap(), original);
    armbox::vmops::snapshot_restore(&store, "base", "clean").unwrap();
    assert!(std::fs::read(&disk).unwrap() == original, "restore is not bit-exact");
    assert!(!store.vm_dir("base").join("extra.bin").exists());
    assert!(vm::load(&store, "base").is_ok());
    assert_eq!(armbox::vmops::snapshot_list(&store, "base").unwrap().len(), 1);
    // clone: independent disk, rewritten paths, no port/mac collisions
    let (c, notes) = armbox::vmops::clone_vm(&store, "base", "twin", &armbox::vmops::CloneOpts { ssh_port: Some(2299) }).unwrap();
    assert_eq!(c.name, "twin");
    assert_eq!(c.ssh_port, Some(2299));
    assert!(c.disk.as_ref().unwrap().starts_with(store.vm_dir("twin")), "{:?}", c.disk);
    assert!(std::fs::read(c.disk.as_ref().unwrap()).unwrap() == original);
    assert!(!store.vm_dir("twin").join("snapshots").exists(), "clones do not inherit snapshots");
    assert!(notes.iter().any(|n| n.contains("guest identity")));
    std::fs::OpenOptions::new().write(true).open(c.disk.unwrap()).unwrap().write_at(b"TWIN", 0).unwrap();
    assert!(std::fs::read(&disk).unwrap() == original, "clone must not write through to the original");
    assert!(armbox::vmops::clone_vm(&store, "base", "twin", &armbox::vmops::CloneOpts { ssh_port: None }).unwrap_err().contains("already exists"));
    assert!(armbox::vmops::clone_vm(&store, "ghost", "x", &armbox::vmops::CloneOpts { ssh_port: None }).is_err());
    armbox::vmops::snapshot_delete(&store, "base", "clean").unwrap();
    assert!(armbox::vmops::snapshot_restore(&store, "base", "clean").is_err());
}

#[test]
fn clone_drops_colliding_forwards_and_regenerates_mac() {
    let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let (root, store) = setup("clonefwd");
    std::env::set_var("ARMBOX_QEMU", stub(&root, &ALL_DEVS, true));
    vm_with_disk(&root, &store, "a", 2);
    assert!(cli(&root, &["devices", "a", "--add-forward", "tcp:8080:80", "--mac", "auto", "--serial2", "tcp:5555"]).0);
    let (c, notes) = armbox::vmops::clone_vm(&store, "a", "b", &armbox::vmops::CloneOpts { ssh_port: None }).unwrap();
    assert!(c.extras.forwards.is_empty() && c.extras.serial2.is_empty());
    assert_ne!(c.extras.mac, vm::load(&store, "a").unwrap().extras.mac);
    assert!(notes.iter().any(|n| n.contains("port forward")) && notes.iter().any(|n| n.contains("MAC")));
}

#[test]
fn export_import_roundtrip_detects_corruption() {
    let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let (root, store) = setup("exp");
    let disk = vm_with_disk(&root, &store, "src", 8);
    let orig = std::fs::read(&disk).unwrap();
    let out = root.join("src.armbox");
    let r = armbox::vmops::export_vm(&store, "src", &out, true, false).unwrap();
    assert!(r.image_included && r.files >= 1);
    assert_eq!(std::fs::metadata(&out).unwrap().len() % 512, 0, "tar blocks");
    // import into a DIFFERENT store, under a new name
    let root2 = root.join("store2");
    let store2 = Store::at(root2).unwrap();
    let rep = armbox::vmops::import_vm(&store2, &out, Some("copy")).unwrap();
    assert_eq!(rep.cfg.name, "copy");
    let d2 = rep.cfg.disk.clone().unwrap();
    assert!(d2.starts_with(store2.vm_dir("copy")) && std::fs::read(&d2).unwrap() == orig);
    assert!(rep.cfg.image.starts_with(store2.images_dir()) && rep.cfg.image.is_file(), "{:?}", rep.cfg.image);
    assert_eq!(std::fs::metadata(&rep.cfg.image).unwrap().permissions().mode() & 0o222, 0, "imported image stays read-only");
    let orig_img = vm::load(&store, "src").unwrap().image;
    assert_eq!(std::fs::read(&rep.cfg.image).unwrap(), std::fs::read(orig_img).unwrap());
    assert!(armbox::vmops::import_vm(&store2, &out, Some("copy")).unwrap_err().contains("already exists"));
    assert!(armbox::vmops::import_vm(&store2, &out, Some("bad name")).is_err());
    // flip one byte inside the disk payload: the SHA-256 check must reject it and leave nothing behind
    let mut bytes = std::fs::read(&out).unwrap();
    let pos = bytes.windows(9).position(|w| w == b"HEAD-DATA").expect("disk bytes in archive");
    bytes[pos] ^= 0xff;
    let bad = root.join("bad.armbox");
    std::fs::write(&bad, &bytes).unwrap();
    let e = armbox::vmops::import_vm(&store2, &bad, Some("evil")).unwrap_err();
    assert!(e.contains("CHECKSUM MISMATCH"), "{}", e);
    assert!(!store2.vm_dir("evil").exists());
    assert!(std::fs::read_dir(store2.vm_dir("")).unwrap().flatten().all(|e| !e.file_name().to_string_lossy().starts_with(".armbox-")), "staging directory left behind");
    // truncated archive
    std::fs::write(root.join("trunc.armbox"), &std::fs::read(&out).unwrap()[..4096]).unwrap();
    assert!(armbox::vmops::import_vm(&store2, &root.join("trunc.armbox"), Some("t")).is_err());
    // not an ArmBox archive at all
    std::fs::write(root.join("junk"), vec![7u8; 2048]).unwrap();
    assert!(armbox::vmops::import_vm(&store2, &root.join("junk"), Some("j")).is_err());
    // config-only export carries no disk
    let co = root.join("conf.armbox");
    let r = armbox::vmops::export_vm(&store, "src", &co, true, true).unwrap();
    assert_eq!((r.files, r.image_included), (0, false));
    assert!(std::fs::metadata(&co).unwrap().len() < 10_000);
}

#[test]
fn export_works_with_gnu_tar_and_rejects_path_traversal() {
    let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let (root, store) = setup("tarcompat");
    vm_with_disk(&root, &store, "t", 2);
    let out = root.join("t.armbox");
    armbox::vmops::export_vm(&store, "t", &out, false, false).unwrap();
    // the archive is a standard ustar file: system tar lists it
    if let Ok(o) = Command::new("/usr/bin/tar").arg("tf").arg(&out).output() {
        let l = String::from_utf8_lossy(&o.stdout).to_string();
        assert!(o.status.success() && l.contains("armbox-export/vm.conf") && l.contains("armbox-export/files/disk.raw") && l.contains("armbox-export/manifest"), "{} {}", l, String::from_utf8_lossy(&o.stderr));
        // ... and a re-packed archive (GNU tar may add pax headers / other layouts) still imports
        let ex = root.join("ex");
        std::fs::create_dir_all(&ex).unwrap();
        assert!(Command::new("/usr/bin/tar").arg("xf").arg(&out).arg("-C").arg(&ex).status().unwrap().success());
        let re = root.join("re.armbox");
        assert!(Command::new("/usr/bin/tar").args(["--format=ustar", "-cf"]).arg(&re).arg("-C").arg(&ex).arg("armbox-export").status().unwrap().success());
        let store2 = Store::at(root.join("s2")).unwrap();
        // image is absent in this export -> the importer says so instead of producing a broken VM
        let e = armbox::vmops::import_vm(&store2, &re, Some("r")).unwrap_err();
        assert!(e.contains("image"), "{}", e);
    }
    // hand-made archive with a traversal path
    let mut w = armbox::vmops::TarWriter::new(std::fs::File::create(root.join("evil.tar")).unwrap());
    w.add_bytes("armbox-export/files/../../escape", b"x").unwrap();
    w.finish().unwrap();
    let store3 = Store::at(root.join("s3")).unwrap();
    let e = armbox::vmops::import_vm(&store3, &root.join("evil.tar"), Some("e")).unwrap_err();
    assert!(e.contains("unsafe") || e.contains("unexpected"), "{}", e);
    assert!(!root.join("escape").exists());
}

#[test]
fn tar_large_sizes_use_base256_and_roundtrip() {
    // header encoding for >8 GiB files (no 8 GiB file is created: header only)
    let mut buf = Vec::new();
    let mut w = armbox::vmops::TarWriter::new(&mut buf);
    w.add_bytes("armbox-export/manifest", b"hello").unwrap();
    w.finish().unwrap();
    let mut r = armbox::vmops::TarReader::new(&buf[..]);
    let e = r.next().unwrap().unwrap();
    assert_eq!((e.name.as_str(), e.size), ("armbox-export/manifest", 5));
    let mut out = Vec::new();
    r.read_entry(&e, &mut out).unwrap();
    assert_eq!(out, b"hello");
    assert!(r.next().unwrap().is_none());
    // a 10 GiB size field written by GNU tar convention parses back
    let mut h = [0u8; 512];
    h[..4].copy_from_slice(b"big\0");
    h[124] = 0x80;
    h[128..136].copy_from_slice(&(10u64 << 30).to_be_bytes());
    h[124] = 0x80;
    h[156] = b'0';
    h[148..156].fill(b' ');
    let sum: u32 = h.iter().map(|&b| b as u32).sum();
    h[148..155].copy_from_slice(format!("{:07o}", sum).as_bytes());
    h[155] = 0;
    let e = armbox::vmops::TarReader::new(&h[..]).next().unwrap().unwrap();
    assert_eq!(e.size, 10 << 30);
}

#[test]
fn config_backup_and_restore() {
    let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let (root, store) = setup("cfgbak");
    std::env::set_var("ARMBOX_QEMU", stub(&root, &ALL_DEVS, true));
    mkvm(&root, &store, "k", false);
    let s1 = armbox::vmops::backup_config(&store, "k").unwrap();
    let s2 = armbox::vmops::backup_config(&store, "k").unwrap();
    assert_ne!(s1, s2, "two backups in the same second must not overwrite each other");
    assert!(cli(&root, &["devices", "k", "--usb", "on"]).0);
    assert!(vm::load(&store, "k").unwrap().extras.usb);
    let prev = armbox::vmops::restore_config(&store, "k", &s1).unwrap();
    assert!(!vm::load(&store, "k").unwrap().extras.usb);
    // the config that was replaced is itself recoverable
    armbox::vmops::restore_config(&store, "k", &prev).unwrap();
    assert!(vm::load(&store, "k").unwrap().extras.usb);
    assert!(armbox::vmops::restore_config(&store, "k", "999").unwrap_err().contains("no config backup"));
    // a corrupt backup is refused
    std::fs::write(store.vm_dir("k").join("backups/vm.conf.5"), "garbage").unwrap();
    assert!(armbox::vmops::restore_config(&store, "k", "5").is_err());
    assert!(armbox::vmops::list_config_backups(&store, "k").len() >= 3);
    let (ok, out) = cli(&root, &["backup", "k", "list"]);
    assert!(ok && out.contains(&s1), "{}", out);
}

fn spawn_fake_vm(dir: &Path, name: &str) -> std::process::Child {
    let fake = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fake/fake_qemu.py");
    let sock = armbox::vm::qmp_socket_path(dir);
    let _ = std::fs::remove_file(&sock);
    let ch = Command::new("/usr/bin/python3")
        .arg(&fake)
        .args(["-name", name, "-smp", "1", "-m", "64", "-qmp"])
        .arg(format!("unix:{},server,nowait", sock.display()))
        .arg(name)
        .env("FAKE_QEMU_MODE", "ok")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    std::fs::write(armbox::monitor::run_pid_path(dir), ch.id().to_string()).unwrap();
    for _ in 0..100 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    ch
}

#[test]
fn suspend_resume_and_running_vm_protection() {
    let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let (root, store) = setup("susp");
    vm_with_disk(&root, &store, "s", 2);
    let dir = store.vm_dir("s");
    let mut vmm = spawn_fake_vm(&dir, "s");
    // a running VM cannot be snapshotted, cloned, exported or have its config restored
    for e in [armbox::vmops::snapshot_create(&store, "s", "x").err(), armbox::vmops::clone_vm(&store, "s", "y", &armbox::vmops::CloneOpts { ssh_port: None }).err(), armbox::vmops::export_vm(&store, "s", &root.join("o"), false, false).err()] {
        assert!(e.expect("must refuse").contains("running"));
    }
    // pause / continue over QMP
    let m = armbox::vmops::suspend(&store, "s", false).unwrap();
    assert!(m.contains("paused"));
    {
        let mut q = armbox::qmp::Qmp::connect(&armbox::vm::qmp_socket_path(&dir), std::time::Duration::from_secs(5)).unwrap();
        assert!(q.execute("query-status").unwrap().contains("paused"));
    }
    assert!(matches!(armbox::vmops::resume(&store, "s", false).unwrap(), armbox::vmops::ResumePlan::Continued));
    {
        let mut q = armbox::qmp::Qmp::connect(&armbox::vm::qmp_socket_path(&dir), std::time::Duration::from_secs(5)).unwrap();
        assert!(q.execute("query-status").unwrap().contains("running"));
    }
    // suspend to disk: state file + meta written (the fake VMM "migrates" a marker blob), VMM told to quit
    let m = armbox::vmops::suspend(&store, "s", true).unwrap();
    assert!(m.contains("RAM state saved"), "{}", m);
    let _ = vmm.wait();
    let _ = std::fs::remove_file(armbox::monitor::run_pid_path(&dir));
    assert!(std::fs::read(dir.join("suspend.state")).unwrap().starts_with(b"FAKE-RAM-STATE"));
    // a suspended VM is protected from operations that would invalidate its state
    assert!(armbox::vmops::snapshot_create(&store, "s", "z").unwrap_err().contains("suspended"));
    // resume plan verifies the guarded facts
    match armbox::vmops::resume(&store, "s", false).unwrap() {
        armbox::vmops::ResumePlan::FromDisk(p) => assert!(p.ends_with("suspend.state")),
        _ => panic!("expected disk resume"),
    }
    // the boot command line carries -incoming
    let st = dir.join("suspend.state");
    std::env::set_var("ARMBOX_QEMU", stub(&root, &ALL_DEVS, true));
    let r = vm::boot(&store, "s", &BootOpts { dry_run: true, resume_from: Some(st.clone()), ..Default::default() }).unwrap();
    assert!(r.plan.command_line().contains("-incoming 'exec:cat '\\''") || r.plan.command_line().contains("-incoming"), "{}", r.plan.command_line());
    // changing the disk or the config invalidates the state
    {
        use std::os::unix::fs::FileExt;
        let d = dir.join("disk.raw");
        let f = std::fs::OpenOptions::new().write(true).open(&d).unwrap();
        f.set_len(3 << 20).unwrap();
        f.write_at(b"x", 0).unwrap();
    }
    assert!(armbox::vmops::resume(&store, "s", false).err().expect("must refuse").contains("disk image changed"));
    // --discard throws the state away
    let _ = armbox::vmops::resume(&store, "s", true);
    assert!(!st.exists());
    // not running, not suspended
    assert!(armbox::vmops::resume(&store, "s", false).err().unwrap().contains("neither"));
    let _ = vmm.kill();
}

#[test]
fn suspend_needs_a_qmp_socket_and_says_how_to_get_one() {
    let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let (root, store) = setup("nosock");
    vm_with_disk(&root, &store, "n", 2);
    let dir = store.vm_dir("n");
    // a process that carries the VM name but offers no QMP socket
    let mut p = Command::new("/bin/sleep").args(["30", "n"]).spawn().unwrap_or_else(|_| Command::new("sleep").args(["30"]).spawn().unwrap());
    std::fs::write(armbox::monitor::run_pid_path(&dir), p.id().to_string()).unwrap();
    let e = armbox::vmops::suspend(&store, "n", false);
    let _ = p.kill();
    let _ = p.wait();
    let e = e.unwrap_err();
    assert!(e.contains("not running") || e.contains("--qmp on"), "{}", e);
}

#[test]
fn bench_integ_runs_and_verifies() {
    let root = std::env::temp_dir().join(format!("armbox-hw06-{}-bench", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let (ok, out) = cli(&root, &["bench", "integ", "--mb", "4", "--json"]);
    assert!(ok, "{}", out);
    assert!(out.contains("armbox-bench-integ/1") && out.contains("\"verified\":true") && !out.contains("\"verified\":false"), "{}", out);
    assert!(!cli(&root, &["bench", "integ", "--mb", "0"]).0);
}

// ------------------------------------------------------------------ 0.6.2: import safety, gzip, robustness

fn tar_with(path: &Path, conf: &str, manifest: &str) {
    let mut w = armbox::vmops::TarWriter::new(std::fs::File::create(path).unwrap());
    w.add_bytes("armbox-export/vm.conf", conf.as_bytes()).unwrap();
    w.add_bytes("armbox-export/manifest", manifest.as_bytes()).unwrap();
    w.finish().unwrap();
}

#[test]
fn import_refuses_archives_that_point_at_host_files_and_drops_host_devices() {
    let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let (root, store) = setup("safety");
    std::env::set_var("ARMBOX_QEMU", stub(&root, &ALL_DEVS, true));
    vm_with_disk(&root, &store, "orig", 2);
    let conf = std::fs::read_to_string(store.vm_dir("orig").join("vm.conf")).unwrap();
    // a disk path that is not part of the archive
    let evil: String = conf.lines().map(|l| if l.starts_with("disk =") { "disk = /etc/hostname\n".to_string() } else { format!("{}\n", l) }).collect();
    let a = root.join("evil.armbox");
    tar_with(&a, &evil, "armbox-export 1\narmbox 0.6.2\nname evil\nconfig-only 1\n");
    let store2 = Store::at(root.join("s2")).unwrap();
    let e = armbox::vmops::import_vm(&store2, &a, Some("evil")).unwrap_err();
    assert!(e.contains("refusing archive") && e.contains("/etc/hostname"), "{}", e);
    assert!(!store2.vm_dir("evil").exists());
    // shared folder / USB passthrough from an archive are dropped unless asked for
    let share = root.join("hostdir");
    std::fs::create_dir_all(&share).unwrap();
    assert!(cli(&root, &["devices", "orig", "--add-share", &format!("{}:data", share.display()), "--usb", "on", "--add-usb-host", "1d6b:0002"]).0);
    let out = root.join("withdev.armbox");
    armbox::vmops::export_vm(&store, "orig", &out, true, false).unwrap();
    let r = armbox::vmops::import_vm(&store2, &out, Some("safe")).unwrap();
    assert!(r.cfg.extras.shares.is_empty() && r.cfg.extras.usb_host.is_empty() && r.cfg.extras.usb);
    assert!(r.notes.iter().any(|n| n.contains("dropped 1 shared folder")), "{:?}", r.notes);
    let r = armbox::vmops::import_vm_opts(&store2, &out, Some("kept"), true).unwrap();
    assert_eq!(r.cfg.extras.shares.len(), 1);
}

#[test]
fn gzip_export_roundtrip_and_corruption() {
    if !std::path::Path::new("/usr/bin/gzip").exists() && !std::path::Path::new("/bin/gzip").exists() {
        eprintln!("SKIPPED: no gzip");
        return;
    }
    let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let (root, store) = setup("gz");
    std::env::set_var("PATH", "/usr/bin:/bin");
    let disk = vm_with_disk(&root, &store, "z", 16);
    let orig = std::fs::read(&disk).unwrap();
    let plain = root.join("z.armbox");
    let gz = root.join("z.armbox.gz");
    armbox::vmops::export_vm(&store, "z", &plain, true, false).unwrap();
    armbox::vmops::export_vm_opts(&store, "z", &gz, true, false, true).unwrap();
    let (p, g) = (std::fs::metadata(&plain).unwrap().len(), std::fs::metadata(&gz).unwrap().len());
    assert!(g < p / 4, "sparse disk should compress well: {} vs {}", g, p);
    assert_eq!(&std::fs::read(&gz).unwrap()[..2], &[0x1f, 0x8b]);
    let store2 = Store::at(root.join("s2")).unwrap();
    let r = armbox::vmops::import_vm(&store2, &gz, Some("z2")).unwrap();
    assert!(std::fs::read(r.cfg.disk.unwrap()).unwrap() == orig);
    // truncated gzip must fail, leave nothing behind
    let bytes = std::fs::read(&gz).unwrap();
    std::fs::write(root.join("cut.gz"), &bytes[..bytes.len() / 2]).unwrap();
    assert!(armbox::vmops::import_vm(&store2, &root.join("cut.gz"), Some("cut")).is_err());
    assert!(!store2.vm_dir("cut").exists());
    // flipped byte inside the gzip stream
    let mut bad = bytes.clone();
    let n = bad.len() / 2;
    bad[n] ^= 0xff;
    std::fs::write(root.join("bad.gz"), &bad).unwrap();
    assert!(armbox::vmops::import_vm(&store2, &root.join("bad.gz"), Some("bad")).is_err());
    assert!(std::fs::read_dir(store2.vm_dir("")).unwrap().flatten().all(|e| !e.file_name().to_string_lossy().starts_with(".armbox-")));
    // without gzip in PATH the export says so instead of writing a broken file
    std::env::set_var("PATH", "");
    let e = armbox::vmops::export_vm_opts(&store, "z", &root.join("nogz.armbox"), false, false, true).unwrap_err();
    assert!(e.contains("gzip"), "{}", e);
    assert!(!root.join("nogz.armbox").exists());
}

/// Importing damaged archives must return an error, never panic and never leave staging directories behind.
#[test]
fn import_survives_corrupted_archives() {
    let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let (root, store) = setup("fuzz");
    vm_with_disk(&root, &store, "f", 1);
    let out = root.join("f.armbox");
    armbox::vmops::export_vm(&store, "f", &out, true, false).unwrap();
    let good = std::fs::read(&out).unwrap();
    let store2 = Store::at(root.join("s2")).unwrap();
    let mut seed = 0x1234_5678_9abc_def0u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let (mut errs, mut oks) = (0, 0);
    for i in 0..150 {
        let mut b = good.clone();
        match i % 3 {
            0 => {
                // damage a header region
                let at = (next() as usize % (b.len() / 512)) * 512 + (next() as usize % 512);
                b[at] ^= 1 << (next() % 8);
            }
            1 => {
                let at = next() as usize % b.len();
                b[at] = next() as u8;
            }
            _ => {
                let cut = next() as usize % b.len();
                b.truncate(cut);
            }
        }
        let f = root.join(format!("m{}.armbox", i));
        std::fs::write(&f, &b).unwrap();
        match std::panic::catch_unwind(|| armbox::vmops::import_vm(&Store::at(std::env::temp_dir().join("armbox-fuzz-dummy")).unwrap(), &f, None).is_ok()) {
            Ok(_) => {}
            Err(_) => panic!("import panicked on mutation {}", i),
        }
        match armbox::vmops::import_vm(&store2, &f, Some(&format!("m{}", i))) {
            Ok(_) => oks += 1,
            Err(_) => errs += 1,
        }
    }
    assert!(errs > 100, "most mutations must be detected ({} errors, {} accepted)", errs, oks);
    assert!(std::fs::read_dir(store2.vm_dir("")).unwrap().flatten().all(|e| !e.file_name().to_string_lossy().starts_with(".armbox-")), "staging dir left behind");
}
