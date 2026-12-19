//! ArmBox 0.4 integration tests: backward compatibility of vm.conf, the QEMU command line produced for the
//! new options, honest refusal of GPU modes, and the CLI commands. The QEMU used here is a STUB shell script
//! (no QEMU exists in this environment): these tests prove ArmBox's own logic, not that a guest boots or that
//! virgl/balloon work on real hardware.
mod common;
use armbox::store::Store;
use armbox::vm::{self, BootOpts, CreateOpts};
use common::*;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

static ENV: Mutex<()> = Mutex::new(()); // tests below mutate process environment

fn script(path: &Path, body: &str) {
    std::fs::write(path, format!("#!/bin/sh\n{}\n", body)).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn stub(root: &Path, devices: &[&str], displays: &[&str], version: &str) -> PathBuf {
    let q = root.join("qemu-system-aarch64");
    let dev: String = devices.iter().map(|d| format!("echo 'name \"{}\", bus PCI'; ", d)).collect();
    let disp: String = displays.iter().map(|d| format!("echo {}; ", d)).collect();
    script(
        &q,
        &format!(
            r#"case "$1" in
  --version) echo "QEMU emulator version {version} (armbox-test-stub)"; exit 0;;
  -accel) echo "Accelerators supported in QEMU binary:"; echo tcg; exit 0;;
  -device) {dev} exit 0;;
  -display) echo "Available display backend types:"; {disp} exit 0;;
  -machine) echo "Supported machines are:"; echo "virt QEMU virt"; exit 0;;
  -cpu) echo "Available CPUs:"; echo "  cortex-a72 x"; exit 0;;
esac
exit 0"#
        ),
    );
    q
}

fn setup(tag: &str) -> (PathBuf, Store) {
    let root = std::env::temp_dir().join(format!("armbox-hw04-{}-{}", std::process::id(), tag));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let store = Store::at(root.join("home")).unwrap();
    std::env::set_var("PATH", "");
    std::env::remove_var("ARMBOX_QEMU_IMG");
    std::env::remove_var("DISPLAY");
    std::env::remove_var("WAYLAND_DISPLAY");
    (root, store)
}

fn pi_vm(root: &Path, store: &Store, name: &str, graphics: bool) -> armbox::config::VmConfig {
    let img = root.join(format!("{}.img", name));
    pi_image(&img, true);
    vm::create(store, &CreateOpts { name: name.into(), image: img, backend: "auto".into(), accel: "auto".into(), graphics, ..Default::default() }).unwrap()
}

fn dry(store: &Store, name: &str) -> Result<String, String> {
    vm::boot(store, name, &BootOpts { dry_run: true, ..Default::default() }).map(|r| r.plan.command_line())
}

#[test]
fn legacy_030_config_keeps_its_exact_behaviour() {
    let _g = ENV.lock().unwrap();
    let (root, store) = setup("legacy");
    std::env::set_var("ARMBOX_QEMU", stub(&root, &["virtio-blk-pci", "virtio-net-pci", "virtio-rng-pci", "virtio-gpu-pci", "qemu-xhci", "usb-kbd", "usb-tablet"], &["none"], "9.0.0"));
    pi_vm(&root, &store, "old", true);
    // turn the new VM into a 0.3-era file: drop every 0.4 key
    let conf = store.vm_dir("old").join("vm.conf");
    let text = std::fs::read_to_string(&conf).unwrap();
    let legacy: String = text.lines().filter(|l| !["gpu", "io", "balloon"].iter().any(|k| l.starts_with(&format!("{} =", k)))).map(|l| format!("{}\n", l)).collect();
    std::fs::write(&conf, &legacy).unwrap();
    let c = vm::load(&store, "old").unwrap();
    assert_eq!((c.gpu.as_str(), c.io.as_str(), c.balloon), ("2d", "safe", false));
    let cl = dry(&store, "old").unwrap();
    assert!(cl.contains("discard=unmap") && !cl.contains("cache=") && !cl.contains("aio=") && !cl.contains("iothread") && !cl.contains("num-queues"), "{}", cl);
    assert!(!cl.contains("balloon") && !cl.contains("-qmp"), "{}", cl);
    assert!(cl.contains("-device virtio-gpu-pci -device qemu-xhci -device usb-kbd -device usb-tablet"), "{}", cl);
    assert!(cl.contains("virtio-blk-pci,drive=hd0,bootindex=1 "), "device options must be exactly the 0.3 ones: {}", cl);
}

#[test]
fn new_vm_gets_balloon_qmp_and_io_profile() {
    let _g = ENV.lock().unwrap();
    let (root, store) = setup("new");
    std::env::set_var("ARMBOX_QEMU", stub(&root, &["virtio-blk-pci", "virtio-net-pci", "virtio-rng-pci", "virtio-balloon-pci"], &["none"], "9.0.0"));
    let c = pi_vm(&root, &store, "fresh", false);
    assert_eq!((c.gpu.as_str(), c.io.as_str(), c.balloon), ("2d", "auto", true));
    let cl = dry(&store, "fresh").unwrap();
    assert!(cl.contains("-device virtio-balloon-pci,id=armbox-balloon,deflate-on-oom=on"), "{}", cl);
    assert!(cl.contains("-qmp unix:") && cl.contains("qmp.sock"), "{}", cl);
    assert!(cl.contains("-display none"), "{}", cl);
    // explicit --no-balloon
    let img = root.join("nb.img");
    pi_image(&img, true);
    vm::create(&store, &CreateOpts { name: "nb".into(), image: img, backend: "auto".into(), accel: "auto".into(), balloon: Some(false), io: Some("fast".into()), ..Default::default() }).unwrap();
    let cl = dry(&store, "nb").unwrap();
    assert!(!cl.contains("balloon") && !cl.contains("-qmp"), "{}", cl);
    // round trip of the new keys
    let t = std::fs::read_to_string(store.vm_dir("nb").join("vm.conf")).unwrap();
    assert!(t.contains("gpu = 2d") && t.contains("io = fast") && t.contains("balloon = false"));
    // invalid values are rejected at create time
    let img2 = root.join("bad.img");
    pi_image(&img2, true);
    let e = vm::create(&store, &CreateOpts { name: "bad".into(), image: img2, backend: "auto".into(), accel: "auto".into(), gpu: Some("passthrough".into()), ..Default::default() }).unwrap_err();
    assert!(e.contains("gpu must be"), "{}", e);
}

#[test]
fn gpu_modes_are_refused_honestly_or_planned_when_every_prerequisite_exists() {
    let _g = ENV.lock().unwrap();
    let (root, store) = setup("gpu");
    let base = ["virtio-blk-pci", "virtio-net-pci", "virtio-rng-pci", "virtio-balloon-pci", "virtio-gpu-pci", "qemu-xhci", "usb-kbd", "usb-tablet"];
    std::env::set_var("ARMBOX_QEMU", stub(&root, &base, &["none", "gtk", "egl-headless"], "9.0.0"));
    pi_vm(&root, &store, "g", true);
    let set_gpu = |g: &str| {
        let conf = store.vm_dir("g").join("vm.conf");
        let t = std::fs::read_to_string(&conf).unwrap();
        let t: String = t.lines().map(|l| if l.starts_with("gpu =") { format!("gpu = {}\n", g) } else { format!("{}\n", l) }).collect();
        std::fs::write(conf, t).unwrap();
    };
    // this build host has no GPU and the stub QEMU has no virtio-gpu-gl-pci: virgl and venus must be refused
    set_gpu("virgl");
    let e = dry(&store, "g").unwrap_err();
    assert!(e.contains("gpu=virgl unavailable") && e.contains("virtio-gpu-gl-pci"), "{}", e);
    set_gpu("venus");
    let e = dry(&store, "g").unwrap_err();
    assert!(e.contains("gpu=venus unavailable") && e.contains("9.2"), "{}", e);
    // auto never pretends: falls back to plain 2D with the reason in the warnings
    set_gpu("auto");
    let r = vm::boot(&store, "g", &BootOpts { dry_run: true, ..Default::default() }).unwrap();
    let cl = r.plan.command_line();
    assert!(!cl.contains("virtio-gpu-gl") && cl.contains("-device virtio-gpu-pci"), "{}", cl);
    assert!(r.plan.warnings.iter().any(|w| w.contains("no host GPU acceleration")), "{:?}", r.plan.warnings);
    // gpu=none: no display device
    set_gpu("none");
    let cl = dry(&store, "g").unwrap();
    assert!(cl.contains("-display none") && !cl.contains("virtio-gpu"), "{}", cl);
}

fn cli(root: &Path, args: &[&str]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_armbox")).args(args).env("ARMBOX_HOME", root.join("home")).output().unwrap();
    (o.status.success(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
}

#[test]
fn cli_commands_run() {
    let root = std::env::temp_dir().join(format!("armbox-hw04-{}-cli", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("home")).unwrap();
    for (args, needle) in [
        (vec!["hw"], "Execution priority per guest"),
        (vec!["hwdb"], "hardware compatibility database"),
        (vec!["hwdb", "rk3399"], "RK3399"),
        (vec!["compat"], "KVM"),
        (vec!["gpu"], "No physical GPU passthrough"),
        (vec!["monitor", "--once"], "mem "),
        (vec!["storage", "/tmp"], "filesystem"),
        (vec!["bench", "io", "--path", root.join("b").to_str().unwrap(), "--mb", "2"], "sequential write"),
        (vec!["version"], "0.6"),
    ] {
        let (ok, out) = cli(&root, &args);
        assert!(ok && out.contains(needle), "armbox {:?}: {}", args, out);
    }
    let (ok, out) = cli(&root, &["hwdb", "nonexistent-soc"]);
    assert!(!ok && out.contains("no entry matches"), "{}", out);
    let (ok, out) = cli(&root, &["tune", "ghost"]);
    assert!(!ok, "{}", out);
    let (ok, out) = cli(&root, &["monitor", "--auto"]);
    assert!(!ok && out.contains("--vm"), "{}", out);
}

/// A real process whose threads are named like QEMU vCPU threads ("CPU n/KVM") stands in for a running VM:
/// `armbox tune --pin` must change the kernel-reported affinity of exactly those threads, and `--unpin` restore it.
#[test]
fn tune_pins_vcpu_threads_of_a_live_process() {
    let _g = ENV.lock().unwrap();
    let (root, store) = setup("tune");
    std::env::set_var("ARMBOX_QEMU", stub(&root, &["virtio-blk-pci", "virtio-net-pci", "virtio-rng-pci", "virtio-balloon-pci"], &["none"], "9.0.0"));
    pi_vm(&root, &store, "live", false);
    let py = root.join("fakevm.py");
    std::fs::write(
        &py,
        r#"import ctypes, threading, time, sys
libc = ctypes.CDLL(None)
def vcpu(n):
    libc.prctl(15, ("CPU %d/KVM" % n).encode(), 0, 0, 0)
    time.sleep(60)
ts = [threading.Thread(target=vcpu, args=(i,), daemon=True) for i in range(2)]
[t.start() for t in ts]
time.sleep(0.7)
print("ready", flush=True)
time.sleep(60)
"#,
    )
    .unwrap();
    let mut child = Command::new("/usr/bin/python3").arg(py).arg("live").stdout(std::process::Stdio::piped()).spawn().unwrap();
    {
        use std::io::BufRead;
        let mut line = String::new();
        std::io::BufReader::new(child.stdout.as_mut().unwrap()).read_line(&mut line).unwrap();
        assert!(line.contains("ready"));
    }
    std::thread::sleep(std::time::Duration::from_millis(200));
    std::fs::write(store.vm_dir("live").join("run.pid"), child.id().to_string()).unwrap();
    let allowed = |pid: u32| -> Vec<(String, String)> {
        let mut v = Vec::new();
        for e in std::fs::read_dir(format!("/proc/{}/task", pid)).unwrap().flatten() {
            let comm = std::fs::read_to_string(e.path().join("comm")).unwrap().trim().to_string();
            let st = std::fs::read_to_string(e.path().join("status")).unwrap();
            let cpus = st.lines().find_map(|l| l.strip_prefix("Cpus_allowed_list:")).unwrap().trim().to_string();
            v.push((comm, cpus));
        }
        v
    };
    let before = allowed(child.id());
    let full = before.iter().find(|(c, _)| c.starts_with("CPU ")).unwrap().1.clone();
    let (ok, out) = cli(&root, &["tune", "live"]);
    assert!(ok && out.contains("2 vCPU thread(s)"), "{}", out);
    let (ok, out) = cli(&root, &["tune", "live", "--pin", "0"]);
    assert!(ok && out.contains("pinned 2 vCPU thread(s) to CPUs 0"), "{}", out);
    for (comm, cpus) in allowed(child.id()) {
        if comm.starts_with("CPU ") {
            assert_eq!(cpus, "0", "{} not pinned", comm);
        } else {
            assert_eq!(cpus, full, "non-vCPU thread '{}' must not be touched", comm);
        }
    }
    let (ok, out) = cli(&root, &["tune", "live", "--unpin"]);
    assert!(ok, "{}", out);
    for (comm, cpus) in allowed(child.id()) {
        if comm.starts_with("CPU ") {
            assert_eq!(cpus, full);
        }
    }
    // RAM: the VM has a balloon but this fake VM has no QMP socket: an honest error, no pretend success
    let (ok, out) = cli(&root, &["tune", "live", "--mem", "64"]);
    assert!(!ok && out.contains("QMP"), "{}", out);
    // stale pid file -> "not running"
    let _ = child.kill();
    let _ = child.wait();
    let (ok, out) = cli(&root, &["tune", "live"]);
    assert!(!ok && out.contains("not running"), "{}", out);
}
