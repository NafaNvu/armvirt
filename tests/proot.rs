//! ArmBox 0.7 proot backend. The real `proot` is NOT available here: command construction, extraction, safety and
//! exit-code handling are tested with a fake proot script; real proot runs are done by CI (see .github/workflows).
use armbox::proot::*;
use armbox::store::Store;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

static ENV: Mutex<()> = Mutex::new(());
fn lock() -> std::sync::MutexGuard<'static, ()> {
    ENV.lock().unwrap_or_else(|e| e.into_inner())
}

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("armbox-proot-test-{}-{}", std::process::id(), tag));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn elf(machine: u16) -> Vec<u8> {
    let mut b = vec![0u8; 64];
    b[..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    b[18..20].copy_from_slice(&machine.to_le_bytes());
    b
}

/// A small rootfs tree: busybox (fake ELF), /bin/sh symlink, absolute and relative symlinks, a hard link, setuid file.
fn make_tree(root: &Path, machine: u16) {
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(root.join("usr/lib")).unwrap();
    fs::write(root.join("bin/busybox"), elf(machine)).unwrap();
    fs::set_permissions(root.join("bin/busybox"), fs::Permissions::from_mode(0o4755)).unwrap();
    std::os::unix::fs::symlink("busybox", root.join("bin/sh")).unwrap();
    std::os::unix::fs::symlink("/usr/lib", root.join("lib")).unwrap();
    fs::write(root.join("etc/hostname"), "armbox-test\n").unwrap();
    fs::hard_link(root.join("etc/hostname"), root.join("etc/hostname2")).unwrap();
    fs::write(root.join("usr/lib/libx.so"), vec![7u8; 5000]).unwrap();
}

fn tar_of(dir: &Path, out: &Path, extra: &[&str]) {
    let st = Command::new("tar").arg("-C").arg(dir).args(extra).arg("-cf").arg(out).arg(".").status().unwrap();
    assert!(st.success());
}

fn setup(tag: &str, machine: u16) -> (PathBuf, Store, PathBuf) {
    let root = tmp(tag);
    let tree = root.join("tree");
    make_tree(&tree, machine);
    let tar = root.join("rootfs.tar");
    tar_of(&tree, &tar, &[]);
    (root.clone(), Store::at(root.join("store")).unwrap(), tar)
}

/// Fake proot: logs its arguments, then runs the command on the host (in a user namespace when possible, so `id -u` is 0).
fn fake_proot(dir: &Path) -> PathBuf {
    let p = dir.join("proot");
    fs::write(
        &p,
        r#"#!/bin/sh
if [ "$1" = "--help" ]; then echo "  --kill-on-exit  kill all tracees on exit"; exit 0; fi
if [ -n "$FAKE_PROOT_LOG" ]; then echo "$@" > "$FAKE_PROOT_LOG"; env | grep '^PROOT_' >> "$FAKE_PROOT_LOG"; fi
while [ $# -gt 0 ]; do
  case "$1" in
    -r|-w|-b|-q) shift 2;;
    -*) shift;;
    *) break;;
  esac
done
if unshare -Ur true 2>/dev/null; then exec unshare -Ur "$@"; else exec "$@"; fi
"#,
    )
    .unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    p
}

#[test]
fn import_preserves_links_modes_and_detects_arch() {
    let _g = lock();
    let (root, store, tar) = setup("import", 0xB7);
    let r = import_rootfs(&store, "br", &tar, false).unwrap();
    assert_eq!(r.arch, Some("aarch64"));
    assert_eq!(r.extract.symlinks, 2);
    assert_eq!(r.extract.hardlinks, 1);
    let rt = rootfs_dir(&store, "br").join("root");
    assert_eq!(fs::read_link(rt.join("bin/sh")).unwrap(), Path::new("busybox"));
    assert_eq!(fs::read_link(rt.join("lib")).unwrap(), Path::new("/usr/lib"));
    assert_eq!(fs::read_to_string(rt.join("etc/hostname2")).unwrap(), "armbox-test\n");
    let m = fs::metadata(rt.join("bin/busybox")).unwrap().permissions().mode();
    assert_eq!(m & 0o111, 0o111, "exec bits kept");
    assert_eq!(m & 0o7000, 0, "setuid stripped: {:o}", m);
    assert_eq!(list_rootfs(&store), vec!["br".to_string()]);
    assert!(import_rootfs(&store, "br", &tar, false).unwrap_err().contains("already exists"));
    import_rootfs(&store, "br", &tar, true).unwrap();
    // a guest can leave read-only directories behind: removal and --force replacement must still work
    let ro = rootfs_dir(&store, "br").join("root/etc");
    fs::set_permissions(&ro, fs::Permissions::from_mode(0o500)).unwrap();
    fs::create_dir_all(ro.join("sub")).ok();
    import_rootfs(&store, "br", &tar, true).unwrap();
    let ro = rootfs_dir(&store, "br").join("root/usr/lib");
    fs::set_permissions(&ro, fs::Permissions::from_mode(0o500)).unwrap();
    remove_rootfs(&store, "br").unwrap();
    assert!(list_rootfs(&store).is_empty());
    // resolve_in_root follows absolute symlinks inside the rootfs, never the host
    import_rootfs(&store, "br", &tar, false).unwrap();
    let rt = rootfs_dir(&store, "br").join("root");
    assert_eq!(resolve_in_root(&rt, "/lib/libx.so").unwrap(), rt.join("usr/lib/libx.so"));
    assert!(resolve_in_root(&rt, "/nope").is_none());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn other_architectures_are_recognized() {
    let _g = lock();
    for (m, want) in [(0x28u16, "arm"), (0x3E, "x86_64"), (0xF3, "riscv")] {
        let (root, store, tar) = setup(&format!("arch{}", m), m);
        assert_eq!(import_rootfs(&store, "x", &tar, false).unwrap().arch, Some(want));
        let _ = fs::remove_dir_all(root);
    }
    assert_eq!(elf_arch(b"not an elf at all, really not"), None);
}

#[test]
fn compressed_archives_import_and_bad_streams_are_rejected() {
    let _g = lock();
    let (root, store, tar) = setup("comp", 0xB7);
    for (tool, ext) in [("gzip", "gz"), ("xz", "xz")] {
        if Command::new(tool).arg("--version").output().is_err() {
            eprintln!("SKIPPED: no {}", tool);
            continue;
        }
        let out = root.join(format!("r.tar.{}", ext));
        let st = Command::new(tool).arg("-c").arg(&tar).stdout(fs::File::create(&out).unwrap()).status().unwrap();
        assert!(st.success());
        let name = format!("c-{}", ext);
        assert_eq!(import_rootfs(&store, &name, &out, false).unwrap().arch, Some("aarch64"), "{}", tool);
        let bytes = fs::read(&out).unwrap();
        fs::write(root.join("cut"), &bytes[..bytes.len() / 2]).unwrap();
        assert!(import_rootfs(&store, "cut", &root.join("cut"), false).is_err(), "truncated {}", tool);
    }
    assert!(!rootfs_dir(&store, "cut").exists());
    assert!(fs::read_dir(rootfs_base(&store)).unwrap().flatten().all(|e| !e.file_name().to_string_lossy().starts_with(".stage")), "staging dir left behind");
    let _ = fs::remove_dir_all(root);
}

fn evil_tar(path: &Path, script: &str) {
    let st = Command::new("/usr/bin/env").args(["python3", "-I", "-c", script]).arg(path).status().unwrap();
    assert!(st.success());
}

#[test]
fn malicious_archives_cannot_escape() {
    let _g = lock();
    let root = tmp("evil");
    let store = Store::at(root.join("store")).unwrap();
    let hdr = "import tarfile,sys,io\nt=tarfile.open(sys.argv[1],'w',format=tarfile.GNU_FORMAT)\n";
    let cases: [(&str, String, &str); 4] = [
        ("dotdot", format!("{}i=tarfile.TarInfo('../escaped');d=b'x';i.size=1;t.addfile(i,io.BytesIO(d));t.close()", hdr), "'..'"),
        ("through-symlink", format!("{}s=tarfile.TarInfo('a');s.type=tarfile.SYMTYPE;s.linkname='{}';t.addfile(s);i=tarfile.TarInfo('a/pwned');i.size=1;t.addfile(i,io.BytesIO(b'x'));t.close()", hdr, root.join("outside").display()), "symlink"),
        ("hardlink-out", format!("{}h=tarfile.TarInfo('h');h.type=tarfile.LNKTYPE;h.linkname='../../../etc/passwd';t.addfile(h);t.close()", hdr), ""),
        ("garbage-type", format!("{}i=tarfile.TarInfo('f');i.type=b'S';t.addfile(i);t.close()", hdr), ""),
    ];
    fs::create_dir_all(root.join("outside")).unwrap();
    for (n, script, needle) in cases {
        let t = root.join(format!("{}.tar", n));
        evil_tar(&t, &script);
        let e = import_rootfs(&store, n, &t, false).unwrap_err();
        assert!(e.contains(needle), "{}: {}", n, e);
        assert!(!rootfs_dir(&store, n).exists(), "{}", n);
    }
    assert!(!root.join("store/rootfs/escaped").exists() && !root.join("escaped").exists());
    assert!(fs::read_dir(root.join("outside")).unwrap().next().is_none(), "wrote through a symlink");
    // an absolute path in the archive is confined to the rootfs, not written to the host
    let t = root.join("abs.tar");
    evil_tar(&t, &format!("{}i=tarfile.TarInfo('/tmp/armbox-abs-test-file');i.size=1;t.addfile(i,io.BytesIO(b'x'));t.close()", hdr));
    let _ = fs::remove_file("/tmp/armbox-abs-test-file");
    import_rootfs(&store, "abs", &t, false).unwrap();
    assert!(!Path::new("/tmp/armbox-abs-test-file").exists());
    assert!(rootfs_dir(&store, "abs").join("root/tmp/armbox-abs-test-file").exists());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn long_names_pax_and_special_files() {
    let _g = lock();
    let root = tmp("long");
    let store = Store::at(root.join("store")).unwrap();
    for fmt in ["GNU_FORMAT", "PAX_FORMAT"] {
        let long = format!("{}/{}", "d".repeat(90), "f".repeat(120));
        let script = format!(
            "import tarfile,sys,io\nt=tarfile.open(sys.argv[1],'w',format=tarfile.{})\ni=tarfile.TarInfo('{}');i.size=3;t.addfile(i,io.BytesIO(b'abc'))\nc=tarfile.TarInfo('dev/null');c.type=tarfile.CHRTYPE;c.devmajor=1;c.devminor=3;t.addfile(c)\nf=tarfile.TarInfo('fifo');f.type=tarfile.FIFOTYPE;t.addfile(f)\nl=tarfile.TarInfo('lnk');l.type=tarfile.SYMTYPE;l.linkname='{}';t.addfile(l)\nt.close()",
            fmt, long, "x".repeat(150)
        );
        let t = root.join(format!("{}.tar", fmt));
        evil_tar(&t, &script);
        let name = fmt.to_lowercase().replace('_', "-");
        let r = import_rootfs(&store, &name, &t, false).unwrap();
        assert_eq!(r.extract.skipped_special, 2, "{}", fmt);
        let rt = rootfs_dir(&store, &name).join("root");
        assert_eq!(fs::read(rt.join(&long)).unwrap(), b"abc", "{}", fmt);
        assert_eq!(fs::read_link(rt.join("lnk")).unwrap().to_string_lossy().len(), 150, "{}", fmt);
        assert!(r.notes.iter().any(|n| n.contains("device node")));
    }
    let _ = fs::remove_dir_all(root);
}

#[test]
fn corrupted_archives_never_panic_or_leave_staging() {
    let _g = lock();
    let (root, store, tar) = setup("fuzz", 0xB7);
    let good = fs::read(&tar).unwrap();
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut errs = 0;
    for i in 0..120 {
        let mut b = good.clone();
        match i % 3 {
            0 => {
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
        let f = root.join(format!("m{}.tar", i));
        fs::write(&f, &b).unwrap();
        if import_rootfs(&store, &format!("m{}", i), &f, false).is_err() {
            errs += 1;
        }
        let _ = remove_rootfs(&store, &format!("m{}", i));
    }
    // tar has no data checksums: flips inside file data are legitimately accepted; headers and truncation must fail
    assert!(errs > 40, "only {} of 120 mutations were detected", errs);
    eprintln!("fuzz: {} of 120 mutations detected", errs);
    assert!(fs::read_dir(rootfs_base(&store)).unwrap().flatten().all(|e| !e.file_name().to_string_lossy().starts_with(".stage")));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn plan_builds_the_proot_command_line() {
    let _g = lock();
    let (root, store, tar) = setup("plan", if std::env::consts::ARCH == "aarch64" { 0xB7 } else { 0x3E });
    import_rootfs(&store, "g", &tar, false).unwrap();
    let fp = fake_proot(&root);
    let share = root.join("share");
    fs::create_dir_all(&share).unwrap();
    let o = RunOpts { proot: Some(fp.clone()), binds: vec![format!("{}:/mnt/share", share.display())], cwd: Some("/etc".into()), cmd: vec!["/bin/ls".into(), "-l".into()], no_seccomp: true, env: vec![("FOO".into(), "bar".into())], ..Default::default() };
    let p = plan_run(&store, "g", &o).unwrap();
    let line = p.command_line();
    assert!(line.contains("-r ") && line.contains("/rootfs/g/root"), "{}", line);
    assert!(line.contains(" -0 ") && line.contains(&format!("-b {}:/mnt/share", share.display())) && line.contains("-w /etc") && line.contains("--kill-on-exit"), "{}", line);
    assert!(line.ends_with("/bin/ls -l"), "{}", line);
    assert!(p.env.iter().any(|(k, v)| k == "PROOT_NO_SECCOMP" && v == "1") && p.env.iter().any(|(k, _)| k == "FOO"));
    assert!(!line.contains("--link2symlink") || std::env::var_os("ANDROID_ROOT").is_some());
    // default command is a shell; --no-root drops -0
    let p = plan_run(&store, "g", &RunOpts { proot: Some(fp.clone()), no_root: true, ..Default::default() }).unwrap();
    assert!(!p.args.contains(&"-0".to_string()) && p.args.last().unwrap() == "/bin/sh");
    // bad binds / unknown rootfs
    assert!(plan_run(&store, "g", &RunOpts { proot: Some(fp.clone()), binds: vec!["/definitely/not/here".into()], ..Default::default() }).unwrap_err().contains("does not exist"));
    assert!(plan_run(&store, "g", &RunOpts { proot: Some(fp.clone()), binds: vec![format!("{}:rel", share.display())], ..Default::default() }).unwrap_err().contains("absolute"));
    assert!(plan_run(&store, "nope", &RunOpts { proot: Some(fp), ..Default::default() }).unwrap_err().contains("no rootfs"));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn missing_proot_and_foreign_arch_are_reported_not_hidden() {
    let _g = lock();
    let (root, store, tar) = setup("noproot", 0xB7);
    import_rootfs(&store, "g", &tar, false).unwrap();
    let empty = root.join("empty-bin");
    fs::create_dir_all(&empty).unwrap();
    let old = std::env::var_os("PATH");
    std::env::set_var("PATH", &empty);
    std::env::remove_var("ARMBOX_PROOT");
    let e = plan_run(&store, "g", &RunOpts::default()).unwrap_err();
    assert!(e.contains("proot was not found") && e.contains("APK"), "{}", e);
    std::env::set_var("ARMBOX_PROOT", root.join("missing"));
    assert!(find_proot().is_none(), "ARMBOX_PROOT pointing nowhere must not fall back silently");
    std::env::remove_var("ARMBOX_PROOT");
    // aarch64 rootfs on a non-aarch64 host needs qemu-user
    let fp = fake_proot(&root);
    if std::env::consts::ARCH != "aarch64" {
        let e = plan_run(&store, "g", &RunOpts { proot: Some(fp.clone()), ..Default::default() }).unwrap_err();
        assert!(e.contains("aarch64") && e.contains("qemu-user"), "{}", e);
        let q = empty.join("qemu-aarch64-static");
        fs::write(&q, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&q, fs::Permissions::from_mode(0o755)).unwrap();
        let p = plan_run(&store, "g", &RunOpts { proot: Some(fp.clone()), ..Default::default() }).unwrap();
        let i = p.args.iter().position(|a| a == "-q").expect("-q present");
        assert!(p.args[i + 1].ends_with("qemu-aarch64-static"));
        assert!(p.notes.iter().any(|n| n.contains("user-mode emulation")));
    }
    if let Some(o) = old {
        std::env::set_var("PATH", o);
    }
    let _ = fs::remove_dir_all(root);
}

#[test]
fn exec_propagates_exit_codes_timeouts_and_output() {
    let _g = lock();
    let (root, store, tar) = setup("exec", if std::env::consts::ARCH == "aarch64" { 0xB7 } else { 0x3E });
    import_rootfs(&store, "g", &tar, false).unwrap();
    let log = root.join("log");
    let fp = fake_proot(&root);
    let run = |cmd: &[&str], t: Option<u64>| {
        let p = plan_run(&store, "g", &RunOpts { proot: Some(fp.clone()), cmd: cmd.iter().map(|s| s.to_string()).collect(), env: vec![("FAKE_PROOT_LOG".into(), log.to_string_lossy().into_owned())], ..Default::default() }).unwrap();
        exec_plan(&p, true, t).unwrap()
    };
    let o = run(&["/bin/sh", "-c", "echo out; echo err >&2; exit 7"], None);
    assert_eq!((o.code, o.stdout.trim(), o.stderr.trim()), (7, "out", "err"));
    let o = run(&["/bin/sh", "-c", "kill -9 $$"], None);
    assert_eq!(o.code, 137);
    let t = std::time::Instant::now();
    let o = run(&["/bin/sleep", "30"], Some(1));
    assert!(o.timed_out && o.code == 124 && t.elapsed().as_secs() < 10);
    // environment is cleaned: host variables do not leak into the guest
    std::env::set_var("ARMBOX_SECRET_TEST", "leak");
    let o = run(&["/usr/bin/env"], None);
    assert!(!o.stdout.contains("ARMBOX_SECRET_TEST") && o.stdout.contains("HOME=/root"), "{}", o.stdout);
    assert!(fs::read_to_string(&log).unwrap().contains("PROOT_TMP_DIR="));
    // the self test passes against the fake
    let (ok, rep) = check(&store, "g", &RunOpts { proot: Some(fp.clone()), ..Default::default() }).unwrap();
    let in_ns = Command::new("unshare").args(["-Ur", "true"]).status().map(|s| s.success()).unwrap_or(false);
    if in_ns {
        assert!(ok, "{}", rep);
    }
    assert!(rep.contains("shell starts") && rep.contains("uname -m"));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn cli_import_list_info_run_rm_and_modes() {
    let _g = lock();
    let (root, _store, tar) = setup("cli", if std::env::consts::ARCH == "aarch64" { 0xB7 } else { 0x3E });
    let home = root.join("home");
    let fp = fake_proot(&root);
    let run = |args: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_armbox")).args(args).env("ARMBOX_HOME", &home).env("ARMBOX_PROOT", &fp).env("FAKE_PROOT_LOG", root.join("l")).output().unwrap();
        (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
    };
    let (c, out, err) = run(&["proot", "import", "demo", tar.to_str().unwrap()]);
    assert_eq!(c, 0, "{}{}", out, err);
    assert!(out.contains("imported rootfs 'demo'"));
    assert!(run(&["proot", "list"]).1.contains("demo"));
    assert!(run(&["proot", "info", "demo"]).1.contains("arch="));
    let (c, out, _) = run(&["proot", "run", "demo", "--dry-run", "--", "/bin/echo", "hi there"]);
    assert_eq!(c, 0);
    assert!(out.contains("'hi there'") && out.contains("-r "), "{}", out);
    let (c, out, _) = run(&["proot", "run", "demo", "--", "/bin/sh", "-c", "exit 5"]);
    assert_eq!(c, 5, "{}", out);
    assert_eq!(run(&["proot", "which"]).0, 0);
    let (c, out, _) = run(&["modes"]);
    assert_eq!(c, 0);
    assert!(out.contains("native") && out.contains("proot") && out.contains("qemu") && out.contains("pi") && out.contains("auto picks"));
    assert_eq!(run(&["proot", "rm", "demo"]).0, 0);
    assert_eq!(run(&["proot", "run", "demo"]).0, 1);
    assert_eq!(run(&["proot"]).0, 1);
    let _ = fs::remove_dir_all(root);
}

// ------------------------------------------------------------------ 0.7.1

#[test]
fn config_is_saved_applied_and_validated() {
    let _g = lock();
    let (root, store, tar) = setup("conf", if std::env::consts::ARCH == "aarch64" { 0xB7 } else { 0x3E });
    import_rootfs(&store, "g", &tar, false).unwrap();
    let dir = rootfs_dir(&store, "g");
    let share = root.join("share");
    fs::create_dir_all(&share).unwrap();
    let mut c = load_conf(&dir);
    update_conf(&mut c, &[format!("bind={}:/mnt/s", share.display()), "bind=/definitely/missing:/mnt/m".into(), "env=FOO=bar".into(), "shell=/bin/ash".into(), "cwd=/root".into(), "no-seccomp=1".into(), "dns=0".into()]).unwrap();
    save_conf(&dir, &c).unwrap();
    assert_eq!(load_conf(&dir), c);
    let fp = fake_proot(&root);
    let p = plan_run(&store, "g", &RunOpts { proot: Some(fp.clone()), ..Default::default() }).unwrap();
    let line = p.command_line();
    assert!(line.contains(&format!("-b {}:/mnt/s", share.display())) && line.contains("-w /root") && line.ends_with("/bin/ash"), "{}", line);
    assert!(!line.contains("/mnt/m") && p.notes.iter().any(|n| n.contains("skipped")), "missing saved binds are skipped with a note");
    assert!(p.env.iter().any(|(k, v)| k == "FOO" && v == "bar") && p.env.iter().any(|(k, _)| k == "PROOT_NO_SECCOMP"));
    update_conf(&mut c, &["unbind=/definitely/missing:/mnt/m".into(), "unenv=FOO".into(), "shell=".into()]).unwrap();
    assert!(c.binds.len() == 1 && c.env.is_empty() && c.shell.is_none());
    assert!(update_conf(&mut c, &["bogus=1".into()]).is_err() && update_conf(&mut c, &["dns=maybe".into()]).is_err() && update_conf(&mut c, &["bind=/x:rel".into()]).is_err());
    update_conf(&mut c, &["reset".into()]).unwrap();
    assert_eq!(c, Conf::default());
    save_conf(&dir, &c).unwrap();
    // default shell prefers bash when the rootfs has it
    fs::write(dir.join("root/bin/bash"), elf(0xB7)).unwrap();
    let p = plan_run(&store, "g", &RunOpts { proot: Some(fp), ..Default::default() }).unwrap();
    assert!(p.command_line().ends_with("/bin/bash"));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn wrapped_archives_directories_and_boot_naming() {
    let _g = lock();
    let root = tmp("wrap");
    let store = Store::at(root.join("store")).unwrap();
    let tree = root.join("wrapped/debian-arm64");
    make_tree(&tree, 0xB7);
    let tar = root.join("deb.tar");
    tar_of(&root.join("wrapped"), &tar, &[]);
    let r = import_rootfs(&store, "deb", &tar, false).unwrap();
    assert_eq!(r.arch, Some("aarch64"), "single top directory is stripped");
    assert!(r.notes.iter().any(|n| n.contains("debian-arm64")));
    assert!(rootfs_dir(&store, "deb").join("root/bin/busybox").exists());
    // plain directory import keeps symlinks and does not follow them
    std::os::unix::fs::symlink("/etc", tree.join("etc-link")).unwrap();
    let r = import_rootfs(&store, "fromdir", &tree, false).unwrap();
    assert_eq!(r.arch, Some("aarch64"));
    assert_eq!(fs::read_link(rootfs_dir(&store, "fromdir").join("root/etc-link")).unwrap(), Path::new("/etc"));
    // boot naming and idempotent re-import
    assert_eq!(name_from_path(Path::new("/x/Debian 12 (arm64).tar.gz")), "Debian-12--arm64");
    assert_eq!(name_from_path(Path::new("/x/alpine-3.19.rootfs.tar.xz")), "alpine-3-19");
    let (fresh, rep) = ensure_imported(&store, "b1", &tar).unwrap();
    assert!(fresh && rep.is_some());
    let (fresh, rep) = ensure_imported(&store, "b1", &tar).unwrap();
    assert!(!fresh && rep.is_none(), "same file: reuse");
    let other = root.join("other.tar");
    fs::copy(&tar, &other).unwrap();
    assert!(ensure_imported(&store, "b1", &other).unwrap_err().contains("already exists"));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn export_roundtrip_with_long_names_and_gzip() {
    let _g = lock();
    let root = tmp("export");
    let store = Store::at(root.join("store")).unwrap();
    let tree = root.join("tree");
    make_tree(&tree, 0xB7);
    let long_dir = format!("usr/share/{}", "d".repeat(95));
    fs::create_dir_all(tree.join(&long_dir)).unwrap();
    fs::write(tree.join(&long_dir).join("f".repeat(110)), "long!").unwrap();
    std::os::unix::fs::symlink("t".repeat(160), tree.join("longlink")).unwrap();
    let tar = root.join("in.tar");
    tar_of(&tree, &tar, &[]);
    import_rootfs(&store, "a", &tar, false).unwrap();
    // an unreadable file inside the rootfs (mode 000) must not break the export
    let hidden = rootfs_dir(&store, "a").join("root/etc/ld.so.preload");
    fs::write(&hidden, "").unwrap();
    fs::set_permissions(&hidden, fs::Permissions::from_mode(0o000)).unwrap();
    let hdir = rootfs_dir(&store, "a").join("root/host-rootfs");
    fs::create_dir_all(&hdir).unwrap();
    fs::set_permissions(&hdir, fs::Permissions::from_mode(0o000)).unwrap();
    let out = root.join("out.tar");
    let (files, _) = export_rootfs(&store, "a", &out, false).unwrap();
    assert!(files >= 5);
    // system tar can read it
    let l = Command::new("tar").arg("-tf").arg(&out).output().unwrap();
    assert!(l.status.success(), "{}", String::from_utf8_lossy(&l.stderr));
    assert!(String::from_utf8_lossy(&l.stdout).contains(&"f".repeat(110)));
    // and so can we, losslessly
    let r = import_rootfs(&store, "b", &out, false).unwrap();
    assert_eq!(r.arch, Some("aarch64"));
    let rt = rootfs_dir(&store, "b").join("root");
    assert_eq!(fs::read_to_string(rt.join(&long_dir).join("f".repeat(110))).unwrap(), "long!");
    assert_eq!(fs::read_link(rt.join("longlink")).unwrap().to_string_lossy().len(), 160);
    assert_eq!(fs::read_link(rt.join("bin/sh")).unwrap(), Path::new("busybox"));
    if Command::new("gzip").arg("--version").output().is_ok() {
        let gz = root.join("out.tar.gz");
        export_rootfs(&store, "a", &gz, true).unwrap();
        assert_eq!(&fs::read(&gz).unwrap()[..2], &[0x1f, 0x8b]);
        assert!(import_rootfs(&store, "c", &gz, false).is_ok());
    }
    assert!(export_rootfs(&store, "nope", &root.join("x.tar"), false).is_err());
    assert!(!root.join("x.armbox-part").exists());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn shell_over_pipes_uses_a_pseudo_terminal() {
    let _g = lock();
    let (root, _store, tar) = setup("pty", if std::env::consts::ARCH == "aarch64" { 0xB7 } else { 0x3E });
    let home = root.join("home");
    let fp = fake_proot(&root);
    let bin = env!("CARGO_BIN_EXE_armbox");
    let run = |args: &[&str], input: &str| {
        use std::io::Write;
        let mut c = Command::new(bin).args(args).env("ARMBOX_HOME", &home).env("ARMBOX_PROOT", &fp).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap();
        c.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        let o = c.wait_with_output().unwrap();
        (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
    };
    assert_eq!(run(&["proot", "import", "demo", tar.to_str().unwrap()], "").0, 0);
    let (c, out, err) = run(&["proot", "shell", "demo", "--size", "100x30"], "tty\necho sum=$((20+22))\nstty size\nexit 3\n");
    assert_eq!(c, 3, "{}{}", out, err);
    assert!(out.contains("/dev/pts/") || out.contains("/dev/pty"), "stdin is a real tty inside: {}", out);
    assert!(out.contains("sum=42"), "{}", out);
    assert!(out.contains("30 100"), "window size applied: {}", out);
    // boot: import + run in one go, second call reuses the import
    let (c, out, err) = run(&["proot", "boot", tar.to_str().unwrap(), "--name", "booted", "--", "/bin/sh", "-c", "echo booted-ok"], "");
    assert_eq!(c, 0, "{}{}", out, err);
    assert!(out.contains("booted-ok") && err.contains("imported 'booted'"), "{}{}", out, err);
    let (c, _, err) = run(&["proot", "boot", tar.to_str().unwrap(), "--name", "booted", "--", "/bin/true"], "");
    assert_eq!(c, 0);
    assert!(err.contains("already imported"), "{}", err);
    let (_, out, _) = run(&["proot", "config", "booted", "env=A=1", "shell=/bin/ash"], "");
    assert!(out.contains("env=A=1") && out.contains("shell=/bin/ash"));
    let (c, out, _) = run(&["proot", "info", "booted"], "");
    assert!(c == 0 && out.contains("disk_bytes=") && out.contains("--- config"), "{}", out);
    let exp = root.join("e.tar");
    assert_eq!(run(&["proot", "export", "booted", exp.to_str().unwrap()], "").0, 0);
    assert!(exp.exists());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn resolv_conf_is_made_usable_but_real_ones_are_kept() {
    let _g = lock();
    let (root, store, tar) = setup("resolv", if std::env::consts::ARCH == "aarch64" { 0xB7 } else { 0x3E });
    import_rootfs(&store, "g", &tar, false).unwrap();
    let rc = rootfs_dir(&store, "g").join("root/etc/resolv.conf");
    let fp = fake_proot(&root);
    let run = || plan_run(&store, "g", &RunOpts { proot: Some(fp.clone()), dns: true, ..Default::default() }).unwrap();
    // missing -> written
    assert!(!rc.exists());
    let p = run();
    assert!(fs::read_to_string(&rc).unwrap().contains("nameserver 1.1.1.1") && p.notes.iter().any(|n| n.contains("wrote /etc/resolv.conf")));
    // loopback-only (Docker 127.0.0.11, systemd-resolved 127.0.0.53) -> replaced
    fs::write(&rc, "nameserver 127.0.0.11\noptions ndots:0\n").unwrap();
    run();
    assert!(fs::read_to_string(&rc).unwrap().contains("8.8.8.8"));
    // a usable one is left alone
    fs::write(&rc, "nameserver 192.168.8.1\n").unwrap();
    let p = run();
    assert_eq!(fs::read_to_string(&rc).unwrap(), "nameserver 192.168.8.1\n");
    assert!(!p.notes.iter().any(|n| n.contains("resolv.conf")));
    // a symlink is never touched
    fs::remove_file(&rc).unwrap();
    std::os::unix::fs::symlink("../run/resolv.conf", &rc).unwrap();
    run();
    assert_eq!(fs::read_link(&rc).unwrap().to_str(), Some("../run/resolv.conf"));
    let _ = fs::remove_dir_all(root);
}
