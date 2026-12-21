//! ArmBox 0.7.5: `proot import` reads every supported rootfs/OS format. Fixtures are made by REAL system tools where they
//! exist (tar, gzip, xz, bzip2, zip, mke2fs -d) and by synthetic writers otherwise (cpio, squashfs, qcow2, VHD, MBR/GPT,
//! Docker/OCI layouts, zip64): those prove ArmBox parses what the formats say, not that every vendor tool's output works.
mod common;
use armbox::proot::*;
use armbox::store::Store;
use common::fixtures::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn tool(n: &str) -> bool {
    Command::new(n).arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok()
}
fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("armbox-unpack-{}-{}", std::process::id(), tag));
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
fn noise(n: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2654435761).wrapping_add(1);
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 8) as u8
        })
        .collect()
}

/// bin/busybox (ELF aarch64, exec), bin/sh -> busybox, lib -> /usr/lib, etc files, a 700 KB noise file, an empty dir.
fn make_tree(root: &Path, links: bool) {
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::create_dir_all(root.join("etc/sub")).unwrap();
    fs::create_dir_all(root.join("usr/lib")).unwrap();
    fs::create_dir_all(root.join("var/empty")).unwrap();
    fs::write(root.join("bin/busybox"), elf(183)).unwrap();
    fs::set_permissions(root.join("bin/busybox"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(root.join("etc/os-release"), "PRETTY_NAME=\"Test OS\"\n").unwrap();
    fs::write(root.join("etc/sub/deep.txt"), "deep\n").unwrap();
    fs::write(root.join("usr/lib/big.bin"), noise(700_000, 7)).unwrap();
    fs::write(root.join("usr/lib/tiny"), b"x").unwrap();
    fs::write(root.join("usr/lib/empty"), b"").unwrap();
    if links {
        std::os::unix::fs::symlink("busybox", root.join("bin/sh")).unwrap();
        std::os::unix::fs::symlink("/usr/lib", root.join("lib")).unwrap();
    }
}

fn walk(base: &Path, rel: &Path, out: &mut Vec<String>) {
    let mut es: Vec<_> = fs::read_dir(base.join(rel)).unwrap().flatten().collect();
    es.sort_by_key(|e| e.file_name());
    for e in es {
        let r = rel.join(e.file_name());
        let m = fs::symlink_metadata(e.path()).unwrap();
        let line = if m.file_type().is_symlink() {
            format!("L {} -> {}", r.display(), fs::read_link(e.path()).unwrap().display())
        } else if m.is_dir() {
            format!("D {}", r.display())
        } else {
            let d = fs::read(e.path()).unwrap();
            format!("F {} {} {:x} x={}", r.display(), d.len(), d.iter().fold(0u64, |a, &b| a.wrapping_mul(1099511628211).wrapping_add(b as u64)), m.permissions().mode() & 0o100 != 0)
        };
        out.push(line.clone());
        if m.is_dir() {
            walk(base, &r, out);
        }
    }
}
fn listing(p: &Path) -> Vec<String> {
    let mut v = vec![];
    walk(p, Path::new(""), &mut v);
    v
}

struct Env {
    root: PathBuf,
    store: Store,
}
fn env(tag: &str) -> Env {
    let root = tmp(tag);
    Env { store: Store::at(root.join("store")).unwrap(), root }
}
impl Env {
    fn import(&self, file: &Path) -> Result<ImportReport, String> {
        import_rootfs(&self.store, "t", file, true)
    }
    fn rootdir(&self) -> PathBuf {
        rootfs_dir(&self.store, "t").join("root")
    }
    /// Imports and requires the result to equal `want`'s listing (links optional).
    fn same(&self, file: &Path, want: &Path) -> ImportReport {
        let r = self.import(file).unwrap_or_else(|e| panic!("import of {} failed: {}", file.display(), e));
        assert_eq!(listing(&self.rootdir()), listing(want), "tree differs for {}", file.display());
        assert_eq!(r.arch, Some("aarch64"), "arch for {}", file.display());
        r
    }
}

fn run(cmd: &str, args: &[&str]) {
    let st = Command::new(cmd).args(args).stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap();
    assert!(st.success(), "{} {:?}", cmd, args);
}

// ------------------------------------------------------------------------------------------------ tar family
#[test]
fn tar_family_all_compressions() {
    let e = env("tar");
    let tree = e.root.join("tree");
    make_tree(&tree, true);
    let t = e.root.join("a.tar");
    run("tar", &["-C", tree.to_str().unwrap(), "-cf", t.to_str().unwrap(), "."]);
    e.same(&t, &tree);
    for (tool_name, args, ext) in [("gzip", vec!["-kf"], "gz"), ("xz", vec!["-kf"], "xz"), ("bzip2", vec!["-kf"], "bz2")] {
        if !tool(tool_name) {
            eprintln!("SKIPPED {}", tool_name);
            continue;
        }
        let c = e.root.join(format!("b-{}.tar", ext));
        fs::copy(&t, &c).unwrap();
        let mut a = args.clone();
        a.push(c.to_str().unwrap());
        run(tool_name, &a);
        let z = PathBuf::from(format!("{}.{}", c.display(), ext));
        e.same(&z, &tree);
    }
    // the name does not matter: sniffed by content
    let odd = e.root.join("noext");
    fs::copy(e.root.join("b-gz.tar.gz"), &odd).unwrap();
    e.same(&odd, &tree);
    // plain directory
    e.same(&tree, &tree);
}

// ------------------------------------------------------------------------------------------------ zip
#[test]
fn zip_real_tool_and_variants() {
    let e = env("zip");
    let tree = e.root.join("tree");
    make_tree(&tree, true);
    if tool("zip") {
        let z = e.root.join("r.zip");
        run("sh", &["-c", &format!("cd {} && zip -qry {} .", tree.display(), z.display())]);
        e.same(&z, &tree);
        // a zip wrapping one tar.gz (+ a readme): the tar.gz is imported
        let tg = e.root.join("rootfs.tar.gz");
        run("tar", &["-C", tree.to_str().unwrap(), "-czf", tg.to_str().unwrap(), "."]);
        let w = e.root.join("wrap");
        fs::create_dir_all(&w).unwrap();
        fs::copy(&tg, w.join("rootfs.tar.gz")).unwrap();
        fs::write(w.join("README.txt"), "hello").unwrap();
        let z2 = e.root.join("wrap.zip");
        run("sh", &["-c", &format!("cd {} && zip -qr {} .", w.display(), z2.display())]);
        let r = e.same(&z2, &tree);
        assert!(r.notes.iter().any(|n| n.contains("zip container")), "{:?}", r.notes);
        // stored (no compression)
        let z3 = e.root.join("stored.zip");
        run("sh", &["-c", &format!("cd {} && zip -qr0y {} .", tree.display(), z3.display())]);
        e.same(&z3, &tree);
    } else {
        eprintln!("SKIPPED zip tool");
    }
    // zip64 made by python (also a symlink-less tree)
    let t2 = e.root.join("tree2");
    make_tree(&t2, false);
    let z = e.root.join("z64.zip");
    let py = String::from(
        "import zipfile,os,sys\nz=zipfile.ZipFile(sys.argv[2],'w',zipfile.ZIP_DEFLATED)\nfor d,ds,fs in os.walk(sys.argv[1]):\n  for n in ds+fs:\n    p=os.path.join(d,n)\n    a=os.path.relpath(p,sys.argv[1])\n    if os.path.isdir(p): z.writestr(a+'/','')\n    else:\n      with z.open(a,'w',force_zip64=True) as f: f.write(open(p,'rb').read())\nz.close()\n"
    );
    run("python3", &["-c", &py, t2.to_str().unwrap(), z.to_str().unwrap()]);
    e.import(&z).unwrap();
    assert_eq!(listing_noexec(&e.rootdir()), listing_noexec(&t2), "zip64 (no unix modes stored: exec bit lost, as documented)");
}

// ------------------------------------------------------------------------------------------------ cpio
fn newc(entries: &[(&str, u32, u32, u32, &[u8])], trailer: bool) -> Vec<u8> {
    // (name, mode, ino, nlink, data)
    let mut o = Vec::new();
    let pad = |o: &mut Vec<u8>| while !o.len().is_multiple_of(4) {
        o.push(0)
    };
    let mut all: Vec<(String, u32, u32, u32, Vec<u8>)> = entries.iter().map(|e| (e.0.to_string(), e.1, e.2, e.3, e.4.to_vec())).collect();
    if trailer {
        all.push(("TRAILER!!!".into(), 0, 0, 1, vec![]));
    }
    for (name, mode, ino, nlink, data) in all {
        let f = |v: u32| format!("{:08X}", v);
        o.extend_from_slice(b"070701");
        for v in [ino, mode, 0, 0, nlink, 0, data.len() as u32, 0, 0, 0, 0, name.len() as u32 + 1, 0] {
            o.extend_from_slice(f(v).as_bytes());
        }
        o.extend_from_slice(name.as_bytes());
        o.push(0);
        pad(&mut o);
        o.extend_from_slice(&data);
        pad(&mut o);
    }
    o
}

fn cpio_of(tree: &Path) -> Vec<u8> {
    // builds newc from a tree; the hardlinked pair follows the real convention (data on the last link)
    let mut ents: Vec<(String, u32, u32, u32, Vec<u8>)> = vec![];
    let mut ino = 1;
    fn rec(base: &Path, rel: &Path, ents: &mut Vec<(String, u32, u32, u32, Vec<u8>)>, ino: &mut u32) {
        let mut es: Vec<_> = fs::read_dir(base.join(rel)).unwrap().flatten().collect();
        es.sort_by_key(|e| e.file_name());
        for e in es {
            let r = rel.join(e.file_name());
            let m = fs::symlink_metadata(e.path()).unwrap();
            *ino += 1;
            let perm = m.permissions().mode() & 0o7777;
            let name = r.to_string_lossy().into_owned();
            if m.file_type().is_symlink() {
                ents.push((name, 0o120000 | 0o777, *ino, 1, fs::read_link(e.path()).unwrap().to_string_lossy().as_bytes().to_vec()));
            } else if m.is_dir() {
                ents.push((name, 0o040000 | perm, *ino, 2, vec![]));
                rec(base, &r, ents, ino);
            } else {
                ents.push((name, 0o100000 | perm, *ino, 1, fs::read(e.path()).unwrap()));
            }
        }
    }
    rec(tree, Path::new(""), &mut ents, &mut ino);
    let refs: Vec<(&str, u32, u32, u32, &[u8])> = ents.iter().map(|e| (e.0.as_str(), e.1, e.2, e.3, e.4.as_slice())).collect();
    newc(&refs, true)
}

#[test]
fn cpio_newc_plain_gz_xz_and_hardlinks() {
    let e = env("cpio");
    let tree = e.root.join("tree");
    make_tree(&tree, true);
    let c = cpio_of(&tree);
    let p = e.root.join("initramfs.cpio");
    fs::write(&p, &c).unwrap();
    e.same(&p, &tree);
    for (t, ext) in [("gzip", "gz"), ("xz", "xz")] {
        if tool(t) {
            let q = e.root.join(format!("i.cpio.{}", ext));
            fs::copy(&p, e.root.join("i.cpio")).unwrap();
            run(t, &["-kf", e.root.join("i.cpio").to_str().unwrap()]);
            fs::rename(format!("{}.{}", e.root.join("i.cpio").display(), ext), &q).unwrap();
            e.same(&q, &tree);
        }
    }
    // hard links: the first names carry no data, the last one does
    let h = newc(
        &[
            ("bin", 0o040755, 1, 2, b""),
            ("bin/a", 0o100755, 5, 3, b""),
            ("bin/b", 0o100755, 5, 3, b""),
            ("bin/c", 0o100755, 5, 3, b"#!shared\n"),
            ("bin/solo", 0o100644, 6, 1, b"one"),
            ("dev-null", 0o020666, 7, 1, b""),
        ],
        true,
    );
    let hp = e.root.join("hl.cpio");
    fs::write(&hp, &h).unwrap();
    let r = e.import(&hp).unwrap();
    for n in ["a", "b", "c"] {
        assert_eq!(fs::read(e.rootdir().join("bin").join(n)).unwrap(), b"#!shared\n", "{}", n);
    }
    assert_eq!(r.extract.hardlinks, 2);
    assert_eq!(r.extract.skipped_special, 1);
    // old portable ascii (odc)
    let mut odc = Vec::new();
    for (name, mode, data) in [("etc", 0o040755u32, &b""[..]), ("etc/x", 0o100644, b"hello"), ("TRAILER!!!", 0, b"")] {
        odc.extend_from_slice(b"070707");
        for (v, w) in [(0u32, 6), (1, 6), (mode, 6), (0, 6), (0, 6), (1, 6), (0, 6)] {
            odc.extend_from_slice(format!("{:0w$o}", v, w = w).as_bytes());
        }
        odc.extend_from_slice(format!("{:011o}{:06o}{:011o}", 0, name.len() + 1, data.len()).as_bytes());
        odc.extend_from_slice(name.as_bytes());
        odc.push(0);
        odc.extend_from_slice(data);
    }
    let op = e.root.join("odc.cpio");
    fs::write(&op, &odc).unwrap();
    e.import(&op).unwrap();
    assert_eq!(fs::read(e.rootdir().join("etc/x")).unwrap(), b"hello");
}

// ------------------------------------------------------------------------------------------------ ext / squashfs / disks
fn ext_image(e: &Env, tree: &Path, kind: &str) -> PathBuf {
    let img = e.root.join(format!("{}.img", kind));
    let f = fs::File::create(&img).unwrap();
    f.set_len(16 << 20).unwrap();
    drop(f);
    run("mke2fs", &["-q", "-F", "-t", kind, "-d", tree.to_str().unwrap(), img.to_str().unwrap()]);
    img
}

fn mbr_disk(parts: &[(&[u8], u8)]) -> Vec<u8> {
    let mut d = vec![0u8; 1 << 20];
    let mut mbr = vec![0u8; 512];
    let mut lba = 2048u32;
    let mut starts = vec![];
    for (i, (data, ty)) in parts.iter().enumerate() {
        let secs = data.len().div_ceil(512) as u32;
        let o = 446 + i * 16;
        mbr[o + 4] = *ty;
        mbr[o + 8..o + 12].copy_from_slice(&lba.to_le_bytes());
        mbr[o + 12..o + 16].copy_from_slice(&secs.to_le_bytes());
        starts.push(lba);
        lba += secs.div_ceil(2048) * 2048;
    }
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    d[..512].copy_from_slice(&mbr);
    for ((data, _), s) in parts.iter().zip(starts) {
        let off = s as usize * 512;
        if d.len() < off + data.len() {
            d.resize(off + data.len().div_ceil(1 << 20) * (1 << 20), 0);
        }
        d[off..off + data.len()].copy_from_slice(data);
    }
    d
}

fn crc32(d: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in d {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    !c
}

fn gpt_disk(parts: &[&[u8]]) -> Vec<u8> {
    let mut d = vec![0u8; 1 << 20];
    let mut ents = vec![0u8; 128 * 128];
    let mut lba = 2048u64;
    let mut place = vec![];
    for (i, data) in parts.iter().enumerate() {
        let secs = data.len().div_ceil(512) as u64;
        let o = i * 128;
        ents[o..o + 16].copy_from_slice(&[0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4]); // linux fs guid (mixed endian)
        ents[o + 16..o + 32].copy_from_slice(&[i as u8 + 1; 16]);
        ents[o + 32..o + 40].copy_from_slice(&lba.to_le_bytes());
        ents[o + 40..o + 48].copy_from_slice(&(lba + secs - 1).to_le_bytes());
        place.push(lba);
        lba += secs.div_ceil(2048) * 2048;
    }
    let mut mbr = vec![0u8; 512];
    mbr[446 + 4] = 0xEE;
    mbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    mbr[446 + 12..446 + 16].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    d[..512].copy_from_slice(&mbr);
    let mut h = vec![0u8; 92];
    h[..8].copy_from_slice(b"EFI PART");
    h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    h[12..16].copy_from_slice(&92u32.to_le_bytes());
    h[24..32].copy_from_slice(&1u64.to_le_bytes());
    h[72..80].copy_from_slice(&2u64.to_le_bytes());
    h[80..84].copy_from_slice(&128u32.to_le_bytes());
    h[84..88].copy_from_slice(&128u32.to_le_bytes());
    h[88..92].copy_from_slice(&crc32(&ents).to_le_bytes());
    let c = crc32(&h);
    h[16..20].copy_from_slice(&c.to_le_bytes());
    d[512..512 + 92].copy_from_slice(&h);
    d[1024..1024 + ents.len()].copy_from_slice(&ents);
    // partitions start at 2048*512 = 1 MiB
    d.truncate(1 << 20);
    for (data, s) in parts.iter().zip(place) {
        let off = s as usize * 512;
        d.resize(off + data.len().div_ceil(1 << 20) * (1 << 20), 0);
        d[off..off + data.len()].copy_from_slice(data);
    }
    d
}

fn sq_tree(tree: &Path) -> SqNode {
    fn rec(p: &Path) -> SqNode {
        let mut v = vec![];
        for e in fs::read_dir(p).unwrap().flatten() {
            let m = fs::symlink_metadata(e.path()).unwrap();
            let n = e.file_name().to_string_lossy().into_owned();
            if m.file_type().is_symlink() {
                v.push((n, SqNode::Link(fs::read_link(e.path()).unwrap().to_string_lossy().into_owned())));
            } else if m.is_dir() {
                v.push((n, rec(&e.path())));
            } else {
                v.push((n, SqNode::File(fs::read(e.path()).unwrap())));
            }
        }
        SqNode::Dir(v)
    }
    rec(tree)
}

/// The squashfs writer used here sets mode 0644 on every file: compare with exec bits ignored.
fn listing_noexec(p: &Path) -> Vec<String> {
    listing(p).into_iter().map(|l| l.replace("x=true", "x=false")).collect()
}

#[test]
fn ext_images_and_disks() {
    if !tool("mke2fs") {
        eprintln!("SKIPPED mke2fs missing");
        return;
    }
    let e = env("ext");
    let tree = e.root.join("tree");
    make_tree(&tree, true);
    for k in ["ext2", "ext3", "ext4"] {
        let img = ext_image(&e, &tree, k);
        let r = e.same(&img, &tree);
        assert_eq!(r.extract.files, 6, "{}", k);
    }
    let ext4 = e.root.join("ext4.img");
    // hard links inside ext
    let t2 = e.root.join("tree-hl");
    make_tree(&t2, true);
    fs::hard_link(t2.join("etc/os-release"), t2.join("etc/os-release.link")).unwrap();
    let hl = ext_image(&e, &t2, "ext4");
    let r = e.same(&hl, &t2);
    assert_eq!(r.extract.hardlinks, 1);
    // MBR disk: a small /boot ext2 first, then the root ext4: the root is chosen
    let boot = e.root.join("boot");
    fs::create_dir_all(boot.join("boot")).unwrap();
    fs::write(boot.join("boot/vmlinuz"), noise(5000, 1)).unwrap();
    let bimg = ext_image(&e, &boot, "ext2");
    let rimg = ext_image(&e, &tree, "ext4");
    let disk = mbr_disk(&[(&fs::read(&bimg).unwrap(), 0x83), (&fs::read(&rimg).unwrap(), 0x83)]);
    let dp = e.root.join("disk.img");
    fs::write(&dp, &disk).unwrap();
    let r = e.same(&dp, &tree);
    assert!(r.notes.iter().any(|n| n.contains("2 usable filesystems")), "{:?}", r.notes);
    // GPT disk
    let g = gpt_disk(&[&fs::read(&bimg).unwrap(), &fs::read(&rimg).unwrap()]);
    let gp = e.root.join("gpt.img");
    fs::write(&gp, &g).unwrap();
    e.same(&gp, &tree);
    // virtual disks wrapping the MBR disk
    let q = e.root.join("d.qcow2");
    fs::write(&q, qcow2_from_raw(&disk)).unwrap();
    let r = e.same(&q, &tree);
    assert!(r.notes.iter().any(|n| n.contains("qcow2")), "{:?}", r.notes);
    let v = e.root.join("d.vhd");
    fs::write(&v, vhd_fixed(&disk)).unwrap();
    e.same(&v, &tree);
    let vd = e.root.join("dd.vhd");
    fs::write(&vd, vhd_dynamic(&disk)).unwrap();
    e.same(&vd, &tree);
    let vm = e.root.join("d.vmdk");
    fs::write(&vm, vmdk_sparse(&disk)).unwrap();
    e.same(&vm, &tree);
    let vx = e.root.join("d.vhdx");
    fs::write(&vx, vhdx_from_raw(&disk)).unwrap();
    e.same(&vx, &tree);
    // compressed disk image
    if tool("xz") {
        let c = e.root.join("disk2.img");
        fs::copy(&dp, &c).unwrap();
        run("xz", &["-kf", c.to_str().unwrap()]);
        let r = e.same(&e.root.join("disk2.img.xz"), &tree);
        assert!(r.notes.iter().any(|n| n.contains("temporary file")), "{:?}", r.notes);
    }
    if tool("gzip") {
        let c = e.root.join("ext4b.img");
        fs::copy(&ext4, &c).unwrap();
        run("gzip", &["-kf", c.to_str().unwrap()]);
        e.same(&e.root.join("ext4b.img.gz"), &tree);
    }
    // a disk with no root filesystem: explicit error
    let empty = mbr_disk(&[(&fs::read(&bimg).unwrap(), 0x83), (&fs::read(&bimg).unwrap(), 0x83)]);
    let ep = e.root.join("noroot.img");
    fs::write(&ep, &empty).unwrap();
    let err = e.import(&ep).unwrap_err();
    assert!(err.contains("no partition looks like a root"), "{}", err);
}

#[test]
fn squashfs_gzip_xz_none() {
    let e = env("sqfs");
    let tree = e.root.join("tree");
    make_tree(&tree, true);
    let node = sq_tree(&tree);
    for comp in ["none", "gzip", "xz"] {
        if comp == "xz" && !tool("xz") {
            continue;
        }
        let p = e.root.join(format!("r-{}.squashfs", comp));
        fs::write(&p, squashfs_build(&node, comp, 4096)).unwrap();
        e.import(&p).unwrap_or_else(|er| panic!("{}: {}", comp, er));
        assert_eq!(listing_noexec(&e.rootdir()), listing_noexec(&tree), "{}", comp);
    }
    // squashfs inside an MBR partition and compressed with gzip
    let sq = squashfs_build(&node, "gzip", 4096);
    let disk = mbr_disk(&[(&sq, 0x83)]);
    let dp = e.root.join("sqdisk.img");
    fs::write(&dp, &disk).unwrap();
    e.import(&dp).unwrap();
    assert_eq!(listing_noexec(&e.rootdir()), listing_noexec(&tree));
}

// ------------------------------------------------------------------------------------------------ docker / OCI
fn tar_bytes(entries: &[(&str, char, &[u8], &str)]) -> Vec<u8> {
    // (name, type, data, linkname)
    let mut o = Vec::new();
    for (name, ty, data, link) in entries {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..108].copy_from_slice(b"0000755\0");
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        h[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        h[136..148].copy_from_slice(b"00000000000\0");
        h[148..156].copy_from_slice(b"        ");
        h[156] = *ty as u8;
        h[157..157 + link.len()].copy_from_slice(link.as_bytes());
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        let sum: u32 = h.iter().map(|&b| b as u32).sum();
        h[148..156].copy_from_slice(format!("{:06o}\0 ", sum).as_bytes());
        o.extend_from_slice(&h);
        o.extend_from_slice(data);
        o.resize(o.len().div_ceil(512) * 512, 0);
    }
    o.extend_from_slice(&[0u8; 1024]);
    o
}

fn gz(data: &[u8], dir: &Path) -> Vec<u8> {
    let p = dir.join("tmp-gz");
    fs::write(&p, data).unwrap();
    run("gzip", &["-nf", p.to_str().unwrap()]);
    fs::read(dir.join("tmp-gz.gz")).unwrap()
}

fn layers(d: &Path) -> (Vec<u8>, Vec<u8>) {
    let l1 = tar_bytes(&[
        ("bin/", '5', b"", ""),
        ("bin/busybox", '0', &elf(183), ""),
        ("bin/sh", '2', b"", "busybox"),
        ("etc/", '5', b"", ""),
        ("etc/a", '0', b"one\n", ""),
        ("etc/b", '0', b"gone soon\n", ""),
        ("opt/", '5', b"", ""),
        ("opt/old1", '0', b"1", ""),
        ("opt/old2", '0', b"2", ""),
        ("swap/", '5', b"", ""),
        ("swap/f", '0', b"was a dir", ""),
        ("tmp/", '5', b"", ""),
        ("tmp/x", '0', b"x", ""),
    ]);
    let l2 = tar_bytes(&[
        ("etc/.wh.b", '0', b"", ""),
        ("etc/a", '0', b"two\n", ""),
        ("etc/c", '1', b"", "etc/a"),
        ("opt/.wh..wh..opq", '0', b"", ""),
        ("opt/new", '0', b"n", ""),
        ("swap", '0', b"now a file", ""),
        ("tmp/.wh.x", '0', b"", ""),
    ]);
    let _ = d;
    (l1, l2)
}

fn check_flattened(e: &Env) {
    let r = e.rootdir();
    assert_eq!(fs::read(r.join("etc/a")).unwrap(), b"two\n");
    assert!(!r.join("etc/b").exists(), "whiteout of a file");
    assert_eq!(fs::read(r.join("etc/c")).unwrap(), b"two\n", "hard link in a layer");
    assert!(!r.join("opt/old1").exists() && !r.join("opt/old2").exists(), "opaque dir");
    assert_eq!(fs::read(r.join("opt/new")).unwrap(), b"n");
    assert_eq!(fs::read(r.join("swap")).unwrap(), b"now a file", "dir replaced by a file");
    assert!(!r.join("tmp/x").exists() && r.join("tmp").is_dir());
    assert_eq!(fs::read_link(r.join("bin/sh")).unwrap().to_str(), Some("busybox"));
}

#[test]
fn docker_save_and_oci_layouts() {
    if !tool("gzip") {
        return;
    }
    let e = env("docker");
    let (l1, l2) = layers(&e.root);
    // Docker "save" (classic): <id>/layer.tar + manifest.json
    let top = tar_bytes(&[
        ("aaa/", '5', b"", ""),
        ("aaa/layer.tar", '0', &l1, ""),
        ("bbb/", '5', b"", ""),
        ("bbb/layer.tar", '0', &l2, ""),
        ("cfg.json", '0', b"{\"architecture\":\"arm64\"}", ""),
        ("manifest.json", '0', br#"[{"Config":"cfg.json","RepoTags":["x:1"],"Layers":["aaa/layer.tar","bbb/layer.tar"]}]"#, ""),
    ]);
    let p = e.root.join("image.tar");
    fs::write(&p, &top).unwrap();
    let r = e.import(&p).unwrap();
    check_flattened(&e);
    assert!(r.notes.iter().any(|n| n.contains("2 layer")), "{:?}", r.notes);
    assert_eq!(r.arch, Some("aarch64"));
    // the same, gzip-compressed
    fs::write(e.root.join("image.tar.gz"), gz(&top, &e.root)).unwrap();
    e.import(&e.root.join("image.tar.gz")).unwrap();
    check_flattened(&e);
    // OCI layout with an image index (amd64 first, arm64 second), gzip layers
    let (g1, g2) = (gz(&l1, &e.root), gz(&l2, &e.root));
    let m_arm = r#"{"schemaVersion":2,"layers":[{"digest":"sha256:aa11"},{"digest":"sha256:bb22"}]}"#;
    let m_x86 = r#"{"schemaVersion":2,"layers":[{"digest":"sha256:cc33"}]}"#;
    let idx = r#"{"schemaVersion":2,"manifests":[{"digest":"sha256:ee55","platform":{"architecture":"amd64","os":"linux"}},{"digest":"sha256:dd44","platform":{"architecture":"arm64","os":"linux"}}]}"#;
    let oci = tar_bytes(&[
        ("oci-layout", '0', br#"{"imageLayoutVersion":"1.0.0"}"#, ""),
        ("index.json", '0', br#"{"schemaVersion":2,"manifests":[{"digest":"sha256:ff66"}]}"#, ""),
        ("blobs/", '5', b"", ""),
        ("blobs/sha256/", '5', b"", ""),
        ("blobs/sha256/ff66", '0', idx.as_bytes(), ""),
        ("blobs/sha256/dd44", '0', m_arm.as_bytes(), ""),
        ("blobs/sha256/ee55", '0', m_x86.as_bytes(), ""),
        ("blobs/sha256/aa11", '0', &g1, ""),
        ("blobs/sha256/bb22", '0', &g2, ""),
        ("blobs/sha256/cc33", '0', b"not used", ""),
    ]);
    let op = e.root.join("oci.tar");
    fs::write(&op, &oci).unwrap();
    let r = e.import(&op).unwrap();
    check_flattened(&e);
    assert!(r.notes.iter().any(|n| n.contains("multi-platform")), "{:?}", r.notes);
    // a layer that escapes with '..' is refused
    let evil = tar_bytes(&[("../escape", '0', b"x", "")]);
    let bad = tar_bytes(&[("l.tar", '0', &evil, ""), ("manifest.json", '0', br#"[{"Layers":["l.tar"]}]"#, "")]);
    let bp = e.root.join("bad.tar");
    fs::write(&bp, &bad).unwrap();
    assert!(e.import(&bp).is_err());
    assert!(!e.root.join("store/rootfs/escape").exists() && !e.root.join("escape").exists());
    // a manifest pointing outside the image is refused
    let bad2 = tar_bytes(&[("manifest.json", '0', br#"[{"Layers":["../../etc/passwd"]}]"#, "")]);
    fs::write(&bp, &bad2).unwrap();
    assert!(e.import(&bp).is_err());
}

// ------------------------------------------------------------------------------------------------ hostile and damaged input
#[test]
fn hostile_entries_are_refused_in_every_format() {
    let e = env("evil");
    // cpio with '..' and a symlink escape
    let c = newc(&[("../evil", 0o100644, 3, 1, b"x")], true);
    let p = e.root.join("evil.cpio");
    fs::write(&p, &c).unwrap();
    assert!(e.import(&p).unwrap_err().contains(".."), "cpio ..");
    let c2 = newc(&[("a", 0o120777, 2, 1, b"/etc"), ("a/passwd", 0o100644, 3, 1, b"x")], true);
    fs::write(&p, &c2).unwrap();
    assert!(e.import(&p).is_err(), "cpio write through symlink");
    // zip with '..'
    let z = e.root.join("evil.zip");
    run("python3", &["-c", "import zipfile,sys\nz=zipfile.ZipFile(sys.argv[1],'w')\nz.writestr('../evil','x')\nz.close()", z.to_str().unwrap()]);
    assert!(e.import(&z).is_err(), "zip ..");
    // encrypted-flag zip, unsupported method
    run("python3", &["-c", "import zipfile,sys\nz=zipfile.ZipFile(sys.argv[1],'w',zipfile.ZIP_BZIP2)\nz.writestr('etc/x','x'*100)\nz.close()", z.to_str().unwrap()]);
    let err = e.import(&z).unwrap_err();
    assert!(err.contains("method 12"), "{}", err);
    assert!(!e.root.join("evil").exists() && !e.root.join("store/evil").exists());
    // unknown / unsupported
    let u = e.root.join("junk");
    fs::write(&u, b"this is not an archive at all, just text\n".repeat(100)).unwrap();
    assert!(e.import(&u).unwrap_err().contains("unrecognised format"));
    fs::write(&u, b"7z\xbc\xaf\x27\x1c\0\0\0\0\0\0\0\0\0\0").unwrap();
    assert!(e.import(&u).unwrap_err().contains("7z"));
    fs::write(&u, b"").unwrap();
    assert!(e.import(&u).unwrap_err().contains("empty"));
    // the previous failed imports left no half-made rootfs behind
    assert!(list_rootfs(&e.store).is_empty(), "{:?}", list_rootfs(&e.store));
}

#[test]
fn truncated_and_corrupted_inputs_never_panic() {
    let e = env("fuzz");
    let tree = e.root.join("tree");
    make_tree(&tree, true);
    let mut samples: Vec<(String, Vec<u8>)> = vec![];
    let tp = e.root.join("s.tar");
    run("tar", &["-C", tree.to_str().unwrap(), "-cf", tp.to_str().unwrap(), "."]);
    samples.push(("tar".into(), fs::read(&tp).unwrap()));
    samples.push(("cpio".into(), cpio_of(&tree)));
    samples.push(("squashfs".into(), squashfs_build(&sq_tree(&tree), "gzip", 4096)));
    if tool("mke2fs") {
        samples.push(("ext4".into(), fs::read(ext_image(&e, &tree, "ext4")).unwrap()));
    }
    if tool("zip") {
        let z = e.root.join("s.zip");
        run("sh", &["-c", &format!("cd {} && zip -qry {} .", tree.display(), z.display())]);
        samples.push(("zip".into(), fs::read(&z).unwrap()));
    }
    let (l1, l2) = layers(&e.root);
    samples.push((
        "docker".into(),
        tar_bytes(&[("a/layer.tar", '0', &l1, ""), ("b/layer.tar", '0', &l2, ""), ("manifest.json", '0', br#"[{"Layers":["a/layer.tar","b/layer.tar"]}]"#, "")]),
    ));
    let mut seed = 12345u32;
    let mut rnd = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed as usize % n.max(1)
    };
    let f = e.root.join("victim");
    let mut cases = 0;
    for (name, data) in &samples {
        // truncations: every one must be an error or (for padding-only cuts) a success: never a panic
        for k in 0..12 {
            let cut = if k == 0 { 0 } else { data.len() * k / 12 };
            fs::write(&f, &data[..cut]).unwrap();
            let _ = e.import(&f);
            cases += 1;
        }
        let r = e.import_expect_err_or_ok(&f, data, &mut rnd, name);
        cases += r;
    }
    assert!(cases > 100);
    // nothing but the one named rootfs may exist, and no staging leftovers
    let base = rootfs_base(&e.store);
    for ent in fs::read_dir(base).map(|d| d.flatten().collect::<Vec<_>>()).unwrap_or_default() {
        assert!(!ent.file_name().to_string_lossy().starts_with(".stage"), "leftover {:?}", ent.file_name());
    }
}

impl Env {
    fn import_expect_err_or_ok(&self, f: &Path, data: &[u8], rnd: &mut dyn FnMut(usize) -> usize, _name: &str) -> usize {
        for _ in 0..60 {
            let mut d = data.to_vec();
            for _ in 0..1 + rnd(4) {
                let i = rnd(d.len());
                d[i] ^= 1 << rnd(8);
            }
            fs::write(f, &d).unwrap();
            let _ = self.import(f); // may succeed (flip in file data) or fail: only a panic/hang is a bug
        }
        60
    }
}

/// Regression (found by CI with a real mksquashfs): an inode whose header ends near the end of a 8 KiB metadata block
/// has its body in the next block; many varied inodes make that happen.
#[test]
fn squashfs_inodes_straddling_metadata_blocks() {
    let e = env("sqstraddle");
    let tree = e.root.join("tree");
    make_tree(&tree, true);
    fs::remove_file(tree.join("usr/lib/big.bin")).unwrap();
    fs::create_dir_all(tree.join("usr/bin")).unwrap();
    for i in 0..700 {
        let p = tree.join(format!("usr/bin/f{:04}", i));
        match i % 3 {
            0 => std::os::unix::fs::symlink(format!("../../bin/busybox{}", "x".repeat(i % 37)), &p).unwrap(),
            1 => fs::write(&p, noise(i * 7 % 3000, i as u32)).unwrap(),
            _ => fs::write(&p, vec![b'a'; i % 2000]).unwrap(),
        }
    }
    let node = sq_tree(&tree);
    for comp in ["none", "gzip"] {
        let p = e.root.join(format!("s-{}.squashfs", comp));
        // (the synthetic writer puts every file tail in ONE fragment block: it must fit in a block)
        fs::write(&p, squashfs_build(&node, comp, 1 << 20)).unwrap();
        e.import(&p).unwrap_or_else(|er| panic!("{}: {}", comp, er));
        assert_eq!(listing_noexec(&e.rootdir()), listing_noexec(&tree), "{}", comp);
    }
}
