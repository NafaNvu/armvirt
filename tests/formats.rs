//! 0.3 image-format tests. What is REAL here and what is synthetic:
//!  * REAL: ext4 images made by the system `mkfs.ext4`; tar/tar.gz/tar.xz/tar.bz2 made by system tar/gzip/xz/bzip2;
//!    ARM ELF binaries assembled by LLVM (`llvm-mc`) for ARMv6/ARMv7 hard/soft float.
//!  * SYNTHETIC (built here from the published format layouts, not by the vendors' tools): qcow2, VHD fixed/dynamic,
//!    VMDK sparse, SquashFS/EROFS/Btrfs superblocks. They prove ArmBox parses what those layouts say, not that
//!    every file written by qemu-img / Hyper-V / VMware is accepted.
mod common;
use armbox::arm;
use armbox::image::{self, Arch, Kind, Verdict};
use common::*;
use std::path::{Path, PathBuf};
use std::process::Command;

fn tool(name: &str) -> bool {
    Command::new(name).arg("--version").output().is_ok()
}
fn dir(n: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("armbox-fmt-{}-{}", std::process::id(), n));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

// ------------------------------------------------------------------ container writers (synthetic)
fn be32(v: &mut [u8], o: usize, x: u32) {
    v[o..o + 4].copy_from_slice(&x.to_be_bytes());
}
fn be64(v: &mut [u8], o: usize, x: u64) {
    v[o..o + 8].copy_from_slice(&x.to_be_bytes());
}
fn le32(v: &mut [u8], o: usize, x: u32) {
    v[o..o + 4].copy_from_slice(&x.to_le_bytes());
}
fn le64(v: &mut [u8], o: usize, x: u64) {
    v[o..o + 8].copy_from_slice(&x.to_le_bytes());
}

fn qcow2_from_raw(raw: &[u8]) -> Vec<u8> {
    const CS: usize = 65536;
    let n = raw.len().div_ceil(CS);
    let per_l2 = CS / 8;
    let l1n = n.div_ceil(per_l2);
    let mut out = vec![0u8; CS * 2]; // cluster 0: header, cluster 1: L1
    let mut l2s: Vec<Vec<u8>> = vec![];
    let mut data: Vec<u8> = vec![];
    let l2_base = 2 + l1n; // clusters
    let mut l2 = vec![0u8; CS];
    for ci in 0..n {
        let chunk = &raw[ci * CS..((ci + 1) * CS).min(raw.len())];
        if chunk.iter().any(|&b| b != 0) {
            let cluster_no = l2_base + (data.len() / CS);
            let _ = cluster_no;
            data.extend(chunk);
            data.resize(data.len().div_ceil(CS) * CS, 0);
        }
        if (ci + 1) % per_l2 == 0 || ci == n - 1 {
            l2s.push(std::mem::replace(&mut l2, vec![0u8; CS]));
        }
    }
    // second pass: fill the L2 entries now that the data start is known
    let data_start = (l2_base) * CS;
    let mut next = 0usize;
    for ci in 0..n {
        let chunk = &raw[ci * CS..((ci + 1) * CS).min(raw.len())];
        if chunk.iter().any(|&b| b != 0) {
            let host = (data_start + next * CS) as u64 | (1 << 63);
            let (t, i) = (ci / per_l2, ci % per_l2);
            l2s[t][i * 8..i * 8 + 8].copy_from_slice(&host.to_be_bytes());
            next += 1;
        }
    }
    for (t, _) in l2s.iter().enumerate() {
        let off = ((2 + t) * CS) as u64 | (1 << 63);
        be64(&mut out, CS + t * 8, off);
    }
    // header
    out[0..4].copy_from_slice(b"QFI\xfb");
    be32(&mut out, 4, 3);
    be32(&mut out, 20, 16);
    be64(&mut out, 24, raw.len() as u64);
    be32(&mut out, 36, l1n as u32);
    be64(&mut out, 40, CS as u64);
    be32(&mut out, 100, 104);
    for l in &l2s {
        out.extend(l);
    }
    out.extend(data);
    out
}

fn vhd_footer(size: u64, kind: u32, data_off: u64) -> Vec<u8> {
    let mut f = vec![0u8; 512];
    f[0..8].copy_from_slice(b"conectix");
    be32(&mut f, 8, 2);
    be32(&mut f, 12, 0x0001_0000);
    be64(&mut f, 16, data_off);
    be64(&mut f, 40, size);
    be64(&mut f, 48, size);
    be32(&mut f, 60, kind);
    f
}
fn guid_disk(g: &str) -> [u8; 16] {
    let h: String = g.chars().filter(|c| *c != '-').collect();
    let b: Vec<u8> = (0..16).map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap()).collect();
    [b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]
}

/// Synthetic VHDX (dynamic, 1 MiB blocks): file id, region table, metadata table, BAT, payload blocks.
fn vhdx_from_raw(raw: &[u8]) -> Vec<u8> {
    let bs = 1usize << 20;
    let nblk = raw.len().div_ceil(bs);
    let mut f = vec![0u8; 4 << 20];
    f[0..8].copy_from_slice(b"vhdxfile");
    f[64 << 10..(64 << 10) + 4].copy_from_slice(b"head");
    f[128 << 10..(128 << 10) + 4].copy_from_slice(b"head");
    let rt = 192 << 10;
    f[rt..rt + 4].copy_from_slice(b"regi");
    le32(&mut f, rt + 8, 2);
    f[rt + 16..rt + 32].copy_from_slice(&guid_disk("2DC27766-F623-4200-9D64-115E9BFD4A08"));
    le64(&mut f, rt + 32, 1 << 20);
    le32(&mut f, rt + 40, 1 << 20);
    f[rt + 48..rt + 64].copy_from_slice(&guid_disk("8B7CA206-4790-4B9A-B8FE-575F050F886E"));
    le64(&mut f, rt + 64, 2 << 20);
    le32(&mut f, rt + 72, 1 << 20);
    let m = 2 << 20;
    f[m..m + 8].copy_from_slice(b"metadata");
    f[m + 10..m + 12].copy_from_slice(&3u16.to_le_bytes());
    let items: [(&str, u32); 3] = [("CAA16737-FA36-4D43-B3B6-33F0AA44E76B", 65536), ("2FA54224-CD1B-4876-B211-5DBED83BF4B8", 65600), ("8141BF1D-A96F-4709-BA47-F233A8FAAB5F", 65664)];
    for (n, (g, off)) in items.iter().enumerate() {
        let o = m + 32 + n * 32;
        f[o..o + 16].copy_from_slice(&guid_disk(g));
        le32(&mut f, o + 16, *off);
        le32(&mut f, o + 20, 8);
    }
    le32(&mut f, m + 65536, bs as u32);
    le32(&mut f, m + 65536 + 4, 0);
    le64(&mut f, m + 65600, raw.len() as u64);
    le32(&mut f, m + 65664, 512);
    for i in 0..nblk {
        let chunk = &raw[i * bs..((i + 1) * bs).min(raw.len())];
        if chunk.iter().all(|b| *b == 0) {
            continue; // BAT state 0: not present (sparse)
        }
        let at = (4 + f.len() / bs - 4) as u64; // next free MiB
        let at = at.max(4);
        le64(&mut f, (1 << 20) + i * 8, (at << 20) | 6);
        f.resize(((at as usize) + 1) * bs, 0);
        let o = at as usize * bs;
        f[o..o + chunk.len()].copy_from_slice(chunk);
    }
    f
}

fn vhd_fixed(raw: &[u8]) -> Vec<u8> {
    let mut v = raw.to_vec();
    v.extend(vhd_footer(raw.len() as u64, 2, u64::MAX));
    v
}
fn vhd_dynamic(raw: &[u8]) -> Vec<u8> {
    const BS: usize = 2 << 20;
    let n = raw.len().div_ceil(BS);
    let footer = vhd_footer(raw.len() as u64, 3, 512);
    let mut out = footer.clone();
    let mut hdr = vec![0u8; 1024];
    hdr[0..8].copy_from_slice(b"cxsparse");
    be64(&mut hdr, 8, u64::MAX);
    be64(&mut hdr, 16, 1536);
    be32(&mut hdr, 24, 0x0001_0000);
    be32(&mut hdr, 28, n as u32);
    be32(&mut hdr, 32, BS as u32);
    out.extend(hdr);
    let bat_len = (n * 4).div_ceil(512) * 512;
    let mut bat = vec![0xffu8; bat_len];
    let mut blocks = vec![];
    let mut sector = (1536 + bat_len) / 512;
    for bi in 0..n {
        let chunk = &raw[bi * BS..((bi + 1) * BS).min(raw.len())];
        if chunk.iter().any(|&b| b != 0) {
            be32(&mut bat, bi * 4, sector as u32);
            let mut blk = vec![0xffu8; 512]; // bitmap: all sectors present
            let mut d = chunk.to_vec();
            d.resize(BS, 0);
            blk.extend(d);
            sector += blk.len() / 512;
            blocks.push(blk);
        }
    }
    out.extend(bat);
    for b in blocks {
        out.extend(b);
    }
    out.extend(footer);
    out
}

fn vmdk_sparse(raw: &[u8]) -> Vec<u8> {
    const GRAIN: usize = 128 * 512;
    const GTES: usize = 512;
    let n = raw.len().div_ceil(GRAIN);
    let ngt = n.div_ceil(GTES);
    let gd_sectors = (ngt * 4).div_ceil(512);
    let gt_sectors = GTES * 4 / 512;
    let mut out = vec![0u8; 512];
    out[0..4].copy_from_slice(b"KDMV");
    le32(&mut out, 4, 1);
    le32(&mut out, 8, 3);
    le64(&mut out, 12, raw.len().div_ceil(512) as u64);
    le64(&mut out, 20, 128);
    le32(&mut out, 44, GTES as u32);
    le64(&mut out, 56, 1);
    let mut gd = vec![0u8; gd_sectors * 512];
    let mut gts = vec![0u8; ngt * gt_sectors * 512];
    let first_gt = 1 + gd_sectors;
    for t in 0..ngt {
        le32(&mut gd, t * 4, (first_gt + t * gt_sectors) as u32);
    }
    let mut grains = vec![];
    let mut sector = first_gt + ngt * gt_sectors;
    for g in 0..n {
        let chunk = &raw[g * GRAIN..((g + 1) * GRAIN).min(raw.len())];
        if chunk.iter().any(|&b| b != 0) {
            let (t, i) = (g / GTES, g % GTES);
            le32(&mut gts, t * gt_sectors * 512 + i * 4, sector as u32);
            let mut d = chunk.to_vec();
            d.resize(GRAIN, 0);
            sector += GRAIN / 512;
            grains.push(d);
        }
    }
    out.extend(gd);
    out.extend(gts);
    for g in grains {
        out.extend(g);
    }
    out
}

// ------------------------------------------------------------------ tests
#[test]
fn virtual_disks_read_like_raw() {
    let d = dir("vd");
    let raw_p = d.join("pi.img");
    pi_image(&raw_p, true);
    let raw = std::fs::read(&raw_p).unwrap();
    let base = image::inspect(&raw_p).unwrap();
    assert!(base.pi.is_some() && base.container.is_none());
    let cases: [(&str, Vec<u8>, &str); 5] = [("pi.vhdx", vhdx_from_raw(&raw), "vhdx"), ("pi.qcow2", qcow2_from_raw(&raw), "qcow2"), ("pi-fixed.vhd", vhd_fixed(&raw), "vhd"), ("pi-dyn.vhd", vhd_dynamic(&raw), "vhd"), ("pi.vmdk", vmdk_sparse(&raw), "vmdk")];
    for (name, bytes, cname) in cases {
        let p = d.join(name);
        std::fs::write(&p, &bytes).unwrap();
        let i = image::inspect(&p).unwrap_or_else(|e| panic!("{}: {}", name, e));
        assert_eq!(i.container.as_ref().map(|c| c.name()), Some(cname), "{}", name);
        assert_eq!(i.virtual_size, raw.len() as u64, "{} virtual size", name);
        assert_eq!((i.kind, i.arch, &i.verdict), (Kind::Disk, Arch::Aarch64, &Verdict::Supported), "{}: {:?}", name, i.evidence);
        assert_eq!(i.partitions.len(), base.partitions.len(), "{}", name);
        let (pi, bpi) = (i.pi.as_ref().unwrap(), base.pi.as_ref().unwrap());
        assert_eq!((&pi.kernel, pi.root_partition), (&bpi.kernel, bpi.root_partition));
        // byte-exact kernel extraction THROUGH the container
        let k = image::read_fat_file(&p, i.partitions[0].start_lba, &pi.kernel, 1 << 20).unwrap();
        assert_eq!(k, arm64_kernel(), "{}: kernel bytes through the container", name);
        // the container file itself is untouched by inspection
        assert_eq!(std::fs::read(&p).unwrap(), bytes);
    }
}

#[test]
fn unreadable_containers_explain_themselves() {
    let d = dir("unread");
    // VHDX: detected, not readable
    let mut v = vec![0u8; 65536];
    v[0..8].copy_from_slice(b"vhdxfile");
    let p = d.join("a.vhdx");
    std::fs::write(&p, &v).unwrap();
    let i = image::inspect(&p).unwrap();
    assert_eq!(i.container.as_ref().map(|c| c.name()), Some("vhdx"));
    assert!(i.unreadable.as_ref().unwrap().contains("VHDX"), "{:?}", i.unreadable);
    assert!(matches!(i.verdict, Verdict::Unknown(_)));
    // qcow2 with a backing file
    let raw = vec![0u8; 1 << 20];
    let mut q = qcow2_from_raw(&raw);
    be64(&mut q, 8, 4096);
    be32(&mut q, 16, 5);
    let p = d.join("b.qcow2");
    std::fs::write(&p, &q).unwrap();
    assert!(image::inspect(&p).unwrap().unreadable.unwrap().contains("backing file"));
    // compressed VMDK
    let mut m = vmdk_sparse(&raw);
    le32(&mut m, 8, 3 | (1 << 16));
    let p = d.join("c.vmdk");
    std::fs::write(&p, &m).unwrap();
    assert!(image::inspect(&p).unwrap().unreadable.unwrap().contains("compressed"));
    // VMDK text descriptor
    let p = d.join("d.vmdk");
    std::fs::write(&p, b"# Disk DescriptorFile\nversion=1\nCID=fffffffe\ncreateType=\"monolithicFlat\"\n").unwrap();
    assert!(image::inspect(&p).unwrap().unreadable.unwrap().contains("extent"));
    // differencing VHD
    let mut dv = vec![0u8; 4096];
    dv.extend(vhd_footer(1 << 20, 4, 512));
    let p = d.join("e.vhd");
    std::fs::write(&p, &dv).unwrap();
    assert!(image::inspect(&p).unwrap().unreadable.unwrap().contains("parent"));
}

#[test]
fn real_ext4_and_synthetic_filesystems() {
    let d = dir("fs");
    if tool("mkfs.ext4") || Path::new("/usr/sbin/mkfs.ext4").exists() {
        let p = d.join("root.ext4");
        let f = std::fs::File::create(&p).unwrap();
        f.set_len(16 << 20).unwrap();
        let st = Command::new("/usr/sbin/mkfs.ext4").args(["-q", "-F", "-L", "armroot"]).arg(&p).status().unwrap();
        assert!(st.success());
        let i = image::inspect(&p).unwrap();
        let part = &i.partitions[0];
        assert_eq!((part.fs.as_deref(), part.label.as_deref()), (Some("ext4"), Some("armroot")), "{}", i);
        assert!(part.detail.as_deref().unwrap().contains("block"));
        assert!(matches!(i.verdict, Verdict::Unknown(_)), "a bare root fs carries no architecture evidence");
    } else {
        eprintln!("SKIPPED real ext4: mkfs.ext4 not installed");
    }
    // synthetic superblocks (layouts from the kernel/format specs)
    let mut sq = vec![0u8; 1 << 20];
    sq[0..4].copy_from_slice(b"hsqs");
    sq[12..16].copy_from_slice(&131072u32.to_le_bytes());
    sq[20..22].copy_from_slice(&4u16.to_le_bytes());
    sq[28..30].copy_from_slice(&4u16.to_le_bytes());
    sq[40..48].copy_from_slice(&(900_000u64).to_le_bytes());
    let p = d.join("rootfs.squashfs");
    std::fs::write(&p, &sq).unwrap();
    let i = image::inspect(&p).unwrap();
    assert_eq!(i.partitions[0].fs.as_deref(), Some("squashfs"));
    assert!(i.partitions[0].detail.as_deref().unwrap().contains("xz"));
    let mut er = vec![0u8; 1 << 20];
    er[1024..1028].copy_from_slice(&0xE0F5_E1E2u32.to_le_bytes());
    er[1024 + 12] = 12;
    er[1024 + 36..1024 + 40].copy_from_slice(&200u32.to_le_bytes());
    er[1024 + 64..1024 + 71].copy_from_slice(b"erofsfs");
    let p = d.join("rootfs.erofs");
    std::fs::write(&p, &er).unwrap();
    let i = image::inspect(&p).unwrap();
    assert_eq!((i.partitions[0].fs.as_deref(), i.partitions[0].label.as_deref()), (Some("erofs"), Some("erofsfs")));
    let mut bt = vec![0u8; 0x20000];
    bt[0x10040..0x10048].copy_from_slice(b"_BHRfS_M");
    bt[0x10000 + 0x12b..0x10000 + 0x12b + 5].copy_from_slice(b"btrfs");
    bt[0x10000 + 0x90..0x10000 + 0x94].copy_from_slice(&4096u32.to_le_bytes());
    let p = d.join("root.btrfs");
    std::fs::write(&p, &bt).unwrap();
    let i = image::inspect(&p).unwrap();
    assert_eq!((i.partitions[0].fs.as_deref(), i.partitions[0].label.as_deref()), (Some("btrfs"), Some("btrfs")));
}

fn arm_obj(d: &Path, triple: &str, cpu: &str, arch: &str, hard: bool) -> Vec<u8> {
    let src = d.join("t.s");
    std::fs::write(&src, format!(".cpu {}\n.arch {}\n{}.text\nnop\n", cpu, arch, if hard { ".eabi_attribute 28, 1\n" } else { "" })).unwrap();
    let out = d.join("t.o");
    assert!(Command::new("llvm-mc").args(["-triple", triple, "-filetype=obj", "-o"]).arg(&out).arg(&src).status().unwrap().success());
    std::fs::read(out).unwrap()
}

#[test]
fn tar_archives_real_tools() {
    if !(tool("tar") && tool("llvm-mc") && tool("gzip")) {
        eprintln!("SKIPPED: tar/gzip/llvm-mc missing");
        return;
    }
    for (name, triple, cpu, arch_dir, want) in [("v7", "armv7-linux-gnueabihf", "cortex-a7", "armv7-a", Arch::Armv7), ("v6", "armv6-linux-gnueabihf", "arm1176jzf-s", "armv6", Arch::Armv6)] {
        let d = dir(&format!("tar-{}", name));
        let root = d.join("root");
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::create_dir_all(root.join("boot")).unwrap();
        let obj = arm_obj(&d, triple, cpu, arch_dir, true);
        std::fs::write(root.join("bin/busybox"), &obj).unwrap();
        std::fs::write(root.join("etc/os-release"), "PRETTY_NAME=\"Alpine Linux v3.20\"\nID=alpine\n").unwrap();
        std::fs::write(root.join("boot/zImage"), [0u8; 64]).unwrap();
        // a long path forces a GNU/pax long-name record through the parser
        let deep = root.join("usr/share").join("d".repeat(60)).join("e".repeat(60));
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("f.txt"), "x").unwrap();
        let tar = d.join("root.tar");
        assert!(Command::new("tar").arg("-cf").arg(&tar).arg("-C").arg(&root).arg(".").status().unwrap().success());
        let mut variants = vec![tar.clone()];
        let gz = d.join("root.tar.gz");
        assert!(Command::new("sh").arg("-c").arg(format!("gzip -c {} > {}", tar.display(), gz.display())).status().unwrap().success());
        variants.push(gz);
        if tool("xz") {
            let xz = d.join("root.tar.xz");
            assert!(Command::new("sh").arg("-c").arg(format!("xz -c {} > {}", tar.display(), xz.display())).status().unwrap().success());
            variants.push(xz);
        }
        if tool("bzip2") {
            let bz = d.join("root.tar.bz2");
            assert!(Command::new("sh").arg("-c").arg(format!("bzip2 -c {} > {}", tar.display(), bz.display())).status().unwrap().success());
            variants.push(bz);
        }
        for v in variants {
            let i = image::inspect(&v).unwrap_or_else(|e| panic!("{}: {}", v.display(), e));
            assert_eq!(i.kind, Kind::Archive, "{}", v.display());
            assert_eq!(i.arch, want, "{}: {:?}", v.display(), i.evidence);
            assert_eq!(i.distro.as_deref(), Some("Alpine Linux v3.20"), "{}", v.display());
            let a = i.archive.as_ref().unwrap();
            assert!(a.boot_files.iter().any(|f| f.ends_with("zImage")) || a.truncated, "{:?}", a.boot_files);
            assert!(i.notes.iter().any(|n| n.contains("not a bootable disk")));
        }
    }
}

#[test]
fn compressed_non_tar_and_unknown_tools() {
    let d = dir("comp");
    let p = d.join("blob.xz");
    let mut b = vec![0xfd, b'7', b'z', b'X', b'Z', 0];
    b.extend([1u8; 100]);
    std::fs::write(&p, b).unwrap();
    let i = image::inspect(&p).unwrap();
    assert_eq!(i.kind, Kind::Unknown);
    assert!(matches!(i.verdict, Verdict::Unknown(ref r) if r.contains("xz")));
    // a missing decompressor tool is explained, not silent (zstd is not installed in the dev sandbox)
    if !tool("zstd") {
        let e = armbox::image::archive::open_stream(&p, "zstd").err().expect("no zstd tool");
        assert!(e.contains("not installed") && e.contains("zero-dependency"), "{}", e);
    }
}

#[test]
fn arm_kernel_formats() {
    let d = dir("kern");
    let mut z = vec![0u8; 4096];
    z[0x24..0x28].copy_from_slice(&0x016f2818u32.to_le_bytes());
    z[0x2c..0x30].copy_from_slice(&0x2000u32.to_le_bytes());
    let p = d.join("zImage");
    std::fs::write(&p, &z).unwrap();
    let i = image::inspect(&p).unwrap();
    assert_eq!((i.kind, i.arch, &i.verdict), (Kind::ZImage, Arch::Arm32, &Verdict::Supported));
    let mut u = vec![0u8; 4096];
    u[0..4].copy_from_slice(&0x27051956u32.to_be_bytes());
    u[29] = 2;
    u[32..37].copy_from_slice(b"Linux");
    let p = d.join("uImage");
    std::fs::write(&p, &u).unwrap();
    let i = image::inspect(&p).unwrap();
    assert_eq!((i.kind, i.arch), (Kind::UImage, Arch::Arm32));
    // real LLVM ELF objects classify ARMv6 vs ARMv7
    if tool("llvm-mc") {
        let o6 = arm_obj(&d, "armv6-linux-gnueabihf", "arm1176jzf-s", "armv6", true);
        let o7 = arm_obj(&d, "armv7-linux-gnueabihf", "cortex-a7", "armv7-a", true);
        std::fs::write(d.join("v6.elf"), o6).unwrap();
        std::fs::write(d.join("v7.elf"), o7).unwrap();
        assert_eq!(image::inspect(&d.join("v6.elf")).unwrap().arch, Arch::Armv6);
        assert_eq!(image::inspect(&d.join("v7.elf")).unwrap().arch, Arch::Armv7);
        assert!(arm::analyze_elf(&std::fs::read(d.join("v7.elf")).unwrap()).unwrap().arm.unwrap().hard_float);
    }
}

#[test]
fn bootloaders_from_partitions() {
    let d = dir("bl");
    let p = d.join("pi.img");
    pi_image(&p, true);
    let i = image::inspect(&p).unwrap();
    assert!(i.bootloaders.iter().any(|b| b.name.starts_with("Raspberry Pi firmware")));
    // Allwinner SPL signature in a raw image
    let mut img = std::fs::read(&p).unwrap();
    img[8196..8204].copy_from_slice(b"eGON.BT0");
    let p2 = d.join("aw.img");
    std::fs::write(&p2, img).unwrap();
    assert!(image::inspect(&p2).unwrap().bootloaders.iter().any(|b| b.name.contains("Allwinner")));
}

// ---------------------------------------------------------------- ext content reading (REAL mkfs.ext4 -d)
fn make_ext(d: &Path, name: &str, args: &[&str], size_mb: u64) -> Option<PathBuf> {
    let mk = if Path::new("/usr/sbin/mkfs.ext4").exists() { "/usr/sbin/mkfs.ext4" } else { return None };
    let root = d.join(format!("{}-tree", name));
    std::fs::create_dir_all(root.join("etc")).unwrap();
    std::fs::create_dir_all(root.join("bin")).unwrap();
    std::fs::create_dir_all(root.join("boot/extlinux")).unwrap();
    std::fs::write(root.join("etc/os-release"), "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n").unwrap();
    let src = d.join("v7.s");
    std::fs::write(&src, ".cpu cortex-a8\n.arch armv7-a\n.eabi_attribute 28, 1\n.text\nnop\n").unwrap();
    let st = Command::new("llvm-mc").args(["-triple=armv7-linux-gnueabihf", "-filetype=obj"]).arg(&src).arg("-o").arg(root.join("bin/busybox")).status().ok()?;
    assert!(st.success());
    std::os::unix::fs::symlink("busybox", root.join("bin/sh")).unwrap();
    std::fs::write(root.join("boot/vmlinuz-6.1-armmp"), b"\x00kernel-bytes").unwrap();
    std::os::unix::fs::symlink("boot/vmlinuz-6.1-armmp", root.join("vmlinuz")).unwrap();
    std::fs::write(root.join("boot/initrd.img-6.1-armmp"), vec![7u8; 5000]).unwrap();
    std::fs::write(root.join("boot/extlinux/extlinux.conf"), "default l0\n").unwrap();
    // a ~20 MiB pseudo-random file to exercise extent/indirect mapping
    let mut x: u32 = 12345;
    let big: Vec<u8> = (0..20 * 1024 * 1024).map(|_| { x = x.wrapping_mul(1664525).wrapping_add(1013904223); (x >> 24) as u8 }).collect();
    std::fs::write(root.join("big.bin"), &big).unwrap();
    let img = d.join(format!("{}.img", name));
    let f = std::fs::File::create(&img).unwrap();
    f.set_len(size_mb << 20).unwrap();
    let out = Command::new(mk).args(["-q", "-F"]).args(args).arg("-d").arg(&root).arg(&img).output().unwrap();
    assert!(out.status.success(), "mkfs: {}", String::from_utf8_lossy(&out.stderr));
    Some(img)
}

#[test]
fn real_ext_contents_are_readable() {
    let d = dir("extread");
    for (name, args) in [("ext4", vec!["-L", "root4"]), ("ext2", vec!["-t", "ext2", "-L", "root2"]), ("ext3bm", vec!["-t", "ext3", "-O", "^extents", "-L", "root3"]), ("ext4b1k", vec!["-b", "1024", "-L", "r1k"])] {
        let Some(img) = make_ext(&d, name, &args, 64) else {
            eprintln!("SKIPPED: mkfs.ext4 missing");
            return;
        };
        let src = armbox::util::Src::open(&img).unwrap();
        let x = armbox::image::ext::Ext::open(&src, 0).expect(name);
        let osr = x.read_path("/etc/os-release", 4096).unwrap();
        assert!(String::from_utf8_lossy(&osr).contains("bookworm"), "{}", name);
        // symlink chain: /bin/sh -> busybox, /vmlinuz -> boot/vmlinuz-...
        assert_eq!(x.read_path("/bin/sh", 1 << 20).unwrap(), std::fs::read(d.join(format!("{}-tree/bin/busybox", name))).unwrap(), "{}", name);
        assert_eq!(x.read_path("/vmlinuz", 100).unwrap(), b"\x00kernel-bytes", "{}", name);
        assert_eq!(x.read_path("/boot/initrd.img-6.1-armmp", 1 << 20).unwrap(), vec![7u8; 5000]);
        // the 20 MiB file is byte-exact (extent tree / indirect blocks)
        let want = std::fs::read(d.join(format!("{}-tree/big.bin", name))).unwrap();
        assert!(x.read_path("/big.bin", 64 << 20).unwrap() == want, "{}: big file differs", name);
        assert!(x.read_path("/missing", 10).is_none());
        let names: Vec<String> = x.list_path("/boot").unwrap().into_iter().map(|e| e.name).collect();
        assert!(names.contains(&"extlinux".to_string()) && names.contains(&"vmlinuz-6.1-armmp".to_string()), "{:?}", names);
        // inspection now sees inside: arch from the ELF, distro, kernel, bootloader
        let i = image::inspect(&img).unwrap();
        assert_eq!(i.arch, Arch::Armv7, "{}: {}", name, i);
        assert_eq!(i.verdict, Verdict::Supported);
        assert!(i.distro.as_deref().unwrap_or("").contains("Debian"), "{}", name);
        assert!(i.root_boot.iter().any(|r| r.kind == "kernel" && r.path == "/boot/vmlinuz-6.1-armmp"));
        assert!(i.root_boot.iter().any(|r| r.kind == "initrd"));
        assert!(i.bootloaders.iter().any(|b| b.name.contains("extlinux")), "{:?}", i.bootloaders);
    }
}

#[test]
fn create_vm_from_ext_image_uses_its_own_kernel() {
    let d = dir("extvm");
    let Some(img) = make_ext(&d, "root", &["-L", "armroot"], 64) else { return };
    let store = armbox::store::Store::at(d.join("home")).unwrap();
    let o = armbox::vm::CreateOpts { name: "e".into(), image: img.clone(), backend: "auto".into(), accel: "auto".into(), pi_machine: "auto".into(), ..Default::default() };
    let before = armbox::sha256::hex_of_file(&img).unwrap();
    let c = armbox::vm::create(&store, &o).unwrap();
    assert_eq!((c.arch.as_str(), c.machine.as_str(), c.boot_mode.as_str()), ("armv7", "virt", "kernel"));
    assert_eq!(std::fs::read(c.kernel.as_ref().unwrap()).unwrap(), b"\x00kernel-bytes");
    assert_eq!(std::fs::read(c.initrd.as_ref().unwrap()).unwrap(), vec![7u8; 5000]);
    assert!(c.cmdline.contains("root=/dev/vda"), "{}", c.cmdline);
    assert_eq!(armbox::sha256::hex_of_file(&img).unwrap(), before, "original untouched");
}

// ---------------------------------------------------------------- FAT12 / FAT16 (synthetic; no mkfs.fat here)
fn fat_small(bits: u8, total: u32, spc: u8, files: &[(&str, &[u8])]) -> Vec<u8> {
    let (reserved, nfats, root_ents) = (1u32, 2u32, if bits == 12 { 224u32 } else { 512 });
    let clusters_est = total / spc as u32;
    let fatsz = if bits == 12 { (clusters_est * 3 / 2).div_ceil(512) + 1 } else { (clusters_est * 2).div_ceil(512) + 1 };
    let root_sectors = root_ents * 32 / 512;
    let data_start = reserved + nfats * fatsz + root_sectors;
    let mut img = vec![0u8; total as usize * 512];
    img[11..13].copy_from_slice(&512u16.to_le_bytes());
    img[13] = spc;
    img[14..16].copy_from_slice(&(reserved as u16).to_le_bytes());
    img[16] = nfats as u8;
    img[17..19].copy_from_slice(&(root_ents as u16).to_le_bytes());
    img[19..21].copy_from_slice(&(total as u16).to_le_bytes());
    img[21] = 0xF8;
    img[22..24].copy_from_slice(&(fatsz as u16).to_le_bytes());
    img[54..62].copy_from_slice(if bits == 12 { b"FAT12   " } else { b"FAT16   " });
    img[510] = 0x55;
    img[511] = 0xAA;
    let fat_at = (reserved * 512) as usize;
    let set = |img: &mut Vec<u8>, c: u32, v: u32| {
        for copy in 0..nfats as usize {
            let base = fat_at + copy * fatsz as usize * 512;
            if bits == 16 {
                img[base + c as usize * 2..base + c as usize * 2 + 2].copy_from_slice(&(v as u16).to_le_bytes());
            } else {
                let o = base + (c + c / 2) as usize;
                let cur = u16::from_le_bytes([img[o], img[o + 1]]);
                let nv = if c & 1 == 1 { (cur & 0x000F) | ((v as u16) << 4) } else { (cur & 0xF000) | v as u16 };
                img[o..o + 2].copy_from_slice(&nv.to_le_bytes());
            }
        }
    };
    let eoc = if bits == 16 { 0xFFFF } else { 0xFFF };
    let csz = spc as usize * 512;
    let mut next_cluster = 2u32;
    let mut alloc = |img: &mut Vec<u8>, data: &[u8]| -> u32 {
        let n = data.len().div_ceil(csz).max(1) as u32;
        let first = next_cluster;
        for k in 0..n {
            let c = first + k;
            set(img, c, if k + 1 == n { eoc } else { c + 1 });
            let o = (data_start as usize) * 512 + (c as usize - 2) * csz;
            let chunk = &data[(k as usize * csz).min(data.len())..((k as usize + 1) * csz).min(data.len())];
            img[o..o + chunk.len()].copy_from_slice(chunk);
        }
        next_cluster += n;
        first
    };
    let ent = |name: &str, attr: u8, cl: u32, size: u32| -> [u8; 32] {
        let (b, e) = name.split_once('.').unwrap_or((name, ""));
        let mut r = [0u8; 32];
        r[0..8].copy_from_slice(format!("{:<8}", b).as_bytes());
        r[8..11].copy_from_slice(format!("{:<3}", e).as_bytes());
        r[11] = attr;
        r[26..28].copy_from_slice(&(cl as u16).to_le_bytes());
        r[28..32].copy_from_slice(&size.to_le_bytes());
        r
    };
    set(&mut img, 0, 0xFF8);
    set(&mut img, 1, eoc);
    let mut root = Vec::new();
    for (n, d) in files {
        let c = alloc(&mut img, d);
        root.extend_from_slice(&ent(n, 0x20, c, d.len() as u32));
    }
    let inner = ent("INNER.TXT", 0x20, 0, 0);
    let mut sub = Vec::new();
    let c = alloc(&mut img, b"inner file");
    let mut e = inner;
    e[26..28].copy_from_slice(&(c as u16).to_le_bytes());
    e[28..32].copy_from_slice(&10u32.to_le_bytes());
    sub.extend_from_slice(&e);
    let sc = alloc(&mut img, &sub);
    root.extend_from_slice(&ent("SUB", 0x10, sc, 0));
    let ro = ((reserved + nfats * fatsz) * 512) as usize;
    img[ro..ro + root.len()].copy_from_slice(&root);
    img
}

#[test]
fn fat12_and_fat16_are_readable() {
    let d = dir("fat16");
    let big: Vec<u8> = (0..30000u32).map(|i| (i % 251) as u8).collect();
    for (bits, total, spc, name) in [(16u8, 16384u32, 2u8, "fat16.img"), (12, 2880, 1, "fat12.img")] {
        let img = fat_small(bits, total, spc, &[("KERNEL7.IMG", &big), ("CMDLINE.TXT", b"root=/dev/mmcblk0p2 rootwait")]);
        let p = d.join(name);
        std::fs::write(&p, &img).unwrap();
        let src = armbox::util::Src::open(&p).unwrap();
        let f = armbox::image::fat::Fat32::open(&src, 0).expect(name);
        assert_eq!(f.fat_bits(), bits, "{}", name);
        let e = f.find("kernel7.img").unwrap();
        assert_eq!(f.read_file(&e, 1 << 20), big, "{}: multi-cluster file", name);
        assert_eq!(f.read_file(&f.find("CMDLINE.TXT").unwrap(), 100), b"root=/dev/mmcblk0p2 rootwait");
        assert_eq!(f.read_file(&f.find("SUB/INNER.TXT").unwrap(), 100), b"inner file");
        assert!(f.find("nothere").is_none());
        let i = image::inspect(&p).unwrap();
        assert_eq!(i.partitions[0].fs.as_deref(), Some(if bits == 16 { "fat16" } else { "fat12" }));
    }
}

// ---------------------------------------------------------------- SquashFS reader (SYNTHETIC writer: no mksquashfs here)
enum SqNode {
    Dir(Vec<(String, SqNode)>),
    File(Vec<u8>),
    Link(String),
}

fn sq_encode(comp: &str, data: &[u8]) -> (Vec<u8>, bool) {
    use std::io::Write;
    let run = |cmd: &str, args: &[&str]| -> Vec<u8> {
        let mut c = Command::new(cmd).args(args).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap();
        let mut si = c.stdin.take().unwrap();
        let d = data.to_vec();
        let t = std::thread::spawn(move || si.write_all(&d).unwrap());
        let out = c.wait_with_output().unwrap().stdout;
        t.join().unwrap();
        out
    };
    match comp {
        "none" => (data.to_vec(), true),
        "gzip" => {
            let g = run("gzip", &["-c", "-n"]);
            let mut z = vec![0x78, 0x9c];
            z.extend_from_slice(&g[10..g.len() - 8]);
            z.extend_from_slice(&[0, 0, 0, 0]); // adler32 is not verified by ArmBox
            (z, false)
        }
        _ => (run("xz", &["-c", "--format=xz"]), false),
    }
}

fn squashfs_build(root: &SqNode, comp: &str, bs: usize) -> Vec<u8> {
    // pass 1: flatten (path order, depth-first), assign inode numbers
    struct Item<'a> { node: &'a SqNode, inum: u32, children: Vec<usize> }
    fn walk<'a>(n: &'a SqNode, items: &mut Vec<Item<'a>>) -> usize {
        let id = items.len();
        items.push(Item { node: n, inum: 0, children: vec![] });
        if let SqNode::Dir(ch) = n {
            let mut sorted: Vec<&(String, SqNode)> = ch.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            let ids: Vec<usize> = sorted.iter().map(|(_, c)| walk(c, items)).collect();
            items[id].children = ids;
        }
        id
    }
    let mut items = Vec::new();
    walk(root, &mut items);
    for (i, it) in items.iter_mut().enumerate() {
        it.inum = i as u32 + 1;
    }
    // data area
    let mut body: Vec<u8> = Vec::new();
    let data_base = 96usize;
    let mut file_info: std::collections::HashMap<usize, (u64, Vec<u32>, u32, u32)> = Default::default(); // start, block words, frag idx, frag off
    let mut frag_buf: Vec<u8> = Vec::new();
    let mut frag_pending: Vec<(usize, usize)> = Vec::new();
    for (id, it) in items.iter().enumerate() {
        if let SqNode::File(d) = it.node {
            let start = (data_base + body.len()) as u64;
            let mut words = Vec::new();
            let full = d.len() / bs;
            for b in 0..full {
                let (enc, raw) = sq_encode(comp, &d[b * bs..(b + 1) * bs]);
                // squashfs stores a block uncompressed when compression does not help; keep it simple: as encoded
                words.push(enc.len() as u32 | if raw { 1 << 24 } else { 0 });
                body.extend_from_slice(&enc);
            }
            let tail = &d[full * bs..];
            let (fi, fo) = if tail.is_empty() { (0xFFFF_FFFFu32, 0u32) } else {
                frag_pending.push((id, frag_buf.len()));
                let fo = frag_buf.len() as u32;
                frag_buf.extend_from_slice(tail);
                (0, fo)
            };
            file_info.insert(id, (start, words, fi, fo));
        }
    }
    let mut frag_entry = None;
    if !frag_buf.is_empty() {
        let start = (data_base + body.len()) as u64;
        let (enc, raw) = sq_encode(comp, &frag_buf);
        frag_entry = Some((start, enc.len() as u32 | if raw { 1 << 24 } else { 0 }));
        body.extend_from_slice(&enc);
    }
    // inode sizes
    let isize_of = |it: &Item, id: usize| -> usize {
        match it.node {
            SqNode::Dir(_) => 16 + 16,
            SqNode::File(_) => 16 + 16 + file_info[&id].1.len() * 4,
            SqNode::Link(t) => 16 + 8 + t.len(),
        }
    };
    let mut ioff = vec![0usize; items.len()];
    let mut acc = 0;
    for (id, it) in items.iter().enumerate() {
        ioff[id] = acc;
        acc += isize_of(it, id);
    }
    // directory table
    let mut dir_off = vec![0usize; items.len()];
    let mut dir_len = vec![0usize; items.len()];
    let mut dtab: Vec<u8> = Vec::new();
    for (id, it) in items.iter().enumerate() {
        let SqNode::Dir(ch) = it.node else { continue };
        let mut names: Vec<&String> = ch.iter().map(|c| &c.0).collect();
        names.sort();
        dir_off[id] = dtab.len();
        if !it.children.is_empty() {
            let base_inum = items[it.children[0]].inum;
            dtab.extend_from_slice(&((it.children.len() - 1) as u32).to_le_bytes());
            dtab.extend_from_slice(&0u32.to_le_bytes());
            dtab.extend_from_slice(&base_inum.to_le_bytes());
            for (k, &c) in it.children.iter().enumerate() {
                let ty: u16 = match items[c].node { SqNode::Dir(_) => 1, SqNode::File(_) => 2, SqNode::Link(_) => 3 };
                dtab.extend_from_slice(&(ioff[c] as u16).to_le_bytes());
                dtab.extend_from_slice(&((items[c].inum as i64 - base_inum as i64) as i16).to_le_bytes());
                dtab.extend_from_slice(&ty.to_le_bytes());
                dtab.extend_from_slice(&((names[k].len() - 1) as u16).to_le_bytes());
                dtab.extend_from_slice(names[k].as_bytes());
            }
        }
        dir_len[id] = dtab.len() - dir_off[id];
    }
    // inode table
    let mut itab: Vec<u8> = Vec::new();
    for (id, it) in items.iter().enumerate() {
        let (ty, mode): (u16, u16) = match it.node { SqNode::Dir(_) => (1, 0o755), SqNode::File(_) => (2, 0o644), SqNode::Link(_) => (3, 0o777) };
        itab.extend_from_slice(&ty.to_le_bytes());
        itab.extend_from_slice(&mode.to_le_bytes());
        itab.extend_from_slice(&[0u8; 4]);
        itab.extend_from_slice(&0u32.to_le_bytes());
        itab.extend_from_slice(&it.inum.to_le_bytes());
        match it.node {
            SqNode::Dir(_) => {
                itab.extend_from_slice(&0u32.to_le_bytes());
                itab.extend_from_slice(&2u32.to_le_bytes());
                itab.extend_from_slice(&((dir_len[id] + 3) as u16).to_le_bytes());
                itab.extend_from_slice(&(dir_off[id] as u16).to_le_bytes());
                itab.extend_from_slice(&1u32.to_le_bytes());
            }
            SqNode::File(d) => {
                let (start, words, fi, fo) = &file_info[&id];
                itab.extend_from_slice(&(*start as u32).to_le_bytes());
                itab.extend_from_slice(&fi.to_le_bytes());
                itab.extend_from_slice(&fo.to_le_bytes());
                itab.extend_from_slice(&(d.len() as u32).to_le_bytes());
                for w in words {
                    itab.extend_from_slice(&w.to_le_bytes());
                }
            }
            SqNode::Link(t) => {
                itab.extend_from_slice(&1u32.to_le_bytes());
                itab.extend_from_slice(&(t.len() as u32).to_le_bytes());
                itab.extend_from_slice(t.as_bytes());
            }
        }
    }
    assert!(itab.len() < 8192 && dtab.len() < 8192);
    let meta = |d: &[u8]| -> Vec<u8> {
        let (enc, raw) = sq_encode(comp, d);
        let mut o = (enc.len() as u16 | if raw { 0x8000 } else { 0 }).to_le_bytes().to_vec();
        o.extend_from_slice(&enc);
        o
    };
    let mut out = vec![0u8; data_base];
    out.extend_from_slice(&body);
    let inode_table = out.len() as u64;
    out.extend_from_slice(&meta(&itab));
    let dir_table = out.len() as u64;
    out.extend_from_slice(&meta(&dtab));
    let mut frag_table = u64::MAX;
    if let Some((start, word)) = frag_entry {
        let mut e = Vec::new();
        e.extend_from_slice(&start.to_le_bytes());
        e.extend_from_slice(&word.to_le_bytes());
        e.extend_from_slice(&0u32.to_le_bytes());
        let mb = out.len() as u64;
        out.extend_from_slice(&meta(&e));
        frag_table = out.len() as u64;
        out.extend_from_slice(&mb.to_le_bytes());
    }
    let sb = &mut out[0..96];
    sb[0..4].copy_from_slice(&0x7371_7368u32.to_le_bytes());
    sb[4..8].copy_from_slice(&(items.len() as u32).to_le_bytes());
    sb[12..16].copy_from_slice(&(bs as u32).to_le_bytes());
    sb[16..20].copy_from_slice(&(frag_entry.is_some() as u32).to_le_bytes());
    sb[20..22].copy_from_slice(&(match comp { "gzip" => 1u16, "xz" => 4, _ => 1 }).to_le_bytes());
    sb[22..24].copy_from_slice(&(bs.trailing_zeros() as u16).to_le_bytes());
    sb[26..28].copy_from_slice(&1u16.to_le_bytes());
    sb[28..30].copy_from_slice(&4u16.to_le_bytes());
    sb[32..40].copy_from_slice(&0u64.to_le_bytes()); // root inode: block 0, offset 0 (root is item 0)
    let total = out.len() as u64;
    out[40..48].copy_from_slice(&total.to_le_bytes());
    out[64..72].copy_from_slice(&inode_table.to_le_bytes());
    out[72..80].copy_from_slice(&dir_table.to_le_bytes());
    out[80..88].copy_from_slice(&frag_table.to_le_bytes());
    out[88..96].copy_from_slice(&u64::MAX.to_le_bytes());
    out
}

#[test]
fn squashfs_contents_readable_gzip_xz_and_raw() {
    use armbox::image::rootfs::RootFs;
    let d = dir("sqread");
    let src7 = d.join("v7.s");
    std::fs::write(&src7, ".cpu cortex-a8\n.arch armv7-a\n.text\nnop\n").unwrap();
    let elf = d.join("v7.o");
    Command::new("llvm-mc").args(["-triple=armv7-linux-gnueabihf", "-filetype=obj"]).arg(&src7).arg("-o").arg(&elf).status().unwrap();
    let elf = std::fs::read(&elf).unwrap();
    let kernel: Vec<u8> = (0..10000u32).map(|i| (i * 7 % 253) as u8).collect();
    let tree = SqNode::Dir(vec![
        ("etc".into(), SqNode::Dir(vec![("os-release".into(), SqNode::File(b"PRETTY_NAME=\"Alpine Linux v3.20\"\n".to_vec()))])),
        ("bin".into(), SqNode::Dir(vec![("busybox".into(), SqNode::File(elf.clone())), ("sh".into(), SqNode::Link("busybox".into()))])),
        ("boot".into(), SqNode::Dir(vec![("vmlinuz-lts".into(), SqNode::File(kernel.clone())), ("extlinux".into(), SqNode::Dir(vec![("extlinux.conf".into(), SqNode::File(b"x".to_vec()))]))])),
    ]);
    for comp in ["none", "gzip", "xz"] {
        if comp == "xz" && !tool("xz") {
            eprintln!("SKIPPED squashfs-xz: xz missing");
            continue;
        }
        let img = squashfs_build(&tree, comp, 4096);
        let p = d.join(format!("root-{}.squashfs", comp));
        std::fs::write(&p, &img).unwrap();
        let src = armbox::util::Src::open(&p).unwrap();
        let sq = armbox::image::squashfs::Squash::open(&src, 0).unwrap();
        assert_eq!(sq.read_path("/etc/os-release", 4096).unwrap(), b"PRETTY_NAME=\"Alpine Linux v3.20\"\n", "{}", comp);
        assert_eq!(sq.read_path("/bin/sh", 1 << 20).unwrap(), elf, "{}: symlink + fragment-only file", comp);
        assert_eq!(sq.read_path("/boot/vmlinuz-lts", 1 << 20).unwrap(), kernel, "{}: 2 blocks + fragment tail", comp);
        let mut names = sq.list_names("/boot").unwrap();
        names.sort();
        assert_eq!(names, vec!["extlinux", "vmlinuz-lts"]);
        assert!(sq.read_path("/nothere", 10).is_none() && sq.exists("/boot/extlinux"));
        let i = image::inspect(&p).unwrap();
        assert_eq!(i.arch, Arch::Armv7, "{}: {}", comp, i);
        assert!(i.distro.as_deref().unwrap_or("").contains("Alpine"));
        assert!(i.root_boot.iter().any(|r| r.kind == "kernel" && r.path == "/boot/vmlinuz-lts"));
        assert!(i.bootloaders.iter().any(|b| b.name.contains("extlinux")));
    }
    // an unsupported compression is reported, never guessed
    let mut img = squashfs_build(&tree, "none", 4096);
    img[20..22].copy_from_slice(&5u16.to_le_bytes()); // lz4
    let p = d.join("lz4.squashfs");
    std::fs::write(&p, &img).unwrap();
    let src = armbox::util::Src::open(&p).unwrap();
    let sq = armbox::image::squashfs::Squash::open(&src, 0).unwrap();
    assert_eq!(sq.compression(), "lz4");
}

// ---------------------------------------------------------------- EROFS reader (SYNTHETIC writer: no mkfs.erofs here)
// Offsets follow the Linux erofs_fs.h layout as recalled; verified only against this writer.
fn erofs_build() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let bs = 4096usize;
    let kernel: Vec<u8> = (0..9000u32).map(|i| (i * 13 % 251) as u8).collect();
    let chunked: Vec<u8> = (0..8192u32).map(|i| (i % 97) as u8).collect();
    // meta area starts at block 1; data area after block 8. nid = (byte offset in meta area) / 32
    let mut img = vec![0u8; 24 * bs];
    let meta = bs;
    let mut cur = 0usize;
    let mut data_blk = 8usize;
    let mut alloc_data = |img: &mut Vec<u8>, d: &[u8]| -> usize {
        let b = data_blk;
        img[b * bs..b * bs + d.len()].copy_from_slice(d);
        data_blk += d.len().div_ceil(bs).max(1);
        b
    };
    // helper: write a compact inode, returns nid
    let inode = |img: &mut Vec<u8>, cur: &mut usize, mode: u16, layout: u16, size: u32, iu: u32, inline: &[u8]| -> u64 {
        let o = meta + *cur;
        img[o..o + 2].copy_from_slice(&(layout << 1).to_le_bytes());
        img[o + 4..o + 6].copy_from_slice(&mode.to_le_bytes());
        img[o + 8..o + 12].copy_from_slice(&size.to_le_bytes());
        img[o + 16..o + 20].copy_from_slice(&iu.to_le_bytes());
        img[o + 32..o + 32 + inline.len()].copy_from_slice(inline);
        let nid = (*cur / 32) as u64;
        *cur += (32 + inline.len()).div_ceil(32) * 32;
        nid
    };
    let dirblock = |ents: &[(&str, u64, u8)]| -> Vec<u8> {
        let mut b = vec![0u8; 4096];
        let n = ents.len();
        let mut no = n * 12;
        for (k, (name, nid, ft)) in ents.iter().enumerate() {
            b[k * 12..k * 12 + 8].copy_from_slice(&nid.to_le_bytes());
            b[k * 12 + 8..k * 12 + 10].copy_from_slice(&(no as u16).to_le_bytes());
            b[k * 12 + 10] = *ft;
            b[no..no + name.len()].copy_from_slice(name.as_bytes());
            no += name.len();
        }
        b
    };
    let elf = {
        let mut e = vec![0u8; 700];
        e[0..4].copy_from_slice(b"\x7fELF");
        e[4] = 1;
        e[5] = 1;
        e[16..18].copy_from_slice(&1u16.to_le_bytes());
        e[18..20].copy_from_slice(&40u16.to_le_bytes());
        e
    };
    // files first (so directory blocks know their nids)
    let os = b"PRETTY_NAME=\"Buildroot 2024\"\n".to_vec();
    let b = alloc_data(&mut img, &os);
    let n_os = inode(&mut img, &mut cur, 0o100644, 0, os.len() as u32, b as u32, &[]); // FLAT_PLAIN
    let n_elf = inode(&mut img, &mut cur, 0o100755, 2, elf.len() as u32, 0, &elf); // FLAT_INLINE, no full blocks
    let kb = alloc_data(&mut img, &kernel[..8192]);
    let n_k = inode(&mut img, &mut cur, 0o100644, 2, kernel.len() as u32, kb as u32, &kernel[8192..]); // 2 blocks + inline tail
    // chunk-based file: chunkbits = blkbits (iu low bits 0); 2 chunks, 4-byte block addresses
    let c0 = alloc_data(&mut img, &chunked[..4096]);
    let c1 = alloc_data(&mut img, &chunked[4096..]);
    let mut tab = Vec::new();
    tab.extend_from_slice(&(c0 as u32).to_le_bytes());
    tab.extend_from_slice(&(c1 as u32).to_le_bytes());
    let n_c = inode(&mut img, &mut cur, 0o100644, 4, chunked.len() as u32, 0, &tab);
    let n_sh = inode(&mut img, &mut cur, 0o120777, 2, 7, 0, b"busybox");
    // directories (FLAT_PLAIN data blocks)
    let mk_dir = |img: &mut Vec<u8>, cur: &mut usize, alloc: &mut dyn FnMut(&mut Vec<u8>, &[u8]) -> usize, ents: &[(&str, u64, u8)]| -> u64 {
        let blk = dirblock(ents);
        let b = alloc(img, &blk);
        let o = meta + *cur;
        img[o..o + 2].copy_from_slice(&0u16.to_le_bytes());
        img[o + 4..o + 6].copy_from_slice(&0o040755u16.to_le_bytes());
        img[o + 8..o + 12].copy_from_slice(&4096u32.to_le_bytes());
        img[o + 16..o + 20].copy_from_slice(&(b as u32).to_le_bytes());
        let nid = (*cur / 32) as u64;
        *cur += 32;
        nid
    };
    let mut al = |img: &mut Vec<u8>, d: &[u8]| -> usize {
        let b = data_blk;
        img[b * bs..b * bs + d.len()].copy_from_slice(d);
        data_blk += d.len().div_ceil(bs).max(1);
        b
    };
    let n_etc = mk_dir(&mut img, &mut cur, &mut al, &[("os-release", n_os, 1)]);
    let n_bin = mk_dir(&mut img, &mut cur, &mut al, &[("busybox", n_elf, 1), ("sh", n_sh, 7)]);
    let n_boot = mk_dir(&mut img, &mut cur, &mut al, &[("Image", n_c, 1), ("vmlinuz-rpi", n_k, 1)]);
    let n_root = mk_dir(&mut img, &mut cur, &mut al, &[("bin", n_bin, 2), ("boot", n_boot, 2), ("etc", n_etc, 2)]);
    let sb = 1024;
    img[sb..sb + 4].copy_from_slice(&0xE0F5_E1E2u32.to_le_bytes());
    img[sb + 12] = 12;
    img[sb + 14..sb + 16].copy_from_slice(&(n_root as u16).to_le_bytes());
    img[sb + 36..sb + 40].copy_from_slice(&24u32.to_le_bytes());
    img[sb + 40..sb + 44].copy_from_slice(&1u32.to_le_bytes());
    img[sb + 64..sb + 71].copy_from_slice(b"erofsrt");
    (img, kernel, chunked)
}

#[test]
fn erofs_contents_readable() {
    use armbox::image::rootfs::RootFs;
    let d = dir("erofsread");
    let (img, kernel, chunked) = erofs_build();
    let p = d.join("root.erofs");
    std::fs::write(&p, &img).unwrap();
    let src = armbox::util::Src::open(&p).unwrap();
    let e = armbox::image::erofs::Erofs::open(&src, 0).unwrap();
    assert_eq!(e.label, "erofsrt");
    assert_eq!(e.read_path("/etc/os-release", 100).unwrap(), b"PRETTY_NAME=\"Buildroot 2024\"\n");
    assert_eq!(e.read_path("/boot/vmlinuz-rpi", 1 << 20).unwrap(), kernel, "flat-inline: 2 blocks + inline tail");
    assert_eq!(e.read_path("/boot/Image", 1 << 20).unwrap(), chunked, "chunk-based");
    assert_eq!(e.read_path("/bin/sh", 4096).unwrap().len(), 700, "symlink -> inline file");
    let mut n = e.list_names("/boot").unwrap();
    n.sort();
    assert_eq!(n, vec!["Image", "vmlinuz-rpi"]);
    assert!(e.read_path("/nope", 10).is_none());
    let i = image::inspect(&p).unwrap();
    assert_eq!(i.arch, Arch::Arm32, "{}", i);
    assert!(i.distro.as_deref().unwrap_or("").contains("Buildroot"));
    assert!(i.root_boot.iter().any(|r| r.path == "/boot/vmlinuz-rpi"));
}

// ---------------------------------------------------------------- Btrfs reader (SYNTHETIC writer: no mkfs.btrfs here)
fn bt_key(o: &mut Vec<u8>, obj: u64, ty: u8, off: u64) {
    o.extend_from_slice(&obj.to_le_bytes());
    o.push(ty);
    o.extend_from_slice(&off.to_le_bytes());
}
type BtItem = ((u64, u8, u64), Vec<u8>);
fn bt_leaf(ns: usize, items: &[BtItem]) -> Vec<u8> {
    let mut b = vec![0u8; ns];
    b[96..100].copy_from_slice(&(items.len() as u32).to_le_bytes());
    let mut end = ns - 101; // data offsets are relative to the end of the 101-byte header
    for (i, (k, d)) in items.iter().enumerate() {
        end -= d.len();
        let mut kb = Vec::new();
        bt_key(&mut kb, k.0, k.1, k.2);
        let o = 101 + i * 25;
        b[o..o + 17].copy_from_slice(&kb);
        b[o + 17..o + 21].copy_from_slice(&(end as u32).to_le_bytes());
        b[o + 21..o + 25].copy_from_slice(&(d.len() as u32).to_le_bytes());
        b[101 + end..101 + end + d.len()].copy_from_slice(d);
    }
    b
}
fn bt_dir(name: &str, child: u64, ty: u8) -> Vec<u8> {
    let mut d = Vec::new();
    bt_key(&mut d, child, 1, 0);
    d.extend_from_slice(&0u64.to_le_bytes());
    d.extend_from_slice(&0u16.to_le_bytes());
    d.extend_from_slice(&(name.len() as u16).to_le_bytes());
    d.push(ty);
    d.extend_from_slice(name.as_bytes());
    d
}
fn bt_inode(size: u64, mode: u32) -> Vec<u8> {
    let mut d = vec![0u8; 160];
    d[16..24].copy_from_slice(&size.to_le_bytes());
    d[52..56].copy_from_slice(&mode.to_le_bytes());
    d
}
fn bt_inline(data: &[u8], comp: u8) -> Vec<u8> {
    let mut d = vec![0u8; 21];
    d[8..16].copy_from_slice(&(data.len() as u64).to_le_bytes());
    d[16] = comp;
    d.extend_from_slice(data);
    d
}

fn btrfs_build() -> (Vec<u8>, Vec<u8>) {
    let ns = 16384usize;
    let (lbase, pbase) = (0x100_0000u64, 0x10_0000u64);
    let kernel: Vec<u8> = (0..10000u32).map(|i| (i * 11 % 249) as u8).collect();
    let mut img = vec![0u8; 2 << 20];
    let chunk_item = {
        let mut c = vec![0u8; 48 + 32];
        c[0..8].copy_from_slice(&(64u64 << 20).to_le_bytes());
        c[24..32].copy_from_slice(&1u64.to_le_bytes()); // data type, SINGLE
        c[44..46].copy_from_slice(&1u16.to_le_bytes());
        c[48 + 8..48 + 16].copy_from_slice(&pbase.to_le_bytes());
        c
    };
    let put = |img: &mut Vec<u8>, logical: u64, b: &[u8]| {
        let p = (logical - lbase + pbase) as usize;
        img[p..p + b.len()].copy_from_slice(b);
    };
    // chunk tree leaf (also in sys_chunk_array)
    put(&mut img, lbase, &bt_leaf(ns, &[((256, 228, lbase), chunk_item.clone())]));
    // fs tree: root dir 256 {etc/, bin/, boot/}, files
    let elf = { let mut e = vec![0u8; 300]; e[0..4].copy_from_slice(b"\x7fELF"); e[4] = 1; e[5] = 1; e[16..18].copy_from_slice(&1u16.to_le_bytes()); e[18..20].copy_from_slice(&40u16.to_le_bytes()); e };
    let os = b"PRETTY_NAME=\"openSUSE Tumbleweed ARM\"\n".to_vec();
    let kext = lbase + 0x10000; // regular extent for the kernel
    let mut reg = vec![0u8; 53];
    reg[8..16].copy_from_slice(&(kernel.len() as u64).to_le_bytes());
    reg[20] = 1;
    reg[21..29].copy_from_slice(&kext.to_le_bytes());
    reg[29..37].copy_from_slice(&(kernel.len() as u64).to_le_bytes());
    reg[45..53].copy_from_slice(&(kernel.len() as u64).to_le_bytes());
    let items: Vec<BtItem> = vec![
        ((256, 1, 0), bt_inode(0, 0o040755)),
        ((256, 84, 1), bt_dir("etc", 257, 2)),
        ((256, 84, 2), bt_dir("bin", 259, 2)),
        ((256, 84, 3), bt_dir("boot", 262, 2)),
        ((257, 1, 0), bt_inode(0, 0o040755)),
        ((257, 84, 1), bt_dir("os-release", 258, 1)),
        ((258, 1, 0), bt_inode(os.len() as u64, 0o100644)),
        ((258, 108, 0), bt_inline(&os, 0)),
        ((259, 1, 0), bt_inode(0, 0o040755)),
        ((259, 84, 1), bt_dir("busybox", 260, 1)),
        ((259, 84, 2), bt_dir("sh", 261, 7)),
        ((260, 1, 0), bt_inode(elf.len() as u64, 0o100755)),
        ((260, 108, 0), bt_inline(&elf, 0)),
        ((261, 1, 0), bt_inode(7, 0o120777)),
        ((261, 108, 0), bt_inline(b"busybox", 0)),
        ((262, 1, 0), bt_inode(0, 0o040755)),
        ((262, 84, 1), bt_dir("vmlinuz-arm", 263, 1)),
        ((263, 1, 0), bt_inode(kernel.len() as u64, 0o100644)),
        ((263, 108, 0), reg),
    ];
    put(&mut img, lbase + 0x8000, &bt_leaf(ns, &items));
    put(&mut img, kext, &kernel);
    // root tree: ROOT_ITEM for FS tree (5) pointing at the leaf above
    let mut ri = vec![0u8; 439];
    ri[176..184].copy_from_slice(&(lbase + 0x8000).to_le_bytes());
    put(&mut img, lbase + 0x4000, &bt_leaf(ns, &[((5, 132, 0), ri)]));
    // superblock
    let sb = 0x10000;
    img[sb + 0x40..sb + 0x48].copy_from_slice(b"_BHRfS_M");
    img[sb + 0x50..sb + 0x58].copy_from_slice(&(lbase + 0x4000).to_le_bytes());
    img[sb + 0x58..sb + 0x60].copy_from_slice(&lbase.to_le_bytes());
    img[sb + 0x90..sb + 0x94].copy_from_slice(&4096u32.to_le_bytes());
    img[sb + 0x94..sb + 0x98].copy_from_slice(&(ns as u32).to_le_bytes());
    img[sb + 0x12b..sb + 0x12b + 6].copy_from_slice(b"btrfsr");
    let mut arr = Vec::new();
    bt_key(&mut arr, 256, 228, lbase);
    arr.extend_from_slice(&chunk_item);
    img[sb + 0xa0..sb + 0xa4].copy_from_slice(&(arr.len() as u32).to_le_bytes());
    img[sb + 0x32b..sb + 0x32b + arr.len()].copy_from_slice(&arr);
    (img, kernel)
}

#[test]
fn btrfs_contents_readable() {
    use armbox::image::rootfs::RootFs;
    let d = dir("btrfsread");
    let (img, kernel) = btrfs_build();
    let p = d.join("root.btrfs");
    std::fs::write(&p, &img).unwrap();
    let src = armbox::util::Src::open(&p).unwrap();
    let b = armbox::image::btrfs::Btrfs::open(&src, 0).unwrap();
    assert_eq!(b.label, "btrfsr");
    assert_eq!(b.read_path("/etc/os-release", 100).unwrap(), b"PRETTY_NAME=\"openSUSE Tumbleweed ARM\"\n");
    assert_eq!(b.read_path("/boot/vmlinuz-arm", 1 << 20).unwrap(), kernel, "regular extent");
    assert_eq!(b.read_path("/bin/sh", 4096).unwrap().len(), 300, "symlink -> inline");
    let mut n = b.list_names("/bin").unwrap();
    n.sort();
    assert_eq!(n, vec!["busybox", "sh"]);
    assert!(b.read_path("/nope", 5).is_none());
    let i = image::inspect(&p).unwrap();
    assert_eq!(i.arch, Arch::Arm32, "{}", i);
    assert!(i.distro.as_deref().unwrap_or("").contains("openSUSE"));
    assert!(i.root_boot.iter().any(|r| r.path == "/boot/vmlinuz-arm"));
}

#[test]
fn deb_with_initramfs_and_bare_cpio() {
    if !tool("ar") || !tool("cpio") || !tool("gzip") {
        eprintln!("SKIPPED: ar/cpio/gzip missing");
        return;
    }
    let d = dir("debcpio");
    let root = d.join("rootfs");
    std::fs::create_dir_all(root.join("bin")).unwrap();
    std::fs::write(d.join("v6.s"), ".cpu arm1176jzf-s\n.arch armv6\n.text\nnop\n").unwrap();
    Command::new("llvm-mc").args(["-triple=armv6-linux-gnueabi", "-filetype=obj"]).arg(d.join("v6.s")).arg("-o").arg(root.join("bin/busybox")).status().unwrap();
    std::fs::write(root.join("os-release-src"), "x").unwrap();
    // incompressible padding: the importer only treats an embedded initramfs as one above 1 KiB, and the size of
    // llvm-mc'"'"'s object file (hence of the gzip) differs between LLVM versions
    let pad: Vec<u8> = (0..4096u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
    std::fs::write(root.join("pad.bin"), pad).unwrap();
    std::fs::create_dir_all(root.join("etc")).unwrap();
    std::fs::write(root.join("etc/os-release"), "PRETTY_NAME=\"SliTaz test\"\n").unwrap();
    let sh = |c: &str| assert!(Command::new("sh").arg("-c").arg(c).current_dir(&d).status().unwrap().success(), "{}", c);
    sh("cd rootfs && find . | cpio -o -H newc 2>/dev/null | gzip -c > ../rootfs-base.gz");
    // bare initramfs
    let i = image::inspect(&d.join("rootfs-base.gz")).unwrap();
    assert_eq!(i.kind, Kind::Archive);
    assert_eq!(i.arch, Arch::Armv6, "{}", i);
    assert_eq!(i.distro.as_deref(), Some("SliTaz test"));
    assert_eq!(i.archive.as_ref().unwrap().format, "cpio");
    // .deb carrying it (renamed .bin like the real-world file)
    sh("mkdir -p pkg/boot/slitaz && cp rootfs-base.gz pkg/boot/slitaz/ && echo 'kernel=kernel.img' > pkg/boot/slitaz/config.txt && (cd pkg && tar czf ../data.tar.gz .) && mkdir -p ctl && printf 'Package: slitaz\\nVersion: 1\\nArchitecture: armhf\\n' > ctl/control && (cd ctl && tar czf ../control.tar.gz control) && echo 2.0 > debian-binary && rm -f pkg.bin && ar rc pkg.bin debian-binary control.tar.gz data.tar.gz");
    let i = image::inspect(&d.join("pkg.bin")).unwrap();
    let a = i.archive.as_ref().unwrap();
    assert_eq!((a.format, i.arch), ("deb", Arch::Armv6), "{}", i);
    assert_eq!(a.initramfs.len(), 1);
    assert!(a.package.as_deref().unwrap_or("").contains("armhf"), "{:?}", a.package);
    assert!(a.boot_files.iter().any(|f| f.ends_with("config.txt")));
}

#[test]
fn boot_sets_are_configured_from_sibling_files() {
    use armbox::dtb::synthetic;
    let d = dir("bootset");
    let kernel = arm64_kernel();
    // --- Raspberry Pi 3 set: kernel8.img + config.txt (initramfs) + cmdline.txt + dtb  -> raspi3b, nothing passed by hand
    let pi = d.join("pi");
    std::fs::create_dir_all(&pi).unwrap();
    std::fs::write(pi.join("kernel8.img"), &kernel).unwrap();
    std::fs::write(pi.join("initramfs.img"), b"INITRD-BYTES").unwrap();
    std::fs::write(pi.join("config.txt"), "arm_64bit=1\nkernel=kernel8.img\ninitramfs initramfs.img followkernel\n").unwrap();
    std::fs::write(pi.join("cmdline.txt"), "console=tty1 loglevel=3 quiet\n").unwrap();
    std::fs::write(pi.join("bcm2837-rpi-3-b.dtb"), synthetic("Raspberry Pi 3 Model B", &["raspberrypi,3-model-b", "brcm,bcm2837"], "arm,cortex-a53")).unwrap();
    let store = armbox::store::Store::at(d.join("home")).unwrap();
    let mk = |n: &str, img: &Path| armbox::vm::CreateOpts { name: n.into(), image: img.to_path_buf(), backend: "auto".into(), accel: "auto".into(), pi_machine: "auto".into(), ..Default::default() };
    let c = armbox::vm::create(&store, &mk("pi", &pi.join("kernel8.img"))).unwrap();
    assert_eq!((c.machine.as_str(), c.cpus, c.memory_mb), ("raspi3b", 4, 1024));
    assert_eq!(std::fs::read(c.initrd.as_ref().unwrap()).unwrap(), b"INITRD-BYTES");
    assert!(c.initrd.as_ref().unwrap().starts_with(store.vm_dir("pi")), "initramfs is copied into the VM dir (no dangling relative path)");
    assert!(c.dtb.is_some() && c.cmdline.contains("console=ttyAMA0,115200") && !c.cmdline.contains("tty1"), "{}", c.cmdline);
    // --- Orange Pi (Allwinner H618) set with extlinux.conf: QEMU has no such board -> generic virt, consoles mapped
    let op = d.join("opi");
    std::fs::create_dir_all(op.join("extlinux")).unwrap();
    std::fs::write(op.join("Image"), &kernel).unwrap();
    std::fs::write(op.join("rd.img"), b"RD").unwrap();
    std::fs::write(op.join("board.dtb"), synthetic("OrangePi Zero 2W", &["xunlong,orangepi-zero2w", "allwinner,sun50i-h618"], "arm,cortex-a53")).unwrap();
    std::fs::write(op.join("extlinux/extlinux.conf"), "label X\n    kernel /Image\n    fdt /board.dtb\n    initrd /rd.img\n    append console=ttyS0,115200 console=tty1 quiet\n").unwrap();
    let c = armbox::vm::create(&store, &mk("opi", &op.join("Image"))).unwrap();
    assert_eq!(c.machine, "virt");
    assert!(c.dtb.is_none(), "the board's device tree must not be handed to the generic virt machine");
    assert_eq!(std::fs::read(c.initrd.as_ref().unwrap()).unwrap(), b"RD");
    assert_eq!(c.cmdline, "quiet console=ttyAMA0");
    // explicit options always win over the hints
    let mut o = mk("opi2", &op.join("Image"));
    o.cmdline = Some("root=/dev/ram0".into());
    assert_eq!(armbox::vm::create(&store, &o).unwrap().cmdline, "root=/dev/ram0");
}
