//! ArmBox 0.7.5: turns "whatever the user has" into a rootfs directory for the proot backend.
//! Recognised by content (never by file name): tar (ustar/GNU/pax/v7), cpio (newc/odc), zip (stored/deflate, zip64),
//! gzip/xz (built in) and bzip2/zstd (system tool) around any of these, ext2/3/4 and SquashFS images, raw disk images
//! with MBR/GPT (the root partition is picked), qcow2/VHD/VHDX/VMDK(sparse) disks, Docker `save` and OCI image layouts
//! (layers applied in order, whiteouts honoured), and plain directories.
//! Not supported (clear error): 7z/rar, ISO9660, btrfs/erofs/xfs/ntfs/FAT images, encrypted zip, BCJ-filtered xz.
use crate::image::disk::{probe_fs, read_layout};
use crate::image::ext::Ext;
use crate::image::rootfs::{Item, RootFs, Sink};
use crate::image::squashfs::Squash;
use crate::image::vdisk::{open_any, Container};
use crate::proot::*;
use crate::util::*;
use std::fs;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const MAX_DEPTH: u32 = 5;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Kind {
    Tar,
    Cpio,
    Zip,
    Image,
    Gzip,
    Xz,
    Bzip2,
    Zstd,
    Iso,
    SevenZip,
    Rar,
    Unknown,
}

fn tar_header_ok(h: &[u8]) -> bool {
    if h.len() < 512 || h.iter().take(512).all(|&b| b == 0) {
        return false;
    }
    let Ok(want) = crate::vmops::parse_oct(&h[148..156]) else { return false };
    let mut sum = 0u64;
    for (i, &b) in h[..512].iter().enumerate() {
        sum += if (148..156).contains(&i) { b' ' as u64 } else { b as u64 };
    }
    sum == want
}

/// Classifies bytes from the start of a file (give it as many as 64 KiB when you have them).
pub fn sniff(h: &[u8]) -> Kind {
    if h.starts_with(&[0x1f, 0x8b]) {
        return Kind::Gzip;
    }
    if h.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
        return Kind::Xz;
    }
    if h.starts_with(b"BZh") && h.len() > 3 && (b'1'..=b'9').contains(&h[3]) {
        return Kind::Bzip2;
    }
    if h.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return Kind::Zstd;
    }
    if h.starts_with(b"PK\x03\x04") || h.starts_with(b"PK\x05\x06") {
        return Kind::Zip;
    }
    if h.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return Kind::SevenZip;
    }
    if h.starts_with(b"Rar!") {
        return Kind::Rar;
    }
    if h.starts_with(b"070701") || h.starts_with(b"070702") || h.starts_with(b"070707") {
        return Kind::Cpio;
    }
    if tar_header_ok(h) {
        return Kind::Tar;
    }
    if h.starts_with(b"hsqs") || h.starts_with(b"QFI\xfb") || h.starts_with(b"vhdxfile") || h.starts_with(b"KDMV") || h.starts_with(b"conectix") || h.starts_with(b"# Disk DescriptorFile") {
        return Kind::Image;
    }
    if h.len() > 1082 && le16(h, 1024 + 56) == 0xEF53 {
        return Kind::Image;
    }
    if h.len() > 32774 && &h[32769..32774] == b"CD001" {
        return Kind::Iso;
    }
    if h.len() >= 512 && h[510] == 0x55 && h[511] == 0xAA {
        return Kind::Image;
    }
    if h.len() >= 520 && &h[512..520] == b"EFI PART" {
        return Kind::Image;
    }
    Kind::Unknown
}

fn head_of(path: &Path) -> Result<Vec<u8>, String> {
    let mut f = fs::File::open(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    let mut v = Vec::new();
    Read::by_ref(&mut f).take(65536).read_to_end(&mut v).map_err(|e| e.to_string())?;
    Ok(v)
}

fn unsupported(k: Kind) -> String {
    match k {
        Kind::Iso => "this is an ISO9660 (installer/live) image, not a root filesystem: ArmBox cannot extract it. Extract the rootfs (often casper/*.squashfs or rootfs.tar) and import that".into(),
        Kind::SevenZip => "7z archives are not supported: re-pack as .tar.gz / .tar.xz / .zip".into(),
        Kind::Rar => "rar archives are not supported: re-pack as .tar.gz / .tar.xz / .zip".into(),
        _ => "unrecognised format: expected a tar (.tar/.tgz/.tar.xz/.tar.bz2/.tar.zst), cpio, zip, ext/squashfs/disk image (raw, qcow2, vhd, vhdx, vmdk), Docker/OCI image tar, or a directory".into(),
    }
}

/// Decompresses a gzip/xz/bzip2/zstd file into `out`.
fn decompress_to(path: &Path, out: &Path) -> Result<(), String> {
    let mut src = open_archive(path)?;
    let f = fs::File::create(out).map_err(|e| format!("{}: {}", out.display(), e))?;
    let mut w = BufWriter::with_capacity(1 << 20, f);
    let r = std::io::copy(&mut src, &mut w).map_err(|e| format!("corrupt or truncated compressed data: {}", e));
    let fin = drain_check(src);
    r?;
    fin?;
    w.flush().map_err(|e| format!("write failed (disk full?): {}", e))
}

/// Extracts any supported source to `dest` (an empty directory). `scratch` is a temporary directory for
/// intermediate files; the caller removes it. Informational remarks are appended to `notes`.
pub fn extract_any(path: &Path, dest: &Path, scratch: &Path, notes: &mut Vec<String>) -> Result<ExtractReport, String> {
    extract_depth(path, dest, scratch, notes, 0)
}

fn extract_depth(path: &Path, dest: &Path, scratch: &Path, notes: &mut Vec<String>, depth: u32) -> Result<ExtractReport, String> {
    if depth > MAX_DEPTH {
        return Err("archives are nested too deeply".into());
    }
    if path.is_dir() {
        return copy_tree_into(path, dest);
    }
    let head = head_of(path)?;
    if head.is_empty() {
        return Err("the file is empty".into());
    }
    let kind = sniff(&head);
    match kind {
        Kind::Tar => {
            let rep = extract_tar_file(path, dest, false)?;
            apply_container_image(dest, scratch, notes, rep, depth)
        }
        Kind::Cpio => extract_cpio(open_archive(path)?, dest, notes),
        Kind::Zip => extract_zip(path, dest, scratch, notes, depth),
        Kind::Image => extract_image(path, dest, notes),
        Kind::Gzip | Kind::Xz | Kind::Bzip2 | Kind::Zstd => {
            let mut src = open_archive(path)?;
            let mut inner = Vec::new();
            (&mut src).take(65536).read_to_end(&mut inner).map_err(|e| format!("corrupt or truncated compressed data: {}", e))?;
            drop(src);
            match sniff(&inner) {
                Kind::Tar => {
                    let rep = extract_tar_file(path, dest, false)?;
                    apply_container_image(dest, scratch, notes, rep, depth)
                }
                Kind::Cpio => {
                    let mut s = open_archive(path)?;
                    let rep = extract_cpio(&mut s, dest, notes);
                    let fin = drain_check(s);
                    let rep = rep?;
                    fin?;
                    Ok(rep)
                }
                Kind::Unknown | Kind::Iso | Kind::SevenZip | Kind::Rar => Err(format!("the compressed data inside is not a known rootfs format: {}", unsupported(sniff(&inner)))),
                _ => {
                    let tmp = scratch.join(format!("inner-{}", depth));
                    decompress_to(path, &tmp)?;
                    notes.push("decompressed to a temporary file first (needs free space)".into());
                    let r = extract_depth(&tmp, dest, scratch, notes, depth + 1);
                    let _ = fs::remove_file(&tmp);
                    r
                }
            }
        }
        k => Err(unsupported(k)),
    }
}

// ------------------------------------------------------------------------------------------ sink writing to a directory
pub struct DirSink<'a> {
    dest: &'a Path,
    pub rep: ExtractReport,
}

impl<'a> DirSink<'a> {
    pub fn new(dest: &'a Path) -> Self {
        DirSink { dest, rep: ExtractReport::default() }
    }
}

impl Sink for DirSink<'_> {
    fn put(&mut self, name: &str, mode: u32, item: Item<'_>) -> Result<(), String> {
        let comps = components(name)?;
        if comps.is_empty() {
            return match item {
                Item::Dir => Ok(()),
                _ => Err(format!("unusable entry name '{}'", name)),
            };
        }
        let path = prepare_parent(self.dest, &comps)?;
        match item {
            Item::Dir => {
                match fs::symlink_metadata(&path) {
                    Ok(m) if m.is_dir() => {}
                    Ok(_) => return Err(format!("conflict: '{}' exists and is not a directory", name)),
                    Err(_) => fs::create_dir(&path).map_err(|e| format!("{}: {}", path.display(), e))?,
                }
                let _ = fs::set_permissions(&path, fs::Permissions::from_mode((mode & 0o777) | 0o700));
                self.rep.dirs += 1;
            }
            Item::File { size, data } => {
                remove_existing(&path)?;
                let f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).map_err(|e| format!("{}: {}", path.display(), e))?;
                let mut w = BufWriter::with_capacity(256 * 1024, f);
                if !data(&mut w) {
                    return Err(format!("cannot read the contents of '{}' (unsupported feature or corrupt data)", name));
                }
                w.flush().map_err(|e| format!("write failed (disk full?): {}", e))?;
                drop(w);
                let _ = fs::set_permissions(&path, fs::Permissions::from_mode((mode & 0o777) | 0o600));
                self.rep.files += 1;
                self.rep.bytes += size;
            }
            Item::Symlink(t) => {
                remove_existing(&path)?;
                std::os::unix::fs::symlink(&t, &path).map_err(|e| format!("{}: {}", path.display(), e))?;
                self.rep.symlinks += 1;
            }
            Item::Hardlink(t) => {
                let tc = components(&t)?;
                let target = tc.iter().fold(self.dest.to_path_buf(), |p, c| p.join(c));
                if tc.is_empty() || fs::symlink_metadata(&target).map(|m| !m.is_file()).unwrap_or(true) {
                    return Err(format!("unusable hard link '{}' -> '{}'", name, t));
                }
                remove_existing(&path)?;
                if fs::hard_link(&target, &path).is_err() {
                    fs::copy(&target, &path).map_err(|e| format!("{}: {}", path.display(), e))?;
                }
                self.rep.hardlinks += 1;
            }
            Item::Special => self.rep.skipped_special += 1,
        }
        Ok(())
    }
}

// ------------------------------------------------------------------------------------------ disk / filesystem images
fn open_fs<'a>(src: &'a Src, off: u64, kind: &str) -> Option<Box<dyn RootFs + 'a>> {
    match kind {
        "squashfs" => Squash::open(src, off).map(|s| Box::new(s) as Box<dyn RootFs>),
        k if k.starts_with("ext") => Ext::open(src, off).map(|s| Box::new(s) as Box<dyn RootFs>),
        _ => None,
    }
}

fn looks_root(fs: &dyn RootFs) -> bool {
    ["/etc", "/bin", "/usr", "/sbin"].iter().filter(|p| fs.exists(p)).count() >= 2
}

fn extract_image(path: &Path, dest: &Path, notes: &mut Vec<String>) -> Result<ExtractReport, String> {
    let (src, container) = open_any(path)?;
    if container != Container::Raw {
        notes.push(format!("virtual disk container: {}", container.name()));
    }
    // (offset, fs kind, label)
    let mut cands: Vec<(u64, String, String)> = vec![];
    let mut seen: Vec<String> = vec![];
    if let Some(f) = probe_fs(&src, 0) {
        if open_fs(&src, 0, &f.kind).is_some() {
            cands.push((0, f.kind.clone(), "whole image".into()));
        } else {
            seen.push(f.kind);
        }
    }
    if cands.is_empty() {
        if let Some(l) = read_layout(&src) {
            for p in &l.parts {
                let off = p.start_lba * 512;
                match probe_fs(&src, off) {
                    Some(f) if open_fs(&src, off, &f.kind).is_some() => cands.push((off, f.kind.clone(), format!("partition {} ({})", p.index, f.kind))),
                    Some(f) => seen.push(format!("{} (partition {})", f.kind, p.index)),
                    None => {}
                }
            }
        }
    }
    if cands.is_empty() {
        return Err(format!(
            "no ext2/3/4 or SquashFS filesystem found in the image{}. btrfs, erofs, xfs, ntfs and FAT images cannot be extracted: convert/export the rootfs as a tar first",
            if seen.is_empty() { String::new() } else { format!(" (found: {})", seen.join(", ")) }
        ));
    }
    let mut pick: Option<usize> = None;
    let mut best = 0u64;
    for (i, (off, kind, _)) in cands.iter().enumerate() {
        let fsys = open_fs(&src, *off, kind).ok_or("filesystem vanished")?;
        if looks_root(fsys.as_ref()) {
            let sz = probe_fs(&src, *off).and_then(|f| f.size).unwrap_or(0);
            if pick.is_none() || sz > best {
                pick = Some(i);
                best = sz;
            }
        }
    }
    let idx = match pick {
        Some(i) => i,
        None if cands.len() == 1 => {
            notes.push("the filesystem does not look like a root filesystem (no /etc, /bin, /usr): imported anyway".into());
            0
        }
        None => return Err(format!("no partition looks like a root filesystem (found: {})", cands.iter().map(|c| c.2.clone()).collect::<Vec<_>>().join(", "))),
    };
    let (off, kind, label) = cands[idx].clone();
    if cands.len() > 1 {
        notes.push(format!("disk image with {} usable filesystems: used {}", cands.len(), label));
    }
    let mut sink = DirSink::new(dest);
    if kind == "squashfs" {
        Squash::open(&src, off).ok_or("cannot open squashfs")?.walk(&mut sink)?;
    } else {
        let e = Ext::open(&src, off).ok_or("cannot open ext")?;
        e.walk(&mut sink)?;
    }
    if sink.rep.files + sink.rep.dirs == 0 {
        return Err("the filesystem is empty".into());
    }
    Ok(sink.rep)
}

// ------------------------------------------------------------------------------------------ cpio
fn hex(b: &[u8]) -> Result<u64, String> {
    u64::from_str_radix(std::str::from_utf8(b).map_err(|_| "corrupt cpio header")?, 16).map_err(|_| "corrupt cpio header".to_string())
}
fn oct(b: &[u8]) -> Result<u64, String> {
    u64::from_str_radix(std::str::from_utf8(b).map_err(|_| "corrupt cpio header")?.trim(), 8).map_err(|_| "corrupt cpio header".to_string())
}

struct Limited<'a, R: Read> {
    r: &'a mut R,
    left: u64,
}
impl<R: Read> Read for Limited<'_, R> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            return Ok(0);
        }
        let n = (b.len() as u64).min(self.left) as usize;
        let k = self.r.read(&mut b[..n])?;
        self.left -= k as u64;
        Ok(k)
    }
}

fn skip<R: Read>(r: &mut R, n: u64) -> Result<(), String> {
    let got = std::io::copy(&mut r.by_ref().take(n), &mut std::io::sink()).map_err(|e| e.to_string())?;
    if got != n {
        return Err("truncated cpio archive".into());
    }
    Ok(())
}

/// cpio "newc"/"crc" (070701/070702) and old portable ASCII "odc" (070707). Hard links in newc (data on the last link) are handled.
pub fn extract_cpio<R: Read>(mut r: R, dest: &Path, notes: &mut Vec<String>) -> Result<ExtractReport, String> {
    let mut sink = DirSink::new(dest);
    use std::collections::HashMap;
    let mut pending: HashMap<(u64, u64, u64), Vec<(String, u32)>> = HashMap::new();
    let mut done: HashMap<(u64, u64, u64), String> = HashMap::new();
    let mut entries = 0usize;
    loop {
        let mut m = [0u8; 6];
        match r.read_exact(&mut m) {
            Ok(()) => {}
            Err(_) if entries > 0 => break,
            Err(_) => return Err("truncated cpio archive".into()),
        }
        let newc = &m == b"070701" || &m == b"070702";
        if !newc && &m != b"070707" {
            if entries > 0 && m.iter().all(|&b| b == 0) {
                break; // padding after the trailer
            }
            return Err("corrupt cpio archive: bad magic".into());
        }
        let (mode, nlink, size, namesize, dev, ino, hdr) = if newc {
            let mut h = [0u8; 104];
            r.read_exact(&mut h).map_err(|_| "truncated cpio archive")?;
            let f = |i: usize| hex(&h[i * 8..i * 8 + 8]);
            (f(1)?, f(4)?, f(6)?, f(11)?, (f(7)?, f(8)?), f(0)?, 110u64)
        } else {
            let mut h = [0u8; 70];
            r.read_exact(&mut h).map_err(|_| "truncated cpio archive")?;
            let o = |a: usize, n: usize| oct(&h[a..a + n]);
            (o(12, 6)?, o(24, 6)?, o(59, 11)?, o(53, 6)?, (o(0, 6)?, 0), o(6, 6)?, 76u64)
        };
        if namesize == 0 || namesize > 4096 {
            return Err("corrupt cpio archive: bad name length".into());
        }
        let mut nb = vec![0u8; namesize as usize];
        r.read_exact(&mut nb).map_err(|_| "truncated cpio archive")?;
        if newc {
            skip(&mut r, (4 - (hdr + namesize) % 4) % 4)?;
        }
        let name = String::from_utf8_lossy(&nb).trim_end_matches('\0').to_string();
        let pad = if newc { (4 - size % 4) % 4 } else { 0 };
        if name == "TRAILER!!!" {
            // concatenated archives (early microcode + initramfs) continue after zero padding
            let mut rest = [0u8; 1];
            loop {
                match r.read(&mut rest) {
                    Ok(0) => break,
                    Ok(_) if rest[0] == 0 => continue,
                    Ok(_) => {
                        notes.push("ignored data after the cpio trailer (e.g. a second, compressed archive)".into());
                        break;
                    }
                    Err(_) => break,
                }
            }
            break;
        }
        entries += 1;
        let key = (dev.0, dev.1, ino);
        let perm = (mode & 0o7777) as u32;
        match mode & 0o170000 {
            0o040000 => {
                skip(&mut r, size + pad)?;
                sink.put(&name, perm, Item::Dir)?;
            }
            0o120000 => {
                let mut t = vec![0u8; size.min(4096) as usize];
                r.read_exact(&mut t).map_err(|_| "truncated cpio archive")?;
                skip(&mut r, size - t.len() as u64 + pad)?;
                sink.put(&name, perm, Item::Symlink(String::from_utf8_lossy(&t).into_owned()))?;
            }
            0o100000 => {
                if newc && nlink > 1 {
                    if let Some(first) = done.get(&key) {
                        skip(&mut r, size + pad)?;
                        sink.put(&name, perm, Item::Hardlink(first.clone()))?;
                        continue;
                    }
                    if size == 0 {
                        pending.entry(key).or_default().push((name, perm));
                        continue;
                    }
                }
                let mut lim = Limited { r: &mut r, left: size };
                let mut ok = true;
                let mut f = |w: &mut dyn Write| {
                    let n = std::io::copy(&mut lim, w);
                    ok = matches!(n, Ok(n) if n == size);
                    ok
                };
                sink.put(&name, perm, Item::File { size, data: &mut f })?;
                skip(&mut r, pad)?;
                if nlink > 1 && newc {
                    for (p, pm) in pending.remove(&key).unwrap_or_default() {
                        sink.put(&p, pm, Item::Hardlink(name.clone()))?;
                    }
                    done.insert(key, name);
                }
            }
            _ => {
                skip(&mut r, size + pad)?;
                sink.put(&name, perm, Item::Special)?;
            }
        }
    }
    for (_, v) in pending {
        for (p, pm) in v {
            let mut empty = |_: &mut dyn Write| true;
            sink.put(&p, pm, Item::File { size: 0, data: &mut empty })?;
        }
    }
    if entries == 0 {
        return Err("the cpio archive is empty".into());
    }
    Ok(sink.rep)
}

// ------------------------------------------------------------------------------------------ zip
struct ZEnt {
    name: String,
    method: u16,
    flags: u16,
    csize: u64,
    usize: u64,
    off: u64,
    mode: Option<u32>,
}

fn zip_entries(f: &mut fs::File) -> Result<Vec<ZEnt>, String> {
    let len = f.metadata().map_err(|e| e.to_string())?.len();
    let tail_len = len.min(70000);
    f.seek(SeekFrom::Start(len - tail_len)).map_err(|e| e.to_string())?;
    let mut tail = vec![0u8; tail_len as usize];
    f.read_exact(&mut tail).map_err(|e| e.to_string())?;
    let at = (0..tail.len().saturating_sub(21)).rev().find(|&i| le32(&tail, i) == 0x0605_4b50).ok_or("not a valid zip: end of central directory not found")?;
    let e = &tail[at..];
    let (mut count, mut cd_size, mut cd_off) = (le16(e, 10) as u64, le32(e, 12) as u64, le32(e, 16) as u64);
    if (count == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_off == 0xFFFF_FFFF) && at >= 20 && le32(&tail, at - 20) == 0x0706_4b50 {
        let z64 = le64(&tail, at - 20 + 8);
        f.seek(SeekFrom::Start(z64)).map_err(|e| e.to_string())?;
        let mut z = [0u8; 56];
        f.read_exact(&mut z).map_err(|_| "corrupt zip64 end record")?;
        if le32(&z, 0) != 0x0606_4b50 {
            return Err("corrupt zip64 end record".into());
        }
        count = le64(&z, 32);
        cd_size = le64(&z, 40);
        cd_off = le64(&z, 48);
    }
    if cd_size > 1 << 30 || count > 5_000_000 || cd_off.checked_add(cd_size).map(|x| x > len).unwrap_or(true) {
        return Err("corrupt zip: central directory out of range".into());
    }
    f.seek(SeekFrom::Start(cd_off)).map_err(|e| e.to_string())?;
    let mut cd = vec![0u8; cd_size as usize];
    f.read_exact(&mut cd).map_err(|_| "truncated zip")?;
    let mut v = vec![];
    let mut o = 0usize;
    while v.len() < count as usize {
        if o + 46 > cd.len() || le32(&cd, o) != 0x0201_4b50 {
            return Err("corrupt zip: bad central directory entry".into());
        }
        let (nl, el, cl) = (le16(&cd, o + 28) as usize, le16(&cd, o + 30) as usize, le16(&cd, o + 32) as usize);
        if o + 46 + nl + el + cl > cd.len() {
            return Err("corrupt zip: central directory entry overruns".into());
        }
        let name = String::from_utf8_lossy(&cd[o + 46..o + 46 + nl]).into_owned();
        let (mut csize, mut usize_, mut off) = (le32(&cd, o + 20) as u64, le32(&cd, o + 24) as u64, le32(&cd, o + 42) as u64);
        // zip64 extra: values present only for the fields that were 0xFFFFFFFF, in this order
        let ex = &cd[o + 46 + nl..o + 46 + nl + el];
        let mut p = 0usize;
        while p + 4 <= ex.len() {
            let (id, sz) = (le16(ex, p), le16(ex, p + 2) as usize);
            if p + 4 + sz > ex.len() {
                break;
            }
            if id == 1 {
                let mut q = p + 4;
                for fld in [&mut usize_, &mut csize, &mut off] {
                    if *fld == 0xFFFF_FFFF && q + 8 <= p + 4 + sz {
                        *fld = le64(ex, q);
                        q += 8;
                    }
                }
            }
            p += 4 + sz;
        }
        let host = cd[o + 5];
        let attr = le32(&cd, o + 38);
        v.push(ZEnt { name, method: le16(&cd, o + 10), flags: le16(&cd, o + 8), csize, usize: usize_, off, mode: if host == 3 && attr >> 16 != 0 { Some(attr >> 16) } else { None } });
        o += 46 + nl + el + cl;
    }
    Ok(v)
}

/// Reader positioned at an entry's data (stored or deflated).
fn zip_reader<'a>(f: &'a mut fs::File, e: &ZEnt) -> Result<Box<dyn Read + 'a>, String> {
    if e.flags & 1 != 0 {
        return Err(format!("'{}' is encrypted: encrypted zip is not supported", e.name));
    }
    f.seek(SeekFrom::Start(e.off)).map_err(|x| x.to_string())?;
    let mut lh = [0u8; 30];
    f.read_exact(&mut lh).map_err(|_| "truncated zip")?;
    if le32(&lh, 0) != 0x0403_4b50 {
        return Err("corrupt zip: bad local header".into());
    }
    let skipn = le16(&lh, 26) as i64 + le16(&lh, 28) as i64;
    f.seek(SeekFrom::Current(skipn)).map_err(|x| x.to_string())?;
    let raw = f.take(e.csize);
    match e.method {
        0 => Ok(Box::new(raw)),
        8 => Ok(Box::new(crate::inflate::Inflate::new(std::io::BufReader::new(raw)))),
        m => Err(format!("zip compression method {} is not supported (only stored and deflate)", m)),
    }
}

fn extract_zip(path: &Path, dest: &Path, scratch: &Path, notes: &mut Vec<String>, depth: u32) -> Result<ExtractReport, String> {
    let mut f = fs::File::open(path).map_err(|e| e.to_string())?;
    let ents = zip_entries(&mut f)?;
    if ents.is_empty() {
        return Err("the zip is empty".into());
    }
    let files: Vec<&ZEnt> = ents.iter().filter(|e| !e.name.ends_with('/') && !e.name.starts_with("__MACOSX/")).collect();
    let rootish = |n: &str| {
        let t = n.trim_start_matches("./");
        let mut parts = t.split('/');
        let (a, b) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        let is = |x: &str| ["bin", "etc", "usr", "sbin", "lib"].contains(&x);
        (is(a) && !b.is_empty()) || (is(b) && parts.next().is_some())
    };
    if !ents.iter().any(|e| rootish(&e.name)) {
        // a container: pick the biggest entry that is itself a recognised archive/image
        let mut best: Option<(&ZEnt, u64)> = None;
        for e in files.iter().take(64) {
            let mut head = Vec::new();
            if let Ok(mut r) = zip_reader(&mut f, e) {
                let _ = (&mut r).take(65536).read_to_end(&mut head);
            }
            let k = sniff(&head);
            if !matches!(k, Kind::Unknown | Kind::Iso | Kind::SevenZip | Kind::Rar) && best.map(|b| e.usize > b.1).unwrap_or(true) {
                best = Some((e, e.usize));
            }
        }
        if let Some((e, _)) = best {
            let tmp = scratch.join(format!("zip-{}", depth));
            {
                let mut r = zip_reader(&mut f, e)?;
                let mut w = BufWriter::with_capacity(1 << 20, fs::File::create(&tmp).map_err(|x| x.to_string())?);
                std::io::copy(&mut r, &mut w).map_err(|x| format!("corrupt zip entry '{}': {}", e.name, x))?;
                w.flush().map_err(|x| format!("write failed (disk full?): {}", x))?;
            }
            notes.push(format!("zip container: imported its entry '{}'", e.name));
            let r = extract_depth(&tmp, dest, scratch, notes, depth + 1);
            let _ = fs::remove_file(&tmp);
            return r;
        }
    }
    let mut sink = DirSink::new(dest);
    for e in &ents {
        if e.name.starts_with("__MACOSX/") {
            continue;
        }
        let perm = e.mode.map(|m| m & 0o7777).unwrap_or(if e.name.ends_with('/') { 0o755 } else { 0o644 });
        let ty = e.mode.map(|m| m & 0o170000).unwrap_or(0);
        if e.name.ends_with('/') || ty == 0o040000 {
            sink.put(&e.name, perm, Item::Dir)?;
        } else if ty == 0o120000 {
            let mut t = Vec::new();
            zip_reader(&mut f, e)?.take(4096).read_to_end(&mut t).map_err(|x| format!("corrupt zip entry '{}': {}", e.name, x))?;
            sink.put(&e.name, perm, Item::Symlink(String::from_utf8_lossy(&t).into_owned()))?;
        } else if ty != 0 && ty != 0o100000 {
            sink.put(&e.name, perm, Item::Special)?;
        } else {
            let mut r = zip_reader(&mut f, e)?;
            let want = e.usize;
            let mut cb = |w: &mut dyn Write| matches!(std::io::copy(&mut r, w), Ok(n) if n == want);
            sink.put(&e.name, perm, Item::File { size: want, data: &mut cb })?;
        }
    }
    if sink.rep.files + sink.rep.dirs + sink.rep.symlinks == 0 {
        return Err("the zip holds nothing to import".into());
    }
    Ok(sink.rep)
}

// ------------------------------------------------------------------------------------------ docker / OCI
#[derive(Debug, Clone, PartialEq)]
pub enum J {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    pub fn get(&self, k: &str) -> Option<&J> {
        if let J::Obj(v) = self {
            v.iter().find(|(n, _)| n == k).map(|(_, x)| x)
        } else {
            None
        }
    }
    pub fn str(&self) -> Option<&str> {
        if let J::Str(s) = self { Some(s) } else { None }
    }
    pub fn arr(&self) -> Option<&[J]> {
        if let J::Arr(a) = self { Some(a) } else { None }
    }
}

/// Minimal JSON parser (enough for image manifests). Depth-limited.
pub fn parse_json(s: &str) -> Result<J, String> {
    fn ws(b: &[u8], i: &mut usize) {
        while *i < b.len() && (b[*i] as char).is_ascii_whitespace() {
            *i += 1;
        }
    }
    fn val(b: &[u8], i: &mut usize, d: u32) -> Result<J, String> {
        if d > 64 {
            return Err("json nested too deeply".into());
        }
        ws(b, i);
        let c = *b.get(*i).ok_or("unexpected end of json")?;
        match c {
            b'{' => {
                *i += 1;
                let mut v = vec![];
                loop {
                    ws(b, i);
                    if b.get(*i) == Some(&b'}') {
                        *i += 1;
                        break;
                    }
                    let k = match val(b, i, d + 1)? {
                        J::Str(s) => s,
                        _ => return Err("json: object key must be a string".into()),
                    };
                    ws(b, i);
                    if b.get(*i) != Some(&b':') {
                        return Err("json: expected ':'".into());
                    }
                    *i += 1;
                    v.push((k, val(b, i, d + 1)?));
                    ws(b, i);
                    match b.get(*i) {
                        Some(b',') => *i += 1,
                        Some(b'}') => {}
                        _ => return Err("json: expected ',' or '}'".into()),
                    }
                }
                Ok(J::Obj(v))
            }
            b'[' => {
                *i += 1;
                let mut v = vec![];
                loop {
                    ws(b, i);
                    if b.get(*i) == Some(&b']') {
                        *i += 1;
                        break;
                    }
                    v.push(val(b, i, d + 1)?);
                    ws(b, i);
                    match b.get(*i) {
                        Some(b',') => *i += 1,
                        Some(b']') => {}
                        _ => return Err("json: expected ',' or ']'".into()),
                    }
                }
                Ok(J::Arr(v))
            }
            b'"' => {
                *i += 1;
                let mut out: Vec<u8> = vec![];
                loop {
                    let c = *b.get(*i).ok_or("json: unterminated string")?;
                    *i += 1;
                    match c {
                        b'"' => break,
                        b'\\' => {
                            let e = *b.get(*i).ok_or("json: bad escape")?;
                            *i += 1;
                            match e {
                                b'n' => out.push(b'\n'),
                                b't' => out.push(b'\t'),
                                b'r' => out.push(b'\r'),
                                b'b' => out.push(8),
                                b'f' => out.push(12),
                                b'u' => {
                                    let h = std::str::from_utf8(b.get(*i..*i + 4).ok_or("json: bad escape")?).map_err(|_| "json: bad escape")?;
                                    let cp = u32::from_str_radix(h, 16).map_err(|_| "json: bad escape")?;
                                    *i += 4;
                                    let ch = char::from_u32(cp).unwrap_or('\u{fffd}');
                                    let mut tmp = [0u8; 4];
                                    out.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                                }
                                o => out.push(o),
                            }
                        }
                        c => out.push(c),
                    }
                }
                Ok(J::Str(String::from_utf8_lossy(&out).into_owned()))
            }
            b't' if b[*i..].starts_with(b"true") => {
                *i += 4;
                Ok(J::Bool(true))
            }
            b'f' if b[*i..].starts_with(b"false") => {
                *i += 5;
                Ok(J::Bool(false))
            }
            b'n' if b[*i..].starts_with(b"null") => {
                *i += 4;
                Ok(J::Null)
            }
            _ => {
                let st = *i;
                while *i < b.len() && (b[*i].is_ascii_digit() || b"+-.eE".contains(&b[*i])) {
                    *i += 1;
                }
                std::str::from_utf8(&b[st..*i]).ok().and_then(|t| t.parse::<f64>().ok()).map(J::Num).ok_or_else(|| "json: unexpected character".to_string())
            }
        }
    }
    let b = s.as_bytes();
    let mut i = 0;
    let v = val(b, &mut i, 0)?;
    ws(b, &mut i);
    if i != b.len() {
        return Err("json: trailing data".into());
    }
    Ok(v)
}

fn read_json(p: &Path) -> Result<J, String> {
    let m = fs::symlink_metadata(p).map_err(|e| format!("{}: {}", p.display(), e))?;
    if !m.is_file() || m.len() > 16 << 20 {
        return Err(format!("{} is not a usable file", p.display()));
    }
    parse_json(&fs::read_to_string(p).map_err(|e| format!("{}: {}", p.display(), e))?)
}

fn inside(base: &Path, rel: &str) -> Result<PathBuf, String> {
    let c = components(rel)?;
    if c.is_empty() {
        return Err(format!("bad path '{}' in the image manifest", rel));
    }
    Ok(c.iter().fold(base.to_path_buf(), |p, x| p.join(x)))
}

fn blob_path(dir: &Path, digest: &str) -> Result<PathBuf, String> {
    let (alg, hex) = digest.split_once(':').ok_or("bad digest in the OCI index")?;
    if !alg.chars().all(|c| c.is_ascii_alphanumeric()) || !hex.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err("bad digest in the OCI index".into());
    }
    Ok(dir.join("blobs").join(alg).join(hex))
}

fn arch_pref(m: &J) -> u32 {
    match m.get("platform").and_then(|p| p.get("architecture")).and_then(|a| a.str()) {
        Some("arm64") | Some("aarch64") => 0,
        Some("arm") => 1,
        Some(_) => 3,
        None => 2,
    }
}

/// Layer files, in order, of a Docker `save` or OCI layout extracted in `dir`. None if `dir` is not one.
fn image_layers(dir: &Path, notes: &mut Vec<String>) -> Option<Result<Vec<PathBuf>, String>> {
    let has = |n: &str| fs::symlink_metadata(dir.join(n)).is_ok();
    if ["bin", "etc", "usr", "sbin"].iter().any(|d| has(d)) {
        return None;
    }
    if has("manifest.json") {
        return Some((|| {
            let m = read_json(&dir.join("manifest.json"))?;
            let list = m.arr().ok_or("manifest.json is not a list")?;
            let first = list.first().ok_or("manifest.json is empty")?;
            if list.len() > 1 {
                notes.push(format!("the image tar holds {} images: used the first", list.len()));
            }
            let layers = first.get("Layers").and_then(|l| l.arr()).ok_or("manifest.json has no Layers")?;
            layers.iter().map(|l| inside(dir, l.str().ok_or("bad layer entry")?)).collect()
        })());
    }
    if has("index.json") && has("blobs") {
        return Some((|| {
            let mut cur = read_json(&dir.join("index.json"))?;
            for _ in 0..4 {
                if let Some(ls) = cur.get("layers").and_then(|l| l.arr()) {
                    return ls.iter().map(|l| blob_path(dir, l.get("digest").and_then(|d| d.str()).ok_or("layer without digest")?)).collect();
                }
                let ms = cur.get("manifests").and_then(|m| m.arr()).ok_or("OCI index has neither layers nor manifests")?;
                let pick = ms.iter().min_by_key(|m| arch_pref(m)).ok_or("OCI index has no manifests")?;
                if ms.len() > 1 {
                    notes.push(format!("multi-platform image ({} variants): chose the one preferring arm64", ms.len()));
                }
                cur = read_json(&blob_path(dir, pick.get("digest").and_then(|d| d.str()).ok_or("manifest without digest")?)?)?;
            }
            Err("OCI index is nested too deeply".into())
        })());
    }
    None
}

/// After extracting a tar: if it was a Docker/OCI image, replace the result by the flattened layers.
fn apply_container_image(dest: &Path, scratch: &Path, notes: &mut Vec<String>, rep: ExtractReport, depth: u32) -> Result<ExtractReport, String> {
    if image_layers(dest, &mut vec![]).is_none() {
        return Ok(rep);
    }
    let holder = scratch.join(format!("image-{}", depth));
    let _ = rm_rf(&holder);
    fs::rename(dest, &holder).map_err(|e| format!("cannot stage the image: {}", e))?;
    fs::create_dir(dest).map_err(|e| e.to_string())?;
    // layer paths are resolved inside the staged copy
    let layers = image_layers(&holder, notes).ok_or("container image vanished")??;
    if layers.is_empty() {
        return Err("the container image has no layers".into());
    }
    let mut total = ExtractReport::default();
    for (n, l) in layers.iter().enumerate() {
        let ok = fs::symlink_metadata(l).map(|m| m.is_file()).unwrap_or(false);
        if !ok {
            return Err(format!("layer {} is missing from the image", n + 1));
        }
        let r = extract_tar_file(l, dest, true).map_err(|e| format!("layer {}: {}", n + 1, e))?;
        total.files += r.files;
        total.dirs += r.dirs;
        total.symlinks += r.symlinks;
        total.hardlinks += r.hardlinks;
        total.skipped_special += r.skipped_special;
        total.bytes += r.bytes;
    }
    let _ = rm_rf(&holder);
    notes.push(format!("container image (Docker/OCI): {} layer(s) applied in order", layers.len()));
    Ok(total)
}
