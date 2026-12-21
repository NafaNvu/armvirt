//! TAR archives (plain, .gz natively; .xz/.bz2/.zst through the system tool when installed):
//! streams the archive once and reports what kind of root filesystem / boot payload it holds.
//! Nothing is extracted to disk; the archive is opened read-only.
use crate::arm::{self, ElfInfo};
use crate::inflate;
use std::io::{self, Read};
use std::path::Path;
use std::process::{Child, Command, Stdio};

#[derive(Debug, Clone, Default)]
pub struct ArchiveInfo {
    pub compression: &'static str,
    pub entries: usize,
    pub truncated: bool,
    pub top_level: Vec<String>,
    pub os_release: Option<String>,
    pub elf: Option<ElfInfo>,
    pub elf_from: Option<String>,
    pub boot_files: Vec<String>,
    pub dtb_count: usize,
    pub notes: Vec<String>,
    /// tar | cpio | deb
    pub format: &'static str,
    /// deb: ar member names; package: control-file summary
    pub members: Vec<String>,
    pub package: Option<String>,
    /// initramfs images found inside (name, entries)
    pub initramfs: Vec<(String, usize)>,
}

/// Compression of a file from its magic bytes.
pub fn compression_of(head: &[u8]) -> &'static str {
    if head.starts_with(&[0x1f, 0x8b]) {
        "gzip"
    } else if head.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
        "xz"
    } else if head.starts_with(b"BZh") {
        "bzip2"
    } else if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        "zstd"
    } else {
        "none"
    }
}

fn octal(b: &[u8]) -> Option<u64> {
    if b.first().map(|c| c & 0x80 != 0).unwrap_or(false) {
        // GNU base-256
        let mut v = (b[0] & 0x7f) as u64;
        for &c in &b[1..] {
            v = v.checked_mul(256)?.checked_add(c as u64)?;
        }
        return Some(v);
    }
    let s: String = b.iter().take_while(|&&c| c != 0).map(|&c| c as char).collect();
    let t = s.trim();
    if t.is_empty() { Some(0) } else { u64::from_str_radix(t, 8).ok() }
}

/// Is this 512-byte block a valid tar header (checksum matches)?
pub fn is_tar_header(b: &[u8]) -> bool {
    if b.len() < 512 || b[..100].iter().all(|&c| c == 0) {
        return false;
    }
    let want = match octal(&b[148..156]) {
        Some(v) => v,
        None => return false,
    };
    let sum: u64 = b[..512].iter().enumerate().map(|(i, &c)| if (148..156).contains(&i) { 32 } else { c as u64 }).sum();
    sum == want
}

struct ToolReader {
    child: Child,
    out: std::process::ChildStdout,
}
impl Read for ToolReader {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.out.read(b)
    }
}
impl Drop for ToolReader {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Opens the decompressed byte stream of a (possibly compressed) archive.
pub fn open_stream(path: &Path, comp: &str) -> Result<Box<dyn Read>, String> {
    let f = std::fs::File::open(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    match comp {
        "none" => Ok(Box::new(io::BufReader::new(f))),
        "gzip" => Ok(Box::new(inflate::gunzip(io::BufReader::new(f)).map_err(|e| format!("gzip: {}", e))?)),
        "xz" => Ok(Box::new(crate::xz::XzReader::new(io::BufReader::new(f)))),
        tool => {
            let (cmd, arg) = match tool {
                "bzip2" => ("bzip2", "-dc"),
                _ => ("zstd", "-dc"),
            };
            let mut c = Command::new(cmd).arg(arg).arg(path).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|_| {
                format!("{}-compressed archive: ArmBox has no built-in {} decoder (zero-dependency policy) and the '{}' tool is not installed; install it, or decompress first", tool, tool, cmd)
            })?;
            let out = c.stdout.take().unwrap();
            Ok(Box::new(ToolReader { child: c, out }))
        }
    }
}

/// True when the (decompressed) stream starts with a valid tar header.
pub fn looks_like_tar(path: &Path, comp: &str) -> bool {
    let Ok(mut s) = open_stream(path, comp) else { return false };
    let mut b = [0u8; 512];
    s.read_exact(&mut b).is_ok() && is_tar_header(&b)
}

const ELF_CANDIDATES: [&str; 14] = [
    "bin/busybox", "bin/sh", "bin/bash", "bin/ls", "usr/bin/busybox", "usr/bin/bash", "usr/bin/ls", "usr/bin/env", "bin/dash", "usr/bin/dash", "sbin/init", "usr/sbin/init", "lib/ld-linux-armhf.so.3", "lib/ld-linux.so.3",
];
const MAX_ELF: u64 = 8 << 20;
const MAX_STREAM: u64 = 256 << 20;

fn norm(n: &str) -> String {
    n.trim_start_matches("./").trim_start_matches('/').trim_end_matches('/').to_string()
}

fn pax_path(data: &[u8]) -> Option<String> {
    let t = String::from_utf8_lossy(data);
    for line in t.split('\n') {
        if let Some((_, kv)) = line.split_once(' ') {
            if let Some(p) = kv.strip_prefix("path=") {
                return Some(p.to_string());
            }
        }
    }
    None
}

fn head_of(path: &Path) -> [u8; 8] {
    let mut head = [0u8; 8];
    if let Ok(mut f) = std::fs::File::open(path) {
        let _ = f.read(&mut head);
    }
    head
}

/// What kind of archive is this? "tar", "cpio" (initramfs, newc) or "deb" (ar archive).
pub fn sniff(path: &Path) -> Option<&'static str> {
    let head = head_of(path);
    if &head == b"!<arch>\n" {
        return Some("deb");
    }
    let comp = compression_of(&head);
    let mut s = open_stream(path, comp).ok()?;
    let mut b = [0u8; 512];
    let n = {
        let mut got = 0;
        while got < b.len() {
            match s.read(&mut b[got..]) {
                Ok(0) | Err(_) => break,
                Ok(k) => got += k,
            }
        }
        got
    };
    if n >= 6 && (&b[..6] == b"070701" || &b[..6] == b"070702") {
        Some("cpio")
    } else if n == 512 && is_tar_header(&b) {
        Some("tar")
    } else {
        None
    }
}

pub fn inspect(path: &Path) -> Result<ArchiveInfo, String> {
    match sniff(path) {
        Some("deb") => inspect_deb(path),
        Some("cpio") => {
            let comp = compression_of(&head_of(path));
            inspect_cpio(open_stream(path, comp)?, comp)
        }
        _ => {
            let comp = compression_of(&head_of(path));
            inspect_tar(open_stream(path, comp)?, comp)
        }
    }
}

fn fill_boot_file(info: &mut ArchiveInfo, name: &str) {
    let lower = name.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or("");
    let in_boot = lower.starts_with("boot/") || !lower.contains('/');
    if in_boot && (arm::pi_kernel_info(base).is_some() || ["zimage", "uimage", "image", "config.txt", "cmdline.txt", "boot.scr", "boot.scr.uimg", "bootcode.bin", "extlinux.conf", "uenv.txt"].contains(&base) || base.starts_with("vmlinuz") || base.starts_with("start") && base.ends_with(".elf") || base.starts_with("u-boot")) && info.boot_files.len() < 64 {
        info.boot_files.push(name.to_string());
    }
    if lower.ends_with(".dtb") {
        info.dtb_count += 1;
    }
}

/// initramfs (cpio newc) stream: entries, os-release, an ELF for the architecture.
pub fn inspect_cpio(mut s: Box<dyn Read>, comp: &'static str) -> Result<ArchiveInfo, String> {
    let mut info = ArchiveInfo { compression: comp, format: "cpio", ..Default::default() };
    let hex = |b: &[u8]| -> Option<u64> { u64::from_str_radix(std::str::from_utf8(b).ok()?, 16).ok() };
    let mut consumed: u64 = 0;
    loop {
        if consumed > MAX_STREAM || info.entries > 400_000 {
            info.truncated = true;
            break;
        }
        let mut h = [0u8; 110];
        if s.read_exact(&mut h).is_err() {
            break;
        }
        if &h[..5] != b"07070" {
            info.notes.push("stream is not valid cpio (newc) after this point".into());
            break;
        }
        let (mode, size, nsz) = (hex(&h[14..22]).unwrap_or(0), hex(&h[54..62]).unwrap_or(0), hex(&h[94..102]).unwrap_or(0));
        if nsz == 0 || nsz > 4096 {
            break;
        }
        let mut nb = vec![0u8; nsz as usize];
        s.read_exact(&mut nb).map_err(|_| "truncated cpio")?;
        let pad = (4 - (110 + nsz) % 4) % 4;
        let _ = io::copy(&mut (&mut s).take(pad), &mut io::sink());
        let name = norm(String::from_utf8_lossy(&nb).trim_end_matches('\0'));
        consumed += 110 + nsz + pad;
        if name == "TRAILER!!!" {
            break;
        }
        info.entries += 1;
        if let Some(top) = name.split('/').next().filter(|t| !t.is_empty() && *t != ".") {
            if !info.top_level.iter().any(|x| x == top) && info.top_level.len() < 32 {
                info.top_level.push(top.to_string());
            }
        }
        fill_boot_file(&mut info, &name);
        let lower = name.to_ascii_lowercase();
        let regular = mode & 0xF000 == 0x8000;
        let dpad = (4 - size % 4) % 4;
        let want_os = regular && info.os_release.is_none() && (lower == "etc/os-release" || lower == "usr/lib/os-release") && size <= 8192;
        let want_elf = regular && info.elf.is_none() && ELF_CANDIDATES.contains(&lower.as_str());
        let take = if want_os { size } else if want_elf { size.min(MAX_ELF) } else { 0 };
        if take > 0 {
            let mut d = vec![0u8; take as usize];
            s.read_exact(&mut d).map_err(|_| "truncated cpio")?;
            if want_os {
                info.os_release = Some(String::from_utf8_lossy(&d).to_string());
            } else if let Some(e) = arm::analyze_elf(&d) {
                info.elf = Some(e);
                info.elf_from = Some(name.clone());
            }
        }
        let rest = size - take + dpad;
        let _ = io::copy(&mut (&mut s).take(rest), &mut io::sink());
        consumed += size + dpad;
    }
    Ok(info)
}

fn tar_find(mut s: Box<dyn Read>, want: &str) -> Option<Vec<u8>> {
    let mut blk = [0u8; 512];
    loop {
        s.read_exact(&mut blk).ok()?;
        if !is_tar_header(&blk) {
            return None;
        }
        let size = octal(&blk[124..136])?;
        let name = norm(&String::from_utf8_lossy(&blk[..blk[..100].iter().position(|&c| c == 0).unwrap_or(100)]));
        let padded = size.div_ceil(512) * 512;
        if name == want && size < (1 << 20) {
            let mut d = vec![0u8; size as usize];
            s.read_exact(&mut d).ok()?;
            return Some(d);
        }
        io::copy(&mut (&mut s).take(padded), &mut io::sink()).ok()?;
    }
}

/// Opens a decompressed reader over bytes [off, off+len) of a file; non-gzip members go through a temp file.
type MemberStream = (Box<dyn Read>, &'static str, Option<std::path::PathBuf>);
fn member_stream(path: &Path, off: u64, len: u64, name: &str) -> Result<MemberStream, String> {
    use std::io::{Seek, SeekFrom};
    let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    f.seek(SeekFrom::Start(off)).map_err(|e| e.to_string())?;
    let mut head = [0u8; 8];
    f.read_exact(&mut head).map_err(|e| e.to_string())?;
    f.seek(SeekFrom::Start(off)).map_err(|e| e.to_string())?;
    let comp = compression_of(&head);
    match comp {
        "none" => Ok((Box::new(io::BufReader::new(f.take(len))), comp, None)),
        "gzip" => Ok((Box::new(inflate::gunzip(io::BufReader::new(f.take(len))).map_err(|e| e.to_string())?), comp, None)),
        _ => {
            let tmp = std::env::temp_dir().join(format!("armbox-ar-{}-{}", std::process::id(), name.replace('/', "_")));
            let mut out = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
            io::copy(&mut f.take(len), &mut out).map_err(|e| e.to_string())?;
            let r = open_stream(&tmp, comp);
            match r {
                Ok(s) => Ok((s, comp, Some(tmp))),
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp);
                    Err(e)
                }
            }
        }
    }
}

/// Debian package (ar archive): members, control summary, and the payload tar (data.tar.*).
pub fn inspect_deb(path: &Path) -> Result<ArchiveInfo, String> {
    use std::io::{Seek, SeekFrom};
    let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let flen = f.metadata().map_err(|e| e.to_string())?.len();
    f.seek(SeekFrom::Start(8)).map_err(|e| e.to_string())?;
    let mut members: Vec<(String, u64, u64)> = Vec::new();
    let mut pos = 8u64;
    while pos + 60 <= flen && members.len() < 64 {
        let mut h = [0u8; 60];
        f.seek(SeekFrom::Start(pos)).map_err(|e| e.to_string())?;
        if f.read_exact(&mut h).is_err() || &h[58..60] != b"`\n" {
            break;
        }
        let name = String::from_utf8_lossy(&h[..16]).trim().trim_end_matches('/').to_string();
        let size: u64 = String::from_utf8_lossy(&h[48..58]).trim().parse().map_err(|_| "bad ar member size")?;
        members.push((name, pos + 60, size));
        pos += 60 + size + (size & 1);
    }
    let mut info = ArchiveInfo { format: "deb", compression: "ar", ..Default::default() };
    info.members = members.iter().map(|m| format!("{} ({} bytes)", m.0, m.2)).collect();
    if let Some((n, off, len)) = members.iter().find(|m| m.0.starts_with("control.tar")).cloned() {
        if let Ok((s, _, tmp)) = member_stream(path, off, len, &n) {
            if let Some(c) = tar_find(s, "control") {
                let t = String::from_utf8_lossy(&c);
                let get = |k: &str| t.lines().find_map(|l| l.strip_prefix(k).map(|v| v.trim().to_string()));
                info.package = Some(format!("{} {} (dpkg architecture: {})", get("Package:").unwrap_or_else(|| "?".into()), get("Version:").unwrap_or_default(), get("Architecture:").unwrap_or_else(|| "?".into())));
            }
            if let Some(t) = tmp {
                let _ = std::fs::remove_file(t);
            }
        }
    }
    let (n, off, len) = members.iter().find(|m| m.0.starts_with("data.tar")).cloned().ok_or("deb package without a data.tar member")?;
    let (s, comp, tmp) = member_stream(path, off, len, &n)?;
    let inner = inspect_tar(s, comp);
    if let Some(t) = tmp {
        let _ = std::fs::remove_file(t);
    }
    let mut inner = inner?;
    inner.format = "deb";
    inner.members = info.members;
    inner.package = info.package;
    Ok(inner)
}

pub fn inspect_tar(mut s: Box<dyn Read>, comp: &'static str) -> Result<ArchiveInfo, String> {
    let mut info = ArchiveInfo { compression: comp, format: "tar", ..Default::default() };
    let mut consumed: u64 = 0;
    let mut long_name: Option<String> = None;
    let mut pax: Option<String> = None;
    let mut blk = [0u8; 512];
    let mut zero_blocks = 0;
    loop {
        if consumed > MAX_STREAM || info.entries > 400_000 {
            info.truncated = true;
            break;
        }
        match s.read_exact(&mut blk) {
            Ok(()) => {}
            Err(_) => break,
        }
        consumed += 512;
        if blk.iter().all(|&c| c == 0) {
            zero_blocks += 1;
            if zero_blocks >= 2 {
                break;
            }
            continue;
        }
        zero_blocks = 0;
        if !is_tar_header(&blk) {
            info.notes.push("stream is not a valid tar after this point (bad header checksum)".into());
            break;
        }
        let size = octal(&blk[124..136]).ok_or("bad tar size field")?;
        let typ = blk[156];
        let padded = size.div_ceil(512) * 512;
        let mut name = String::from_utf8_lossy(&blk[..blk[..100].iter().position(|&c| c == 0).unwrap_or(100)]).to_string();
        if &blk[257..262] == b"ustar" && blk[345] != 0 {
            let pre = String::from_utf8_lossy(&blk[345..345 + blk[345..500].iter().position(|&c| c == 0).unwrap_or(155)]).to_string();
            name = format!("{}/{}", pre, name);
        }
        let read_n = |s: &mut Box<dyn Read>, n: u64| -> Option<Vec<u8>> {
            let mut v = vec![0u8; n as usize];
            s.read_exact(&mut v).ok()?;
            Some(v)
        };
        let skip = |s: &mut Box<dyn Read>, n: u64| io::copy(&mut s.take(n), &mut io::sink()).ok();
        match typ {
            b'L' => {
                let d = read_n(&mut s, size).ok_or("truncated tar")?;
                long_name = Some(String::from_utf8_lossy(&d).trim_end_matches('\0').to_string());
                skip(&mut s, padded - size);
                consumed += padded;
                continue;
            }
            b'x' => {
                let d = read_n(&mut s, size).ok_or("truncated tar")?;
                pax = pax_path(&d);
                skip(&mut s, padded - size);
                consumed += padded;
                continue;
            }
            b'g' => {
                skip(&mut s, padded);
                consumed += padded;
                continue;
            }
            _ => {}
        }
        if let Some(n) = pax.take().or(long_name.take()) {
            name = n;
        }
        let name = norm(&name);
        info.entries += 1;
        if let Some(top) = name.split('/').next().filter(|t| !t.is_empty()) {
            if !info.top_level.iter().any(|x| x == top) && info.top_level.len() < 32 {
                info.top_level.push(top.to_string());
            }
        }
        let regular = typ == b'0' || typ == 0;
        let lower = name.to_ascii_lowercase();
        let base = lower.rsplit('/').next().unwrap_or("");
        let in_boot = lower.starts_with("boot/") || !lower.contains('/');
        if in_boot && (arm::pi_kernel_info(base).is_some() || ["zimage", "uimage", "image", "config.txt", "cmdline.txt", "boot.scr", "boot.scr.uimg", "bootcode.bin", "extlinux.conf", "uenv.txt"].contains(&base) || base.starts_with("vmlinuz") || base.starts_with("start") && base.ends_with(".elf") || base.starts_with("u-boot")) && info.boot_files.len() < 64 {
            info.boot_files.push(name.clone());
        }
        if lower.ends_with(".dtb") {
            info.dtb_count += 1;
        }
        let want_os = regular && info.os_release.is_none() && (lower == "etc/os-release" || lower == "usr/lib/os-release") && size <= 8192;
        let want_elf = regular && info.elf.is_none() && ELF_CANDIDATES.contains(&lower.as_str());
        let want_initrd = regular && size > 1024 && size <= (96 << 20) && ["rootfs", "initramfs", "initrd"].iter().any(|k| base.contains(k));
        if want_initrd {
            let d = read_n(&mut s, size).ok_or("truncated tar")?;
            skip(&mut s, padded - size);
            let sub = if compression_of(&d[..8.min(d.len())]) == "gzip" { inflate::gunzip(io::Cursor::new(d)).ok().map(|g| inspect_cpio(Box::new(io::BufReader::new(g)), "gzip")) } else if d.starts_with(b"07070") { Some(inspect_cpio(Box::new(io::Cursor::new(d)), "none")) } else { None };
            if let Some(Ok(sub)) = sub {
                if sub.format == "cpio" && sub.entries > 0 {
                    info.initramfs.push((name.clone(), sub.entries));
                    if info.os_release.is_none() {
                        info.os_release = sub.os_release.clone();
                    }
                    if info.elf.is_none() {
                        info.elf = sub.elf.clone();
                        info.elf_from = sub.elf_from.as_ref().map(|f| format!("{} (inside initramfs {})", f, name));
                    }
                }
            }
        } else if want_os {
            let d = read_n(&mut s, size).ok_or("truncated tar")?;
            info.os_release = Some(String::from_utf8_lossy(&d).to_string());
            skip(&mut s, padded - size);
        } else if want_elf {
            let n = size.min(MAX_ELF);
            let d = read_n(&mut s, n).ok_or("truncated tar")?;
            if let Some(e) = arm::analyze_elf(&d) {
                info.elf = Some(e);
                info.elf_from = Some(name.clone());
            }
            skip(&mut s, padded - n);
        } else {
            skip(&mut s, padded);
        }
        consumed += padded;
        if info.os_release.is_some() && info.elf.is_some() && info.initramfs.is_empty() && !info.top_level.iter().any(|t| t == "boot") {
            info.truncated = true; // stopped early on purpose; boot-file list may be incomplete
            info.notes.push("stopped reading once architecture and OS were identified; file list is partial".into());
            break;
        }
    }
    Ok(info)
}

pub fn os_pretty_name(os_release: &str) -> Option<String> {
    os_release.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).map(|v| v.trim().trim_matches('"').to_string())
}
