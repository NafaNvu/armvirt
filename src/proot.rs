//! ArmBox 0.7: proot backend. Runs the *userland* of an ARM/ARM64 Linux root filesystem (Buildroot, Debian,
//! Alpine, ...) on the host kernel without root, through the external `proot` program (ptrace based chroot).
//! It does NOT run a guest kernel, systemd as PID 1 or hardware devices: that is what the qemu mode is for.
//! ArmBox does not bundle proot; it looks for it (ARMBOX_PROOT, PATH, next to the armbox binary).
use crate::cli::{flag, take};
use crate::store::{valid_name, Store};
use crate::util::find_in_path;
use std::collections::VecDeque;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

pub fn rootfs_base(store: &Store) -> PathBuf {
    store.root.join("rootfs")
}
pub fn rootfs_dir(store: &Store, name: &str) -> PathBuf {
    rootfs_base(store).join(name)
}
fn root_of(dir: &Path) -> PathBuf {
    dir.join("root")
}

// ------------------------------------------------------------------------------------------- tool lookup
/// `ARMBOX_PROOT`, then `proot` in PATH, then `libproot.so` / `proot` next to the armbox binary (Android APK layout).
pub fn find_proot() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("ARMBOX_PROOT").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(p);
        return if p.is_file() { Some(p) } else { None };
    }
    if let Some(p) = find_in_path("proot") {
        return Some(p);
    }
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    ["libproot.so", "proot"].iter().map(|n| dir.join(n)).find(|p| p.is_file())
}

/// Whether this proot build advertises `opt` in its `--help` text (options differ a lot between versions).
fn proot_supports(proot: &Path, opt: &str) -> bool {
    Command::new(proot).arg("--help").env_clear().stdin(Stdio::null()).output().map(|o| String::from_utf8_lossy(&o.stdout).contains(opt) || String::from_utf8_lossy(&o.stderr).contains(opt)).unwrap_or(false)
}

fn host_arch() -> &'static str {
    std::env::consts::ARCH
}

/// qemu-user binary able to run `guest` code on this host, if any.
fn find_qemu_user(guest: &str) -> Option<PathBuf> {
    let base = match guest {
        "aarch64" => "qemu-aarch64",
        "arm" => "qemu-arm",
        "x86_64" => "qemu-x86_64",
        _ => return None,
    };
    find_in_path(&format!("{}-static", base)).or_else(|| find_in_path(base))
}

// ------------------------------------------------------------------------------------------- decompression
pub(crate) struct Decomp {
    r: ChildStdout,
    child: Child,
    tool: &'static str,
}

pub(crate) enum Source {
    Plain(fs::File),
    Gz(Box<crate::inflate::Inflate<std::io::BufReader<fs::File>>>),
    Xz(Box<crate::xz::XzReader<std::io::BufReader<fs::File>>>),
    Piped(Decomp),
}

impl Read for Source {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Source::Plain(f) => f.read(b),
            Source::Gz(g) => g.read(b),
            Source::Xz(x) => x.read(b),
            Source::Piped(d) => d.r.read(b),
        }
    }
}

pub(crate) fn open_archive(path: &Path) -> Result<Source, String> {
    let mut f = fs::File::open(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    let mut magic = [0u8; 6];
    let n = f.read(&mut magic).map_err(|e| e.to_string())?;
    std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    // gzip and xz are decoded by ArmBox itself (a phone has neither tool); bzip2 and zstd need the system tool
    if n >= 2 && magic[..2] == [0x1f, 0x8b] {
        return Ok(Source::Gz(Box::new(crate::inflate::gunzip(std::io::BufReader::new(f)).map_err(|e| format!("gzip: {}", e))?)));
    }
    if n >= 6 && magic == [0xfd, b'7', b'z', b'X', b'Z', 0] {
        return Ok(Source::Xz(Box::new(crate::xz::XzReader::new(std::io::BufReader::new(f)))));
    }
    let (tool, args): (&'static str, &[&str]) = if n >= 4 && magic[..4] == [0x28, 0xb5, 0x2f, 0xfd] {
        ("zstd", &["-dc"])
    } else if n >= 3 && &magic[..3] == b"BZh" {
        ("bzip2", &["-dc"])
    } else {
        ("", &[])
    };
    std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    if tool.is_empty() {
        return Ok(Source::Plain(f));
    }
    let bin = find_in_path(tool).ok_or_else(|| format!("the archive is {}-compressed but `{}` was not found in PATH: decompress it first or install {}", tool, tool, tool))?;
    let mut child = Command::new(bin).args(args).stdin(f).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|e| format!("cannot start {}: {}", tool, e))?;
    let r = child.stdout.take().ok_or("decompressor stdout unavailable")?;
    Ok(Source::Piped(Decomp { r, child, tool }))
}

/// Extracts a (possibly compressed) tar file; waits for an external decompressor and checks its exit status.
pub(crate) fn extract_tar_file(path: &Path, dest: &Path, layer: bool) -> Result<ExtractReport, String> {
    let mut src = open_archive(path)?;
    let rep = extract_tar_opts(&mut src, dest, layer);
    let fin = drain_check(src);
    let rep = rep?;
    fin?;
    Ok(rep)
}

pub(crate) fn drain_check(src: Source) -> Result<(), String> {
    if let Source::Piped(mut d) = src {
        let _ = std::io::copy(&mut d.r, &mut std::io::sink()); // drain so the decompressor can finish
        let st = d.child.wait().map_err(|e| e.to_string())?;
        if !st.success() {
            return Err(format!("the {} stream is corrupt or truncated", d.tool));
        }
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------- tar extraction
#[derive(Debug, Default)]
pub struct ExtractReport {
    pub files: usize,
    pub dirs: usize,
    pub symlinks: usize,
    pub hardlinks: usize,
    pub skipped_special: usize,
    pub bytes: u64,
}

pub(crate) fn components(name: &str) -> Result<Vec<String>, String> {
    let mut v = vec![];
    for c in name.split('/') {
        match c {
            "" | "." => {}
            ".." => return Err(format!("refusing archive entry '{}': it contains '..'", name)),
            c => v.push(c.to_string()),
        }
    }
    Ok(v)
}

/// Creates the parent directories of `comps` below `dest`, refusing to go through a symlink.
pub(crate) fn prepare_parent(dest: &Path, comps: &[String]) -> Result<PathBuf, String> {
    let mut cur = dest.to_path_buf();
    for c in &comps[..comps.len().saturating_sub(1)] {
        cur.push(c);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => return Err(format!("refusing archive: entry '{}' would be written through the symlink '{}'", comps.join("/"), c)),
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Err(format!("archive conflict: '{}' is a file but '{}' needs it to be a directory", c, comps.join("/"))),
            Err(_) => {
                fs::create_dir(&cur).map_err(|e| format!("{}: {}", cur.display(), e))?;
                let _ = fs::set_permissions(&cur, fs::Permissions::from_mode(0o755));
            }
        }
    }
    Ok(cur.join(comps.last().ok_or("empty entry name")?))
}

pub(crate) fn remove_existing(p: &Path) -> Result<(), String> {
    match fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => Err(format!("archive conflict: {} is a directory", p.display())),
        Ok(_) => fs::remove_file(p).map_err(|e| e.to_string()),
        Err(_) => Ok(()),
    }
}

fn pax_records(data: &[u8]) -> Vec<(String, String)> {
    let mut out = vec![];
    let mut i = 0;
    while i < data.len() {
        let Some(sp) = data[i..].iter().position(|&b| b == b' ') else { break };
        let Ok(len) = String::from_utf8_lossy(&data[i..i + sp]).parse::<usize>() else { break };
        if len == 0 || i + len > data.len() {
            break;
        }
        let rec = String::from_utf8_lossy(&data[i + sp + 1..i + len]).trim_end_matches('\n').to_string();
        if let Some((k, v)) = rec.split_once('=') {
            out.push((k.to_string(), v.to_string()));
        }
        i += len;
    }
    out
}

fn read_data<R: Read>(r: &mut R, size: u64, limit: u64) -> Result<Vec<u8>, String> {
    if size > limit {
        return Err("archive metadata record is too large".into());
    }
    let mut v = vec![0u8; size as usize];
    r.read_exact(&mut v).map_err(|e| format!("truncated archive: {}", e))?;
    skip_pad(r, size)?;
    Ok(v)
}
fn skip_pad<R: Read>(r: &mut R, size: u64) -> Result<(), String> {
    let rem = (size % 512) as usize;
    if rem != 0 {
        let mut p = vec![0u8; 512 - rem];
        r.read_exact(&mut p).map_err(|e| format!("truncated archive: {}", e))?;
    }
    Ok(())
}

/// Extracts a tar stream (ustar / GNU / pax; files, directories, symlinks, hard links) below `dest`.
/// Safe on purpose: no '..', never writes through a symlink, strips setuid/setgid, skips device nodes and
/// FIFOs (an unprivileged user cannot create them; proot binds the host /dev instead).
pub fn extract_tar<R: Read>(r: R, dest: &Path) -> Result<ExtractReport, String> {
    extract_tar_opts(r, dest, false)
}

/// `layer` = this tar is a container-image layer: `.wh.NAME` deletes NAME, `.wh..wh..opq` empties the directory,
/// and an entry may replace an existing entry of another type.
pub fn extract_tar_opts<R: Read>(mut r: R, dest: &Path, layer: bool) -> Result<ExtractReport, String> {
    let mut rep = ExtractReport::default();
    let (mut long_name, mut long_link): (Option<String>, Option<String>) = (None, None);
    let (mut pax_path, mut pax_link): (Option<String>, Option<String>) = (None, None);
    let mut entries = 0usize;
    loop {
        let mut h = [0u8; 512];
        r.read_exact(&mut h).map_err(|e| format!("truncated archive: {}", e))?;
        if h.iter().all(|&b| b == 0) {
            break;
        }
        let want = crate::vmops::parse_oct(&h[148..156])?;
        let mut hh = h;
        hh[148..156].fill(b' ');
        if hh.iter().map(|&b| b as u64).sum::<u64>() != want {
            return Err("corrupt archive: header checksum mismatch".into());
        }
        let size = crate::vmops::parse_oct(&h[124..136])?;
        let mode = crate::vmops::parse_oct(&h[100..108]).unwrap_or(0o644) as u32;
        let mut name = crate::vmops::field_str(&h[..100]);
        if &h[257..262] == b"ustar" && h[345] != 0 {
            name = format!("{}/{}", crate::vmops::field_str(&h[345..500]), name);
        }
        let mut link = crate::vmops::field_str(&h[157..257]);
        let ty = h[156];
        match ty {
            b'L' => {
                long_name = Some(String::from_utf8_lossy(&read_data(&mut r, size, 65536)?).trim_end_matches('\0').to_string());
                continue;
            }
            b'K' => {
                long_link = Some(String::from_utf8_lossy(&read_data(&mut r, size, 65536)?).trim_end_matches('\0').to_string());
                continue;
            }
            b'x' => {
                for (k, v) in pax_records(&read_data(&mut r, size, 1 << 20)?) {
                    match k.as_str() {
                        "path" => pax_path = Some(v),
                        "linkpath" => pax_link = Some(v),
                        _ => {}
                    }
                }
                continue;
            }
            b'g' => {
                read_data(&mut r, size, 1 << 20)?;
                continue;
            }
            _ => {}
        }
        if let Some(n) = pax_path.take().or(long_name.take()) {
            name = n;
        }
        if let Some(l) = pax_link.take().or(long_link.take()) {
            link = l;
        }
        entries += 1;
        let comps = components(&name)?;
        if comps.is_empty() {
            // the archive root ("./")
            if ty == b'5' {
                continue;
            }
            return Err(format!("unusable archive entry name '{}'", name));
        }
        if layer {
            let last = comps[comps.len() - 1].clone();
            if let Some(victim) = last.strip_prefix(".wh.") {
                skip_pad(&mut r, size)?;
                let mut pc = comps.clone();
                if victim == ".wh..opq" {
                    pc.pop();
                    if pc.is_empty() {
                        if let Ok(rd) = fs::read_dir(dest) {
                            for e in rd.flatten() {
                                rm_rf(&e.path()).or_else(|_| fs::remove_file(e.path()).map_err(|e| e.to_string()))?;
                            }
                        }
                    } else {
                        pc.push("x".into());
                        let d = prepare_parent(dest, &pc)?.parent().map(|p| p.to_path_buf()).unwrap_or_default();
                        if let Ok(rd) = fs::read_dir(&d) {
                            for e in rd.flatten() {
                                if fs::symlink_metadata(e.path()).map(|m| m.is_dir()).unwrap_or(false) {
                                    rm_rf(&e.path())?;
                                } else {
                                    fs::remove_file(e.path()).map_err(|e| e.to_string())?;
                                }
                            }
                        }
                    }
                } else {
                    let n = pc.len() - 1;
                    pc[n] = victim.to_string();
                    let t = prepare_parent(dest, &pc)?;
                    match fs::symlink_metadata(&t) {
                        Ok(m) if m.is_dir() => rm_rf(&t)?,
                        Ok(_) => fs::remove_file(&t).map_err(|e| e.to_string())?,
                        Err(_) => {}
                    }
                }
                continue;
            }
            let t = prepare_parent(dest, &comps)?;
            if let Ok(m) = fs::symlink_metadata(&t) {
                if m.is_dir() != (ty == b'5') {
                    if m.is_dir() { rm_rf(&t)?; } else { fs::remove_file(&t).map_err(|e| e.to_string())?; }
                }
            }
        }
        match ty {
            b'0' | 0 | b'7' => {
                let path = prepare_parent(dest, &comps)?;
                remove_existing(&path)?;
                let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).map_err(|e| format!("{}: {}", path.display(), e))?;
                let mut left = size;
                let mut buf = vec![0u8; 256 * 1024];
                while left > 0 {
                    let want = left.min(buf.len() as u64) as usize;
                    let n = r.read(&mut buf[..want]).map_err(|e| e.to_string())?;
                    if n == 0 {
                        return Err(format!("truncated archive while reading '{}'", name));
                    }
                    f.write_all(&buf[..n]).map_err(|e| format!("write failed (disk full?): {}", e))?;
                    left -= n as u64;
                }
                drop(f);
                skip_pad(&mut r, size)?;
                let _ = fs::set_permissions(&path, fs::Permissions::from_mode((mode & 0o777) | 0o600));
                rep.files += 1;
                rep.bytes += size;
            }
            b'5' => {
                let path = prepare_parent(dest, &comps)?;
                match fs::symlink_metadata(&path) {
                    Ok(m) if m.is_dir() => {}
                    Ok(_) => return Err(format!("archive conflict: '{}' exists and is not a directory", name)),
                    Err(_) => fs::create_dir(&path).map_err(|e| format!("{}: {}", path.display(), e))?,
                }
                let _ = fs::set_permissions(&path, fs::Permissions::from_mode((mode & 0o777) | 0o700));
                rep.dirs += 1;
            }
            b'2' => {
                let path = prepare_parent(dest, &comps)?;
                remove_existing(&path)?;
                std::os::unix::fs::symlink(&link, &path).map_err(|e| format!("{}: {}", path.display(), e))?;
                rep.symlinks += 1;
            }
            b'1' => {
                let path = prepare_parent(dest, &comps)?;
                let tcomps = components(&link)?;
                let target = tcomps.iter().fold(dest.to_path_buf(), |p, c| p.join(c));
                if tcomps.is_empty() || fs::symlink_metadata(&target).map(|m| m.file_type().is_symlink() || m.is_dir()).unwrap_or(true) {
                    return Err(format!("unusable hard link '{}' -> '{}'", name, link));
                }
                remove_existing(&path)?;
                if fs::hard_link(&target, &path).is_err() {
                    fs::copy(&target, &path).map_err(|e| format!("{}: {}", path.display(), e))?; // e.g. Android forbids hard links
                }
                rep.hardlinks += 1;
            }
            b'3' | b'4' | b'6' => {
                skip_pad(&mut r, 0)?;
                rep.skipped_special += 1;
            }
            t => return Err(format!("unsupported archive entry type {:?} ('{}')", t as char, name)),
        }
    }
    if entries == 0 {
        return Err("the archive is empty".into());
    }
    Ok(rep)
}

// ------------------------------------------------------------------------------------------- inspection
/// Resolves `path` as seen from inside the rootfs (absolute symlinks restart at the rootfs root).
pub fn resolve_in_root(root: &Path, path: &str) -> Option<PathBuf> {
    let mut parts: VecDeque<String> = path.split('/').map(String::from).collect();
    let mut cur: Vec<String> = vec![];
    let mut links = 0;
    while let Some(p) = parts.pop_front() {
        match p.as_str() {
            "" | "." => continue,
            ".." => {
                cur.pop();
                continue;
            }
            _ => {}
        }
        let cand = cur.iter().fold(root.to_path_buf(), |a, c| a.join(c)).join(&p);
        match fs::symlink_metadata(&cand) {
            Ok(m) if m.file_type().is_symlink() => {
                links += 1;
                if links > 40 {
                    return None;
                }
                let t = fs::read_link(&cand).ok()?.to_string_lossy().into_owned();
                if t.starts_with('/') {
                    cur.clear();
                }
                let mut n: VecDeque<String> = t.split('/').map(String::from).collect();
                n.extend(parts);
                parts = n;
            }
            Ok(_) => cur.push(p),
            Err(_) => return None,
        }
    }
    Some(cur.iter().fold(root.to_path_buf(), |a, c| a.join(c)))
}

pub fn elf_arch(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 20 || &bytes[..4] != b"\x7fELF" {
        return None;
    }
    let m = if bytes[5] == 2 { u16::from_be_bytes([bytes[18], bytes[19]]) } else { u16::from_le_bytes([bytes[18], bytes[19]]) };
    Some(match m {
        0xB7 => "aarch64",
        0x28 => "arm",
        0x3E => "x86_64",
        0x03 => "x86",
        0xF3 => "riscv",
        _ => "unknown",
    })
}

/// Architecture of the rootfs userland, from the first recognizable ELF among a few well-known programs.
pub fn detect_arch(root: &Path) -> Option<&'static str> {
    for p in ["/bin/sh", "/bin/busybox", "/usr/bin/env", "/bin/ls", "/usr/bin/sh", "/sbin/init"] {
        if let Some(f) = resolve_in_root(root, p) {
            let mut b = [0u8; 20];
            if fs::File::open(&f).and_then(|mut x| x.read_exact(&mut b)).is_ok() {
                if let Some(a) = elf_arch(&b) {
                    return Some(a);
                }
            }
        }
    }
    None
}

// ------------------------------------------------------------------------------------------- store
/// Guests may leave read-only directories behind (through proot's fake root); make them removable first.
pub(crate) fn make_writable(p: &Path) {
    if let Ok(m) = fs::symlink_metadata(p) {
        if m.is_dir() {
            let _ = fs::set_permissions(p, fs::Permissions::from_mode(m.permissions().mode() | 0o700));
            if let Ok(rd) = fs::read_dir(p) {
                for e in rd.flatten() {
                    make_writable(&e.path());
                }
            }
        }
    }
}
pub(crate) fn rm_rf(p: &Path) -> Result<(), String> {
    make_writable(p);
    fs::remove_dir_all(p).map_err(|e| format!("cannot remove {}: {}", p.display(), e))
}

#[derive(Debug)]
pub struct ImportReport {
    pub name: String,
    pub arch: Option<&'static str>,
    pub extract: ExtractReport,
    pub notes: Vec<String>,
}

pub fn list_rootfs(store: &Store) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(rootfs_base(store)).map(|d| d.flatten().filter(|e| e.path().join("root").is_dir()).map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| !n.starts_with('.')).collect()).unwrap_or_default();
    v.sort();
    v
}

pub fn import_rootfs(store: &Store, name: &str, archive: &Path, force: bool) -> Result<ImportReport, String> {
    if !valid_name(name) {
        return Err(format!("invalid name '{}' (letters, digits, '-', '_')", name));
    }
    let dir = rootfs_dir(store, name);
    if dir.exists() && !force {
        return Err(format!("rootfs '{}' already exists (use --force to replace it)", name));
    }
    fs::create_dir_all(rootfs_base(store)).map_err(|e| e.to_string())?;
    let stage = rootfs_base(store).join(format!(".stage-{}-{}", std::process::id(), name));
    let _ = rm_rf(&stage);
    fs::create_dir_all(root_of(&stage)).map_err(|e| e.to_string())?;
    let mut unpack_notes: Vec<String> = vec![];
    let res = (|| {
        if archive.is_dir() {
            return copy_tree_into(archive, &root_of(&stage));
        }
        let scratch = stage.join("tmp");
        fs::create_dir_all(&scratch).map_err(|e| e.to_string())?;
        let r = crate::unpack::extract_any(archive, &root_of(&stage), &scratch, &mut unpack_notes);
        let _ = rm_rf(&scratch);
        r
    })();
    let rep = match res {
        Ok(r) => r,
        Err(e) => {
            let _ = rm_rf(&stage);
            return Err(e);
        }
    };
    let mut notes = unpack_notes;
    if let Some(top) = strip_single_top(&root_of(&stage)) {
        notes.push(format!("the archive had a single top-level directory '{}': its contents are now the rootfs", top));
    }
    let arch = detect_arch(&root_of(&stage));
    if arch.is_none() {
        notes.push("could not identify the architecture (no ELF found at /bin/sh, /bin/busybox, ...): is this a root filesystem?".into());
    }
    if rep.skipped_special > 0 {
        notes.push(format!("skipped {} device node(s)/FIFO(s): proot uses the host /dev", rep.skipped_special));
    }
    let (ssize, smtime) = source_stamp(archive);
    let meta = format!(
        "name={}\nsource={}\nsource_size={}\nsource_mtime={}\narch={}\nfiles={}\ndirs={}\nsymlinks={}\nhardlinks={}\nbytes={}\n",
        name,
        archive.display(),
        ssize,
        smtime,
        arch.unwrap_or("unknown"),
        rep.files,
        rep.dirs,
        rep.symlinks,
        rep.hardlinks,
        rep.bytes
    );
    if let Err(e) = fs::write(stage.join("meta"), meta) {
        let _ = rm_rf(&stage);
        return Err(e.to_string());
    }
    if dir.exists() {
        rm_rf(&dir)?;
    }
    fs::rename(&stage, &dir).map_err(|e| e.to_string())?;
    Ok(ImportReport { name: name.into(), arch, extract: rep, notes })
}

pub fn remove_rootfs(store: &Store, name: &str) -> Result<(), String> {
    if !valid_name(name) {
        return Err(format!("invalid name '{}'", name));
    }
    let d = rootfs_dir(store, name);
    if !d.join("root").is_dir() {
        return Err(format!("no rootfs named '{}'", name));
    }
    rm_rf(&d)
}

fn require_rootfs(store: &Store, name: &str) -> Result<PathBuf, String> {
    if !valid_name(name) {
        return Err(format!("invalid name '{}'", name));
    }
    let d = rootfs_dir(store, name);
    if !d.join("root").is_dir() {
        return Err(format!("no rootfs named '{}' (armbox proot list)", name));
    }
    Ok(d)
}


fn source_stamp(p: &Path) -> (u64, u64) {
    fs::metadata(p).map(|m| (m.len(), m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0))).unwrap_or((0, 0))
}

/// Distro tarballs often wrap everything in one directory (`debian-bookworm-arm64/...`): move its contents up.
fn strip_single_top(root: &Path) -> Option<String> {
    if ["bin", "usr", "etc", "sbin", "lib"].iter().any(|d| fs::symlink_metadata(root.join(d)).is_ok()) {
        return None;
    }
    let mut it = fs::read_dir(root).ok()?.flatten();
    let only = it.next()?;
    if it.next().is_some() || !fs::symlink_metadata(only.path()).ok()?.is_dir() {
        return None;
    }
    let top = only.file_name().to_string_lossy().into_owned();
    if !["bin", "usr", "etc", "sbin", "lib"].iter().any(|d| fs::symlink_metadata(only.path().join(d)).is_ok()) {
        return None;
    }
    let tmp = root.join(".armbox-top");
    fs::rename(only.path(), &tmp).ok()?;
    for e in fs::read_dir(&tmp).ok()?.flatten() {
        fs::rename(e.path(), root.join(e.file_name())).ok()?;
    }
    fs::remove_dir(&tmp).ok()?;
    Some(top)
}

/// Copies a rootfs directory (symlinks are copied as symlinks, never followed; special files are skipped).
pub(crate) fn copy_tree_into(src: &Path, dest: &Path) -> Result<ExtractReport, String> {
    let mut rep = ExtractReport::default();
    let canon_dest = fs::canonicalize(dest).map_err(|e| e.to_string())?;
    if canon_dest.starts_with(fs::canonicalize(src).map_err(|e| e.to_string())?) {
        return Err("the destination is inside the source directory".into());
    }
    fn walk(src: &Path, dest: &Path, rep: &mut ExtractReport) -> Result<(), String> {
        let mut entries: Vec<_> = fs::read_dir(src).map_err(|e| format!("{}: {}", src.display(), e))?.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let (p, d) = (e.path(), dest.join(e.file_name()));
            let m = fs::symlink_metadata(&p).map_err(|e| e.to_string())?;
            let ft = m.file_type();
            if ft.is_symlink() {
                std::os::unix::fs::symlink(fs::read_link(&p).map_err(|e| e.to_string())?, &d).map_err(|e| format!("{}: {}", d.display(), e))?;
                rep.symlinks += 1;
            } else if ft.is_dir() {
                fs::create_dir(&d).map_err(|e| format!("{}: {}", d.display(), e))?;
                walk(&p, &d, rep)?;
                let _ = fs::set_permissions(&d, fs::Permissions::from_mode((m.permissions().mode() & 0o777) | 0o700));
                rep.dirs += 1;
            } else if ft.is_file() {
                fs::copy(&p, &d).map_err(|e| format!("{}: {}", d.display(), e))?;
                let _ = fs::set_permissions(&d, fs::Permissions::from_mode((m.permissions().mode() & 0o777) | 0o600));
                rep.files += 1;
                rep.bytes += m.len();
            } else {
                rep.skipped_special += 1;
            }
        }
        Ok(())
    }
    walk(src, dest, &mut rep)?;
    Ok(rep)
}

// ------------------------------------------------------------------------------------------- per-rootfs config
/// Defaults stored with a rootfs (`armbox proot config NAME ...`); command-line options add to / override them.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Conf {
    pub binds: Vec<String>,
    pub env: Vec<(String, String)>,
    pub shell: Option<String>,
    pub cwd: Option<String>,
    pub dns: Option<bool>,
    pub no_seccomp: Option<bool>,
    pub link2symlink: Option<bool>,
}

pub fn load_conf(dir: &Path) -> Conf {
    let mut c = Conf::default();
    for l in fs::read_to_string(dir.join("conf")).unwrap_or_default().lines() {
        let Some((k, v)) = l.split_once('=') else { continue };
        let b = || Some(v == "1");
        match k {
            "bind" => c.binds.push(v.into()),
            "env" => {
                if let Some((a, b)) = v.split_once('=') {
                    c.env.push((a.into(), b.into()));
                }
            }
            "shell" => c.shell = Some(v.into()),
            "cwd" => c.cwd = Some(v.into()),
            "dns" => c.dns = b(),
            "no-seccomp" => c.no_seccomp = b(),
            "link2symlink" => c.link2symlink = b(),
            _ => {}
        }
    }
    c
}

pub fn conf_text(c: &Conf) -> String {
    let mut s = String::new();
    for b in &c.binds {
        s.push_str(&format!("bind={}\n", b));
    }
    for (k, v) in &c.env {
        s.push_str(&format!("env={}={}\n", k, v));
    }
    if let Some(v) = &c.shell {
        s.push_str(&format!("shell={}\n", v));
    }
    if let Some(v) = &c.cwd {
        s.push_str(&format!("cwd={}\n", v));
    }
    for (k, v) in [("dns", c.dns), ("no-seccomp", c.no_seccomp), ("link2symlink", c.link2symlink)] {
        if let Some(v) = v {
            s.push_str(&format!("{}={}\n", k, if v { 1 } else { 0 }));
        }
    }
    s
}

pub fn save_conf(dir: &Path, c: &Conf) -> Result<(), String> {
    fs::write(dir.join("conf"), conf_text(c)).map_err(|e| e.to_string())
}

/// Applies `key=value` updates: bind=H:G / unbind=H:G, env=K=V / unenv=K, shell=, cwd=, dns=0|1, no-seccomp=0|1,
/// link2symlink=0|1, and `reset` (drop everything). Unknown keys are errors.
pub fn update_conf(c: &mut Conf, updates: &[String]) -> Result<(), String> {
    let flag = |v: &str| match v {
        "1" | "on" | "yes" | "true" => Ok(true),
        "0" | "off" | "no" | "false" => Ok(false),
        _ => Err(format!("'{}' is not on/off", v)),
    };
    for u in updates {
        if u == "reset" {
            *c = Conf::default();
            continue;
        }
        let (k, v) = u.split_once('=').ok_or_else(|| format!("'{}': expected key=value", u))?;
        match k {
            "bind" => {
                let g = v.split_once(':').map(|x| x.1).unwrap_or(v);
                if !g.starts_with('/') {
                    return Err(format!("bind target '{}' must be absolute", g));
                }
                if !c.binds.iter().any(|b| b == v) {
                    c.binds.push(v.into());
                }
            }
            "unbind" => c.binds.retain(|b| b != v),
            "env" => {
                let (a, b) = v.split_once('=').ok_or("env needs env=K=V")?;
                c.env.retain(|e| e.0 != a);
                c.env.push((a.into(), b.into()));
            }
            "unenv" => c.env.retain(|e| e.0 != v),
            "shell" => c.shell = if v.is_empty() { None } else { Some(v.into()) },
            "cwd" => c.cwd = if v.is_empty() { None } else { Some(v.into()) },
            "dns" => c.dns = Some(flag(v)?),
            "no-seccomp" => c.no_seccomp = Some(flag(v)?),
            "link2symlink" => c.link2symlink = Some(flag(v)?),
            _ => return Err(format!("unknown setting '{}' (bind, unbind, env, unenv, shell, cwd, dns, no-seccomp, link2symlink, reset)", k)),
        }
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------- running
#[derive(Debug, Default, Clone)]
pub struct RunOpts {
    pub binds: Vec<String>,
    pub cwd: Option<String>,
    pub cmd: Vec<String>,
    pub qemu: Option<String>,
    pub no_seccomp: bool,
    pub link2symlink: Option<bool>,
    pub no_root: bool,
    pub dns: bool,
    pub env: Vec<(String, String)>,
    pub timeout_s: Option<u64>,
    pub proot: Option<PathBuf>,
}

#[derive(Debug)]
pub struct Plan {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub notes: Vec<String>,
}

impl Plan {
    pub fn command_line(&self) -> String {
        let q = |s: &str| if s.chars().all(|c| c.is_ascii_alphanumeric() || "/._-:=,+@".contains(c)) { s.to_string() } else { format!("'{}'", s.replace('\'', "'\\''")) };
        let mut v = vec![q(&self.program.to_string_lossy())];
        v.extend(self.args.iter().map(|a| q(a)));
        v.join(" ")
    }
}

pub fn plan_run(store: &Store, name: &str, o: &RunOpts) -> Result<Plan, String> {
    let dir = require_rootfs(store, name)?;
    let root = root_of(&dir);
    let conf = load_conf(&dir);
    let android = std::env::var_os("ANDROID_ROOT").is_some();
    let proot = match &o.proot {
        Some(p) => p.clone(),
        None => find_proot().ok_or("proot was not found: install it (e.g. `apt install proot`, Termux `pkg install proot`) or set ARMBOX_PROOT=/path/to/proot. ArmBox only ships proot inside the Android APK")?,
    };
    let mut notes = vec![];
    let guest = detect_arch(&root);
    let mut qemu = o.qemu.clone();
    if let Some(g) = guest {
        let host = host_arch();
        let native_ok = g == host || (host == "aarch64" && g == "arm") || (host == "x86_64" && g == "x86");
        if !native_ok && qemu.is_none() {
            match find_qemu_user(g) {
                Some(q) => {
                    notes.push(format!("guest is {} but the host is {}: using {} (user-mode emulation, slow)", g, host, q.display()));
                    if !q.to_string_lossy().ends_with("-static") {
                        notes.push("this qemu-user is not a '-static' build: proot usually needs a statically linked qemu (install qemu-user-static), otherwise the guest may fail to start".into());
                    }
                    qemu = Some(q.to_string_lossy().into_owned());
                }
                None => return Err(format!("the rootfs is {} but this host is {}: install qemu-user (e.g. qemu-user-static) or pass --qemu PATH", g, host)),
            }
        } else if g == "arm" && host == "aarch64" {
            notes.push("32-bit ARM guest on an AArch64 host: runs natively only if the kernel supports 32-bit userland (many recent SoCs do not)".into());
        }
    }
    let mut args: Vec<String> = vec!["-r".into(), root.to_string_lossy().into_owned()];
    if !o.no_root {
        args.push("-0".into());
    }
    for b in ["/dev", "/proc", "/sys"] {
        if Path::new(b).exists() {
            args.push("-b".into());
            args.push(b.into());
        }
    }
    for (from_conf, b) in conf.binds.iter().map(|b| (true, b)).chain(o.binds.iter().map(|b| (false, b))) {
        let (h, g) = b.split_once(':').unwrap_or((b.as_str(), b.as_str()));
        if !Path::new(h).exists() {
            if from_conf {
                notes.push(format!("saved bind '{}' skipped: the host path does not exist", h));
                continue;
            }
            return Err(format!("bind source '{}' does not exist", h));
        }
        if !g.starts_with('/') {
            return Err(format!("bind target '{}' must be an absolute path inside the rootfs", g));
        }
        args.push("-b".into());
        args.push(format!("{}:{}", h, g));
    }
    args.push("-w".into());
    args.push(o.cwd.clone().or(conf.cwd.clone()).unwrap_or_else(|| "/".into()));
    if o.link2symlink.or(conf.link2symlink).unwrap_or(android) {
        args.push("--link2symlink".into());
    }
    if proot_supports(&proot, "--kill-on-exit") {
        args.push("--kill-on-exit".into()); // older proot (e.g. Ubuntu's 5.1.x) does not know it
    }
    if let Some(q) = &qemu {
        args.push("-q".into());
        args.push(q.clone());
    }
    if o.cmd.is_empty() {
        let sh = conf.shell.clone().unwrap_or_else(|| default_shell(&root));
        args.push(sh);
    } else {
        args.extend(o.cmd.iter().cloned());
    }
    let mut env: Vec<(String, String)> = vec![
        ("PATH".into(), "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into()),
        ("HOME".into(), "/root".into()),
        ("USER".into(), "root".into()),
        ("TERM".into(), std::env::var("TERM").ok().filter(|t| !t.is_empty() && t != "dumb").unwrap_or_else(|| "xterm".into())),
        ("LANG".into(), "C".into()),
        ("PROOT_TMP_DIR".into(), std::env::temp_dir().to_string_lossy().into_owned()),
    ];
    for k in ["PROOT_LOADER", "PROOT_LOADER_32", "PROOT_VERBOSE"] {
        if let Ok(v) = std::env::var(k) {
            env.push((k.into(), v));
        }
    }
    // proot shipped inside the Android APK: its loader and 32-bit loader sit next to it
    if let Some(d) = proot.parent() {
        for (k, f) in [("PROOT_LOADER", "libproot-loader.so"), ("PROOT_LOADER_32", "libproot-loader32.so")] {
            if d.join(f).is_file() && !env.iter().any(|e| e.0 == k) {
                env.push((k.into(), d.join(f).to_string_lossy().into_owned()));
            }
        }
    }
    if o.no_seccomp || conf.no_seccomp == Some(true) {
        env.push(("PROOT_NO_SECCOMP".into(), "1".into()));
    }
    env.extend(conf.env.iter().cloned());
    env.extend(o.env.iter().cloned());
    if o.dns || conf.dns.unwrap_or(android) {
        if let Some(etc) = resolve_in_root(&root, "/etc").filter(|p| p.is_dir()) {
            let rc = etc.join("resolv.conf");
            let is_link = fs::symlink_metadata(&rc).map(|m| m.file_type().is_symlink()).unwrap_or(false);
            let text = fs::read_to_string(&rc).unwrap_or_default();
            // a missing/empty file, or one that only names loopback resolvers (Docker's 127.0.0.11, systemd's 127.0.0.53)
            // that do not exist here, makes every lookup fail: replace it. A symlink (e.g. to ../run/...) is left alone.
            if !crate::net::usable_resolv(&text) && !is_link {
                let _ = fs::remove_file(&rc);
                fs::write(&rc, "nameserver 1.1.1.1\nnameserver 8.8.8.8\n").map_err(|e| e.to_string())?;
                notes.push("wrote /etc/resolv.conf (none usable: 1.1.1.1, 8.8.8.8)".into());
            }
        }
    }
    Ok(Plan { program: proot, args, env, notes })
}

/// bash if the rootfs has it, else ash/sh.
fn default_shell(root: &Path) -> String {
    for sh in ["/bin/bash", "/usr/bin/bash", "/bin/ash", "/bin/sh"] {
        if resolve_in_root(root, sh).map(|p| p.is_file()).unwrap_or(false) {
            return sh.into();
        }
    }
    "/bin/sh".into()
}

pub struct Outcome {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

pub fn exec_plan(p: &Plan, capture: bool, timeout: Option<u64>) -> Result<Outcome, String> {
    let mut c = Command::new(&p.program);
    c.args(&p.args).env_clear().envs(p.env.iter().cloned());
    if capture {
        c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    }
    let mut child = c.spawn().map_err(|e| format!("cannot start {}: {}", p.program.display(), e))?;
    let (mut so, mut se) = (child.stdout.take(), child.stderr.take());
    let t_out = std::thread::spawn(move || {
        let mut s = String::new();
        if let Some(x) = so.as_mut() {
            let mut b = vec![];
            let _ = x.read_to_end(&mut b);
            s = String::from_utf8_lossy(&b).into_owned();
        }
        s
    });
    let t_err = std::thread::spawn(move || {
        let mut s = String::new();
        if let Some(x) = se.as_mut() {
            let mut b = vec![];
            let _ = x.read_to_end(&mut b);
            s = String::from_utf8_lossy(&b).into_owned();
        }
        s
    });
    let start = Instant::now();
    let mut timed_out = false;
    let status = loop {
        if let Some(s) = child.try_wait().map_err(|e| e.to_string())? {
            break s;
        }
        if timeout.map(|t| start.elapsed() > Duration::from_secs(t)).unwrap_or(false) {
            let _ = child.kill();
            timed_out = true;
            break child.wait().map_err(|e| e.to_string())?;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let code = if timed_out { 124 } else { status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0)) };
    Ok(Outcome { code, stdout: t_out.join().unwrap_or_default(), stderr: t_err.join().unwrap_or_default(), timed_out })
}

/// Self test: starts the rootfs through proot and checks what a real guest userland must show.
pub fn check(store: &Store, name: &str, o: &RunOpts) -> Result<(bool, String), String> {
    let mut o = o.clone();
    o.cmd = vec!["/bin/sh".into(), "-c".into(), "echo armbox-proot-ok; uname -m; id -u; echo hello > /tmp/armbox-w 2>/dev/null && cat /tmp/armbox-w".into()];
    let mut plan = plan_run(store, name, &o)?;
    let mut out = exec_plan(&plan, true, Some(o.timeout_s.unwrap_or(120)))?;
    let mut rep = String::new();
    if out.code != 0 && !o.no_seccomp {
        // some proot builds / kernels crash with the seccomp fast path: retry without it and say so
        let mut o2 = o.clone();
        o2.no_seccomp = true;
        let plan2 = plan_run(store, name, &o2)?;
        let out2 = exec_plan(&plan2, true, Some(o.timeout_s.unwrap_or(120)))?;
        if out2.code == 0 {
            rep.push_str(&format!("note: the first attempt failed (exit {}: {}); it works with --no-seccomp (slower), use that flag\n", out.code, out.stderr.trim()));
            plan = plan2;
            out = out2;
            let dir = rootfs_dir(store, name);
            let mut c = load_conf(&dir);
            c.no_seccomp = Some(true);
            if save_conf(&dir, &c).is_ok() {
                rep.push_str("note: saved no-seccomp=1 for this rootfs (armbox proot config NAME no-seccomp=0 undoes it)\n");
            }
        }
    }
    let lines: Vec<&str> = out.stdout.lines().collect();
    for n in &plan.notes {
        rep.push_str(&format!("note: {}\n", n));
    }
    let mut ok = true;
    let mut row = |good: bool, what: &str, detail: String| {
        ok &= good;
        rep.push_str(&format!("[{}] {}{}\n", if good { "PASS" } else { "FAIL" }, what, if detail.is_empty() { String::new() } else { format!(" - {}", detail) }));
    };
    row(out.code == 0 && !out.timed_out, "shell starts and exits 0", format!("exit {}{}", out.code, if out.timed_out { " (timeout)" } else { "" }));
    row(lines.first() == Some(&"armbox-proot-ok"), "command output reaches the host", String::new());
    row(lines.get(1).map(|m| !m.is_empty()).unwrap_or(false), "uname -m inside the rootfs", lines.get(1).unwrap_or(&"").to_string());
    row(lines.get(2) == Some(&"0"), "fake root (id -u = 0)", lines.get(2).unwrap_or(&"").to_string());
    row(lines.get(3) == Some(&"hello"), "writes inside the rootfs work", String::new());
    if !ok {
        rep.push_str(&format!("[stderr]\n{}\n", out.stderr.trim_end()));
    }
    Ok((ok, rep))
}


// ------------------------------------------------------------------------------------------- export
fn octal(v: u64, width: usize) -> Vec<u8> {
    format!("{:0w$o}\0", v, w = width - 1).into_bytes()
}

struct TarOut<W: Write> {
    w: W,
    files: usize,
    bytes: u64,
}

impl<W: Write> TarOut<W> {
    #[allow(clippy::too_many_arguments)]
    fn block(&mut self, name: &str, size: u64, ty: u8, mode: u32, mtime: u64, link: &str, prefix: &str) -> Result<(), String> {
        let mut h = [0u8; 512];
        let put = |h: &mut [u8; 512], at: usize, v: &[u8]| h[at..at + v.len()].copy_from_slice(v);
        put(&mut h, 0, &name.as_bytes()[..name.len().min(100)]);
        put(&mut h, 100, &octal(mode as u64 & 0o7777, 8));
        put(&mut h, 108, &octal(0, 8));
        put(&mut h, 116, &octal(0, 8));
        put(&mut h, 124, &octal(size, 12));
        put(&mut h, 136, &octal(mtime, 12));
        h[148..156].fill(b' ');
        h[156] = ty;
        put(&mut h, 157, &link.as_bytes()[..link.len().min(100)]);
        put(&mut h, 257, b"ustar\0");
        put(&mut h, 263, b"00");
        put(&mut h, 345, &prefix.as_bytes()[..prefix.len().min(155)]);
        let sum: u64 = h.iter().map(|&b| b as u64).sum();
        put(&mut h, 148, format!("{:06o}\0 ", sum).as_bytes());
        self.w.write_all(&h).map_err(|e| e.to_string())
    }
    fn data(&mut self, d: &[u8]) -> Result<(), String> {
        self.w.write_all(d).map_err(|e| e.to_string())?;
        let r = d.len() % 512;
        if r != 0 {
            self.w.write_all(&vec![0u8; 512 - r]).map_err(|e| e.to_string())?;
        }
        Ok(())
    }
    fn entry(&mut self, name: &str, size: u64, ty: u8, mode: u32, mtime: u64, link: &str) -> Result<(), String> {
        if link.len() > 100 {
            self.block("././@LongLink", link.len() as u64 + 1, b'K', 0o644, 0, "", "")?;
            self.data(&[link.as_bytes(), b"\0"].concat())?;
        }
        let mut prefix = String::new();
        let mut short = name.to_string();
        if name.len() > 100 {
            let cut = name.char_indices().filter(|&(i, c)| c == '/' && i <= 155 && name.len() - i - 1 <= 100 && name.len() - i - 1 > 0).map(|x| x.0).next();
            match cut {
                Some(i) => {
                    prefix = name[..i].to_string();
                    short = name[i + 1..].to_string();
                }
                None => {
                    self.block("././@LongLink", name.len() as u64 + 1, b'L', 0o644, 0, "", "")?;
                    self.data(&[name.as_bytes(), b"\0"].concat())?;
                }
            }
        }
        self.block(&short, size, ty, mode, mtime, link, &prefix)
    }
    fn walk(&mut self, base: &Path, rel: &str) -> Result<(), String> {
        let dir = if rel.is_empty() { base.to_path_buf() } else { base.join(rel) };
        if let Ok(m) = fs::metadata(&dir) {
            if m.permissions().mode() & 0o500 != 0o500 {
                // proot -q leaves a mode-000 mount point (/host-rootfs): we own it, so make it listable
                let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(m.permissions().mode() | 0o700));
            }
        }
        let mut es: Vec<_> = fs::read_dir(&dir).map_err(|e| format!("{}: {}", dir.display(), e))?.flatten().collect();
        es.sort_by_key(|e| e.file_name());
        for e in es {
            let n = e.file_name().to_string_lossy().into_owned();
            let r = if rel.is_empty() { n.clone() } else { format!("{}/{}", rel, n) };
            let m = fs::symlink_metadata(e.path()).map_err(|e| e.to_string())?;
            let mt = m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0);
            let ft = m.file_type();
            if ft.is_symlink() {
                let t = fs::read_link(e.path()).map_err(|e| e.to_string())?.to_string_lossy().into_owned();
                self.entry(&r, 0, b'2', 0o777, mt, &t)?;
            } else if ft.is_dir() {
                self.entry(&format!("{}/", r), 0, b'5', m.permissions().mode() & 0o777, mt, "")?;
                self.walk(base, &r)?;
            } else if ft.is_file() {
                self.entry(&r, m.len(), b'0', m.permissions().mode() & 0o777, mt, "")?;
                if m.permissions().mode() & 0o400 == 0 {
                    // e.g. etc/ld.so.preload created with mode 000 under qemu-user: we own it, so make it readable
                    let _ = fs::set_permissions(e.path(), fs::Permissions::from_mode(m.permissions().mode() | 0o400));
                }
                let mut f = fs::File::open(e.path()).map_err(|e| format!("{}: {}", e, r))?;
                let mut left = m.len();
                let mut buf = vec![0u8; 256 * 1024];
                while left > 0 {
                    let want = left.min(buf.len() as u64) as usize;
                    let n = f.read(&mut buf[..want]).map_err(|e| e.to_string())?;
                    if n == 0 {
                        return Err(format!("{} shrank while being archived", r));
                    }
                    self.w.write_all(&buf[..n]).map_err(|e| e.to_string())?;
                    left -= n as u64;
                }
                let pad = (m.len() % 512) as usize;
                if pad != 0 {
                    self.w.write_all(&vec![0u8; 512 - pad]).map_err(|e| e.to_string())?;
                }
                self.files += 1;
                self.bytes += m.len();
            }
        }
        Ok(())
    }
}

/// Writes the rootfs as a tar (optionally through the system `gzip`). Hard links become copies; device nodes are not
/// stored (proot never had any). The archive can be imported again with `proot import`.
pub fn export_rootfs(store: &Store, name: &str, out: &Path, gzip: bool) -> Result<(usize, u64), String> {
    let dir = require_rootfs(store, name)?;
    let tmp = out.with_extension("armbox-part");
    let f = fs::File::create(&tmp).map_err(|e| format!("{}: {}", out.display(), e))?;
    let mut child: Option<Child> = None;
    let sink: Box<dyn Write> = if gzip {
        let gz = find_in_path("gzip").ok_or("gzip was not found in PATH: export without --gzip or install gzip")?;
        let mut c = Command::new(gz).arg("-c").stdin(Stdio::piped()).stdout(f).stderr(Stdio::null()).spawn().map_err(|e| format!("cannot start gzip: {}", e))?;
        let si = c.stdin.take().ok_or("gzip stdin unavailable")?;
        child = Some(c);
        Box::new(si)
    } else {
        Box::new(std::io::BufWriter::new(f))
    };
    let mut t = TarOut { w: sink, files: 0, bytes: 0 };
    let res = t.walk(&root_of(&dir), "").and_then(|_| t.w.write_all(&[0u8; 1024]).and_then(|_| t.w.flush()).map_err(|e| e.to_string()));
    let (files, bytes) = (t.files, t.bytes);
    drop(t); // closes gzip's stdin
    let st = child.map(|mut c| c.wait());
    let res = res.and_then(|_| match st {
        Some(Ok(s)) if !s.success() => Err("gzip failed".to_string()),
        Some(Err(e)) => Err(e.to_string()),
        _ => Ok(()),
    });
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fs::rename(&tmp, out).map_err(|e| e.to_string())?;
    Ok((files, bytes))
}

fn dir_size(p: &Path) -> u64 {
    let Ok(m) = fs::symlink_metadata(p) else { return 0 };
    if m.is_dir() {
        fs::read_dir(p).map(|d| d.flatten().map(|e| dir_size(&e.path())).sum()).unwrap_or(0)
    } else {
        m.len()
    }
}

/// Name for `proot boot FILE`: the file name without archive extensions, made valid.
pub fn name_from_path(p: &Path) -> String {
    let mut n = p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "rootfs".into());
    for ext in [".gz", ".xz", ".zst", ".bz2", ".tgz", ".tar", ".txz", ".rootfs"] {
        if let Some(x) = n.strip_suffix(ext) {
            if !x.is_empty() {
                n = x.to_string();
            }
        }
    }
    let n: String = n.chars().map(|c| if c.is_ascii_alphanumeric() || "-_".contains(c) { c } else { '-' }).collect();
    let n = n.trim_matches('-').to_string();
    if n.is_empty() || !valid_name(&n) {
        "rootfs".into()
    } else {
        n
    }
}

/// Imports `file` under `name` unless the same file (path, size, mtime) is already imported there.
pub fn ensure_imported(store: &Store, name: &str, file: &Path) -> Result<(bool, Option<ImportReport>), String> {
    let dir = rootfs_dir(store, name);
    if dir.join("root").is_dir() {
        let meta = fs::read_to_string(dir.join("meta")).unwrap_or_default();
        let get = |k: &str| meta.lines().find_map(|l| l.strip_prefix(&format!("{}=", k))).map(String::from);
        let (sz, mt) = source_stamp(file);
        let abs = fs::canonicalize(file).unwrap_or_else(|_| file.to_path_buf());
        if !file.is_dir() && get("source").map(|s| Path::new(&s) == file || Path::new(&s) == abs).unwrap_or(false) && get("source_size") == Some(sz.to_string()) && get("source_mtime") == Some(mt.to_string()) {
            return Ok((false, None));
        }
        return Err(format!("a rootfs named '{}' already exists and was imported from something else: use --name, or `proot import {} {} --force`", name, name, file.display()));
    }
    let abs = fs::canonicalize(file).unwrap_or_else(|_| file.to_path_buf());
    Ok((true, Some(import_rootfs(store, name, &abs, false)?)))
}

// ------------------------------------------------------------------------------------------- modes
fn kvm_usable() -> bool {
    fs::OpenOptions::new().read(true).write(true).open("/dev/kvm").is_ok()
}
fn is_raspberry_pi() -> bool {
    let m = fs::read(Path::new("/proc/device-tree/model")).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    m.contains("Raspberry Pi")
}

/// The four ways ArmBox can run an ARM OS, and whether each one can work on this machine.
pub fn modes_report() -> String {
    let host = host_arch();
    let mut s = format!("host: {}\n\n", host);
    let proot = find_proot();
    let qemu_sys = ["qemu-system-aarch64", "qemu-system-arm"].iter().find_map(|n| find_in_path(n));
    let pi = is_raspberry_pi();
    let kvm = kvm_usable();
    let aarch = host == "aarch64";
    let mut row = |mode: &str, ok: bool, detail: String| s.push_str(&format!("{:<7}{:<5}{}\n", mode, if ok { "yes" } else { "no" }, detail));
    row("native", aarch || host == "arm", if aarch { "runs ARM64 programs directly on this kernel (armbox run <elf>); a guest kernel cannot run this way".into() } else { "host is not ARM: native ARM execution is not possible".to_string() });
    row("proot", proot.is_some(), match &proot { Some(p) => format!("userland of an ARM rootfs without root via {} (armbox proot ...); no guest kernel", p.display()), None => "proot not found: set ARMBOX_PROOT or install proot (not bundled)".into() });
    row("qemu", qemu_sys.is_some(), match &qemu_sys { Some(p) => format!("full OS with its own kernel via {}{}", p.display(), if kvm { "; KVM usable" } else { "; software emulation (TCG), slow" }), None => "no qemu-system-aarch64/arm in PATH".into() });
    row("pi", pi || qemu_sys.is_some(), if pi { "this machine is a Raspberry Pi: native + KVM paths apply (KVM usable: ".to_string() + if kvm { "yes)" } else { "no)" } } else if qemu_sys.is_some() { "not a Pi host; Raspberry Pi boards can be emulated as guests with qemu (--pi-machine), TCG only".into() } else { "not a Pi host and no qemu to emulate a Pi guest".into() });
    s.push_str("\nauto picks: ");
    let pick = if kvm && qemu_sys.is_some() { "qemu (KVM)" } else if proot.is_some() { "proot (userland only)" } else if qemu_sys.is_some() { "qemu (emulated)" } else if aarch { "native (programs only)" } else { "none available" };
    s.push_str(pick);
    s.push('\n');
    s
}

// ------------------------------------------------------------------------------------------- CLI
const USAGE: &str = "usage: armbox proot <import NAME ARCHIVE|DIR [--force] | boot FILE [--name N] [run options] [-- CMD] | shell NAME [--size CxR] [run options]
                    | list | info NAME | rm NAME | export NAME OUT [--gzip] | config NAME [key=value...] | run NAME [options] [-- CMD...] | check NAME | which>
  boot: imports FILE (a rootfs tar/tar.gz/... or a directory) once, then opens a shell in it - like a Termux proot-distro login.
  shell: like run, but also works when stdin is not a terminal (pipes, the Android app) by allocating a pseudo-terminal.
  config keys: bind=H:G unbind=H:G env=K=V unenv=K shell=/bin/bash cwd=/root dns=1 no-seccomp=1 link2symlink=1 reset
  run options: --bind HOST[:GUEST] (repeatable)  --cwd DIR  --qemu PATH  --no-seccomp  --link2symlink
               --no-root  --dns  --env K=V  --timeout SEC  --proot PATH  --dry-run
  ARCHIVE: tar, tar.gz, tar.xz, tar.zst or tar.bz2 of a root filesystem (e.g. Buildroot rootfs.tar)";

fn opts_from(a: &mut Vec<String>) -> Result<(RunOpts, bool), String> {
    let mut o = RunOpts::default();
    let dry = flag(a, "--dry-run");
    while let Some(b) = take(a, "--bind")? {
        o.binds.push(b);
    }
    while let Some(e) = take(a, "--env")? {
        let (k, v) = e.split_once('=').ok_or("--env needs K=V")?;
        o.env.push((k.into(), v.into()));
    }
    o.cwd = take(a, "--cwd")?;
    o.qemu = take(a, "--qemu")?;
    o.proot = take(a, "--proot")?.map(PathBuf::from);
    o.timeout_s = crate::cli::num(take(a, "--timeout")?, "--timeout")?;
    o.no_seccomp = flag(a, "--no-seccomp");
    if flag(a, "--link2symlink") {
        o.link2symlink = Some(true);
    }
    o.no_root = flag(a, "--no-root");
    o.dns = flag(a, "--dns");
    Ok((o, dry))
}

pub fn proot_cmd(a: &mut Vec<String>) -> Result<i32, String> {
    if a.is_empty() {
        return Err(USAGE.into());
    }
    let sub = a.remove(0);
    match sub.as_str() {
        "which" => match find_proot() {
            Some(p) => {
                println!("{}", p.display());
                Ok(0)
            }
            None => {
                println!("proot not found (set ARMBOX_PROOT, or install it; ArmBox does not bundle it)");
                Ok(1)
            }
        },
        "import" => {
            let force = flag(a, "--force");
            let [n, f] = a.as_slice() else { return Err(USAGE.into()) };
            let r = import_rootfs(&Store::open()?, n, Path::new(f), force)?;
            println!("imported rootfs '{}': {} files, {} dirs, {} symlinks, {} hard links, {} MiB; architecture {}", r.name, r.extract.files, r.extract.dirs, r.extract.symlinks, r.extract.hardlinks, r.extract.bytes / (1 << 20), r.arch.unwrap_or("unknown"));
            for n in r.notes {
                println!("  note: {}", n);
            }
            Ok(0)
        }
        "list" => {
            let s = Store::open()?;
            for n in list_rootfs(&s) {
                let meta = fs::read_to_string(rootfs_dir(&s, &n).join("meta")).unwrap_or_default();
                let arch = meta.lines().find_map(|l| l.strip_prefix("arch=")).unwrap_or("?");
                println!("{}\t{}", n, arch);
            }
            Ok(0)
        }
        "info" => {
            let [n] = a.as_slice() else { return Err(USAGE.into()) };
            let d = require_rootfs(&Store::open()?, n)?;
            print!("{}", fs::read_to_string(d.join("meta")).unwrap_or_default());
            println!("path={}", root_of(&d).display());
            println!("disk_bytes={}", dir_size(&root_of(&d)));
            let c = conf_text(&load_conf(&d));
            if !c.is_empty() {
                println!("--- config\n{}", c.trim_end());
            }
            Ok(0)
        }
        "config" => {
            let n = a.first().cloned().ok_or(USAGE)?;
            let d = require_rootfs(&Store::open()?, &n)?;
            let mut c = load_conf(&d);
            if a.len() > 1 {
                update_conf(&mut c, &a[1..])?;
                save_conf(&d, &c)?;
            }
            print!("{}", conf_text(&c));
            Ok(0)
        }
        "export" => {
            let gz = flag(a, "--gzip");
            let [n, out] = a.as_slice() else { return Err(USAGE.into()) };
            let (files, bytes) = export_rootfs(&Store::open()?, n, Path::new(out), gz)?;
            println!("exported '{}': {} files, {} MiB -> {}", n, files, bytes / (1 << 20), out);
            Ok(0)
        }
        "boot" => {
            let mut cmd = vec![];
            if let Some(i) = a.iter().position(|x| x == "--") {
                cmd = a.split_off(i);
                cmd.remove(0);
            }
            let name = take(a, "--name")?;
            let size = take(a, "--size")?;
            let (mut o, dry) = opts_from(a)?;
            o.cmd = cmd;
            let [f] = a.as_slice() else { return Err(USAGE.into()) };
            let store = Store::open()?;
            let nm = name.unwrap_or_else(|| name_from_path(Path::new(f)));
            let (fresh, rep) = ensure_imported(&store, &nm, Path::new(f))?;
            if let Some(r) = rep {
                eprintln!("imported '{}' ({} files, architecture {})", nm, r.extract.files, r.arch.unwrap_or("unknown"));
                for n in r.notes {
                    eprintln!("  note: {}", n);
                }
            } else if !fresh {
                eprintln!("using the already imported rootfs '{}'", nm);
            }
            run_interactive(&store, &nm, &o, dry, size)
        }
        "shell" => {
            let mut cmd = vec![];
            if let Some(i) = a.iter().position(|x| x == "--") {
                cmd = a.split_off(i);
                cmd.remove(0);
            }
            let size = take(a, "--size")?;
            let (mut o, dry) = opts_from(a)?;
            o.cmd = cmd;
            let [n] = a.as_slice() else { return Err(USAGE.into()) };
            run_interactive(&Store::open()?, n, &o, dry, size)
        }
        "rm" => {
            let [n] = a.as_slice() else { return Err(USAGE.into()) };
            remove_rootfs(&Store::open()?, n)?;
            println!("removed rootfs '{}'", n);
            Ok(0)
        }
        "run" | "check" => {
            let mut cmd = vec![];
            if let Some(i) = a.iter().position(|x| x == "--") {
                cmd = a.split_off(i);
                cmd.remove(0);
            }
            let (mut o, dry) = opts_from(a)?;
            o.cmd = cmd;
            let [n] = a.as_slice() else { return Err(USAGE.into()) };
            let store = Store::open()?;
            if sub == "check" {
                let (ok, rep) = check(&store, n, &o)?;
                print!("{}", rep);
                println!("{}", if ok { "proot check passed" } else { "proot check FAILED" });
                return Ok(if ok { 0 } else { 1 });
            }
            let plan = plan_run(&store, n, &o)?;
            for note in &plan.notes {
                eprintln!("note: {}", note);
            }
            if dry {
                println!("{}", plan.command_line());
                return Ok(0);
            }
            let code = exec_plan(&plan, false, o.timeout_s)?.code;
            hint_for(code);
            Ok(code)
        }
        _ => Err(USAGE.into()),
    }
}

fn hint_for(code: i32) {
    if code == 255 || code == 128 + 11 || code == 128 + 4 {
        eprintln!("hint: proot itself failed or crashed (exit {}): try --no-seccomp, run `armbox proot check NAME`, or use another proot build", code);
    }
}

/// A shell (or CMD) in the rootfs. On a real terminal proot gets it directly; otherwise through a pseudo-terminal.
fn run_interactive(store: &Store, name: &str, o: &RunOpts, dry: bool, size: Option<String>) -> Result<i32, String> {
    let plan = plan_run(store, name, o)?;
    for note in &plan.notes {
        eprintln!("note: {}", note);
    }
    if dry {
        println!("{}", plan.command_line());
        return Ok(0);
    }
    let code = if crate::pty::stdin_is_tty() {
        exec_plan(&plan, false, o.timeout_s)?.code
    } else {
        let (c, r) = match size.as_deref().and_then(|s| s.split_once('x')) {
            Some((c, r)) => (c.parse().map_err(|_| "--size must be COLSxROWS")?, r.parse().map_err(|_| "--size must be COLSxROWS")?),
            None => (80u16, 24u16),
        };
        let mut env = plan.env.clone();
        env.push(("COLUMNS".into(), c.to_string()));
        env.push(("LINES".into(), r.to_string()));
        crate::pty::run_pty(&plan.program, &plan.args, &env, c, r)?
    };
    hint_for(code);
    Ok(code)
}

pub fn modes_cmd() -> Result<i32, String> {
    print!("{}", modes_report());
    Ok(0)
}
