//! 0.6 VM lifecycle operations: snapshot, clone, export/import, configuration backup, suspend/resume.
//!
//! Snapshots are *file-level* copies of a stopped VM's directory (disk image, UEFI variables, kernel/DTB copies,
//! vm.conf), sparse-aware, so they work for raw and qcow2 disks alike without qemu-img. They are not live
//! snapshots: the VM must be stopped. Export/import uses a plain ustar archive with SHA-256 verification (no
//! compression, no external tool). Suspend/resume uses QMP stop/cont, and QEMU migration to a file for
//! `--disk`; the QMP exchange is tested against a protocol fake only.
use crate::config::VmConfig;
use crate::sha256::{hex_of, Sha256};
use crate::store::{valid_name, Store};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const BLOCK: usize = 1 << 20;
/// Runtime files that are never part of a snapshot / clone / export.
const SKIP: [&str; 9] = ["run.pid", "qmp.sock", "qga.sock", "spice.sock", "serial2.sock", "serial.log", "serial-uart1.log", "backend-stderr.log", "armbox.log"];
const SKIP_DIRS: [&str; 2] = ["snapshots", "backups"];

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Copies a file keeping holes: all-zero 1 MiB blocks are skipped (sparse output). Returns bytes processed.
pub fn copy_sparse(src: &Path, dst: &Path) -> Result<u64, String> {
    let mut i = File::open(src).map_err(|e| format!("{}: {}", src.display(), e))?;
    let mut o = File::create(dst).map_err(|e| format!("{}: {}", dst.display(), e))?;
    let len = i.metadata().map_err(|e| e.to_string())?.len();
    let mut buf = vec![0u8; BLOCK];
    let mut pos = 0u64;
    while pos < len {
        let n = i.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        if buf[..n].iter().all(|&b| b == 0) {
            o.seek(SeekFrom::Current(n as i64)).map_err(|e| e.to_string())?;
        } else {
            o.write_all(&buf[..n]).map_err(|e| format!("write {} failed (disk full?): {}", dst.display(), e))?;
        }
        pos += n as u64;
    }
    o.set_len(pos).map_err(|e| e.to_string())?;
    let mode = i.metadata().map_err(|e| e.to_string())?.permissions();
    let _ = fs::set_permissions(dst, mode);
    Ok(pos)
}

/// Top-level regular files of a VM directory that make up its state.
pub fn state_files(dir: &Path) -> Result<Vec<String>, String> {
    let mut v = vec![];
    for e in fs::read_dir(dir).map_err(|e| format!("{}: {}", dir.display(), e))?.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        let ft = e.file_type().map_err(|e| e.to_string())?;
        if ft.is_file() && !SKIP.contains(&n.as_str()) && !n.starts_with('.') && !n.starts_with("suspend.") {
            v.push(n);
        } else if ft.is_dir() && !SKIP_DIRS.contains(&n.as_str()) && !n.starts_with('.') {
            return Err(format!("unexpected directory '{}' in the VM directory; refusing to guess how to copy it", n));
        }
    }
    v.sort();
    Ok(v)
}

fn require_stopped(store: &Store, name: &str) -> Result<PathBuf, String> {
    if !valid_name(name) {
        return Err("invalid VM name".into());
    }
    let dir = store.vm_dir(name);
    if !dir.join("vm.conf").is_file() {
        return Err(format!("no such VM '{}'", name));
    }
    if crate::monitor::running_pid(&dir, name).is_some() {
        return Err(format!("VM '{}' is running: stop it first (file-level copies of a live disk would be inconsistent)", name));
    }
    if dir.join("suspend.state").exists() {
        return Err(format!("VM '{}' is suspended to disk: `armbox resume {}` it or `armbox resume {} --discard` first", name, name, name));
    }
    Ok(dir)
}

fn tmp_name(what: &str) -> String {
    format!(".armbox-{}-{}-{}", what, std::process::id(), now())
}

// --------------------------------------------------------------------------- snapshots
#[derive(Debug, Clone)]
pub struct SnapInfo {
    pub name: String,
    pub created: u64,
    pub bytes: u64,
}

pub fn snapshot_create(store: &Store, vm: &str, snap: &str) -> Result<SnapInfo, String> {
    let dir = require_stopped(store, vm)?;
    if !valid_name(snap) {
        return Err("invalid snapshot name (letters, digits, '-' and '_')".into());
    }
    let root = dir.join("snapshots");
    let dest = root.join(snap);
    if dest.exists() {
        return Err(format!("snapshot '{}' already exists", snap));
    }
    fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    let tmp = root.join(tmp_name("snap"));
    fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    let res = (|| -> Result<u64, String> {
        let mut total = 0;
        let mut meta = format!("created {}\n", now());
        for f in state_files(&dir)? {
            total += copy_sparse(&dir.join(&f), &tmp.join(&f))?;
            meta.push_str(&format!("file {}\n", f));
        }
        fs::write(tmp.join("snapshot.meta"), meta).map_err(|e| e.to_string())?;
        Ok(total)
    })();
    match res {
        Ok(bytes) => {
            fs::rename(&tmp, &dest).map_err(|e| e.to_string())?;
            Ok(SnapInfo { name: snap.into(), created: now(), bytes })
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            Err(e)
        }
    }
}

pub fn snapshot_list(store: &Store, vm: &str) -> Result<Vec<SnapInfo>, String> {
    let dir = store.vm_dir(vm);
    if !dir.join("vm.conf").is_file() {
        return Err(format!("no such VM '{}'", vm));
    }
    let mut v = vec![];
    if let Ok(rd) = fs::read_dir(dir.join("snapshots")) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with('.') || !e.path().join("snapshot.meta").is_file() {
                continue;
            }
            let meta = fs::read_to_string(e.path().join("snapshot.meta")).unwrap_or_default();
            let created = meta.lines().find_map(|l| l.strip_prefix("created ")).and_then(|x| x.parse().ok()).unwrap_or(0);
            let bytes = meta.lines().filter_map(|l| l.strip_prefix("file ")).filter_map(|f| fs::metadata(e.path().join(f)).ok()).map(|m| m.len()).sum();
            v.push(SnapInfo { name: n, created, bytes });
        }
    }
    v.sort_by(|a, b| a.created.cmp(&b.created).then(a.name.cmp(&b.name)));
    Ok(v)
}

/// Replaces the VM's state with the snapshot's. Files the snapshot does not have are removed from the VM
/// directory (they were created after it was taken). Restore is staged: a failure leaves the VM as it was.
pub fn snapshot_restore(store: &Store, vm: &str, snap: &str) -> Result<(), String> {
    let dir = require_stopped(store, vm)?;
    let sdir = dir.join("snapshots").join(snap);
    let meta = fs::read_to_string(sdir.join("snapshot.meta")).map_err(|_| format!("no snapshot '{}' for VM '{}'", snap, vm))?;
    let files: Vec<&str> = meta.lines().filter_map(|l| l.strip_prefix("file ")).collect();
    let stage = dir.join(tmp_name("restore"));
    fs::create_dir_all(&stage).map_err(|e| e.to_string())?;
    let res = (|| -> Result<(), String> {
        for f in &files {
            copy_sparse(&sdir.join(f), &stage.join(f))?;
        }
        for f in state_files(&dir)? {
            if !files.contains(&f.as_str()) {
                fs::remove_file(dir.join(&f)).map_err(|e| e.to_string())?;
            }
        }
        for f in &files {
            fs::rename(stage.join(f), dir.join(f)).map_err(|e| e.to_string())?;
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&stage);
    res
}

pub fn snapshot_delete(store: &Store, vm: &str, snap: &str) -> Result<(), String> {
    if !valid_name(vm) || !valid_name(snap) {
        return Err("invalid name".into());
    }
    let d = store.vm_dir(vm).join("snapshots").join(snap);
    if !d.join("snapshot.meta").is_file() {
        return Err(format!("no snapshot '{}' for VM '{}'", snap, vm));
    }
    fs::remove_dir_all(d).map_err(|e| e.to_string())
}

// --------------------------------------------------------------------------- config path mapping
fn map_paths(c: &mut VmConfig, f: &dyn Fn(&Path) -> PathBuf) {
    c.image = f(&c.image);
    for o in [&mut c.cdrom, &mut c.disk, &mut c.kernel, &mut c.initrd, &mut c.firmware, &mut c.dtb] {
        if let Some(p) = o.as_mut() {
            *p = f(p);
        }
    }
}

// --------------------------------------------------------------------------- clone
pub struct CloneOpts {
    pub ssh_port: Option<u16>,
}

pub fn clone_vm(store: &Store, src: &str, dst: &str, o: &CloneOpts) -> Result<(VmConfig, Vec<String>), String> {
    let sdir = require_stopped(store, src)?;
    if !valid_name(dst) {
        return Err("invalid new VM name".into());
    }
    let ddir = store.vm_dir(dst);
    if ddir.exists() {
        return Err(format!("VM '{}' already exists", dst));
    }
    let mut cfg = crate::vm::load(store, src)?;
    let mut notes = vec![];
    let tmp = store.vm_dir(&tmp_name("clone"));
    fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    let res = (|| -> Result<(), String> {
        for f in state_files(&sdir)? {
            if f != "vm.conf" {
                copy_sparse(&sdir.join(&f), &tmp.join(&f))?;
            }
        }
        let (from, to) = (sdir.clone(), ddir.clone());
        cfg.name = dst.into();
        map_paths(&mut cfg, &|p| p.strip_prefix(&from).map(|r| to.join(r)).unwrap_or_else(|_| p.to_path_buf()));
        let had_ssh = cfg.ssh_port.is_some();
        cfg.ssh_port = o.ssh_port;
        if o.ssh_port.is_none() && had_ssh {
            notes.push("ssh_port cleared (the original keeps its host port); set one with `armbox clone --ssh-port`".into());
        }
        if !cfg.extras.forwards.is_empty() {
            notes.push(format!("{} port forward(s) removed so the clone does not collide with the original's host ports", cfg.extras.forwards.len()));
            cfg.extras.forwards.clear();
        }
        if cfg.extras.mac.is_some() {
            cfg.extras.mac = Some(crate::integ::mac_from(dst));
            notes.push("MAC address regenerated".into());
        }
        if cfg.extras.serial2.starts_with("tcp:") {
            cfg.extras.serial2.clear();
            notes.push("serial2 tcp port removed (it would collide with the original)".into());
        }
        if cfg.extras.shares.iter().any(|s| !s.readonly) {
            notes.push("the clone shares the same writable host folder(s) as the original".into());
        }
        notes.push("guest identity (hostname, machine-id, SSH host keys) is identical to the original: change it inside the guest if both will be on one network".into());
        cfg.validate()?;
        fs::write(tmp.join("vm.conf"), cfg.to_text()).map_err(|e| e.to_string())?;
        Ok(())
    })();
    match res {
        Ok(()) => {
            fs::rename(&tmp, &ddir).map_err(|e| e.to_string())?;
            Ok((cfg, notes))
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            Err(e)
        }
    }
}

// --------------------------------------------------------------------------- ustar writer / reader
fn oct(n: u64, w: usize) -> Vec<u8> {
    let mut v = format!("{:0width$o}", n, width = w - 1).into_bytes();
    v.push(0);
    v
}

fn put_size(h: &mut [u8; 512], size: u64) {
    if size < 8u64.pow(11) {
        h[124..136].copy_from_slice(&oct(size, 12));
    } else {
        h[124] = 0x80; // GNU base-256
        h[125..132].fill(0);
        h[132..136].copy_from_slice(&[0; 4]);
        h[128..136].copy_from_slice(&size.to_be_bytes());
        h[124] = 0x80;
    }
}

pub struct TarWriter<W: Write> {
    w: W,
}

impl<W: Write> TarWriter<W> {
    pub fn new(w: W) -> Self {
        TarWriter { w }
    }
    fn header(&mut self, name: &str, size: u64) -> Result<(), String> {
        if name.len() > 99 || !name.is_ascii() {
            return Err(format!("archive path too long or not ASCII: {}", name));
        }
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..108].copy_from_slice(&oct(0o644, 8));
        h[108..116].copy_from_slice(&oct(0, 8));
        h[116..124].copy_from_slice(&oct(0, 8));
        put_size(&mut h, size);
        h[136..148].copy_from_slice(&oct(now(), 12));
        h[148..156].fill(b' ');
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        let sum: u32 = h.iter().map(|&b| b as u32).sum();
        h[148..155].copy_from_slice(&oct(sum as u64, 7));
        h[155] = b' ';
        self.w.write_all(&h).map_err(|e| e.to_string())
    }
    fn pad(&mut self, size: u64) -> Result<(), String> {
        let r = (size % 512) as usize;
        if r != 0 {
            self.w.write_all(&vec![0u8; 512 - r]).map_err(|e| e.to_string())?;
        }
        Ok(())
    }
    pub fn add_bytes(&mut self, name: &str, data: &[u8]) -> Result<(), String> {
        self.header(name, data.len() as u64)?;
        self.w.write_all(data).map_err(|e| e.to_string())?;
        self.pad(data.len() as u64)
    }
    /// Streams a file in; returns (size, sha256).
    pub fn add_file(&mut self, name: &str, path: &Path) -> Result<(u64, String), String> {
        let mut f = File::open(path).map_err(|e| format!("{}: {}", path.display(), e))?;
        let len = f.metadata().map_err(|e| e.to_string())?.len();
        self.header(name, len)?;
        let (mut h, mut buf, mut left) = (Sha256::new(), vec![0u8; BLOCK], len);
        while left > 0 {
            let n = f.read(&mut buf[..(left.min(BLOCK as u64)) as usize]).map_err(|e| e.to_string())?;
            if n == 0 {
                return Err(format!("{} shrank while being archived", path.display()));
            }
            h.update(&buf[..n]);
            self.w.write_all(&buf[..n]).map_err(|e| e.to_string())?;
            left -= n as u64;
        }
        self.pad(len)?;
        Ok((len, h.finish()))
    }
    pub fn finish(mut self) -> Result<(), String> {
        self.w.write_all(&[0u8; 1024]).map_err(|e| e.to_string())?;
        self.w.flush().map_err(|e| e.to_string())
    }
}

pub struct TarEntry {
    pub name: String,
    pub size: u64,
}

pub struct TarReader<R: Read> {
    r: R,
}

pub(crate) fn field_str(b: &[u8]) -> String {
    String::from_utf8_lossy(&b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]).into_owned()
}

pub(crate) fn parse_oct(b: &[u8]) -> Result<u64, String> {
    if b[0] & 0x80 != 0 {
        let mut v = (b[0] & 0x7f) as u64;
        for &x in &b[1..] {
            v = v.checked_mul(256).ok_or("tar size overflow")? + x as u64;
        }
        return Ok(v);
    }
    let s = field_str(b);
    let s = s.trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| "corrupt tar number".to_string())
}

impl<R: Read> TarReader<R> {
    pub fn new(r: R) -> Self {
        TarReader { r }
    }
    pub fn into_inner(self) -> R {
        self.r
    }
    /// Next regular-file entry, or None at the end. The caller must consume the data with `read_entry`.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Option<TarEntry>, String> {
        loop {
            let mut h = [0u8; 512];
            self.r.read_exact(&mut h).map_err(|e| format!("truncated archive: {}", e))?;
            if h.iter().all(|&b| b == 0) {
                return Ok(None);
            }
            let want = parse_oct(&h[148..156])?;
            let mut hh = h;
            hh[148..156].fill(b' ');
            if hh.iter().map(|&b| b as u64).sum::<u64>() != want {
                return Err("corrupt archive: header checksum mismatch".into());
            }
            let size = parse_oct(&h[124..136])?;
            let mut name = field_str(&h[..100]);
            if &h[257..262] == b"ustar" && h[345] != 0 {
                name = format!("{}/{}", field_str(&h[345..500]), name);
            }
            match h[156] {
                b'0' | 0 => return Ok(Some(TarEntry { name, size })),
                b'5' => {} // directory entry (other tar tools add them): nothing to extract
                b'x' | b'g' => {
                    self.skip(size)?; // pax extended header: ignored
                }
                t => return Err(format!("unsupported archive entry type {:?} ('{}')", t as char, name)),
            }
        }
    }
    fn skip(&mut self, size: u64) -> Result<(), String> {
        std::io::copy(&mut (&mut self.r).take(size.div_ceil(512) * 512), &mut std::io::sink()).map_err(|e| e.to_string())?;
        Ok(())
    }
    /// Reads the entry's data into `sink`, returns its sha256.
    pub fn read_entry(&mut self, e: &TarEntry, sink: &mut dyn Write) -> Result<String, String> {
        let (mut h, mut buf, mut left) = (Sha256::new(), vec![0u8; BLOCK], e.size);
        while left > 0 {
            let n = self.r.read(&mut buf[..(left.min(BLOCK as u64)) as usize]).map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("truncated archive".into());
            }
            h.update(&buf[..n]);
            sink.write_all(&buf[..n]).map_err(|e| format!("write failed (disk full?): {}", e))?;
            left -= n as u64;
        }
        let r = (e.size % 512) as usize;
        if r != 0 {
            let mut pad = vec![0u8; 512 - r];
            self.r.read_exact(&mut pad).map_err(|e| e.to_string())?;
        }
        Ok(h.finish())
    }
}

// --------------------------------------------------------------------------- export / import
const ROOT: &str = "armbox-export";

#[derive(Debug)]
pub struct ExportReport {
    pub files: usize,
    pub bytes: u64,
    pub image_included: bool,
    pub notes: Vec<String>,
}

pub fn export_vm(store: &Store, name: &str, out: &Path, with_image: bool, config_only: bool) -> Result<ExportReport, String> {
    export_vm_opts(store, name, out, with_image, config_only, false)
}

fn find_gzip() -> Result<PathBuf, String> {
    crate::util::find_in_path("gzip").ok_or_else(|| "gzip was not found in PATH: export without --gzip, or install gzip".to_string())
}

/// `gzip`: compress through the system `gzip` (no compressor is built into ArmBox). Import detects gzip by magic.
pub fn export_vm_opts(store: &Store, name: &str, out: &Path, with_image: bool, config_only: bool, gzip: bool) -> Result<ExportReport, String> {
    let dir = require_stopped(store, name)?;
    let cfg = crate::vm::load(store, name)?;
    let mut notes = vec![];
    let tmp = out.with_extension("armbox-part");
    let f = File::create(&tmp).map_err(|e| format!("{}: {}", out.display(), e))?;
    let mut gz_child: Option<std::process::Child> = None;
    let sink: Box<dyn Write> = if gzip {
        let mut c = std::process::Command::new(find_gzip()?).arg("-c").stdin(std::process::Stdio::piped()).stdout(f).stderr(std::process::Stdio::null()).spawn().map_err(|e| format!("cannot start gzip: {}", e))?;
        let stdin = c.stdin.take().ok_or("gzip stdin unavailable")?;
        gz_child = Some(c);
        Box::new(stdin)
    } else {
        Box::new(f)
    };
    let res = (|| -> Result<ExportReport, String> {
        let mut tw = TarWriter::new(std::io::BufWriter::with_capacity(BLOCK, sink));
        let mut portable = cfg.clone();
        let (d, img) = (dir.clone(), cfg.image.clone());
        map_paths(&mut portable, &|p| {
            if p == img {
                PathBuf::from("@IMAGE@")
            } else if let Ok(r) = p.strip_prefix(&d) {
                PathBuf::from("@VMDIR@").join(r)
            } else {
                p.to_path_buf()
            }
        });
        for (label, p) in [("disk", &cfg.disk), ("kernel", &cfg.kernel), ("initrd", &cfg.initrd), ("dtb", &cfg.dtb), ("firmware", &cfg.firmware), ("cdrom", &cfg.cdrom)] {
            if let Some(p) = p {
                if !p.starts_with(&dir) && *p != cfg.image {
                    notes.push(format!("{} {} lies outside the VM directory and is NOT in the archive", label, p.display()));
                }
            }
        }
        for s in &cfg.extras.shares {
            notes.push(format!("shared folder {} is host data and is not archived", s.host.display()));
        }
        tw.add_bytes(&format!("{}/vm.conf", ROOT), portable.to_text().as_bytes())?;
        let mut manifest = format!("armbox-export 1\narmbox {}\nname {}\n", env!("CARGO_PKG_VERSION"), name);
        let (mut bytes, mut count, mut image_included) = (0u64, 0usize, false);
        if with_image && !config_only && cfg.image.is_file() {
            let base = cfg.image.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let (n, sha) = tw.add_file(&format!("{}/image/{}", ROOT, base), &cfg.image)?;
            manifest.push_str(&format!("image {} {} {}\n", base, n, sha));
            bytes += n;
            image_included = true;
        } else if !config_only {
            notes.push("original image not included: it must exist in the target store (same sha256) for the VM to work there".into());
        }
        if !config_only {
            for f in state_files(&dir)? {
                if f == "vm.conf" {
                    continue;
                }
                let (n, sha) = tw.add_file(&format!("{}/files/{}", ROOT, f), &dir.join(&f))?;
                manifest.push_str(&format!("file {} {} {}\n", f, n, sha));
                bytes += n;
                count += 1;
            }
        } else {
            manifest.push_str("config-only 1\n");
        }
        tw.add_bytes(&format!("{}/manifest", ROOT), manifest.as_bytes())?;
        tw.finish()?;
        Ok(ExportReport { files: count, bytes, image_included, notes })
    })();
    // closing the writer (dropped with the closure) ends gzip's input; wait for it and check it succeeded
    let res = match (res, gz_child) {
        (Ok(r), Some(mut c)) => match c.wait() {
            Ok(st) if st.success() => Ok(r),
            _ => Err("gzip failed while compressing the export".to_string()),
        },
        (Err(e), Some(mut c)) => {
            let _ = c.kill();
            let _ = c.wait();
            Err(e)
        }
        (r, None) => r,
    };
    match res {
        Ok(r) => {
            fs::rename(&tmp, out).map_err(|e| e.to_string())?;
            Ok(r)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

fn is_qcow2(p: &Path) -> bool {
    let mut m = [0u8; 4];
    File::open(p).and_then(|mut f| f.read_exact(&mut m)).map(|_| &m == b"QFI\xfb").unwrap_or(false)
}

/// Re-points a qcow2 overlay at its backing image after the store path changed (`qemu-img rebase -u`).
fn rebase_overlay(disk: &Path, image: &Path) -> Result<String, String> {
    let Some(qi) = crate::backend::qemu::qemu_img() else {
        return Err(format!("{} is a qcow2 overlay but qemu-img is not installed, so its backing-file path cannot be updated for this store", disk.display()));
    };
    let fmt = if is_qcow2(image) { "qcow2" } else { "raw" };
    let o = std::process::Command::new(qi).args(["rebase", "-u", "-b"]).arg(image).args(["-F", fmt]).arg(disk).output().map_err(|e| e.to_string())?;
    if !o.status.success() {
        return Err(format!("qemu-img rebase failed: {}", String::from_utf8_lossy(&o.stderr).trim()));
    }
    Ok(format!("qcow2 overlay re-pointed at {} (qemu-img rebase -u; not validated against a real guest)", image.display()))
}

#[derive(Debug)]
pub struct ImportReport {
    pub cfg: VmConfig,
    pub notes: Vec<String>,
}

pub fn import_vm(store: &Store, archive: &Path, new_name: Option<&str>) -> Result<ImportReport, String> {
    import_vm_opts(store, archive, new_name, false)
}

/// `keep_devices`: keep host-touching devices (shared folders, USB passthrough) from the archive. By default they
/// are DROPPED: an archive from someone else must not be able to hand its guest a host directory.
pub fn import_vm_opts(store: &Store, archive: &Path, new_name: Option<&str>, keep_devices: bool) -> Result<ImportReport, String> {
    let mut f = File::open(archive).map_err(|e| format!("{}: {}", archive.display(), e))?;
    let mut magic = [0u8; 2];
    let gz = f.read_exact(&mut magic).is_ok() && magic == [0x1f, 0x8b];
    f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut gz_child: Option<std::process::Child> = None;
    let src: Box<dyn Read> = if gz {
        let mut c = std::process::Command::new(find_gzip()?).arg("-dc").stdin(f).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).spawn().map_err(|e| format!("cannot start gzip: {}", e))?;
        let out = c.stdout.take().ok_or("gzip stdout unavailable")?;
        gz_child = Some(c);
        Box::new(out)
    } else {
        Box::new(f)
    };
    let mut tr = TarReader::new(std::io::BufReader::with_capacity(BLOCK, src));
    let stage = store.vm_dir(&tmp_name("import"));
    fs::create_dir_all(&stage).map_err(|e| e.to_string())?;
    let mut notes = vec![];
    let res = (|| -> Result<(VmConfig, String), String> {
        let mut conf_text = None;
        let mut seen: Vec<(String, u64, String)> = vec![]; // (kind:name, size, sha)
        let mut image_tmp: Option<(PathBuf, String)> = None;
        let mut manifest = None;
        let prefix = format!("{}/", ROOT);
        while let Some(e) = tr.next()? {
            let rel = e.name.strip_prefix(&prefix).ok_or_else(|| format!("not an ArmBox export (entry '{}')", e.name))?.to_string();
            if rel.contains("..") || rel.starts_with('/') {
                return Err(format!("unsafe path in archive: {}", e.name));
            }
            if rel == "vm.conf" || rel == "manifest" {
                if e.size > 1 << 20 {
                    return Err(format!("{} is implausibly large", rel));
                }
                let mut b = Vec::new();
                tr.read_entry(&e, &mut b)?;
                let t = String::from_utf8(b).map_err(|_| "non-UTF-8 text entry".to_string())?;
                if rel == "vm.conf" {
                    conf_text = Some(t);
                } else {
                    manifest = Some(t);
                }
            } else if let Some(f) = rel.strip_prefix("files/") {
                if f.contains('/') || f == "vm.conf" || f.is_empty() {
                    return Err(format!("unexpected file entry '{}'", f));
                }
                let mut o = File::create(stage.join(f)).map_err(|e| e.to_string())?;
                let sha = tr.read_entry(&e, &mut o)?;
                seen.push((format!("file {}", f), e.size, sha));
            } else if let Some(b) = rel.strip_prefix("image/") {
                if b.contains('/') || b.is_empty() {
                    return Err("unexpected image entry".into());
                }
                let p = stage.join(".image.partial");
                let mut o = File::create(&p).map_err(|e| e.to_string())?;
                let sha = tr.read_entry(&e, &mut o)?;
                seen.push((format!("image {}", b), e.size, sha.clone()));
                image_tmp = Some((p, format!("{}-{}", &sha[..12], b.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' { c } else { '_' }).collect::<String>())));
            } else {
                return Err(format!("unexpected archive entry '{}'", rel));
            }
        }
        let manifest = manifest.ok_or("archive has no manifest (truncated or not an ArmBox export)")?;
        let conf_text = conf_text.ok_or("archive has no vm.conf")?;
        if !manifest.starts_with("armbox-export 1\n") {
            return Err("unsupported export format version".into());
        }
        // every manifest line must match what was actually read, and nothing may be missing or extra
        let mut listed = 0;
        for l in manifest.lines() {
            let p: Vec<&str> = l.split(' ').collect();
            if matches!(p.first(), Some(&"file") | Some(&"image")) && p.len() == 4 {
                listed += 1;
                let key = format!("{} {}", p[0], p[1]);
                let got = seen.iter().find(|s| s.0 == key).ok_or_else(|| format!("manifest lists {} but the archive does not contain it", key))?;
                if got.1.to_string() != p[2] || got.2 != p[3] {
                    return Err(format!("CHECKSUM MISMATCH for {}: archive is corrupt, nothing was imported", key));
                }
            }
        }
        if listed != seen.len() {
            return Err("archive contains entries the manifest does not list".into());
        }
        let orig_name = manifest.lines().find_map(|l| l.strip_prefix("name ")).unwrap_or("imported").to_string();
        let name = new_name.map(String::from).unwrap_or(orig_name);
        if !valid_name(&name) {
            return Err(format!("invalid VM name '{}'; give one with --name", name));
        }
        if store.vm_dir(&name).exists() {
            return Err(format!("VM '{}' already exists; use --name to import under another name", name));
        }
        let mut cfg = VmConfig::parse(&conf_text)?;
        cfg.name = name.clone();
        let dest = store.vm_dir(&name);
        let image_path = match image_tmp.take() {
            Some((p, fname)) => {
                let target = store.images_dir().join(&fname);
                if target.exists() {
                    notes.push("image already present in this store (same sha256)".into());
                    fs::remove_file(&p).ok();
                } else {
                    fs::rename(&p, &target).or_else(|_| copy_sparse(&p, &target).map(|_| ())).map_err(|e| e.to_string())?;
                    let _ = fs::set_permissions(&target, std::os::unix::fs::PermissionsExt::from_mode(0o444));
                }
                Some(target)
            }
            None => None,
        };
        let img = image_path.clone();
        map_paths(&mut cfg, &|p| {
            let s = p.to_string_lossy();
            if s == "@IMAGE@" {
                img.clone().unwrap_or_else(|| PathBuf::from("@IMAGE@"))
            } else if let Some(r) = s.strip_prefix("@VMDIR@/") {
                dest.join(r)
            } else {
                p.to_path_buf()
            }
        });
        // An archive may only reference files that came with it. A vm.conf pointing `disk` or `kernel` at some other
        // host path would make the guest write to / read an arbitrary host file.
        for (label, p) in [("disk", &cfg.disk), ("cdrom", &cfg.cdrom), ("kernel", &cfg.kernel), ("initrd", &cfg.initrd), ("dtb", &cfg.dtb), ("firmware", &cfg.firmware)] {
            if let Some(p) = p {
                if !p.starts_with(&dest) && !(p.starts_with(store.images_dir())) {
                    return Err(format!("refusing archive: its vm.conf points {} at the host path {} (not part of the archive)", label, p.display()));
                }
            }
        }
        if !keep_devices && (!cfg.extras.shares.is_empty() || !cfg.extras.usb_host.is_empty()) {
            notes.push(format!("dropped {} shared folder(s) and {} USB passthrough device(s) from the archive (they expose host resources); re-add with `armbox devices`, or import with --keep-devices", cfg.extras.shares.len(), cfg.extras.usb_host.len()));
            cfg.extras.shares.clear();
            cfg.extras.usb_host.clear();
        }
        if manifest.contains("config-only 1") {
            notes.push("config-only archive: the VM has no disk/kernel files until you provide them".into());
        }
        if image_path.is_none() && cfg.image.to_string_lossy() == "@IMAGE@" {
            return Err("this export was made without its image: import the image first (`armbox import`) and edit vm.conf, or re-export with the image".into());
        }
        if !cfg.image.exists() {
            notes.push(format!("original image {} does not exist on this machine", cfg.image.display()));
        }
        for s in &cfg.extras.shares {
            if !s.host.is_dir() {
                notes.push(format!("shared folder {} does not exist here: change it with `armbox devices`", s.host.display()));
            }
        }
        if let Some(d) = cfg.disk.clone() {
            let d_stage = stage.join(d.file_name().unwrap_or_default());
            if d_stage.is_file() && is_qcow2(&d_stage) && cfg.image.exists() {
                match rebase_overlay(&d_stage, &cfg.image) {
                    Ok(n) => notes.push(n),
                    Err(e) => notes.push(format!("WARNING: {}", e)),
                }
            }
        }
        cfg.validate()?;
        fs::write(stage.join("vm.conf"), cfg.to_text()).map_err(|e| e.to_string())?;
        Ok((cfg, name))
    })();
    // a truncated/corrupt gzip stream must fail the import even if the tar part looked complete
    let res = match (res, gz_child) {
        (Ok(r), Some(mut c)) => {
            let _ = std::io::copy(&mut tr.into_inner(), &mut std::io::sink());
            match c.wait() {
                Ok(st) if st.success() => Ok(r),
                _ => Err("the gzip stream is corrupt or truncated".to_string()),
            }
        }
        (r, Some(mut c)) => {
            let _ = c.kill();
            let _ = c.wait();
            r
        }
        (r, None) => r,
    };
    match res {
        Ok((cfg, name)) => {
            let _ = fs::remove_file(stage.join(".image.partial"));
            fs::rename(&stage, store.vm_dir(&name)).map_err(|e| e.to_string())?;
            Ok(ImportReport { cfg, notes })
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&stage);
            Err(e)
        }
    }
}

// --------------------------------------------------------------------------- configuration backup
pub fn backup_config(store: &Store, vm: &str) -> Result<String, String> {
    if !valid_name(vm) {
        return Err("invalid VM name".into());
    }
    let dir = store.vm_dir(vm);
    let text = fs::read_to_string(dir.join("vm.conf")).map_err(|_| format!("no such VM '{}'", vm))?;
    let b = dir.join("backups");
    fs::create_dir_all(&b).map_err(|e| e.to_string())?;
    let mut stamp = now();
    while b.join(format!("vm.conf.{}", stamp)).exists() {
        stamp += 1;
    }
    fs::write(b.join(format!("vm.conf.{}", stamp)), text).map_err(|e| e.to_string())?;
    Ok(stamp.to_string())
}

pub fn list_config_backups(store: &Store, vm: &str) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(store.vm_dir(vm).join("backups")).map(|rd| rd.flatten().filter_map(|e| e.file_name().to_string_lossy().strip_prefix("vm.conf.").map(String::from)).collect()).unwrap_or_default();
    v.sort_by_key(|s| s.parse::<u64>().unwrap_or(0));
    v
}

/// Restores a backed-up vm.conf after parsing and validating it; the current file is backed up first.
pub fn restore_config(store: &Store, vm: &str, stamp: &str) -> Result<String, String> {
    let dir = require_stopped(store, vm)?;
    let p = dir.join("backups").join(format!("vm.conf.{}", stamp));
    let text = fs::read_to_string(&p).map_err(|_| format!("no config backup '{}' for VM '{}'", stamp, vm))?;
    let c = VmConfig::parse(&text).map_err(|e| format!("backup '{}' does not parse: {}", stamp, e))?;
    if c.name != vm {
        return Err(format!("backup is for a VM named '{}'", c.name));
    }
    let saved = backup_config(store, vm)?;
    fs::write(dir.join("vm.conf"), text).map_err(|e| e.to_string())?;
    Ok(saved)
}

// --------------------------------------------------------------------------- suspend / resume
fn qmp_for(store: &Store, vm: &str) -> Result<(crate::qmp::Qmp, PathBuf), String> {
    let dir = store.vm_dir(vm);
    if crate::monitor::running_pid(&dir, vm).is_none() {
        return Err(format!("VM '{}' is not running", vm));
    }
    let sock = crate::vm::qmp_socket_path(&dir);
    let q = crate::qmp::Qmp::connect(&sock, std::time::Duration::from_secs(10)).map_err(|e| format!("no QMP control socket ({}): enable it with `armbox devices {} --qmp on` (or balloon) and restart the VM", e, vm))?;
    Ok((q, dir))
}

fn meta_for(dir: &Path, cfg: &VmConfig) -> String {
    let disk = cfg.disk.as_ref().and_then(|d| fs::metadata(d).ok()).map(|m| format!("{} {}", m.len(), m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0))).unwrap_or_default();
    format!("conf_sha256 {}\ndisk {}\ncreated {}\n", hex_of(&fs::read(dir.join("vm.conf")).unwrap_or_default()), disk, now())
}

/// Pause (default) or save RAM state to disk and stop the VMM (`to_disk`).
pub fn suspend(store: &Store, vm: &str, to_disk: bool) -> Result<String, String> {
    let (mut q, dir) = qmp_for(store, vm)?;
    let cfg = crate::vm::load(store, vm)?;
    if !to_disk {
        q.execute("stop")?;
        return Ok("paused (VM keeps running in memory; `armbox resume` continues it)".into());
    }
    let state = dir.join("suspend.state");
    let sp = state.to_string_lossy().into_owned();
    if sp.contains('\'') {
        return Err("the VM directory path contains a quote; cannot use it with QEMU's exec migration".into());
    }
    q.execute("stop")?;
    q.execute_args("migrate", &format!("{{\"uri\":\"exec:cat > '{}'\"}}", sp))?;
    let start = std::time::Instant::now();
    loop {
        let r = q.execute("query-migrate")?;
        match crate::qmp::json_str(&r, "status").as_deref() {
            Some("completed") => break,
            Some("failed") | Some("cancelled") => {
                let _ = fs::remove_file(&state);
                let _ = q.execute("cont");
                return Err(format!("migration to file failed: {}", crate::qmp::json_str(&r, "error-desc").unwrap_or_default()));
            }
            _ => {}
        }
        if start.elapsed().as_secs() > 900 {
            let _ = q.execute("migrate_cancel");
            let _ = q.execute("cont");
            return Err("migration did not finish within 15 minutes; the VM was resumed".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    fs::write(dir.join("suspend.meta"), meta_for(&dir, &cfg)).map_err(|e| e.to_string())?;
    q.quit();
    Ok(format!("RAM state saved to {} ({} bytes); VMM stopped. Start it again with `armbox resume {}` (same QEMU version and unchanged disk required)", state.display(), fs::metadata(&state).map(|m| m.len()).unwrap_or(0), vm))
}

pub enum ResumePlan {
    /// A running, paused VM was continued.
    Continued,
    /// Boot with `-incoming` from this file.
    FromDisk(PathBuf),
}

/// Continues a paused VM, or prepares resuming a disk-suspended one (checks that the guarded facts still match).
pub fn resume(store: &Store, vm: &str, discard: bool) -> Result<ResumePlan, String> {
    let dir = store.vm_dir(vm);
    if !dir.join("vm.conf").is_file() {
        return Err(format!("no such VM '{}'", vm));
    }
    if crate::monitor::running_pid(&dir, vm).is_some() {
        let (mut q, _) = qmp_for(store, vm)?;
        q.execute("cont")?;
        return Ok(ResumePlan::Continued);
    }
    let state = dir.join("suspend.state");
    if !state.is_file() {
        return Err(format!("VM '{}' is neither running nor suspended to disk", vm));
    }
    if discard {
        let _ = fs::remove_file(&state);
        let _ = fs::remove_file(dir.join("suspend.meta"));
        return Err("suspend state discarded (the guest will cold-boot next time)".into());
    }
    let cfg = crate::vm::load(store, vm)?;
    let meta = fs::read_to_string(dir.join("suspend.meta")).map_err(|_| "suspend.meta missing: refusing to resume an unverified state (use --discard)".to_string())?;
    let want = meta_for(&dir, &cfg);
    let field = |t: &str, k: &str| t.lines().find_map(|l| l.strip_prefix(k).map(|v| v.trim().to_string()));
    if field(&meta, "conf_sha256 ") != field(&want, "conf_sha256 ") {
        return Err("vm.conf changed since the VM was suspended: the saved RAM state no longer matches the device layout (restore the config backup, or `armbox resume --discard`)".into());
    }
    if field(&meta, "disk ") != field(&want, "disk ") {
        return Err("the disk image changed since the VM was suspended (size/mtime): resuming would corrupt the guest (use --discard)".into());
    }
    Ok(ResumePlan::FromDisk(state))
}

/// After a successful start the state file is consumed: it is only valid for one resume.
pub fn consume_state(dir: &Path) {
    let _ = fs::rename(dir.join("suspend.state"), dir.join("suspend.state.used"));
    let _ = fs::remove_file(dir.join("suspend.meta"));
}

// --------------------------------------------------------------------------- CLI
fn human(n: u64) -> String {
    crate::util::human(n)
}

pub fn snapshot_cmd(a: &[String]) -> Result<i32, String> {
    let store = Store::open()?;
    if a.len() < 2 {
        return Err("usage: armbox snapshot <vm> create|list|restore|delete [NAME]".into());
    }
    let vm = a[0].clone();
    match (a[1].as_str(), a.get(2)) {
        ("create", Some(n)) => {
            let s = snapshot_create(&store, &vm, n)?;
            println!("snapshot '{}' of '{}' created ({} copied, holes kept)", s.name, vm, human(s.bytes));
        }
        ("list", _) => {
            let v = snapshot_list(&store, &vm)?;
            if v.is_empty() {
                println!("no snapshots");
            }
            for s in v {
                println!("{:<24} {:>10}  created {}", s.name, human(s.bytes), s.created);
            }
        }
        ("restore", Some(n)) => {
            snapshot_restore(&store, &vm, n)?;
            println!("VM '{}' restored to snapshot '{}'", vm, n);
        }
        ("delete", Some(n)) => {
            snapshot_delete(&store, &vm, n)?;
            println!("snapshot '{}' deleted", n);
        }
        _ => return Err("usage: armbox snapshot <vm> create|list|restore|delete [NAME]".into()),
    }
    Ok(0)
}

pub fn clone_cmd(a: &mut Vec<String>) -> Result<i32, String> {
    let ssh = crate::cli::take(a, "--ssh-port")?.map(|p| p.parse::<u16>().map_err(|_| "bad --ssh-port".to_string())).transpose()?;
    let [src, dst] = a.as_slice() else { return Err("usage: armbox clone <vm> <new-name> [--ssh-port N]".into()) };
    let (c, notes) = clone_vm(&Store::open()?, src, dst, &CloneOpts { ssh_port: ssh })?;
    println!("cloned '{}' -> '{}' ({} vCPU, {} MiB)", src, dst, c.cpus, c.memory_mb);
    for n in notes {
        println!("  note: {}", n);
    }
    Ok(0)
}

pub fn export_cmd(a: &mut Vec<String>) -> Result<i32, String> {
    let no_image = crate::cli::flag(a, "--no-image");
    let cfg_only = crate::cli::flag(a, "--config-only");
    let gzip = crate::cli::flag(a, "--gzip");
    let [vm, out] = a.as_slice() else { return Err("usage: armbox export <vm> FILE [--no-image] [--config-only] [--gzip]".into()) };
    let r = export_vm_opts(&Store::open()?, vm, Path::new(out), !no_image, cfg_only, gzip)?;
    println!("exported '{}' to {}: {} file(s), {} ({}; image {})", vm, out, r.files, human(r.bytes), if gzip { "gzip" } else { "uncompressed" }, if r.image_included { "included" } else { "not included" });
    for n in r.notes {
        println!("  note: {}", n);
    }
    Ok(0)
}

pub fn import_vm_cmd(a: &mut Vec<String>) -> Result<i32, String> {
    let name = crate::cli::take(a, "--name")?;
    let keep = crate::cli::flag(a, "--keep-devices");
    let [f] = a.as_slice() else { return Err("usage: armbox import-vm FILE [--name NEW] [--keep-devices]".into()) };
    let r = import_vm_opts(&Store::open()?, Path::new(f), name.as_deref(), keep)?;
    println!("imported VM '{}' (all checksums verified)", r.cfg.name);
    for n in r.notes {
        println!("  note: {}", n);
    }
    Ok(0)
}

pub fn backup_cmd(a: &[String]) -> Result<i32, String> {
    let store = Store::open()?;
    let vm = a.first().cloned().ok_or("usage: armbox backup <vm> [create|list|restore STAMP]")?;
    match (a.get(1).map(String::as_str).unwrap_or("create"), a.get(2)) {
        ("create", _) => println!("config backup {} saved", backup_config(&store, &vm)?),
        ("list", _) => {
            for s in list_config_backups(&store, &vm) {
                println!("{}", s);
            }
        }
        ("restore", Some(s)) => println!("restored (previous config saved as backup {})", restore_config(&store, &vm, s)?),
        _ => return Err("usage: armbox backup <vm> [create|list|restore STAMP]".into()),
    }
    Ok(0)
}

pub fn suspend_cmd(a: &mut Vec<String>) -> Result<i32, String> {
    let disk = crate::cli::flag(a, "--disk");
    let vm = a.first().ok_or("usage: armbox suspend <vm> [--disk]")?;
    println!("{}", suspend(&Store::open()?, vm, disk)?);
    Ok(0)
}

pub fn resume_cmd(a: &mut Vec<String>) -> Result<i32, String> {
    let discard = crate::cli::flag(a, "--discard");
    let vm = a.first().cloned().ok_or("usage: armbox resume <vm> [--discard]")?;
    let store = Store::open()?;
    match resume(&store, &vm, discard) {
        Ok(ResumePlan::Continued) => {
            println!("VM '{}' continues", vm);
            Ok(0)
        }
        Ok(ResumePlan::FromDisk(state)) => {
            let dir = store.vm_dir(&vm);
            let o = crate::vm::BootOpts { resume_from: Some(state), ..Default::default() };
            // The state is single-use: once the VMM has actually been launched the disk diverges from it, so it is
            // consumed when that VM exits. A start that fails before launching keeps it.
            let r = crate::vm::boot(&store, &vm, &o)?;
            if r.launched {
                consume_state(&dir);
            }
            Ok(r.exit_code.unwrap_or(0))
        }
        Err(e) if discard => {
            println!("{}", e);
            Ok(0)
        }
        Err(e) => Err(e),
    }
}

// --------------------------------------------------------------------------- benchmark
#[derive(Debug, Clone)]
pub struct IntegBench {
    pub mb: u64,
    /// (name, MiB/s, verified)
    pub rows: Vec<(String, f64, bool)>,
}

/// Host-side throughput of the pieces 0.6 adds, with correctness checks. It does NOT measure guest-side 9p,
/// virtio or agent speed (that needs a running guest) and says so in the report.
pub fn bench_integ(mb: u64) -> Result<IntegBench, String> {
    let dir = std::env::temp_dir().join(format!("armbox-bench-integ-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let res = (|| -> Result<Vec<(String, f64, bool)>, String> {
        let mut rows = vec![];
        let mib = mb as f64;
        let t = |f: &mut dyn FnMut() -> Result<bool, String>| -> Result<(f64, bool), String> {
            let s = std::time::Instant::now();
            let ok = f()?;
            Ok((s.elapsed().as_secs_f64().max(1e-9), ok))
        };
        // dense pseudo-random payload (so sparse tricks cannot help) written once
        let src = dir.join("dense.bin");
        {
            let mut f = File::create(&src).map_err(|e| e.to_string())?;
            let mut x = 0x9E3779B97F4A7C15u64;
            let mut blk = vec![0u8; BLOCK];
            for _ in 0..mb {
                for c in blk.chunks_exact_mut(8) {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    c.copy_from_slice(&x.to_le_bytes());
                }
                f.write_all(&blk).map_err(|e| e.to_string())?;
            }
        }
        let data = fs::read(&src).map_err(|e| e.to_string())?;
        let want = hex_of(&data);
        let (s, ok) = t(&mut || Ok(hex_of(&data) == want))?;
        rows.push(("sha256 (in memory)".into(), mib / s, ok));
        let (mut enc, mut dec) = (String::new(), Vec::new());
        let (s, _) = t(&mut || {
            enc = crate::b64::encode(&data);
            Ok(true)
        })?;
        rows.push(("base64 encode (guest-agent framing)".into(), mib / s, true));
        let (s, ok) = t(&mut || {
            dec = crate::b64::decode(&enc)?;
            Ok(dec == data)
        })?;
        rows.push(("base64 decode".into(), mib / s, ok));
        let cp = dir.join("copy.bin");
        let (s, ok) = t(&mut || {
            copy_sparse(&src, &cp)?;
            Ok(fs::read(&cp).map_err(|e| e.to_string())? == data)
        })?;
        rows.push(("sparse-aware copy, dense data".into(), mib / s, ok));
        // mostly-empty disk: where the sparse copy pays off
        let sp = dir.join("sparse.img");
        {
            let f = File::create(&sp).map_err(|e| e.to_string())?;
            f.set_len(mb << 20).map_err(|e| e.to_string())?;
            use std::os::unix::fs::FileExt;
            f.write_at(b"x", 0).map_err(|e| e.to_string())?;
        }
        let sc = dir.join("sparse.copy");
        let (s, ok) = t(&mut || {
            copy_sparse(&sp, &sc)?;
            Ok(fs::metadata(&sc).map_err(|e| e.to_string())?.len() == mb << 20)
        })?;
        rows.push(("sparse-aware copy, empty disk (apparent MiB/s)".into(), mib / s, ok));
        // snapshot / restore / export / import of a VM directory holding the dense file as its disk
        let store = Store::at(dir.join("home"))?;
        let vmd = store.vm_dir("b");
        fs::create_dir_all(&vmd).map_err(|e| e.to_string())?;
        fs::copy(&src, vmd.join("disk.raw")).map_err(|e| e.to_string())?;
        let img = dir.join("img.bin");
        fs::write(&img, b"bench image").map_err(|e| e.to_string())?;
        let cfg = {
            let mut c = crate::diag::test_cfg("qemu", &crate::diag::DiagOpts::default(), &vmd, &img);
            c.name = "b".into();
            c.image = img.clone();
            c.disk = Some(vmd.join("disk.raw"));
            c.kernel = None;
            c.boot_mode = "firmware".into();
            c
        };
        fs::write(vmd.join("vm.conf"), cfg.to_text()).map_err(|e| e.to_string())?;
        let (s, ok) = t(&mut || Ok(snapshot_create(&store, "b", "s1").is_ok()))?;
        rows.push(("snapshot create".into(), mib / s, ok));
        let (s, ok) = t(&mut || {
            snapshot_restore(&store, "b", "s1")?;
            Ok(fs::read(vmd.join("disk.raw")).map_err(|e| e.to_string())? == data)
        })?;
        rows.push(("snapshot restore (incl. verify read)".into(), mib / s, ok));
        let ar = dir.join("b.armbox");
        let (s, ok) = t(&mut || Ok(export_vm(&store, "b", &ar, true, false).is_ok()))?;
        rows.push(("export (tar + sha256)".into(), mib / s, ok));
        let store2 = Store::at(dir.join("home2"))?;
        let (s, ok) = t(&mut || {
            let r = import_vm(&store2, &ar, Some("b2"))?;
            Ok(fs::read(r.cfg.disk.as_ref().unwrap()).map_err(|e| e.to_string())? == data)
        })?;
        rows.push(("import (tar + sha256 verify, incl. verify read)".into(), mib / s, ok));
        Ok(rows)
    })();
    let _ = fs::remove_dir_all(&dir);
    Ok(IntegBench { mb, rows: res? })
}

pub fn bench_integ_cmd(a: &mut Vec<String>) -> Result<i32, String> {
    let mb: u64 = crate::cli::take(a, "--mb")?.map(|v| v.parse().map_err(|_| "--mb needs a number".to_string())).transpose()?.unwrap_or(64);
    let json = crate::cli::flag(a, "--json");
    if !(1..=4096).contains(&mb) {
        return Err("--mb must be 1..4096".into());
    }
    let b = bench_integ(mb)?;
    let all_ok = b.rows.iter().all(|r| r.2);
    if json {
        let rows: Vec<String> = b.rows.iter().map(|r| format!("{{\"name\":{},\"mib_per_s\":{:.1},\"verified\":{}}}", crate::diag::json_str(&r.0), r.1, r.2)).collect();
        println!("{{\"schema\":\"armbox-bench-integ/1\",\"mb\":{},\"rows\":[{}]}}", b.mb, rows.join(","));
    } else {
        println!("ArmBox {} host-side integration benchmark ({} MiB payload, temp dir {})", env!("CARGO_PKG_VERSION"), b.mb, std::env::temp_dir().display());
        for r in &b.rows {
            println!("  {:<52} {:>9.1} MiB/s  {}", r.0, r.1, if r.2 { "verified" } else { "VERIFICATION FAILED" });
        }
        println!("note: host-side only (disk + CPU of this machine). Guest-side 9p / virtio / agent throughput needs a running guest and is NOT measured here.");
    }
    Ok(if all_ok { 0 } else { 1 })
}
