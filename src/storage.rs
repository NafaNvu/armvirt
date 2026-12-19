//! Storage I/O optimisation (0.4): find out what a disk image really sits on (filesystem, block device class,
//! rotational flag, scheduler), derive a QEMU drive profile from it, and measure with `armbox bench io`.
//!
//! The profile only uses options that are safe for the detected backing store (e.g. never `cache=none`, which
//! needs O_DIRECT, on tmpfs/NFS/FAT). `io=safe` reproduces the 0.3 command line byte for byte.
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub dev: String, // major:minor
    pub mount_point: String,
    pub fs_type: String,
    pub source: String,
}

/// Parses /proc/self/mountinfo.
pub fn parse_mountinfo(text: &str) -> Vec<Mount> {
    let mut v = Vec::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split(' ').collect();
        let Some(dash) = f.iter().position(|x| *x == "-") else { continue };
        if f.len() < dash + 3 || dash < 6 {
            continue;
        }
        v.push(Mount { dev: f[2].into(), mount_point: unescape(f[4]), fs_type: f[dash + 1].into(), source: unescape(f[dash + 2]) });
    }
    v
}

fn unescape(s: &str) -> String {
    // mountinfo escapes space, tab, newline and backslash as \040 \011 \012 \134
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c)) {
            out.push(u8::from_str_radix(&s[i + 1..i + 4], 8).unwrap_or(b'?'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The mount holding `path` (longest mount-point prefix on a path-component boundary; later entries win ties).
pub fn mount_for<'a>(path: &Path, mounts: &'a [Mount]) -> Option<&'a Mount> {
    let mut best: Option<&Mount> = None;
    for m in mounts {
        if path.starts_with(&m.mount_point) && best.map(|b| m.mount_point.len() >= b.mount_point.len()).unwrap_or(true) {
            best = Some(m);
        }
    }
    best
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevKind {
    Nvme,
    Ssd,
    Hdd,
    SdCard,
    Emmc,
    UsbFlash,
    /// virtio / loop / network-backed block device: the real medium is unknown.
    Virtual,
    Ram,
    Network,
    Unknown,
}

impl DevKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            DevKind::Nvme => "nvme",
            DevKind::Ssd => "ssd",
            DevKind::Hdd => "hdd",
            DevKind::SdCard => "sd-card",
            DevKind::Emmc => "emmc",
            DevKind::UsbFlash => "usb-flash",
            DevKind::Virtual => "virtual",
            DevKind::Ram => "ram",
            DevKind::Network => "network",
            DevKind::Unknown => "unknown",
        }
    }
    pub fn fast_flash(&self) -> bool {
        matches!(self, DevKind::Nvme | DevKind::Ssd)
    }
}

#[derive(Debug, Clone)]
pub struct StorageInfo {
    pub path: PathBuf,
    pub fs_type: String,
    pub source: String,
    pub block_dev: Option<String>,
    pub kind: DevKind,
    pub rotational: Option<bool>,
    pub scheduler: Option<String>,
    pub device_discard: Option<bool>,
    pub notes: Vec<String>,
}

fn rd(root: &Path, rel: &str) -> Option<String> {
    std::fs::read_to_string(root.join(rel)).ok().map(|s| s.trim().to_string())
}

/// Parent whole-disk name of a block device sysfs directory (`/sys/block/<disk>/<part>` -> disk).
fn whole_disk(sysdir: &Path) -> Option<(String, PathBuf)> {
    let real = std::fs::canonicalize(sysdir).ok()?;
    if real.join("partition").exists() {
        let parent = real.parent()?;
        Some((parent.file_name()?.to_string_lossy().into_owned(), parent.to_path_buf()))
    } else {
        Some((real.file_name()?.to_string_lossy().into_owned(), real))
    }
}

fn name_based_disk(dev: &str) -> String {
    let n = dev.trim_start_matches("/dev/");
    if n.starts_with("nvme") || n.starts_with("mmcblk") || n.starts_with("loop") {
        if let Some(i) = n.rfind('p') {
            if i > 0 && n[i + 1..].chars().all(|c| c.is_ascii_digit()) && !n[i + 1..].is_empty() {
                return n[..i].to_string();
            }
        }
        return n.to_string();
    }
    n.trim_end_matches(|c: char| c.is_ascii_digit()).to_string()
}

pub fn classify(fs_type: &str, disk: Option<&str>, rotational: Option<bool>, mmc_type: Option<&str>, usb: bool) -> DevKind {
    match fs_type {
        "nfs" | "nfs4" | "cifs" | "smb3" | "smbfs" | "9p" | "sshfs" | "fuse.sshfs" | "ceph" | "glusterfs" | "virtiofs" => return DevKind::Network,
        "tmpfs" | "ramfs" | "devtmpfs" => return DevKind::Ram,
        _ => {}
    }
    let Some(d) = disk else { return DevKind::Unknown };
    if d.starts_with("nvme") {
        DevKind::Nvme
    } else if d.starts_with("zram") || d.starts_with("ram") {
        DevKind::Ram
    } else if d.starts_with("mmcblk") {
        match mmc_type {
            Some("SD") | Some("SDIO") => DevKind::SdCard,
            Some("MMC") => DevKind::Emmc,
            _ => DevKind::SdCard,
        }
    } else if d.starts_with("loop") || d.starts_with("vd") || d.starts_with("xvd") || d.starts_with("nbd") || d.starts_with("dm-") {
        DevKind::Virtual
    } else if rotational == Some(true) {
        DevKind::Hdd
    } else if usb {
        DevKind::UsbFlash
    } else if rotational == Some(false) {
        DevKind::Ssd
    } else {
        DevKind::Unknown
    }
}

pub fn detect_at(root: &Path, mountinfo: &str, path: &Path) -> StorageInfo {
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mounts = parse_mountinfo(mountinfo);
    let mut s = StorageInfo { path: canon.clone(), fs_type: "unknown".into(), source: String::new(), block_dev: None, kind: DevKind::Unknown, rotational: None, scheduler: None, device_discard: None, notes: vec![] };
    let Some(m) = mount_for(&canon, &mounts) else {
        s.notes.push("path not found in the mount table".into());
        return s;
    };
    s.fs_type = m.fs_type.clone();
    s.source = m.source.clone();
    // resolve the block device: major:minor first (works for /dev/root), then the source name
    let mut sysdir: Option<PathBuf> = None;
    let candidate = root.join("sys/dev/block").join(&m.dev);
    if candidate.exists() {
        sysdir = Some(candidate);
    } else if m.source.starts_with("/dev/") {
        let n = m.source.trim_start_matches("/dev/");
        let c = root.join("sys/class/block").join(n);
        if c.exists() {
            sysdir = Some(c);
        }
    }
    let mut disk_name = None;
    let mut disk_dir = None;
    if let Some((n, dir)) = sysdir.as_ref().and_then(|d| whole_disk(d)) {
        disk_name = Some(n);
        disk_dir = Some(dir);
    } else if m.source.starts_with("/dev/") {
        disk_name = Some(name_based_disk(&m.source));
    }
    s.block_dev = disk_name.clone();
    if let Some(d) = &disk_name {
        let q = |f: &str| match &disk_dir {
            Some(p) => std::fs::read_to_string(p.join(f)).ok().map(|x| x.trim().to_string()),
            None => rd(root, &format!("sys/block/{}/{}", d, f)),
        };
        s.rotational = q("queue/rotational").map(|v| v == "1");
        s.scheduler = q("queue/scheduler").and_then(|v| v.split_whitespace().find(|x| x.starts_with('[')).map(|x| x.trim_matches(|c| c == '[' || c == ']').to_string()));
        s.device_discard = q("queue/discard_max_bytes").and_then(|v| v.parse::<u64>().ok()).map(|v| v > 0);
    }
    let mmc = disk_dir.as_ref().and_then(|p| std::fs::read_to_string(p.join("device/type")).ok()).map(|x| x.trim().to_string());
    let usb = disk_dir.as_ref().map(|p| p.to_string_lossy().contains("/usb")).unwrap_or(false);
    s.kind = classify(&s.fs_type, disk_name.as_deref(), s.rotational, mmc.as_deref(), usb);
    if s.kind == DevKind::Unknown {
        s.notes.push("could not determine the block device class: conservative defaults are used".into());
    }
    if s.fs_type == "overlay" || s.fs_type == "overlayfs" {
        s.notes.push("overlay filesystem (container?): the real device below is not visible".into());
    }
    s
}

pub fn detect(path: &Path) -> StorageInfo {
    let mi = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    detect_at(Path::new("/"), &mi, path)
}

impl StorageInfo {
    pub fn to_text(&self) -> String {
        format!(
            "{}\n  filesystem {}  source {}\n  device {}  class {}  rotational {}  scheduler {}  discard {}\n{}",
            self.path.display(),
            self.fs_type,
            if self.source.is_empty() { "?" } else { &self.source },
            self.block_dev.as_deref().unwrap_or("?"),
            self.kind.as_str(),
            self.rotational.map(|b| b.to_string()).unwrap_or("?".into()),
            self.scheduler.as_deref().unwrap_or("?"),
            self.device_discard.map(|b| b.to_string()).unwrap_or("?".into()),
            self.notes.iter().map(|n| format!("  note: {}\n", n)).collect::<String>()
        )
    }
}

// ------------------------------------------------------------------ the profile
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoProfile {
    /// QEMU `cache=` (None = leave QEMU's default).
    pub cache: Option<&'static str>,
    pub aio: Option<&'static str>,
    /// `discard=unmap` (TRIM / hole punching) wanted?
    pub discard_unmap: bool,
    pub iothread: bool,
    pub queues: u32,
    pub notes: Vec<String>,
}

pub const IO_MODES: [&str; 3] = ["auto", "safe", "fast"];

fn o_direct_fs(fs: &str) -> bool {
    matches!(fs, "ext2" | "ext3" | "ext4" | "xfs" | "btrfs" | "f2fs")
}
fn punch_hole_fs(fs: &str) -> bool {
    matches!(fs, "ext4" | "xfs" | "btrfs" | "f2fs" | "tmpfs" | "ext2" | "ext3")
}

/// Derives the drive profile. `host_cores` = logical cores of the host.
pub fn recommend(mode: &str, s: &StorageInfo, vm_cpus: u32, host_cores: usize, disk_format: &str) -> Result<IoProfile, String> {
    if !IO_MODES.contains(&mode) {
        return Err(format!("io must be auto|safe|fast, got '{}'", mode));
    }
    let safe = IoProfile { cache: None, aio: None, discard_unmap: true, iothread: false, queues: 1, notes: vec![] };
    if mode == "safe" {
        return Ok(IoProfile { notes: vec!["io=safe: QEMU defaults (identical to ArmBox 0.3)".into()], ..safe });
    }
    let mut p = IoProfile { notes: vec![], ..safe };
    p.discard_unmap = punch_hole_fs(&s.fs_type);
    if !p.discard_unmap && s.fs_type != "unknown" {
        p.notes.push(format!("discard disabled: {} cannot punch holes in image files", s.fs_type));
    }
    let direct_ok = o_direct_fs(&s.fs_type);
    match s.kind {
        k if k.fast_flash() && direct_ok => {
            p.cache = Some("none");
            p.notes.push("cache=none: the guest has its own page cache, bypassing the host cache saves RAM and avoids double buffering".into());
            if vm_cpus >= 2 && host_cores >= 2 {
                p.iothread = true;
                p.queues = vm_cpus.min(4);
                p.notes.push(format!("dedicated I/O thread + {} virtio-blk queue(s): disk I/O no longer shares the main emulation thread", p.queues));
            }
            if mode == "fast" {
                p.aio = Some("native");
                p.notes.push("aio=native (needs cache=none): a QEMU built without libaio refuses to start; fall back to io=auto if so".into());
            }
        }
        DevKind::Ram => {
            p.cache = Some("writeback");
            p.notes.push("image lives in RAM (tmpfs): O_DIRECT is unavailable so cache=none is NOT used; the image counts against memory".into());
        }
        DevKind::Network => {
            p.cache = Some("writeback");
            p.notes.push("network filesystem: default host caching kept; O_DIRECT behaviour varies between servers".into());
        }
        DevKind::SdCard | DevKind::Emmc | DevKind::UsbFlash | DevKind::Hdd => {
            p.cache = Some("writeback");
            p.notes.push(format!("{}: slow random writes - host page cache (cache=writeback) coalesces small guest writes; no extra queues", s.kind.as_str()));
        }
        _ => p.notes.push("backing store class unknown or filesystem not O_DIRECT-capable: QEMU defaults kept".into()),
    }
    if mode == "fast" && p.aio.is_none() {
        p.notes.push("io=fast adds nothing on this storage (aio=native needs cache=none on flash/NVMe)".into());
    }
    if disk_format == "qcow2" && s.kind.fast_flash() {
        p.notes.push("qcow2 adds a metadata layer: raw images are faster on fast storage".into());
    }
    if s.fs_type == "btrfs" && disk_format == "raw" {
        p.notes.push("btrfs: copy-on-write hurts VM images; consider `chattr +C` on the VM directory before creating the disk".into());
    }
    Ok(p)
}

/// QEMU `-drive` option fragment (after `file=...`) for a profile.
pub fn drive_opts(p: &IoProfile) -> String {
    let mut s = String::new();
    if let Some(c) = p.cache {
        s.push_str(&format!(",cache={}", c));
    }
    if let Some(a) = p.aio {
        s.push_str(&format!(",aio={}", a));
    }
    if p.discard_unmap {
        s.push_str(",discard=unmap");
    }
    s
}

/// Extra virtio-blk-pci device properties and the iothread object, if any.
pub fn device_opts(p: &IoProfile) -> (String, Vec<String>) {
    let mut dev = String::new();
    let mut extra = Vec::new();
    if p.iothread {
        dev.push_str(",iothread=armbox-io0");
        extra.extend(["-object".to_string(), "iothread,id=armbox-io0".to_string()]);
    }
    if p.queues > 1 {
        dev.push_str(&format!(",num-queues={}", p.queues));
    }
    (dev, extra)
}

// ------------------------------------------------------------------ benchmark
#[derive(Debug, Clone)]
pub struct IoBench {
    pub dir: PathBuf,
    pub size_mb: u64,
    pub seq_write_mbs: f64,
    pub seq_read_mbs: f64,
    pub rand_read_iops: f64,
    pub rand_p50_us: f64,
    pub rand_p99_us: f64,
    /// false = the page cache could not be dropped: read figures may reflect RAM, not the device.
    pub cache_dropped: bool,
}

/// Measures sequential write (fsync'd), sequential read and 4 KiB random reads on the filesystem holding `dir`.
/// Uses a temporary file that is removed afterwards. Figures describe THIS directory's storage, not a VM.
pub fn bench(dir: &Path, size_mb: u64, rand_ops: usize) -> Result<IoBench, String> {
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::unix::fs::FileExt;
    use std::time::Instant;
    let size_mb = size_mb.clamp(1, 4096);
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = dir.join(format!(".armbox-iobench-{}", std::process::id()));
    struct Rm(PathBuf);
    impl Drop for Rm {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _rm = Rm(path.clone());
    let chunk: Vec<u8> = (0..1024 * 1024u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect(); // incompressible-ish
    let mut f = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&path).map_err(|e| format!("cannot create benchmark file in {}: {}", dir.display(), e))?;
    let t = Instant::now();
    for _ in 0..size_mb {
        f.write_all(&chunk).map_err(|e| format!("write failed (disk full?): {}", e))?;
    }
    f.sync_all().map_err(|e| e.to_string())?;
    let seq_write = size_mb as f64 / t.elapsed().as_secs_f64().max(1e-9);
    let dropped = crate::sys::drop_file_cache(&f);
    f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 1024 * 1024];
    let t = Instant::now();
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        total += n as u64;
    }
    let seq_read = (total as f64 / 1_048_576.0) / t.elapsed().as_secs_f64().max(1e-9);
    let dropped2 = crate::sys::drop_file_cache(&f);
    // random 4 KiB reads at pseudo-random aligned offsets (xorshift: reproducible, no rand crate)
    let blocks = (size_mb * 256).max(1);
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut lat: Vec<f64> = Vec::with_capacity(rand_ops);
    let mut b4 = [0u8; 4096];
    let t = Instant::now();
    for _ in 0..rand_ops {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let off = (x % blocks) * 4096;
        let s = Instant::now();
        f.read_exact_at(&mut b4, off).map_err(|e| e.to_string())?;
        lat.push(s.elapsed().as_secs_f64() * 1e6);
    }
    let el = t.elapsed().as_secs_f64().max(1e-9);
    lat.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let pct = |p: f64| lat.get(((lat.len() as f64 * p) as usize).min(lat.len().saturating_sub(1))).copied().unwrap_or(0.0);
    Ok(IoBench { dir: dir.to_path_buf(), size_mb, seq_write_mbs: seq_write, seq_read_mbs: seq_read, rand_read_iops: rand_ops as f64 / el, rand_p50_us: pct(0.5), rand_p99_us: pct(0.99), cache_dropped: dropped && dropped2 })
}

impl IoBench {
    pub fn to_text(&self) -> String {
        format!(
            "I/O benchmark in {} ({} MiB file)\n  sequential write (fsync) : {:8.1} MiB/s\n  sequential read          : {:8.1} MiB/s\n  random 4K read           : {:8.0} IOPS  p50 {:.0} us  p99 {:.0} us\n{}",
            self.dir.display(),
            self.size_mb,
            self.seq_write_mbs,
            self.seq_read_mbs,
            self.rand_read_iops,
            self.rand_p50_us,
            self.rand_p99_us,
            if self.cache_dropped { "  (page cache evicted before reads: figures reflect the storage)\n" } else { "  WARNING: page cache could not be evicted: read figures may reflect RAM, not the device\n" }
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const MI: &str = "22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/root rw,errors=remount-ro\n30 22 0:25 / /tmp rw - tmpfs tmpfs rw,size=1024k\n31 22 179:1 / /boot/firmware rw - vfat /dev/mmcblk0p1 rw\n32 22 0:50 / /mnt/my\\040disk rw - nfs4 srv:/x rw\n";

    fn info(fs: &str, kind: DevKind) -> StorageInfo {
        StorageInfo { path: "/x".into(), fs_type: fs.into(), source: String::new(), block_dev: None, kind, rotational: None, scheduler: None, device_discard: None, notes: vec![] }
    }

    #[test]
    fn mountinfo_and_longest_prefix() {
        let m = parse_mountinfo(MI);
        assert_eq!(m.len(), 4);
        assert_eq!(mount_for(Path::new("/home/u/vm.img"), &m).unwrap().mount_point, "/");
        assert_eq!(mount_for(Path::new("/tmp/a/b"), &m).unwrap().fs_type, "tmpfs");
        assert_eq!(mount_for(Path::new("/tmpfoo/x"), &m).unwrap().mount_point, "/", "prefix must be on a component boundary");
        assert_eq!(mount_for(Path::new("/mnt/my disk/vm"), &m).unwrap().fs_type, "nfs4");
        assert_eq!(mount_for(Path::new("/boot/firmware/x"), &m).unwrap().source, "/dev/mmcblk0p1");
    }

    #[test]
    fn classification() {
        assert_eq!(classify("ext4", Some("nvme0n1"), Some(false), None, false), DevKind::Nvme);
        assert_eq!(classify("ext4", Some("sda"), Some(true), None, false), DevKind::Hdd);
        assert_eq!(classify("ext4", Some("sda"), Some(false), None, false), DevKind::Ssd);
        assert_eq!(classify("ext4", Some("sda"), Some(false), None, true), DevKind::UsbFlash);
        assert_eq!(classify("ext4", Some("mmcblk0"), Some(false), Some("SD"), false), DevKind::SdCard);
        assert_eq!(classify("ext4", Some("mmcblk1"), Some(false), Some("MMC"), false), DevKind::Emmc);
        assert_eq!(classify("ext4", Some("vda"), None, None, false), DevKind::Virtual);
        assert_eq!(classify("tmpfs", None, None, None, false), DevKind::Ram);
        assert_eq!(classify("nfs4", None, None, None, false), DevKind::Network);
        assert_eq!(classify("ext4", None, None, None, false), DevKind::Unknown);
    }

    #[test]
    fn sysfs_fixture_partition_resolves_to_whole_disk() {
        let d = std::env::temp_dir().join(format!("armbox-st-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let disk = d.join("sys/devices/platform/mmc/mmc_host/mmc0/mmc0:aaaa/block/mmcblk0");
        fs::create_dir_all(disk.join("mmcblk0p2")).unwrap();
        fs::create_dir_all(disk.join("queue")).unwrap();
        fs::create_dir_all(disk.join("device")).unwrap();
        fs::write(disk.join("mmcblk0p2/partition"), "2\n").unwrap();
        fs::write(disk.join("queue/rotational"), "0\n").unwrap();
        fs::write(disk.join("queue/scheduler"), "[mq-deadline] none kyber\n").unwrap();
        fs::write(disk.join("queue/discard_max_bytes"), "4194304\n").unwrap();
        fs::write(disk.join("device/type"), "SD\n").unwrap();
        fs::create_dir_all(d.join("sys/dev/block")).unwrap();
        std::os::unix::fs::symlink(disk.join("mmcblk0p2"), d.join("sys/dev/block/179:2")).unwrap();
        let work = d.join("work");
        fs::create_dir_all(&work).unwrap();
        // the work dir lives on a fake mount whose mount point is the (canonical) work dir itself
        let canon = fs::canonicalize(&work).unwrap();
        let mi = format!("40 1 179:2 / {} rw - ext4 /dev/root rw\n", canon.display());
        let s = detect_at(&d, &mi, &work);
        assert_eq!(s.block_dev.as_deref(), Some("mmcblk0"));
        assert_eq!(s.kind, DevKind::SdCard);
        assert_eq!((s.rotational, s.scheduler.as_deref(), s.device_discard), (Some(false), Some("mq-deadline"), Some(true)));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn policy_is_safe_for_the_backing_store() {
        // NVMe on ext4, 4 vCPUs: O_DIRECT + iothread + queues
        let p = recommend("auto", &info("ext4", DevKind::Nvme), 4, 8, "raw").unwrap();
        assert_eq!((p.cache, p.aio, p.iothread, p.queues, p.discard_unmap), (Some("none"), None, true, 4, true));
        assert_eq!(drive_opts(&p), ",cache=none,discard=unmap");
        let (dev, extra) = device_opts(&p);
        assert_eq!(dev, ",iothread=armbox-io0,num-queues=4");
        assert_eq!(extra, vec!["-object", "iothread,id=armbox-io0"]);
        // single-core host: no iothread
        assert!(!recommend("auto", &info("ext4", DevKind::Nvme), 4, 1, "raw").unwrap().iothread);
        // tmpfs must never get cache=none (O_DIRECT fails there)
        let t = recommend("fast", &info("tmpfs", DevKind::Ram), 4, 8, "raw").unwrap();
        assert_eq!((t.cache, t.aio), (Some("writeback"), None));
        // flash on a filesystem without O_DIRECT (vfat): no cache=none either, no hole punching
        let v = recommend("auto", &info("vfat", DevKind::SdCard), 2, 4, "raw").unwrap();
        assert_eq!(v.cache, Some("writeback"));
        assert!(!v.discard_unmap && !v.iothread);
        // slow media keeps the host cache
        assert_eq!(recommend("auto", &info("ext4", DevKind::SdCard), 2, 4, "raw").unwrap().cache, Some("writeback"));
        // fast adds aio=native only where cache=none is in effect
        assert_eq!(recommend("fast", &info("xfs", DevKind::Ssd), 2, 4, "raw").unwrap().aio, Some("native"));
        assert_eq!(recommend("fast", &info("ext4", DevKind::Hdd), 2, 4, "raw").unwrap().aio, None);
        // unknown: QEMU defaults
        let u = recommend("auto", &info("unknown", DevKind::Unknown), 2, 4, "raw").unwrap();
        assert_eq!((u.cache, u.aio, u.iothread), (None, None, false));
        assert!(recommend("turbo", &info("ext4", DevKind::Ssd), 2, 4, "raw").is_err());
    }

    #[test]
    fn safe_reproduces_0_3() {
        let p = recommend("safe", &info("ext4", DevKind::Nvme), 8, 8, "qcow2").unwrap();
        assert_eq!(drive_opts(&p), ",discard=unmap");
        assert_eq!(device_opts(&p), (String::new(), vec![]));
    }

    #[test]
    fn real_detect_of_tmp_and_bench_smoke() {
        let s = detect(&std::env::temp_dir());
        assert_ne!(s.fs_type, "");
        let d = std::env::temp_dir().join(format!("armbox-iob-{}", std::process::id()));
        let b = bench(&d, 4, 200).unwrap();
        assert!(b.seq_write_mbs > 0.0 && b.seq_read_mbs > 0.0 && b.rand_read_iops > 0.0);
        assert!(b.rand_p99_us >= b.rand_p50_us);
        assert!(!d.join(format!(".armbox-iobench-{}", std::process::id())).exists(), "temp file must be removed");
        let _ = fs::remove_dir_all(&d);
    }
}
