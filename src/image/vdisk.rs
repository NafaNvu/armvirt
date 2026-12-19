//! Virtual-disk containers: detection and read-only access to the virtual disk inside.
//! Supported readers: raw, qcow2 (v2/v3, plain clusters), VHD (fixed + dynamic), VMDK (monolithic sparse).
//! Detected but not readable: VHDX, compressed/encrypted/backed qcow2, differencing VHD, VMDK descriptors.
//! The container file is only ever opened read-only.
use crate::util::*;
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Container {
    Raw,
    Qcow2 { version: u32, virtual_size: u64 },
    Vhd { kind: &'static str, virtual_size: u64 },
    Vhdx,
    Vmdk { sparse: bool },
}

impl Container {
    pub fn name(&self) -> &'static str {
        match self {
            Container::Raw => "raw",
            Container::Qcow2 { .. } => "qcow2",
            Container::Vhd { .. } => "vhd",
            Container::Vhdx => "vhdx",
            Container::Vmdk { .. } => "vmdk",
        }
    }
    /// QEMU `format=` name for this container.
    pub fn qemu_format(&self) -> &'static str {
        match self {
            Container::Raw => "raw",
            Container::Qcow2 { .. } => "qcow2",
            Container::Vhd { .. } => "vpc",
            Container::Vhdx => "vhdx",
            Container::Vmdk { .. } => "vmdk",
        }
    }
}

/// Identifies the container format from the first bytes and the last 512 bytes of a file.
pub fn detect(head: &[u8], tail: &[u8]) -> Container {
    if head.len() >= 32 && &head[0..4] == b"QFI\xfb" {
        return Container::Qcow2 { version: be32(head, 4), virtual_size: be64(head, 24) };
    }
    if head.len() >= 8 && &head[0..8] == b"vhdxfile" {
        return Container::Vhdx;
    }
    if head.len() >= 4 && &head[0..4] == b"KDMV" {
        return Container::Vmdk { sparse: true };
    }
    let txt = String::from_utf8_lossy(&head[..head.len().min(64)]);
    if txt.starts_with("# Disk DescriptorFile") {
        return Container::Vmdk { sparse: false };
    }
    for f in [tail, head] {
        if f.len() >= 512 && &f[0..8] == b"conectix" {
            let kind = match be32(f, 60) {
                2 => "fixed",
                3 => "dynamic",
                4 => "differencing",
                _ => "unknown",
            };
            return Container::Vhd { kind, virtual_size: be64(f, 48) };
        }
    }
    Container::Raw
}

/// Last 512 bytes of the file (VHD footer location).
fn tail_of(f: &File, len: u64) -> Vec<u8> {
    if len < 512 {
        return vec![];
    }
    let mut b = vec![0u8; 512];
    if f.read_exact_at(&mut b, len - 512).is_ok() { b } else { vec![] }
}

/// Container format of a file on disk (never fails; unreadable files are reported as raw).
pub fn detect_file(path: &Path) -> Container {
    let Ok(plain) = Src::open(path) else { return Container::Raw };
    let head = plain.read_at(0, 4096);
    match File::open(path) {
        Ok(f) => detect(&head, &tail_of(&f, plain.len)),
        Err(_) => Container::Raw,
    }
}

/// Opens a file as a read-only block source: the *virtual* disk for known containers, the file itself for raw.
pub fn open_any(path: &Path) -> Result<(Src, Container), String> {
    let plain = Src::open(path)?;
    let head = plain.read_at(0, 4096);
    let f = File::open(path).map_err(|e| e.to_string())?;
    let c = detect(&head, &tail_of(&f, plain.len));
    match &c {
        Container::Raw => Ok((plain, c)),
        Container::Qcow2 { .. } => {
            let r = Qcow2::open(f, &head)?;
            let n = r.size;
            Ok((Src::from_virtual(Box::new(r), n), c))
        }
        Container::Vhd { kind, .. } => match *kind {
            "fixed" => {
                let vs = match &c {
                    Container::Vhd { virtual_size, .. } => *virtual_size,
                    _ => 0,
                };
                Ok((Src::from_virtual(Box::new(Window { f, size: vs }), vs), c))
            }
            "dynamic" => {
                let r = VhdDyn::open(f, plain.len)?;
                let n = r.size;
                Ok((Src::from_virtual(Box::new(r), n), c))
            }
            k => Err(format!("VHD of type '{}' cannot be read: differencing disks depend on a parent file; flatten it first (qemu-img convert -O raw)", k)),
        },
        Container::Vmdk { sparse: true } => {
            let r = VmdkSparse::open(f, &head)?;
            let n = r.size;
            Ok((Src::from_virtual(Box::new(r), n), c))
        }
        Container::Vmdk { sparse: false } => Err("this is a VMDK descriptor file: its data lives in separate extent files (*-flat.vmdk / *-s001.vmdk); inspect the extent file, or convert with qemu-img convert -O raw".into()),
        Container::Vhdx => {
            let r = Vhdx::open(f)?;
            let n = r.size;
            Ok((Src::from_virtual(Box::new(r), n), c))
        }
    }
}

struct Window {
    f: File,
    size: u64,
}
impl BlockRead for Window {
    fn read_at(&self, off: u64, len: usize) -> Vec<u8> {
        if off >= self.size {
            return vec![];
        }
        let n = (len as u64).min(self.size - off) as usize;
        let mut b = vec![0u8; n];
        if self.f.read_exact_at(&mut b, off).is_ok() { b } else { vec![] }
    }
}

// ---------------------------------------------------------------- qcow2
pub struct Qcow2 {
    f: File,
    pub size: u64,
    cluster_bits: u32,
    l1: Vec<u64>,
}

impl Qcow2 {
    pub fn open(f: File, head: &[u8]) -> Result<Qcow2, String> {
        let version = be32(head, 4);
        if version != 2 && version != 3 {
            return Err(format!("qcow2 version {} not supported", version));
        }
        if be64(head, 8) != 0 || be32(head, 16) != 0 {
            return Err("qcow2 has a backing file: its content is split across files; flatten it first (qemu-img convert -O raw)".into());
        }
        if be32(head, 32) != 0 {
            return Err("encrypted qcow2 cannot be read".into());
        }
        if version == 3 {
            let incompat = be64(head, 72);
            if incompat & (1 << 2) != 0 {
                return Err("qcow2 uses an external data file; not supported".into());
            }
            if incompat & (1 << 3) != 0 {
                return Err("qcow2 uses a non-deflate compression type; not supported".into());
            }
            if incompat & (1 << 4) != 0 {
                return Err("qcow2 uses extended L2 entries; not supported".into());
            }
        }
        let cluster_bits = be32(head, 20);
        if !(9..=21).contains(&cluster_bits) {
            return Err(format!("qcow2 cluster_bits {} out of range", cluster_bits));
        }
        let size = be64(head, 24);
        let (l1_size, l1_off) = (be32(head, 36) as usize, be64(head, 40));
        if l1_size > (1 << 22) {
            return Err("qcow2 L1 table implausibly large".into());
        }
        let mut raw = vec![0u8; l1_size * 8];
        f.read_exact_at(&mut raw, l1_off).map_err(|e| format!("qcow2 L1 table unreadable: {}", e))?;
        let l1 = raw.chunks_exact(8).map(|c| u64::from_be_bytes(c.try_into().unwrap())).collect();
        Ok(Qcow2 { f, size, cluster_bits, l1 })
    }
    fn cluster(&self, idx: u64) -> Result<Option<u64>, ()> {
        let per_l2 = (1u64 << self.cluster_bits) / 8;
        let l1e = *self.l1.get((idx / per_l2) as usize).ok_or(())?;
        let l2_off = l1e & 0x00ff_ffff_ffff_fe00;
        if l2_off == 0 {
            return Ok(None);
        }
        let mut b = [0u8; 8];
        self.f.read_exact_at(&mut b, l2_off + (idx % per_l2) * 8).map_err(|_| ())?;
        let e = u64::from_be_bytes(b);
        if e & (1 << 62) != 0 {
            return Err(()); // compressed cluster
        }
        let off = e & 0x00ff_ffff_ffff_fe00;
        if off == 0 || e & 1 != 0 {
            return Ok(None); // unallocated or zero cluster
        }
        Ok(Some(off))
    }
}
impl BlockRead for Qcow2 {
    fn read_at(&self, off: u64, len: usize) -> Vec<u8> {
        let cs = 1u64 << self.cluster_bits;
        let end = (off + len as u64).min(self.size);
        let mut out = Vec::with_capacity(len);
        let mut pos = off;
        while pos < end {
            let (ci, within) = (pos / cs, pos % cs);
            let n = (cs - within).min(end - pos) as usize;
            match self.cluster(ci) {
                Ok(Some(host)) => {
                    let mut b = vec![0u8; n];
                    if self.f.read_exact_at(&mut b, host + within).is_err() {
                        return vec![];
                    }
                    out.extend(b);
                }
                Ok(None) => out.resize(out.len() + n, 0),
                Err(()) => return vec![],
            }
            pos += n as u64;
        }
        out
    }
}

// ---------------------------------------------------------------- VHD dynamic
pub struct VhdDyn {
    f: File,
    pub size: u64,
    block: u64,
    bat: Vec<u32>,
    bitmap: u64,
}
impl VhdDyn {
    pub fn open(f: File, flen: u64) -> Result<VhdDyn, String> {
        let mut foot = vec![0u8; 512];
        f.read_exact_at(&mut foot, flen - 512).map_err(|e| e.to_string())?;
        if &foot[0..8] != b"conectix" {
            f.read_exact_at(&mut foot, 0).map_err(|e| e.to_string())?;
        }
        let size = be64(&foot, 48);
        let doff = be64(&foot, 16);
        let mut h = vec![0u8; 1024];
        f.read_exact_at(&mut h, doff).map_err(|e| format!("VHD dynamic header unreadable: {}", e))?;
        if &h[0..8] != b"cxsparse" {
            return Err("VHD dynamic header missing".into());
        }
        let (bat_off, entries, block) = (be64(&h, 16), be32(&h, 28) as usize, be32(&h, 32) as u64);
        if block == 0 || entries > (1 << 22) {
            return Err("VHD header implausible".into());
        }
        let mut raw = vec![0u8; entries * 4];
        f.read_exact_at(&mut raw, bat_off).map_err(|e| format!("VHD BAT unreadable: {}", e))?;
        let bat = raw.chunks_exact(4).map(|c| u32::from_be_bytes(c.try_into().unwrap())).collect();
        let bitmap = (block / 512 / 8).div_ceil(512) * 512;
        Ok(VhdDyn { f, size, block, bat, bitmap })
    }
}
impl BlockRead for VhdDyn {
    fn read_at(&self, off: u64, len: usize) -> Vec<u8> {
        let end = (off + len as u64).min(self.size);
        let mut out = Vec::new();
        let mut pos = off;
        while pos < end {
            let (bi, within) = (pos / self.block, pos % self.block);
            let n = (self.block - within).min(end - pos) as usize;
            match self.bat.get(bi as usize) {
                Some(&e) if e != 0xFFFF_FFFF => {
                    let mut b = vec![0u8; n];
                    if self.f.read_exact_at(&mut b, e as u64 * 512 + self.bitmap + within).is_err() {
                        return vec![];
                    }
                    out.extend(b);
                }
                Some(_) => out.resize(out.len() + n, 0),
                None => return vec![],
            }
            pos += n as u64;
        }
        out
    }
}

// ---------------------------------------------------------------- VMDK monolithic sparse
pub struct VmdkSparse {
    f: File,
    pub size: u64,
    grain: u64,
    gtes: u64,
    gd: Vec<u32>,
}
impl VmdkSparse {
    pub fn open(f: File, h: &[u8]) -> Result<VmdkSparse, String> {
        let flags = le32(h, 8);
        if flags & (1 << 16) != 0 {
            return Err("VMDK uses compressed grains (streamOptimized); not supported - convert with qemu-img".into());
        }
        let (cap, grain, gtes, gd_off) = (le64(h, 12), le64(h, 20), le32(h, 44) as u64, le64(h, 56));
        if grain == 0 || gtes == 0 || gd_off == 0 || gd_off == u64::MAX {
            return Err("VMDK sparse header implausible".into());
        }
        let gd_entries = cap.div_ceil(grain * gtes) as usize;
        if gd_entries > (1 << 22) {
            return Err("VMDK grain directory implausibly large".into());
        }
        let mut raw = vec![0u8; gd_entries * 4];
        f.read_exact_at(&mut raw, gd_off * 512).map_err(|e| format!("VMDK grain directory unreadable: {}", e))?;
        let gd = raw.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
        Ok(VmdkSparse { f, size: cap * 512, grain: grain * 512, gtes, gd })
    }
}
impl BlockRead for VmdkSparse {
    fn read_at(&self, off: u64, len: usize) -> Vec<u8> {
        let end = (off + len as u64).min(self.size);
        let mut out = Vec::new();
        let mut pos = off;
        while pos < end {
            let (gi, within) = (pos / self.grain, pos % self.grain);
            let n = (self.grain - within).min(end - pos) as usize;
            let gt_sector = self.gd.get((gi / self.gtes) as usize).copied().unwrap_or(0);
            let mut host = 0u32;
            if gt_sector != 0 {
                let mut b = [0u8; 4];
                if self.f.read_exact_at(&mut b, gt_sector as u64 * 512 + (gi % self.gtes) * 4).is_err() {
                    return vec![];
                }
                host = u32::from_le_bytes(b);
            }
            if host > 1 {
                let mut b = vec![0u8; n];
                if self.f.read_exact_at(&mut b, host as u64 * 512 + within).is_err() {
                    return vec![];
                }
                out.extend(b);
            } else {
                out.resize(out.len() + n, 0); // unallocated or zero grain
            }
            pos += n as u64;
        }
        out
    }
}

// ---------------------------------------------------------------- VHDX (fixed and dynamic; no parent)
pub struct Vhdx {
    f: File,
    pub size: u64,
    block: u64,
    chunk_ratio: u64,
    bat: Vec<u64>,
}

fn guid_le(g: &str) -> [u8; 16] {
    // textual GUID -> on-disk mixed-endian layout
    let h: String = g.chars().filter(|c| *c != '-').collect();
    let b: Vec<u8> = (0..16).map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap_or(0)).collect();
    [b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]
}

impl Vhdx {
    pub fn open(f: File) -> Result<Vhdx, String> {
        let rd = |off: u64, n: usize| -> Result<Vec<u8>, String> {
            let mut b = vec![0u8; n];
            f.read_exact_at(&mut b, off).map_err(|e| format!("VHDX truncated at {}: {}", off, e))?;
            Ok(b)
        };
        // region table (two copies; use the first valid)
        let mut rt = None;
        for off in [192 << 10, 256 << 10] {
            let t = rd(off, 65536)?;
            if &t[0..4] == b"regi" {
                rt = Some(t);
                break;
            }
        }
        let rt = rt.ok_or("VHDX region table missing or corrupt")?;
        let count = le32(&rt, 8) as usize;
        let (mut bat_at, mut meta_at) = (None, None);
        for e in 0..count.min(2047) {
            let o = 16 + e * 32;
            let g = &rt[o..o + 16];
            let (off, len) = (le64(&rt, o + 16), le32(&rt, o + 24) as u64);
            if g == guid_le("2DC27766-F623-4200-9D64-115E9BFD4A08") {
                bat_at = Some((off, len));
            } else if g == guid_le("8B7CA206-4790-4B9A-B8FE-575F050F886E") {
                meta_at = Some((off, len));
            }
        }
        let (bat_off, bat_len) = bat_at.ok_or("VHDX BAT region missing")?;
        let (meta_off, meta_len) = meta_at.ok_or("VHDX metadata region missing")?;
        let meta = rd(meta_off, meta_len.min(1 << 20) as usize)?;
        if &meta[0..8] != b"metadata" {
            return Err("VHDX metadata table corrupt".into());
        }
        let (mut block, mut flags, mut vsize, mut lsec) = (0u64, 0u32, 0u64, 512u64);
        for e in 0..(le16(&meta, 10) as usize).min(2047) {
            let o = 32 + e * 32;
            let g = &meta[o..o + 16];
            let it = le32(&meta, o + 16) as usize;
            if it + 8 > meta.len() {
                continue;
            }
            if g == guid_le("CAA16737-FA36-4D43-B3B6-33F0AA44E76B") {
                block = le32(&meta, it) as u64;
                flags = le32(&meta, it + 4);
            } else if g == guid_le("2FA54224-CD1B-4876-B211-5DBED83BF4B8") {
                vsize = le64(&meta, it);
            } else if g == guid_le("8141BF1D-A96F-4709-BA47-F233A8FAAB5F") {
                lsec = le32(&meta, it) as u64;
            }
        }
        if flags & 2 != 0 {
            return Err("VHDX has a parent (differencing disk): flatten it first (qemu-img convert -O raw)".into());
        }
        if block == 0 || vsize == 0 || !(lsec == 512 || lsec == 4096) {
            return Err("VHDX metadata implausible (block size / virtual size / sector size)".into());
        }
        let chunk_ratio = ((1u64 << 23) * lsec) / block;
        if chunk_ratio == 0 || bat_len > (64 << 20) {
            return Err("VHDX geometry implausible".into());
        }
        let raw = rd(bat_off, bat_len as usize)?;
        let bat = raw.chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).collect();
        Ok(Vhdx { f, size: vsize, block, chunk_ratio, bat })
    }
}

impl BlockRead for Vhdx {
    fn read_at(&self, off: u64, len: usize) -> Vec<u8> {
        let end = (off + len as u64).min(self.size);
        let mut out = Vec::new();
        let mut pos = off;
        while pos < end {
            let (bi, within) = (pos / self.block, pos % self.block);
            let n = (self.block - within).min(end - pos) as usize;
            let idx = (bi + bi / self.chunk_ratio) as usize;
            let ent = self.bat.get(idx).copied().unwrap_or(0);
            let (state, mb) = (ent & 7, ent >> 20);
            if state == 6 && mb != 0 {
                let mut b = vec![0u8; n];
                if self.f.read_exact_at(&mut b, mb * (1 << 20) + within).is_err() {
                    b.iter_mut().for_each(|x| *x = 0);
                }
                out.extend_from_slice(&b);
            } else {
                // not present / zero / unmapped / undefined all read as zeros (partially-present needs a parent)
                out.extend(std::iter::repeat_n(0u8, n));
            }
            pos += n as u64;
        }
        out
    }
}
