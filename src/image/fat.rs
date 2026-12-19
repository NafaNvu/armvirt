//! Read-only FAT12/FAT16/FAT32 reader (the type name stays `Fat32` for 0.1-0.2 API compatibility) (directory walk, long names, file reads).
//! Enough to inspect Raspberry Pi OS boot partitions and EFI System Partitions.
use crate::util::*;

pub struct Fat32<'a> {
    src: &'a Src,
    base: u64,
    bps: u64,
    spc: u64,
    reserved: u64,
    fat_off: u64,
    data_off: u64,
    root: u32,
    clusters: u32,
    /// 12, 16 or 32
    bits: u8,
    /// FAT12/16 fixed root directory: (byte offset from partition start, length)
    root_region: (u64, u64),
}

#[derive(Debug, Clone)]
pub struct DirEntry {
    pub name: String,
    pub is_dir: bool,
    pub cluster: u32,
    pub size: u32,
}

impl<'a> Fat32<'a> {
    pub fn open(src: &'a Src, base: u64) -> Option<Fat32<'a>> {
        let b = src.read_at(base, 512);
        if b.len() < 512 || b[510] != 0x55 || b[511] != 0xAA {
            return None;
        }
        let bps = le16(&b, 11) as u64;
        let spc = b[13] as u64;
        let reserved = le16(&b, 14) as u64;
        let nfats = b[16] as u64;
        let root_ents = le16(&b, 17) as u64;
        let fatsz16 = le16(&b, 22) as u64;
        let fatsz = if fatsz16 != 0 { fatsz16 } else { le32(&b, 36) as u64 };
        if ![512, 1024, 2048, 4096].contains(&bps) || spc == 0 || !spc.is_power_of_two() || nfats == 0 || fatsz == 0 || reserved == 0 {
            return None;
        }
        let total = {
            let t16 = le16(&b, 19) as u64;
            if t16 != 0 { t16 } else { le32(&b, 32) as u64 }
        };
        let root_sectors = (root_ents * 32).div_ceil(bps);
        let data_start = reserved + nfats * fatsz + root_sectors;
        let data_sectors = total.saturating_sub(data_start);
        let clusters = (data_sectors / spc) as u32;
        // the FAT type is defined by the cluster count (Microsoft FAT spec), not by the label string
        let bits = if root_ents == 0 && fatsz16 == 0 { 32 } else if clusters < 4085 { 12 } else { 16 };
        let root = if bits == 32 { le32(&b, 44) } else { 0 };
        if bits == 32 && root < 2 {
            return None;
        }
        let root_region = ((reserved + nfats * fatsz) * bps, root_sectors * bps);
        Some(Fat32 { src, base, bps, spc, reserved, fat_off: reserved * bps, data_off: data_start * bps, root, clusters, bits, root_region })
    }

    pub fn fat_bits(&self) -> u8 {
        self.bits
    }

    fn cluster_off(&self, c: u32) -> u64 {
        self.base + self.data_off + (c as u64 - 2) * self.spc * self.bps
    }

    fn next(&self, c: u32) -> u32 {
        match self.bits {
            12 => {
                let o = c as u64 + c as u64 / 2;
                let v = self.src.read_at(self.base + self.fat_off + o, 2);
                if v.len() < 2 {
                    return 0xFFF;
                }
                let x = le16(&v, 0) as u32;
                let r = if c & 1 == 1 { x >> 4 } else { x & 0x0FFF };
                if r >= 0xFF8 { 0x0FFF_FFFF } else { r }
            }
            16 => {
                let v = self.src.read_at(self.base + self.fat_off + c as u64 * 2, 2);
                if v.len() < 2 {
                    return 0x0FFF_FFFF;
                }
                let r = le16(&v, 0) as u32;
                if r >= 0xFFF8 { 0x0FFF_FFFF } else { r }
            }
            _ => {
                let v = self.src.read_at(self.base + self.fat_off + c as u64 * 4, 4);
                le32(&v, 0) & 0x0FFF_FFFF
            }
        }
    }

    /// Reads a cluster chain up to `max` bytes.
    fn read_chain(&self, start: u32, max: usize) -> Vec<u8> {
        if start == 0 && self.bits != 32 {
            // FAT12/16 fixed-size root directory
            return self.src.read_at(self.base + self.root_region.0, (self.root_region.1 as usize).min(max));
        }
        let csz = (self.spc * self.bps) as usize;
        let mut out = Vec::new();
        let mut c = start;
        let mut guard = 0u32;
        while (2..0x0FFF_FFF8).contains(&c) && c <= self.clusters + 1 && out.len() < max && guard <= self.clusters {
            let chunk = self.src.read_at(self.cluster_off(c), csz);
            if chunk.is_empty() {
                break;
            }
            out.extend_from_slice(&chunk);
            c = self.next(c);
            guard += 1;
        }
        out.truncate(max);
        out
    }

    pub fn list_dir(&self, cluster: u32) -> Vec<DirEntry> {
        let data = self.read_chain(cluster, 4 << 20);
        let mut out = Vec::new();
        let mut lfn: Vec<(u8, Vec<u16>)> = Vec::new();
        for e in data.chunks_exact(32) {
            if e[0] == 0 {
                break;
            }
            if e[0] == 0xE5 {
                lfn.clear();
                continue;
            }
            let attr = e[11];
            if attr == 0x0F {
                let mut u: Vec<u16> = Vec::new();
                for r in [1..11, 14..26, 28..32] {
                    for p in e[r].chunks_exact(2) {
                        u.push(u16::from_le_bytes([p[0], p[1]]));
                    }
                }
                lfn.push((e[0] & 0x3f, u));
                continue;
            }
            if attr & 0x08 != 0 {
                lfn.clear();
                continue;
            }
            let name = if !lfn.is_empty() {
                lfn.sort_by_key(|x| x.0);
                let mut u: Vec<u16> = lfn.iter().flat_map(|x| x.1.iter().copied()).collect();
                if let Some(p) = u.iter().position(|&c| c == 0 || c == 0xFFFF) {
                    u.truncate(p);
                }
                String::from_utf16_lossy(&u)
            } else {
                // NT case flags (byte 12): 0x08 = lowercase base, 0x10 = lowercase extension
                let mut base = fixed_str(&e[0..8]);
                let mut ext = fixed_str(&e[8..11]);
                if e[12] & 0x08 != 0 {
                    base = base.to_ascii_lowercase();
                }
                if e[12] & 0x10 != 0 {
                    ext = ext.to_ascii_lowercase();
                }
                if ext.is_empty() { base } else { format!("{}.{}", base, ext) }
            };
            lfn.clear();
            if name == "." || name == ".." {
                continue;
            }
            let cl = ((le16(e, 20) as u32) << 16) | le16(e, 26) as u32;
            out.push(DirEntry { name, is_dir: attr & 0x10 != 0, cluster: cl, size: le32(e, 28) });
        }
        out
    }

    pub fn root_entries(&self) -> Vec<DirEntry> {
        self.list_dir(self.root)
    }

    /// Case-insensitive lookup of a `/`-separated path.
    pub fn find(&self, path: &str) -> Option<DirEntry> {
        let mut cluster = self.root;
        let mut cur: Option<DirEntry> = None;
        for comp in path.split('/').filter(|c| !c.is_empty()) {
            let ents = self.list_dir(cluster);
            let e = ents.into_iter().find(|e| e.name.eq_ignore_ascii_case(comp))?;
            cluster = e.cluster;
            cur = Some(e);
        }
        cur
    }

    pub fn read_file(&self, e: &DirEntry, max: usize) -> Vec<u8> {
        if e.is_dir || e.cluster < 2 {
            return Vec::new();
        }
        self.read_chain(e.cluster, (e.size as usize).min(max))
    }

    #[allow(dead_code)]
    pub fn reserved_sectors(&self) -> u64 {
        self.reserved
    }
}
