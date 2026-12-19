//! MBR / GPT parsing and per-partition filesystem probing.
use crate::util::*;

#[derive(Debug, Clone)]
pub struct RawPart {
    pub index: usize,
    pub start_lba: u64,
    pub sectors: u64,
    pub type_desc: String,
    /// GPT type GUID (lowercase) when GPT.
    pub guid: Option<String>,
    pub name: Option<String>,
    pub bootable: bool,
}

pub const SECTOR: u64 = 512;

pub const GUID_ESP: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
pub const GUID_ROOT_AA64: &str = "b921b045-1df0-41c3-af44-4c6f280d3fae";
pub const GUID_ROOT_ARM32: &str = "69dad710-2ce4-4e3c-b16c-21a1d49abed3";
pub const GUID_ROOT_X64: &str = "4f68bce3-e8cd-4db1-96e7-fbcaf984b709";
pub const GUID_ROOT_X86: &str = "44479540-f297-41b2-9af7-d131d5f0458a";
pub const GUID_LINUX: &str = "0fc63daf-8483-4772-8e79-3d69d8477de4";

pub fn guid_string(b: &[u8]) -> String {
    if b.len() < 16 {
        return String::new();
    }
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn mbr_type(t: u8) -> &'static str {
    match t {
        0x01 => "FAT12",
        0x04 | 0x06 | 0x0e => "FAT16",
        0x0b | 0x0c => "FAT32",
        0x07 => "NTFS/exFAT",
        0x82 => "Linux swap",
        0x83 => "Linux",
        0xee => "GPT protective",
        0xef => "EFI System",
        0xfd => "Linux RAID",
        _ => "other",
    }
}

#[derive(Debug, Clone)]
pub struct DiskLayout {
    pub scheme: &'static str,
    pub parts: Vec<RawPart>,
    /// MBR disk signature (used for root=PARTUUID=XXXXXXXX-NN).
    pub mbr_signature: Option<u32>,
}

pub fn read_layout(src: &Src) -> Option<DiskLayout> {
    let s0 = src.read_at(0, 512);
    if s0.len() < 512 || s0[510] != 0x55 || s0[511] != 0xAA {
        return None;
    }
    let mut parts = Vec::new();
    let mut gpt_protective = false;
    for i in 0..4 {
        let e = &s0[446 + i * 16..446 + (i + 1) * 16];
        let t = e[4];
        let (start, count) = (le32(e, 8) as u64, le32(e, 12) as u64);
        if t == 0 || count == 0 {
            continue;
        }
        if t == 0xee {
            gpt_protective = true;
        }
        parts.push(RawPart {
            index: i + 1,
            start_lba: start,
            sectors: count,
            type_desc: mbr_type(t).to_string(),
            guid: None,
            name: None,
            bootable: e[0] == 0x80,
        });
    }
    if gpt_protective {
        if let Some(l) = read_gpt(src) {
            return Some(l);
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(DiskLayout { scheme: "MBR", parts, mbr_signature: Some(le32(&s0, 440)) })
}

fn read_gpt(src: &Src) -> Option<DiskLayout> {
    let h = src.read_at(512, 92);
    if h.len() < 92 || &h[0..8] != b"EFI PART" {
        return None;
    }
    let (lba, n, sz) = (le64(&h, 72), le32(&h, 80) as usize, le32(&h, 84) as usize);
    if !(128..=4096).contains(&sz) || n == 0 || n > 256 {
        return None;
    }
    let tbl = src.read_at(lba * SECTOR, n * sz);
    let mut parts = Vec::new();
    for (i, e) in tbl.chunks_exact(sz).enumerate() {
        if e[..16].iter().all(|&b| b == 0) {
            continue;
        }
        let (first, last) = (le64(e, 32), le64(e, 40));
        if last < first {
            continue;
        }
        let u: Vec<u16> = e[56..128].chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).take_while(|&c| c != 0).collect();
        let g = guid_string(&e[..16]);
        let desc = match g.as_str() {
            GUID_ESP => "EFI System",
            GUID_ROOT_AA64 => "Linux root (AArch64)",
            GUID_ROOT_ARM32 => "Linux root (ARM32)",
            GUID_ROOT_X64 => "Linux root (x86-64)",
            GUID_ROOT_X86 => "Linux root (x86)",
            GUID_LINUX => "Linux filesystem",
            _ => "other",
        };
        parts.push(RawPart {
            index: i + 1,
            start_lba: first,
            sectors: last - first + 1,
            type_desc: desc.to_string(),
            guid: Some(g),
            name: Some(String::from_utf16_lossy(&u)),
            bootable: le64(e, 48) & 4 != 0,
        });
    }
    Some(DiskLayout { scheme: "GPT", parts, mbr_signature: None })
}

#[derive(Debug, Clone)]
pub struct FsInfo {
    pub kind: String,
    pub label: Option<String>,
    /// Extra facts (version, compression, block size...) for display.
    pub detail: Option<String>,
    /// Filesystem size in bytes when the superblock states it.
    pub size: Option<u64>,
}

fn fs(kind: &str, label: Option<String>) -> FsInfo {
    FsInfo { kind: kind.into(), label, detail: None, size: None }
}

/// Identify the filesystem that starts at byte `off`.
pub fn probe_fs(src: &Src, off: u64) -> Option<FsInfo> {
    let b = src.read_at(off, 512);
    if b.len() >= 512 && b[510] == 0x55 && b[511] == 0xAA {
        let bps = le16(&b, 11);
        let sane = [512, 1024, 2048, 4096].contains(&bps) && b[13] != 0 && b[13].is_power_of_two();
        if sane && &b[82..90] == b"FAT32   " {
            return Some(fs("fat32", nonempty(fixed_str(&b[71..82]))));
        }
        if sane && (&b[54..62] == b"FAT16   " || &b[54..62] == b"FAT12   ") {
            let k = if &b[54..62] == b"FAT16   " { "fat16" } else { "fat12" };
            return Some(fs(k, nonempty(fixed_str(&b[43..54]))));
        }
    }
    if b.len() >= 12 && &b[3..11] == b"EXFAT   " {
        return Some(fs("exfat", None));
    }
    if b.len() >= 12 && &b[3..11] == b"NTFS    " {
        return Some(fs("ntfs", None));
    }
    if b.len() >= 4 && &b[0..4] == b"XFSB" {
        return Some(fs("xfs", None));
    }
    if b.len() >= 4 && &b[0..4] == b"hsqs" {
        let h = src.read_at(off, 96);
        let comp = match le16(&h, 20) {
            1 => "gzip",
            2 => "lzma",
            3 => "lzo",
            4 => "xz",
            5 => "lz4",
            6 => "zstd",
            _ => "unknown-compression",
        };
        let mut f = fs("squashfs", None);
        f.detail = Some(format!("v{}.{}, {}, block {}", le16(&h, 28), le16(&h, 30), comp, human(le32(&h, 12) as u64)));
        f.size = Some(le64(&h, 40));
        return Some(f);
    }
    let sb = src.read_at(off + 1024, 400);
    if sb.len() >= 264 && le16(&sb, 56) == 0xEF53 {
        let (compat, incompat) = (le32(&sb, 92), le32(&sb, 96));
        let kind = if incompat & (0x40 | 0x200 | 0x80) != 0 {
            "ext4"
        } else if compat & 0x4 != 0 {
            "ext3"
        } else {
            "ext2"
        };
        let mut f = fs(kind, nonempty(fixed_str(&sb[120..136])));
        let blocks = le32(&sb, 4) as u64 | if incompat & 0x80 != 0 { (le32(&sb, 0x150) as u64) << 32 } else { 0 };
        let bs = 1024u64 << le32(&sb, 24).min(6);
        f.size = Some(blocks * bs);
        f.detail = Some(format!("block {}", human(bs)));
        return Some(f);
    }
    if le32(&sb, 0) == 0xE0F5_E1E2 {
        let mut f = fs("erofs", nonempty(fixed_str(&sb[64..80])));
        let bits = sb.get(12).copied().unwrap_or(12) as u32;
        f.size = Some((le32(&sb, 36) as u64) << bits.min(31));
        f.detail = Some(format!("block {}", human(1u64 << bits.min(31))));
        return Some(f);
    }
    let bt = src.read_at(off + 0x10000, 0x12b + 256);
    if bt.len() >= 0x12b + 256 && &bt[0x40..0x48] == b"_BHRfS_M" {
        let mut f = fs("btrfs", nonempty(fixed_str(&bt[0x12b..0x12b + 256])));
        f.size = Some(le64(&bt, 0x70));
        f.detail = Some(format!("sectorsize {}, nodesize {}", le32(&bt, 0x90), le32(&bt, 0x94)));
        return Some(f);
    }
    None
}

fn nonempty(s: String) -> Option<String> {
    let t = s.trim().to_string();
    if t.is_empty() || t == "NO NAME" { None } else { Some(t) }
}
