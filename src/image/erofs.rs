//! Read-only EROFS reader for uncompressed images: compact and extended inodes; data layouts
//! flat-plain, flat-inline and chunk-based (4-byte and indexed chunks). Compressed layouts (LZ4/LZMA)
//! are NOT supported: such files read as None. Multi-device images are not supported.
use super::rootfs::RootFs;
use crate::util::*;

pub struct Erofs<'a> {
    src: &'a Src,
    base: u64,
    blksz: u64,
    blkbits: u32,
    meta_blk: u64,
    root_nid: u64,
    pub label: String,
}

#[derive(Debug, Clone)]
struct Inode {
    mode: u16,
    size: u64,
    layout: u8,
    iu: u32,
    /// absolute (from `base`) offset of the data that follows the inode and its xattr area
    body: u64,
}
impl Inode {
    fn kind(&self) -> u16 {
        self.mode & 0xF000
    }
}

impl<'a> Erofs<'a> {
    pub fn open(src: &'a Src, base: u64) -> Option<Erofs<'a>> {
        let sb = src.read_at(base + 1024, 128);
        if sb.len() < 128 || le32(&sb, 0) != 0xE0F5_E1E2 {
            return None;
        }
        let blkbits = sb[12] as u32;
        if !(9..=16).contains(&blkbits) {
            return None;
        }
        Some(Erofs { src, base, blksz: 1 << blkbits, blkbits, meta_blk: le32(&sb, 40) as u64, root_nid: le16(&sb, 14) as u64, label: fixed_str(&sb[64..80]) })
    }

    fn inode(&self, nid: u64) -> Option<Inode> {
        let off = self.meta_blk * self.blksz + nid * 32;
        let h = self.src.read_at(self.base + off, 64);
        if h.len() < 32 {
            return None;
        }
        let fmt = le16(&h, 0);
        let ext = fmt & 1 == 1;
        let layout = ((fmt >> 1) & 7) as u8;
        let xcount = le16(&h, 2) as u64;
        let (size, hdr) = if ext {
            if h.len() < 64 {
                return None;
            }
            (le64(&h, 8), 64u64)
        } else {
            (le32(&h, 8) as u64, 32u64)
        };
        let xattr = if xcount > 0 { 12 + (xcount - 1) * 4 } else { 0 };
        Some(Inode { mode: le16(&h, 4), size, layout, iu: le32(&h, 16), body: off + hdr + xattr })
    }

    fn read_inode(&self, i: &Inode, max: usize) -> Option<Vec<u8>> {
        let want = (i.size as usize).min(max);
        let mut out = Vec::with_capacity(want);
        match i.layout {
            0 | 2 => {
                let full = if i.layout == 0 { (i.size as usize).div_ceil(self.blksz as usize) } else { i.size as usize / self.blksz as usize };
                let start = i.iu as u64;
                for b in 0..full {
                    if out.len() >= want {
                        break;
                    }
                    let d = self.src.read_at(self.base + (start + b as u64) * self.blksz, self.blksz as usize);
                    if d.is_empty() {
                        return None;
                    }
                    out.extend_from_slice(&d);
                }
                if i.layout == 2 && out.len() < want {
                    let tail = (i.size % self.blksz) as usize;
                    let t = self.src.read_at(self.base + i.body, tail);
                    if t.len() != tail {
                        return None;
                    }
                    out.extend_from_slice(&t);
                }
            }
            4 => {
                let chunkbits = (i.iu & 0x1F) + self.blkbits;
                let indexes = i.iu & 0x20 != 0;
                let chunk = 1u64 << chunkbits;
                let n = i.size.div_ceil(chunk) as usize;
                if n > (1 << 24) {
                    return None;
                }
                let esz = if indexes { 8 } else { 4 };
                let tab = self.src.read_at(self.base + i.body.div_ceil(esz as u64) * esz as u64, n * esz);
                if tab.len() != n * esz {
                    return None;
                }
                for c in 0..n {
                    if out.len() >= want {
                        break;
                    }
                    let blk = if indexes { le32(&tab, c * 8 + 4) } else { le32(&tab, c * 4) };
                    let len = chunk.min(i.size - c as u64 * chunk) as usize;
                    if blk == 0xFFFF_FFFF {
                        out.extend(std::iter::repeat_n(0u8, len));
                    } else {
                        let d = self.src.read_at(self.base + blk as u64 * self.blksz, len);
                        if d.len() != len {
                            return None;
                        }
                        out.extend_from_slice(&d);
                    }
                }
            }
            _ => return None, // compressed layouts
        }
        out.truncate(want);
        Some(out)
    }

    fn dir_entries(&self, i: &Inode) -> Option<Vec<(String, u64)>> {
        let data = self.read_inode(i, 16 << 20)?;
        let bs = self.blksz as usize;
        let mut v = Vec::new();
        for (bi, blk) in data.chunks(bs).enumerate() {
            if blk.len() < 12 {
                break;
            }
            let first = le16(blk, 8) as usize;
            if first < 12 || !first.is_multiple_of(12) || first > blk.len() {
                return None;
            }
            let n = first / 12;
            for k in 0..n {
                let nid = le64(blk, k * 12);
                let no = le16(blk, k * 12 + 8) as usize;
                let end = if k + 1 < n { le16(blk, (k + 1) * 12 + 8) as usize } else { blk.len() };
                if no > end || end > blk.len() {
                    return None;
                }
                let name = String::from_utf8_lossy(&blk[no..end]).trim_end_matches('\0').to_string();
                let _ = bi;
                v.push((name, nid));
            }
        }
        Some(v)
    }

    fn resolve(&self, path: &str, hops: u32) -> Option<Inode> {
        if hops > 8 {
            return None;
        }
        let mut cur = self.inode(self.root_nid)?;
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
        for (n, p) in parts.iter().enumerate() {
            if cur.kind() != 0x4000 {
                return None;
            }
            let (_, nid) = self.dir_entries(&cur)?.into_iter().find(|e| e.0 == *p)?;
            let mut next = self.inode(nid)?;
            if next.kind() == 0xA000 {
                let t = String::from_utf8_lossy(&self.read_inode(&next, 4096)?).into_owned();
                let full = if t.starts_with('/') { t } else { format!("/{}/{}", parts[..n].join("/"), t) };
                next = self.resolve(&full, hops + 1)?;
            }
            cur = next;
        }
        Some(cur)
    }
}

impl RootFs for Erofs<'_> {
    fn fs_name(&self) -> &'static str {
        "erofs"
    }
    fn read_path(&self, path: &str, max: usize) -> Option<Vec<u8>> {
        let i = self.resolve(path, 0)?;
        if i.kind() != 0x8000 {
            return None;
        }
        self.read_inode(&i, max)
    }
    fn list_names(&self, path: &str) -> Option<Vec<String>> {
        let i = self.resolve(path, 0)?;
        if i.kind() != 0x4000 {
            return None;
        }
        Some(self.dir_entries(&i)?.into_iter().map(|e| e.0).filter(|n| n != "." && n != "..").collect())
    }
    fn exists(&self, path: &str) -> bool {
        self.resolve(path, 0).is_some()
    }
}
