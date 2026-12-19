//! Read-only Btrfs reader: superblock, chunk map (single device; SINGLE/DUP/RAID1 read from the first stripe),
//! root tree -> default subvolume (FS tree 5 or the "default" subvolume), directory items, inodes,
//! inline and regular extents (uncompressed, zlib, zstd via the system tool).
//! Not supported (reads return None): RAID0/5/6/10 striping, multi-device images, LZO compression, encryption.
use super::rootfs::{pipe_decompress, zlib_decode, RootFs};
use crate::util::*;
use std::cell::RefCell;

const SB_OFF: u64 = 0x10000;
const HDR: usize = 101;

#[derive(Clone, Debug)]
struct Chunk {
    logical: u64,
    length: u64,
    physical: u64,
    supported: bool,
}

#[derive(Clone, Debug)]
struct Key {
    obj: u64,
    ty: u8,
    off: u64,
}

pub struct Btrfs<'a> {
    src: &'a Src,
    base: u64,
    nodesize: usize,
    chunks: RefCell<Vec<Chunk>>,
    root_tree: u64,
    fs_tree: u64,
    pub label: String,
}

fn key_at(b: &[u8], o: usize) -> Key {
    Key { obj: le64(b, o), ty: b[o + 8], off: le64(b, o + 9) }
}

fn parse_chunk(b: &[u8], logical: u64) -> Option<(Chunk, usize)> {
    if b.len() < 48 + 32 {
        return None;
    }
    let length = le64(b, 0);
    let ty = le64(b, 24);
    let ns = le16(b, 44) as usize;
    if ns == 0 || b.len() < 48 + ns * 32 {
        return None;
    }
    let physical = le64(b, 48 + 8);
    // profile bits: RAID0 0x8, RAID1 0x10, DUP 0x20, RAID10 0x40, RAID5 0x80, RAID6 0x100
    let striped = ty & (0x8 | 0x40 | 0x80 | 0x100) != 0;
    Some((Chunk { logical, length, physical, supported: !striped }, 48 + ns * 32))
}

impl<'a> Btrfs<'a> {
    pub fn open(src: &'a Src, base: u64) -> Option<Btrfs<'a>> {
        let sb = src.read_at(base + SB_OFF, 4096);
        if sb.len() < 4096 || &sb[0x40..0x48] != b"_BHRfS_M" {
            return None;
        }
        let nodesize = le32(&sb, 0x94) as usize;
        if !(4096..=65536).contains(&nodesize) || !nodesize.is_power_of_two() {
            return None;
        }
        let mut chunks = Vec::new();
        let arr_len = (le32(&sb, 0xa0) as usize).min(2048);
        let arr = &sb[0x32b..0x32b + arr_len];
        let mut o = 0;
        while o + 17 + 80 <= arr.len() {
            let k = key_at(arr, o);
            let (c, used) = parse_chunk(&arr[o + 17..], k.off)?;
            chunks.push(c);
            o += 17 + used;
        }
        let me = Btrfs { src, base, nodesize, chunks: RefCell::new(chunks), root_tree: le64(&sb, 0x50), fs_tree: 5, label: fixed_str(&sb[0x12b..0x12b + 256]) };
        // complete the chunk map from the chunk tree
        let chunk_root = le64(&sb, 0x58);
        let mut more = Vec::new();
        me.walk(chunk_root, &mut |k, d| {
            if k.ty == 228 {
                if let Some((c, _)) = parse_chunk(d, k.off) {
                    more.push(c);
                }
            }
            true
        })?;
        {
            let mut cs = me.chunks.borrow_mut();
            for c in more {
                if !cs.iter().any(|x| x.logical == c.logical) {
                    cs.push(c);
                }
            }
        }
        let mut me = me;
        // default subvolume: DIR_ITEM "default" under objectid 6 of the root tree, else FS tree 5
        let mut def = None;
        me.walk(me.root_tree, &mut |k, d| {
            if k.obj == 6 && k.ty == 84 && d.len() >= 30 {
                let nl = le16(d, 27) as usize;
                if d.len() >= 30 + nl && &d[30..30 + nl] == b"default" {
                    def = Some(le64(d, 0));
                }
            }
            true
        })?;
        me.fs_tree = def.unwrap_or(5);
        Some(me)
    }

    fn phys(&self, logical: u64) -> Option<u64> {
        let cs = self.chunks.borrow();
        let c = cs.iter().find(|c| logical >= c.logical && logical < c.logical + c.length)?;
        c.supported.then(|| c.physical + (logical - c.logical))
    }

    fn read_logical(&self, logical: u64, len: usize) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        let mut pos = logical;
        while out.len() < len {
            let p = self.phys(pos)?;
            let cs = self.chunks.borrow();
            let c = cs.iter().find(|c| pos >= c.logical && pos < c.logical + c.length)?;
            let n = ((c.logical + c.length - pos) as usize).min(len - out.len());
            drop(cs);
            let d = self.src.read_at(self.base + p, n);
            if d.len() != n {
                return None;
            }
            out.extend_from_slice(&d);
            pos += n as u64;
        }
        Some(out)
    }

    /// Depth-first walk of a tree; `f` returns false to stop. Returns None on unreadable nodes.
    fn walk(&self, node: u64, f: &mut dyn FnMut(&Key, &[u8]) -> bool) -> Option<bool> {
        self.walk_depth(node, f, 0)
    }
    fn walk_depth(&self, node: u64, f: &mut dyn FnMut(&Key, &[u8]) -> bool, depth: u32) -> Option<bool> {
        if depth > 8 {
            return None;
        }
        let b = self.read_logical(node, self.nodesize)?;
        let n = le32(&b, 96) as usize;
        let level = b[100];
        if n > self.nodesize / 25 {
            return None;
        }
        if level == 0 {
            for i in 0..n {
                let o = HDR + i * 25;
                let k = key_at(&b, o);
                let (doff, dsz) = (le32(&b, o + 17) as usize, le32(&b, o + 21) as usize);
                if HDR + doff + dsz > b.len() {
                    return None;
                }
                if !f(&k, &b[HDR + doff..HDR + doff + dsz]) {
                    return Some(false);
                }
            }
        } else {
            for i in 0..n {
                let o = HDR + i * 33;
                if o + 33 > b.len() {
                    return None;
                }
                if !self.walk_depth(le64(&b, o + 17), f, depth + 1)? {
                    return Some(false);
                }
            }
        }
        Some(true)
    }

    fn fs_root(&self) -> Option<u64> {
        let mut root = None;
        let want = self.fs_tree;
        self.walk(self.root_tree, &mut |k, d| {
            if k.obj == want && k.ty == 132 && d.len() >= 184 {
                root = Some(le64(d, 176));
                return false;
            }
            true
        })?;
        root
    }

    /// All items of the FS tree whose objectid is `obj` (and type `ty`).
    fn items(&self, root: u64, obj: u64, ty: u8) -> Option<Vec<(Key, Vec<u8>)>> {
        let mut v = Vec::new();
        self.walk(root, &mut |k, d| {
            if k.obj == obj && k.ty == ty {
                v.push((k.clone(), d.to_vec()));
            }
            true
        })?;
        Some(v)
    }

    fn dir_entries(&self, root: u64, ino: u64) -> Option<Vec<(String, u64, u8)>> {
        let mut out = Vec::new();
        for (_, d) in self.items(root, ino, 84)? {
            let mut o = 0;
            while o + 30 <= d.len() {
                let (dl, nl) = (le16(&d, o + 25) as usize, le16(&d, o + 27) as usize);
                if o + 30 + nl + dl > d.len() {
                    break;
                }
                out.push((String::from_utf8_lossy(&d[o + 30..o + 30 + nl]).into_owned(), le64(&d, o), d[o + 29]));
                o += 30 + nl + dl;
            }
        }
        Some(out)
    }

    fn read_file(&self, root: u64, ino: u64, max: usize) -> Option<Vec<u8>> {
        let inode = self.items(root, ino, 1)?.into_iter().next()?.1;
        if inode.len() < 56 {
            return None;
        }
        let size = le64(&inode, 16) as usize;
        let want = size.min(max);
        let mut out = vec![0u8; want];
        let mut exts = self.items(root, ino, 108)?;
        exts.sort_by_key(|e| e.0.off);
        for (k, d) in exts {
            if d.len() < 21 {
                return None;
            }
            let (ram, comp, ty) = (le64(&d, 8) as usize, d[16], d[20]);
            let at = k.off as usize;
            if at >= want {
                continue;
            }
            let bytes: Vec<u8> = if ty == 0 {
                let raw = &d[21..];
                if comp == 0 { raw.to_vec() } else { self.decomp(comp, raw, ram)? }
            } else if ty == 1 {
                if d.len() < 53 {
                    return None;
                }
                let (disk, dnum, eoff, num) = (le64(&d, 21), le64(&d, 29) as usize, le64(&d, 37) as usize, le64(&d, 45) as usize);
                if disk == 0 {
                    vec![0u8; num] // hole
                } else if comp == 0 {
                    self.read_logical(disk + eoff as u64, num.min(want - at))?
                } else {
                    let all = self.decomp(comp, &self.read_logical(disk, dnum)?, ram)?;
                    all.get(eoff..(eoff + num).min(all.len()))?.to_vec()
                }
            } else {
                continue; // preallocated extents read as zeros
            };
            let n = bytes.len().min(want - at);
            out[at..at + n].copy_from_slice(&bytes[..n]);
        }
        Some(out)
    }

    fn decomp(&self, comp: u8, raw: &[u8], ram: usize) -> Option<Vec<u8>> {
        match comp {
            1 => zlib_decode(raw, ram.max(1)),
            3 => pipe_decompress("zstd", &["-dc"], raw).ok(),
            _ => None, // lzo
        }
    }

    fn resolve(&self, root: u64, path: &str, hops: u32) -> Option<(u64, u32)> {
        if hops > 8 {
            return None;
        }
        let mut ino = 256u64; // root directory of a subvolume
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
        for (n, p) in parts.iter().enumerate() {
            let (_, child, _) = self.dir_entries(root, ino)?.into_iter().find(|e| e.0 == *p)?;
            let mode = self.mode(root, child)?;
            if mode & 0xF000 == 0xA000 {
                let t = String::from_utf8_lossy(&self.read_file(root, child, 4096)?).into_owned();
                let full = if t.starts_with('/') { t } else { format!("/{}/{}", parts[..n].join("/"), t) };
                let (i, m) = self.resolve(root, &full, hops + 1)?;
                ino = i;
                if n + 1 == parts.len() {
                    return Some((i, m));
                }
                continue;
            }
            ino = child;
        }
        let m = self.mode(root, ino)?;
        Some((ino, m))
    }

    fn mode(&self, root: u64, ino: u64) -> Option<u32> {
        let i = self.items(root, ino, 1)?.into_iter().next()?.1;
        (i.len() >= 56).then(|| le32(&i, 52))
    }
}

impl RootFs for Btrfs<'_> {
    fn fs_name(&self) -> &'static str {
        "btrfs"
    }
    fn read_path(&self, path: &str, max: usize) -> Option<Vec<u8>> {
        let root = self.fs_root()?;
        let (ino, mode) = self.resolve(root, path, 0)?;
        if mode & 0xF000 != 0x8000 {
            return None;
        }
        self.read_file(root, ino, max)
    }
    fn list_names(&self, path: &str) -> Option<Vec<String>> {
        let root = self.fs_root()?;
        let (ino, mode) = self.resolve(root, path, 0)?;
        if mode & 0xF000 != 0x4000 {
            return None;
        }
        Some(self.dir_entries(root, ino)?.into_iter().map(|e| e.0).collect())
    }
    fn exists(&self, path: &str) -> bool {
        self.fs_root().and_then(|r| self.resolve(r, path, 0)).is_some()
    }
}
