//! Read-only SquashFS 4.x reader. Compression: gzip and xz (built in), zstd (through the system tool).
//! lzma/lzo/lz4 are not supported: `open` succeeds, reads then return None.
//! Handles basic/extended directories, files (blocks + fragments + sparse blocks) and symlinks.
//! Not supported: xattrs (ignored), compressed-options blocks are skipped.
use super::rootfs::{pipe_decompress, zlib_decode, RootFs};
use crate::util::*;

pub struct Squash<'a> {
    src: &'a Src,
    base: u64,
    block_size: u64,
    comp: u16,
    inode_table: u64,
    dir_table: u64,
    frag_table: u64,
    frag_count: u32,
    root: u64,
}

#[derive(Debug, Clone)]
enum Node {
    Dir { block: u64, off: u16, size: u32 },
    File { start: u64, size: u64, frag: u32, foff: u32, blocks: Vec<u32> },
    Symlink(String),
    Other,
}

impl<'a> Squash<'a> {
    pub fn open(src: &'a Src, base: u64) -> Option<Squash<'a>> {
        let sb = src.read_at(base, 96);
        if sb.len() < 96 || le32(&sb, 0) != 0x7371_7368 || le16(&sb, 28) != 4 {
            return None;
        }
        let bs = le32(&sb, 12) as u64;
        if !(4096..=1 << 20).contains(&bs) || !bs.is_power_of_two() {
            return None;
        }
        Some(Squash { src, base, block_size: bs, comp: le16(&sb, 20), inode_table: le64(&sb, 64), dir_table: le64(&sb, 72), frag_table: le64(&sb, 80), frag_count: le32(&sb, 16), root: le64(&sb, 32) })
    }

    pub fn compression(&self) -> &'static str {
        match self.comp {
            1 => "gzip",
            2 => "lzma",
            3 => "lzo",
            4 => "xz",
            5 => "lz4",
            6 => "zstd",
            _ => "unknown",
        }
    }

    fn decompress(&self, data: &[u8], max: usize) -> Option<Vec<u8>> {
        match self.comp {
            1 => zlib_decode(data, max),
            4 => crate::xz::decode_all(data, max).ok(),
            6 => pipe_decompress("zstd", &["-dc"], data).ok(),
            _ => None,
        }
    }

    /// One metadata block at `at` (absolute from `base`): (decoded bytes, size on disk).
    fn meta_block(&self, at: u64) -> Option<(Vec<u8>, u64)> {
        let h = self.src.read_at(self.base + at, 2);
        if h.len() < 2 {
            return None;
        }
        let v = le16(&h, 0);
        let (raw, n) = (v & 0x8000 != 0, (v & 0x7FFF) as usize);
        if n == 0 || n > 8192 {
            return None;
        }
        let d = self.src.read_at(self.base + at + 2, n);
        if d.len() != n {
            return None;
        }
        Some((if raw { d } else { self.decompress(&d, 8192)? }, 2 + n as u64))
    }

    /// `len` bytes from a metadata table: `blk` = offset of the block within the table, `off` = byte offset in it.
    fn read_meta(&self, table: u64, blk: u64, off: usize, len: usize) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        let mut at = table + blk;
        let mut skip = off;
        while out.len() < len {
            let Some((d, used)) = self.meta_block(at) else {
                if out.is_empty() {
                    return None;
                }
                break; // end of table: callers check the length they need
            };
            if skip >= d.len() {
                // the requested offset lies beyond this block (an inode header ended near its end): continue in the next one
                skip -= d.len();
                at += used;
                continue;
            }
            out.extend_from_slice(&d[skip..]);
            skip = 0;
            at += used;
            if out.len() > len + 8192 * 4 {
                break;
            }
        }
        out.truncate(len);
        Some(out)
    }

    fn node(&self, iref: u64) -> Option<Node> {
        let (blk, off) = (iref >> 16, (iref & 0xFFFF) as usize);
        let h = self.read_meta(self.inode_table, blk, off, 16)?;
        let ty = le16(&h, 0);
        let body_off = off + 16;
        // read a generous fixed prefix; blocks lists are fetched separately
        let mut p = self.read_meta(self.inode_table, blk, body_off, 64)?;
        let have = p.len();
        p.resize(64, 0); // the last inode of the table can be shorter than the prefix we ask for
        let need = match ty {
            1 => 16,
            8 => 24,
            2 => 16,
            9 => 40,
            3 | 10 => 8,
            _ => 0,
        };
        if have < need {
            return None;
        }
        match ty {
            1 => Some(Node::Dir { block: le32(&p, 0) as u64, off: le16(&p, 10), size: le16(&p, 8) as u32 }),
            8 => Some(Node::Dir { block: le32(&p, 8) as u64, off: le16(&p, 18), size: le32(&p, 4) }),
            2 | 9 => {
                let (start, size, frag, foff, hdr) = if ty == 2 {
                    (le32(&p, 0) as u64, le32(&p, 12) as u64, le32(&p, 4), le32(&p, 8), 16usize)
                } else {
                    (le64(&p, 0), le64(&p, 8), le32(&p, 28), le32(&p, 32), 40usize)
                };
                let nblocks = if frag == 0xFFFF_FFFF { size.div_ceil(self.block_size) } else { size / self.block_size } as usize;
                if nblocks > (1 << 22) {
                    return None;
                }
                let raw = if nblocks == 0 { vec![] } else { self.read_meta(self.inode_table, blk, body_off + hdr, nblocks * 4)? };
                if raw.len() != nblocks * 4 {
                    return None;
                }
                let blocks = raw.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
                Some(Node::File { start, size, frag, foff, blocks })
            }
            3 | 10 => {
                let n = le32(&p, 4) as usize;
                let t = self.read_meta(self.inode_table, blk, body_off + 8, n)?;
                if t.len() != n {
                    return None;
                }
                Some(Node::Symlink(String::from_utf8_lossy(&t).into_owned()))
            }
            _ => Some(Node::Other),
        }
    }

    fn dir_entries(&self, block: u64, off: u16, size: u32) -> Option<Vec<(String, u64, u16)>> {
        if size < 3 {
            return Some(vec![]);
        }
        let data = self.read_meta(self.dir_table, block, off as usize, size as usize - 3)?;
        if data.len() != size as usize - 3 {
            return None;
        }
        let mut v = Vec::new();
        let mut o = 0usize;
        while o + 12 <= data.len() {
            let count = le32(&data, o) as usize + 1;
            let start = le32(&data, o + 4) as u64;
            o += 12;
            for _ in 0..count {
                if o + 8 > data.len() {
                    return Some(v);
                }
                let eoff = le16(&data, o) as u64;
                let ty = le16(&data, o + 4);
                let nl = le16(&data, o + 6) as usize + 1;
                if o + 8 + nl > data.len() {
                    return Some(v);
                }
                v.push((String::from_utf8_lossy(&data[o + 8..o + 8 + nl]).into_owned(), (start << 16) | eoff, ty));
                o += 8 + nl;
            }
        }
        Some(v)
    }

    fn resolve(&self, path: &str, hops: u32) -> Option<Node> {
        if hops > 8 {
            return None;
        }
        let mut cur = self.node(self.root)?;
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
        for (n, p) in parts.iter().enumerate() {
            let Node::Dir { block, off, size } = cur else { return None };
            let ents = self.dir_entries(block, off, size)?;
            let (_, iref, _) = ents.into_iter().find(|e| e.0 == *p)?;
            let mut next = self.node(iref)?;
            if let Node::Symlink(t) = &next {
                let full = if t.starts_with('/') { t.clone() } else { format!("/{}/{}", parts[..n].join("/"), t) };
                next = self.resolve(&full, hops + 1)?;
            }
            cur = next;
        }
        Some(cur)
    }

    fn data_block(&self, at: u64, word: u32, max: usize) -> Option<Vec<u8>> {
        let (raw, n) = (word & (1 << 24) != 0, (word & 0x00FF_FFFF) as usize);
        if n == 0 {
            return Some(vec![0u8; self.block_size as usize]);
        }
        let d = self.src.read_at(self.base + at, n);
        if d.len() != n {
            return None;
        }
        if raw { Some(d) } else { self.decompress(&d, max.max(self.block_size as usize)) }
    }

    fn read_node(&self, n: &Node, max: usize) -> Option<Vec<u8>> {
        let Node::File { start, size, frag, foff, blocks } = n else { return None };
        let want = (*size as usize).min(max);
        let mut out = Vec::with_capacity(want);
        let mut at = *start;
        for w in blocks {
            if out.len() >= want {
                break;
            }
            let b = self.data_block(at, *w, self.block_size as usize)?;
            out.extend_from_slice(&b);
            at += (*w & 0x00FF_FFFF) as u64;
        }
        if *frag != 0xFFFF_FFFF && out.len() < want {
            if *frag >= self.frag_count {
                return None;
            }
            // fragment table: u64 pointers to metadata blocks, each holding 512 16-byte entries
            let mb = (*frag / 512) as u64;
            let ptr = self.src.read_at(self.base + self.frag_table + mb * 8, 8);
            if ptr.len() < 8 {
                return None;
            }
            let ent = self.meta_block(le64(&ptr, 0))?.0;
            let o = (*frag % 512) as usize * 16;
            if ent.len() < o + 12 {
                return None;
            }
            let (fstart, fword) = (le64(&ent, o), le32(&ent, o + 8));
            let fb = self.data_block(fstart, fword, self.block_size as usize)?;
            let tail = (*size % self.block_size) as usize;
            let fo = *foff as usize;
            if fb.len() < fo + tail {
                return None;
            }
            out.extend_from_slice(&fb[fo..fo + tail]);
        }
        out.truncate(want);
        Some(out)
    }
}

impl Squash<'_> {
    /// Streams a file node into `w` (block by block, so big files never sit in memory).
    fn write_node(&self, n: &Node, w: &mut dyn std::io::Write) -> Option<u64> {
        let Node::File { start, size, frag, foff, blocks } = n else { return None };
        let mut left = *size;
        let mut at = *start;
        for word in blocks {
            if left == 0 {
                break;
            }
            let b = self.data_block(at, *word, self.block_size as usize)?;
            let k = (b.len() as u64).min(left) as usize;
            w.write_all(&b[..k]).ok()?;
            left -= k as u64;
            at += (*word & 0x00FF_FFFF) as u64;
        }
        if left > 0 {
            if *frag == 0xFFFF_FFFF || *frag >= self.frag_count {
                return None;
            }
            let ptr = self.src.read_at(self.base + self.frag_table + (*frag / 512) as u64 * 8, 8);
            if ptr.len() < 8 {
                return None;
            }
            let ent = self.meta_block(le64(&ptr, 0))?.0;
            let o = (*frag % 512) as usize * 16;
            if ent.len() < o + 12 {
                return None;
            }
            let fb = self.data_block(le64(&ent, o), le32(&ent, o + 8), self.block_size as usize)?;
            let fo = *foff as usize;
            if fb.len() < fo + left as usize {
                return None;
            }
            w.write_all(&fb[fo..fo + left as usize]).ok()?;
        }
        Some(*size)
    }

    fn mode_of(&self, iref: u64) -> u32 {
        self.read_meta(self.inode_table, iref >> 16, (iref & 0xFFFF) as usize, 4).map(|h| le16(&h, 2) as u32 & 0o7777).unwrap_or(0o644)
    }

    /// Walks the whole tree from the root inode. Refuses directory loops.
    pub fn walk(&self, sink: &mut dyn super::rootfs::Sink) -> Result<(), String> {
        let mut files = std::collections::HashMap::new();
        let mut dirs = std::collections::HashSet::new();
        dirs.insert(self.root);
        match self.node(self.root) {
            Some(Node::Dir { block, off, size }) => self.walk_dir(block, off, size, "", sink, &mut files, &mut dirs, 0),
            _ => Err("squashfs: the root inode cannot be read".into()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_dir(&self, block: u64, off: u16, size: u32, prefix: &str, sink: &mut dyn super::rootfs::Sink, files: &mut std::collections::HashMap<u64, String>, dirs: &mut std::collections::HashSet<u64>, depth: u32) -> Result<(), String> {
        use super::rootfs::Item;
        if depth > 128 {
            return Err("squashfs: directories are nested too deeply (corrupt image?)".into());
        }
        let mut ents = self.dir_entries(block, off, size).ok_or("squashfs: a directory cannot be read (unsupported compression or corrupt image)")?;
        ents.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, iref, _) in ents {
            if name == "." || name == ".." || name.is_empty() || name.contains('/') {
                continue;
            }
            let path = if prefix.is_empty() { name.clone() } else { format!("{}/{}", prefix, name) };
            let node = self.node(iref).ok_or_else(|| format!("squashfs: cannot read the inode of '{}'", path))?;
            let mode = self.mode_of(iref);
            match node {
                Node::Dir { block, off, size } => {
                    if !dirs.insert(iref) {
                        return Err(format!("squashfs: directory loop at '{}' (corrupt image)", path));
                    }
                    sink.put(&path, mode, Item::Dir)?;
                    self.walk_dir(block, off, size, &path, sink, files, dirs, depth + 1)?;
                }
                Node::File { size, .. } => {
                    if let Some(first) = files.get(&iref) {
                        sink.put(&path, mode, Item::Hardlink(first.clone()))?;
                        continue;
                    }
                    files.insert(iref, path.clone());
                    let mut f = |w: &mut dyn std::io::Write| self.write_node(&node, w).is_some();
                    sink.put(&path, mode, Item::File { size, data: &mut f })?;
                }
                Node::Symlink(t) => sink.put(&path, mode, Item::Symlink(t))?,
                Node::Other => sink.put(&path, mode, Item::Special)?,
            }
        }
        Ok(())
    }
}

impl RootFs for Squash<'_> {
    fn fs_name(&self) -> &'static str {
        "squashfs"
    }
    fn read_path(&self, path: &str, max: usize) -> Option<Vec<u8>> {
        let n = self.resolve(path, 0)?;
        self.read_node(&n, max)
    }
    fn list_names(&self, path: &str) -> Option<Vec<String>> {
        match self.resolve(path, 0)? {
            Node::Dir { block, off, size } => Some(self.dir_entries(block, off, size)?.into_iter().map(|e| e.0).collect()),
            _ => None,
        }
    }
    fn exists(&self, path: &str) -> bool {
        self.resolve(path, 0).is_some()
    }
}
