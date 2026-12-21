//! Read-only ext2/ext3/ext4 reader (superblock, group descriptors, inodes, extents and classic block maps,
//! directories, symlinks). Never writes. Not supported (reported by `open`/`read` returning None/short):
//! inline data, encrypted or compressed files, journal replay (a dirty journal's pending changes are not applied).
use crate::util::{le16, le32, Src};

const INCOMPAT_FILETYPE: u32 = 0x2;
const INCOMPAT_EXTENTS: u32 = 0x40;
const INCOMPAT_64BIT: u32 = 0x80;
const INO_EXTENTS: u32 = 0x80000;
const INO_INLINE: u32 = 0x1000_0000;

pub struct Ext<'a> {
    src: &'a Src,
    base: u64,
    bs: u64,
    ipg: u32,
    isz: u64,
    first_data: u64,
    desc_size: u64,
    gd_blocks_at: u64,
    incompat: u32,
    pub label: String,
}

#[derive(Debug, Clone)]
pub struct Inode {
    pub ino: u32,
    pub mode: u16,
    pub size: u64,
    flags: u32,
    iblock: [u8; 60],
}
impl Inode {
    pub fn is_dir(&self) -> bool {
        self.mode & 0xF000 == 0x4000
    }
    pub fn is_file(&self) -> bool {
        self.mode & 0xF000 == 0x8000
    }
    pub fn is_symlink(&self) -> bool {
        self.mode & 0xF000 == 0xA000
    }
}

#[derive(Debug, Clone)]
pub struct DirEnt {
    pub name: String,
    pub ino: u32,
    pub kind: u8,
}

impl<'a> Ext<'a> {
    pub fn open(src: &'a Src, base: u64) -> Option<Ext<'a>> {
        let sb = src.read_at(base + 1024, 1024);
        if sb.len() < 1024 || le16(&sb, 0x38) != 0xEF53 {
            return None;
        }
        let log = le32(&sb, 0x18);
        if log > 6 {
            return None;
        }
        let bs = 1024u64 << log;
        let rev = le32(&sb, 0x4C);
        let isz = if rev >= 1 { le16(&sb, 0x58) as u64 } else { 128 };
        let incompat = if rev >= 1 { le32(&sb, 0x60) } else { 0 };
        let ipg = le32(&sb, 0x28);
        if ipg == 0 || isz < 128 || isz > bs {
            return None;
        }
        let desc_size = if incompat & INCOMPAT_64BIT != 0 { (le16(&sb, 0xFE) as u64).max(32) } else { 32 };
        let first_data = le32(&sb, 0x14) as u64;
        let label = crate::util::fixed_str(&sb[0x78..0x88]);
        Some(Ext { src, base, bs, ipg, isz, first_data, desc_size, gd_blocks_at: first_data + 1, incompat, label })
    }

    fn block(&self, n: u64) -> Vec<u8> {
        self.src.read_at(self.base + n * self.bs, self.bs as usize)
    }

    pub fn inode(&self, ino: u32) -> Option<Inode> {
        if ino == 0 {
            return None;
        }
        let g = ((ino - 1) / self.ipg) as u64;
        let idx = ((ino - 1) % self.ipg) as u64;
        let per = self.bs / self.desc_size;
        let gd = self.block(self.gd_blocks_at + g / per);
        let o = ((g % per) * self.desc_size) as usize;
        if gd.len() < o + 12 {
            return None;
        }
        let mut table = le32(&gd, o + 8) as u64;
        if self.desc_size >= 64 && gd.len() >= o + 0x2C {
            table |= (le32(&gd, o + 0x28) as u64) << 32;
        }
        if table == 0 {
            return None;
        }
        let raw = self.src.read_at(self.base + table * self.bs + idx * self.isz, 128);
        if raw.len() < 128 {
            return None;
        }
        let mut ib = [0u8; 60];
        ib.copy_from_slice(&raw[0x28..0x28 + 60]);
        let mode = le16(&raw, 0);
        let size = le32(&raw, 4) as u64 | ((le32(&raw, 0x6C) as u64) << 32);
        Some(Inode { ino, mode, size, flags: le32(&raw, 0x20), iblock: ib })
    }

    /// Physical blocks of a file in order; `None` entries are holes. Stops after `limit` blocks.
    fn blocks(&self, i: &Inode, limit: usize) -> Option<Vec<Option<u64>>> {
        if i.flags & INO_INLINE != 0 {
            return None;
        }
        let mut out: Vec<Option<u64>> = Vec::new();
        if i.flags & INO_EXTENTS != 0 {
            self.walk_extents(&i.iblock, &mut out, limit, 0)?;
        } else {
            let ptr = |b: &[u8], n: usize| le32(b, n * 4) as u64;
            let per = (self.bs / 4) as usize;
            let b = &i.iblock;
            for n in 0..12 {
                out.push(Some(ptr(b, n)).filter(|x| *x != 0));
            }
            let ind = |blk: u64, depth: u32, out: &mut Vec<Option<u64>>| {
                fn rec(s: &Ext, blk: u64, depth: u32, per: usize, out: &mut Vec<Option<u64>>, limit: usize) {
                    if blk == 0 {
                        for _ in 0..per.pow(depth) {
                            if out.len() >= limit {
                                return;
                            }
                            out.push(None);
                        }
                        return;
                    }
                    let d = s.block(blk);
                    for k in 0..per {
                        if out.len() >= limit || (k + 1) * 4 > d.len() {
                            return;
                        }
                        let p = le32(&d, k * 4) as u64;
                        if depth == 1 {
                            out.push(Some(p).filter(|x| *x != 0));
                        } else {
                            rec(s, p, depth - 1, per, out, limit);
                        }
                    }
                }
                rec(self, blk, depth, per, out, limit);
            };
            for (n, depth) in [(12, 1), (13, 2), (14, 3)] {
                if out.len() >= limit {
                    break;
                }
                ind(ptr(b, n), depth, &mut out);
            }
        }
        Some(out)
    }

    fn walk_extents(&self, node: &[u8], out: &mut Vec<Option<u64>>, limit: usize, depth_guard: u32) -> Option<()> {
        if depth_guard > 5 || node.len() < 12 || le16(node, 0) != 0xF30A {
            return None;
        }
        let entries = le16(node, 2) as usize;
        let depth = le16(node, 6);
        for e in 0..entries {
            let o = 12 + e * 12;
            if o + 12 > node.len() {
                return None;
            }
            if depth == 0 {
                let lblk = le32(node, o) as usize;
                let mut len = le16(node, o + 4) as usize;
                if len > 32768 {
                    len -= 32768; // uninitialised extent: reads as zeros, we treat it as data blocks of zeros below
                }
                let start = ((le16(node, o + 6) as u64) << 32) | le32(node, o + 8) as u64;
                if lblk > limit {
                    return Some(());
                }
                while out.len() < lblk {
                    out.push(None);
                }
                for k in 0..len {
                    if out.len() >= limit {
                        return Some(());
                    }
                    out.push(Some(start + k as u64));
                }
            } else {
                let leaf = ((le16(node, o + 8) as u64) << 32) | le32(node, o + 4) as u64;
                let child = self.block(leaf);
                self.walk_extents(&child, out, limit, depth_guard + 1)?;
                if out.len() >= limit {
                    return Some(());
                }
            }
        }
        Some(())
    }

    /// File contents (at most `max` bytes). Returns None for unreadable inodes (inline data, bad extents).
    pub fn read(&self, i: &Inode, max: usize) -> Option<Vec<u8>> {
        if i.is_symlink() && i.size < 60 && i.flags & INO_EXTENTS == 0 {
            return Some(i.iblock[..i.size as usize].to_vec());
        }
        let want = (i.size as usize).min(max);
        let nblk = want.div_ceil(self.bs as usize);
        let blks = self.blocks(i, nblk)?;
        let mut out = Vec::with_capacity(want);
        for b in 0..nblk {
            match blks.get(b).copied().flatten() {
                Some(p) => out.extend_from_slice(&self.block(p)),
                None => out.extend(std::iter::repeat_n(0u8, self.bs as usize)),
            }
        }
        out.truncate(want);
        Some(out)
    }

    /// Streams the whole file into `w`. None if the inode is unreadable (inline data, bad extents) or the write fails.
    pub fn write_file(&self, i: &Inode, w: &mut dyn std::io::Write) -> Option<u64> {
        if i.flags & INO_INLINE != 0 || i.size > 1 << 42 {
            return None;
        }
        let bs = self.bs as usize;
        let nblk = i.size.div_ceil(self.bs) as usize;
        let blks = self.blocks(i, nblk)?;
        let mut left = i.size;
        for b in 0..nblk {
            let data = match blks.get(b).copied().flatten() {
                Some(p) => self.block(p),
                None => vec![0u8; bs],
            };
            let n = left.min(self.bs) as usize;
            if data.len() < n {
                return None;
            }
            w.write_all(&data[..n]).ok()?;
            left -= n as u64;
        }
        Some(i.size)
    }

    /// Walks the whole tree from the root inode. Refuses directory loops. Skips "lost+found".
    pub fn walk(&self, sink: &mut dyn super::rootfs::Sink) -> Result<(), String> {
        let root = self.inode(2).ok_or("ext: the root inode cannot be read")?;
        if !root.is_dir() {
            return Err("ext: the root inode is not a directory".into());
        }
        let mut seen_files = std::collections::HashMap::new();
        let mut seen_dirs = std::collections::HashSet::new();
        seen_dirs.insert(2u32);
        self.walk_dir(&root, "", sink, &mut seen_files, &mut seen_dirs, 0)
    }

    fn walk_dir(&self, dir: &Inode, prefix: &str, sink: &mut dyn super::rootfs::Sink, files: &mut std::collections::HashMap<u32, String>, dirs: &mut std::collections::HashSet<u32>, depth: u32) -> Result<(), String> {
        use super::rootfs::Item;
        if depth > 128 {
            return Err("ext: directories are nested too deeply (corrupt image?)".into());
        }
        let mut ents = self.list(dir);
        ents.sort_by(|a, b| a.name.cmp(&b.name));
        for e in ents {
            if e.name == "." || e.name == ".." || e.name.is_empty() || e.name.contains('/') || (depth == 0 && e.name == "lost+found") {
                continue;
            }
            let path = if prefix.is_empty() { e.name.clone() } else { format!("{}/{}", prefix, e.name) };
            let i = self.inode(e.ino).ok_or_else(|| format!("ext: cannot read inode {} ('{}')", e.ino, path))?;
            let mode = (i.mode & 0o7777) as u32;
            if i.is_dir() {
                if !dirs.insert(e.ino) {
                    return Err(format!("ext: directory loop at '{}' (corrupt image)", path));
                }
                sink.put(&path, mode, Item::Dir)?;
                self.walk_dir(&i, &path, sink, files, dirs, depth + 1)?;
            } else if i.is_file() {
                if let Some(first) = files.get(&e.ino) {
                    sink.put(&path, mode, Item::Hardlink(first.clone()))?;
                    continue;
                }
                files.insert(e.ino, path.clone());
                let mut f = |w: &mut dyn std::io::Write| self.write_file(&i, w).is_some();
                sink.put(&path, mode, Item::File { size: i.size, data: &mut f })?;
            } else if i.is_symlink() {
                let t = self.read(&i, 4096).ok_or_else(|| format!("ext: cannot read the symlink '{}'", path))?;
                sink.put(&path, mode, Item::Symlink(String::from_utf8_lossy(&t).into_owned()))?;
            } else {
                sink.put(&path, mode, Item::Special)?;
            }
        }
        Ok(())
    }

    pub fn list(&self, dir: &Inode) -> Vec<DirEnt> {
        let data = match self.read(dir, 16 << 20) {
            Some(d) => d,
            None => return vec![],
        };
        let mut v = Vec::new();
        let mut o = 0usize;
        while o + 8 <= data.len() {
            let ino = le32(&data, o);
            let rec = le16(&data, o + 4) as usize;
            let nl = data[o + 6] as usize;
            if rec < 8 || o + rec > data.len() || nl + 8 > rec {
                break;
            }
            if ino != 0 && nl > 0 {
                v.push(DirEnt { name: String::from_utf8_lossy(&data[o + 8..o + 8 + nl]).into_owned(), ino, kind: if self.incompat & INCOMPAT_FILETYPE != 0 { data[o + 7] } else { 0 } });
            }
            o += rec;
        }
        v
    }

    /// Resolves an absolute path, following symlinks (up to 8 hops).
    pub fn lookup(&self, path: &str) -> Option<Inode> {
        self.lookup_depth(path, 0)
    }
    fn lookup_depth(&self, path: &str, hops: u32) -> Option<Inode> {
        if hops > 8 {
            return None;
        }
        let mut cur = self.inode(2)?;
        let mut stack: Vec<Inode> = vec![cur.clone()];
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        for (n, p) in parts.iter().enumerate() {
            if *p == "." {
                continue;
            }
            if *p == ".." {
                if stack.len() > 1 {
                    stack.pop();
                }
                cur = stack.last()?.clone();
                continue;
            }
            if !cur.is_dir() {
                return None;
            }
            let e = self.list(&cur).into_iter().find(|e| e.name == *p)?;
            let mut next = self.inode(e.ino)?;
            if next.is_symlink() {
                let t = String::from_utf8_lossy(&self.read(&next, 4096)?).into_owned();
                let base: Vec<&str> = parts[..n].to_vec();
                let full = if t.starts_with('/') { t } else { format!("/{}/{}", base.join("/"), t) };
                next = self.lookup_depth(&full, hops + 1)?;
            }
            cur = next;
            stack.push(cur.clone());
        }
        Some(cur)
    }

    pub fn read_path(&self, path: &str, max: usize) -> Option<Vec<u8>> {
        let i = self.lookup(path)?;
        if !i.is_file() {
            return None;
        }
        self.read(&i, max)
    }
    pub fn list_path(&self, path: &str) -> Option<Vec<DirEnt>> {
        let i = self.lookup(path)?;
        i.is_dir().then(|| self.list(&i))
    }
    pub fn has_extents(&self) -> bool {
        self.incompat & INCOMPAT_EXTENTS != 0
    }
    pub fn first_data_block(&self) -> u64 {
        self.first_data
    }
}

impl super::rootfs::RootFs for Ext<'_> {
    fn fs_name(&self) -> &'static str {
        "ext"
    }
    fn read_path(&self, path: &str, max: usize) -> Option<Vec<u8>> {
        Ext::read_path(self, path, max)
    }
    fn list_names(&self, path: &str) -> Option<Vec<String>> {
        self.list_path(path).map(|v| v.into_iter().map(|e| e.name).filter(|n| n != "." && n != "..").collect())
    }
    fn exists(&self, path: &str) -> bool {
        self.lookup(path).is_some()
    }
}
