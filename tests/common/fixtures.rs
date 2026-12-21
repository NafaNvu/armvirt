//! Synthetic container/filesystem writers shared by several test files (qcow2, VHD, VHDX, VMDK, SquashFS).
#![allow(dead_code)]
use std::process::Command;

// ------------------------------------------------------------------ container writers (synthetic)
pub fn be32(v: &mut [u8], o: usize, x: u32) {
    v[o..o + 4].copy_from_slice(&x.to_be_bytes());
}
pub fn be64(v: &mut [u8], o: usize, x: u64) {
    v[o..o + 8].copy_from_slice(&x.to_be_bytes());
}
pub fn le32(v: &mut [u8], o: usize, x: u32) {
    v[o..o + 4].copy_from_slice(&x.to_le_bytes());
}
pub fn le64(v: &mut [u8], o: usize, x: u64) {
    v[o..o + 8].copy_from_slice(&x.to_le_bytes());
}

pub fn qcow2_from_raw(raw: &[u8]) -> Vec<u8> {
    const CS: usize = 65536;
    let n = raw.len().div_ceil(CS);
    let per_l2 = CS / 8;
    let l1n = n.div_ceil(per_l2);
    let mut out = vec![0u8; CS * 2]; // cluster 0: header, cluster 1: L1
    let mut l2s: Vec<Vec<u8>> = vec![];
    let mut data: Vec<u8> = vec![];
    let l2_base = 2 + l1n; // clusters
    let mut l2 = vec![0u8; CS];
    for ci in 0..n {
        let chunk = &raw[ci * CS..((ci + 1) * CS).min(raw.len())];
        if chunk.iter().any(|&b| b != 0) {
            let cluster_no = l2_base + (data.len() / CS);
            let _ = cluster_no;
            data.extend(chunk);
            data.resize(data.len().div_ceil(CS) * CS, 0);
        }
        if (ci + 1) % per_l2 == 0 || ci == n - 1 {
            l2s.push(std::mem::replace(&mut l2, vec![0u8; CS]));
        }
    }
    // second pass: fill the L2 entries now that the data start is known
    let data_start = (l2_base) * CS;
    let mut next = 0usize;
    for ci in 0..n {
        let chunk = &raw[ci * CS..((ci + 1) * CS).min(raw.len())];
        if chunk.iter().any(|&b| b != 0) {
            let host = (data_start + next * CS) as u64 | (1 << 63);
            let (t, i) = (ci / per_l2, ci % per_l2);
            l2s[t][i * 8..i * 8 + 8].copy_from_slice(&host.to_be_bytes());
            next += 1;
        }
    }
    for (t, _) in l2s.iter().enumerate() {
        let off = ((2 + t) * CS) as u64 | (1 << 63);
        be64(&mut out, CS + t * 8, off);
    }
    // header
    out[0..4].copy_from_slice(b"QFI\xfb");
    be32(&mut out, 4, 3);
    be32(&mut out, 20, 16);
    be64(&mut out, 24, raw.len() as u64);
    be32(&mut out, 36, l1n as u32);
    be64(&mut out, 40, CS as u64);
    be32(&mut out, 100, 104);
    for l in &l2s {
        out.extend(l);
    }
    out.extend(data);
    out
}

pub fn vhd_footer(size: u64, kind: u32, data_off: u64) -> Vec<u8> {
    let mut f = vec![0u8; 512];
    f[0..8].copy_from_slice(b"conectix");
    be32(&mut f, 8, 2);
    be32(&mut f, 12, 0x0001_0000);
    be64(&mut f, 16, data_off);
    be64(&mut f, 40, size);
    be64(&mut f, 48, size);
    be32(&mut f, 60, kind);
    f
}
pub fn guid_disk(g: &str) -> [u8; 16] {
    let h: String = g.chars().filter(|c| *c != '-').collect();
    let b: Vec<u8> = (0..16).map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap()).collect();
    [b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]
}

/// Synthetic VHDX (dynamic, 1 MiB blocks): file id, region table, metadata table, BAT, payload blocks.
pub fn vhdx_from_raw(raw: &[u8]) -> Vec<u8> {
    let bs = 1usize << 20;
    let nblk = raw.len().div_ceil(bs);
    let mut f = vec![0u8; 4 << 20];
    f[0..8].copy_from_slice(b"vhdxfile");
    f[64 << 10..(64 << 10) + 4].copy_from_slice(b"head");
    f[128 << 10..(128 << 10) + 4].copy_from_slice(b"head");
    let rt = 192 << 10;
    f[rt..rt + 4].copy_from_slice(b"regi");
    le32(&mut f, rt + 8, 2);
    f[rt + 16..rt + 32].copy_from_slice(&guid_disk("2DC27766-F623-4200-9D64-115E9BFD4A08"));
    le64(&mut f, rt + 32, 1 << 20);
    le32(&mut f, rt + 40, 1 << 20);
    f[rt + 48..rt + 64].copy_from_slice(&guid_disk("8B7CA206-4790-4B9A-B8FE-575F050F886E"));
    le64(&mut f, rt + 64, 2 << 20);
    le32(&mut f, rt + 72, 1 << 20);
    let m = 2 << 20;
    f[m..m + 8].copy_from_slice(b"metadata");
    f[m + 10..m + 12].copy_from_slice(&3u16.to_le_bytes());
    let items: [(&str, u32); 3] = [("CAA16737-FA36-4D43-B3B6-33F0AA44E76B", 65536), ("2FA54224-CD1B-4876-B211-5DBED83BF4B8", 65600), ("8141BF1D-A96F-4709-BA47-F233A8FAAB5F", 65664)];
    for (n, (g, off)) in items.iter().enumerate() {
        let o = m + 32 + n * 32;
        f[o..o + 16].copy_from_slice(&guid_disk(g));
        le32(&mut f, o + 16, *off);
        le32(&mut f, o + 20, 8);
    }
    le32(&mut f, m + 65536, bs as u32);
    le32(&mut f, m + 65536 + 4, 0);
    le64(&mut f, m + 65600, raw.len() as u64);
    le32(&mut f, m + 65664, 512);
    for i in 0..nblk {
        let chunk = &raw[i * bs..((i + 1) * bs).min(raw.len())];
        if chunk.iter().all(|b| *b == 0) {
            continue; // BAT state 0: not present (sparse)
        }
        let at = (4 + f.len() / bs - 4) as u64; // next free MiB
        let at = at.max(4);
        le64(&mut f, (1 << 20) + i * 8, (at << 20) | 6);
        f.resize(((at as usize) + 1) * bs, 0);
        let o = at as usize * bs;
        f[o..o + chunk.len()].copy_from_slice(chunk);
    }
    f
}

pub fn vhd_fixed(raw: &[u8]) -> Vec<u8> {
    let mut v = raw.to_vec();
    v.extend(vhd_footer(raw.len() as u64, 2, u64::MAX));
    v
}
pub fn vhd_dynamic(raw: &[u8]) -> Vec<u8> {
    const BS: usize = 2 << 20;
    let n = raw.len().div_ceil(BS);
    let footer = vhd_footer(raw.len() as u64, 3, 512);
    let mut out = footer.clone();
    let mut hdr = vec![0u8; 1024];
    hdr[0..8].copy_from_slice(b"cxsparse");
    be64(&mut hdr, 8, u64::MAX);
    be64(&mut hdr, 16, 1536);
    be32(&mut hdr, 24, 0x0001_0000);
    be32(&mut hdr, 28, n as u32);
    be32(&mut hdr, 32, BS as u32);
    out.extend(hdr);
    let bat_len = (n * 4).div_ceil(512) * 512;
    let mut bat = vec![0xffu8; bat_len];
    let mut blocks = vec![];
    let mut sector = (1536 + bat_len) / 512;
    for bi in 0..n {
        let chunk = &raw[bi * BS..((bi + 1) * BS).min(raw.len())];
        if chunk.iter().any(|&b| b != 0) {
            be32(&mut bat, bi * 4, sector as u32);
            let mut blk = vec![0xffu8; 512]; // bitmap: all sectors present
            let mut d = chunk.to_vec();
            d.resize(BS, 0);
            blk.extend(d);
            sector += blk.len() / 512;
            blocks.push(blk);
        }
    }
    out.extend(bat);
    for b in blocks {
        out.extend(b);
    }
    out.extend(footer);
    out
}

pub fn vmdk_sparse(raw: &[u8]) -> Vec<u8> {
    const GRAIN: usize = 128 * 512;
    const GTES: usize = 512;
    let n = raw.len().div_ceil(GRAIN);
    let ngt = n.div_ceil(GTES);
    let gd_sectors = (ngt * 4).div_ceil(512);
    let gt_sectors = GTES * 4 / 512;
    let mut out = vec![0u8; 512];
    out[0..4].copy_from_slice(b"KDMV");
    le32(&mut out, 4, 1);
    le32(&mut out, 8, 3);
    le64(&mut out, 12, raw.len().div_ceil(512) as u64);
    le64(&mut out, 20, 128);
    le32(&mut out, 44, GTES as u32);
    le64(&mut out, 56, 1);
    let mut gd = vec![0u8; gd_sectors * 512];
    let mut gts = vec![0u8; ngt * gt_sectors * 512];
    let first_gt = 1 + gd_sectors;
    for t in 0..ngt {
        le32(&mut gd, t * 4, (first_gt + t * gt_sectors) as u32);
    }
    let mut grains = vec![];
    let mut sector = first_gt + ngt * gt_sectors;
    for g in 0..n {
        let chunk = &raw[g * GRAIN..((g + 1) * GRAIN).min(raw.len())];
        if chunk.iter().any(|&b| b != 0) {
            let (t, i) = (g / GTES, g % GTES);
            le32(&mut gts, t * gt_sectors * 512 + i * 4, sector as u32);
            let mut d = chunk.to_vec();
            d.resize(GRAIN, 0);
            sector += GRAIN / 512;
            grains.push(d);
        }
    }
    out.extend(gd);
    out.extend(gts);
    for g in grains {
        out.extend(g);
    }
    out
}


// ---------------------------------------------------------------- SquashFS reader (SYNTHETIC writer: no mksquashfs here)
pub enum SqNode {
    Dir(Vec<(String, SqNode)>),
    File(Vec<u8>),
    Link(String),
}

pub fn sq_encode(comp: &str, data: &[u8]) -> (Vec<u8>, bool) {
    use std::io::Write;
    let run = |cmd: &str, args: &[&str]| -> Vec<u8> {
        let mut c = Command::new(cmd).args(args).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap();
        let mut si = c.stdin.take().unwrap();
        let d = data.to_vec();
        let t = std::thread::spawn(move || si.write_all(&d).unwrap());
        let out = c.wait_with_output().unwrap().stdout;
        t.join().unwrap();
        out
    };
    match comp {
        "none" => (data.to_vec(), true),
        "gzip" => {
            let g = run("gzip", &["-c", "-n"]);
            let mut z = vec![0x78, 0x9c];
            z.extend_from_slice(&g[10..g.len() - 8]);
            z.extend_from_slice(&[0, 0, 0, 0]); // adler32 is not verified by ArmBox
            (z, false)
        }
        _ => (run("xz", &["-c", "--format=xz"]), false),
    }
}

pub fn squashfs_build(root: &SqNode, comp: &str, bs: usize) -> Vec<u8> {
    // pass 1: flatten (path order, depth-first), assign inode numbers
    struct Item<'a> { node: &'a SqNode, inum: u32, children: Vec<usize> }
    fn walk<'a>(n: &'a SqNode, items: &mut Vec<Item<'a>>) -> usize {
        let id = items.len();
        items.push(Item { node: n, inum: 0, children: vec![] });
        if let SqNode::Dir(ch) = n {
            let mut sorted: Vec<&(String, SqNode)> = ch.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            let ids: Vec<usize> = sorted.iter().map(|(_, c)| walk(c, items)).collect();
            items[id].children = ids;
        }
        id
    }
    let mut items = Vec::new();
    walk(root, &mut items);
    for (i, it) in items.iter_mut().enumerate() {
        it.inum = i as u32 + 1;
    }
    // data area
    let mut body: Vec<u8> = Vec::new();
    let data_base = 96usize;
    let mut file_info: std::collections::HashMap<usize, (u64, Vec<u32>, u32, u32)> = Default::default(); // start, block words, frag idx, frag off
    let mut frag_buf: Vec<u8> = Vec::new();
    let mut frag_pending: Vec<(usize, usize)> = Vec::new();
    for (id, it) in items.iter().enumerate() {
        if let SqNode::File(d) = it.node {
            let start = (data_base + body.len()) as u64;
            let mut words = Vec::new();
            let full = d.len() / bs;
            for b in 0..full {
                let (enc, raw) = sq_encode(comp, &d[b * bs..(b + 1) * bs]);
                // squashfs stores a block uncompressed when compression does not help; keep it simple: as encoded
                words.push(enc.len() as u32 | if raw { 1 << 24 } else { 0 });
                body.extend_from_slice(&enc);
            }
            let tail = &d[full * bs..];
            let (fi, fo) = if tail.is_empty() { (0xFFFF_FFFFu32, 0u32) } else {
                frag_pending.push((id, frag_buf.len()));
                let fo = frag_buf.len() as u32;
                frag_buf.extend_from_slice(tail);
                (0, fo)
            };
            file_info.insert(id, (start, words, fi, fo));
        }
    }
    let mut frag_entry = None;
    if !frag_buf.is_empty() {
        let start = (data_base + body.len()) as u64;
        let (enc, raw) = sq_encode(comp, &frag_buf);
        frag_entry = Some((start, enc.len() as u32 | if raw { 1 << 24 } else { 0 }));
        body.extend_from_slice(&enc);
    }
    // inode sizes
    let isize_of = |it: &Item, id: usize| -> usize {
        match it.node {
            SqNode::Dir(_) => 16 + 16,
            SqNode::File(_) => 16 + 16 + file_info[&id].1.len() * 4,
            SqNode::Link(t) => 16 + 8 + t.len(),
        }
    };
    let mut ioff = vec![0usize; items.len()];
    let mut acc = 0;
    for (id, it) in items.iter().enumerate() {
        ioff[id] = acc;
        acc += isize_of(it, id);
    }
    // metadata blocks of big tables are stored raw (8 KiB + 2 header bytes each) so that block positions are known up front
    let blk_pos = |off: usize| ((off / 8192) * (8192 + 2)) as u64;
    // directory table
    let mut dir_off = vec![0usize; items.len()];
    let mut dir_len = vec![0usize; items.len()];
    let mut dtab: Vec<u8> = Vec::new();
    for (id, it) in items.iter().enumerate() {
        let SqNode::Dir(ch) = it.node else { continue };
        let mut names: Vec<&String> = ch.iter().map(|c| &c.0).collect();
        names.sort();
        dir_off[id] = dtab.len();
        // entries are grouped in headers: same inode metadata block, at most 256 entries
        let mut groups: Vec<Vec<usize>> = vec![];
        for (k, &c) in it.children.iter().enumerate() {
            let same = groups.last().map(|g: &Vec<usize>| blk_pos(ioff[it.children[g[0]]]) == blk_pos(ioff[c]) && g.len() < 256).unwrap_or(false);
            if same {
                groups.last_mut().unwrap().push(k);
            } else {
                groups.push(vec![k]);
            }
        }
        for g in groups {
            let first = it.children[g[0]];
            let base_inum = items[first].inum;
            dtab.extend_from_slice(&((g.len() - 1) as u32).to_le_bytes());
            dtab.extend_from_slice(&(blk_pos(ioff[first]) as u32).to_le_bytes());
            dtab.extend_from_slice(&base_inum.to_le_bytes());
            for k in g {
                let c = it.children[k];
                let ty: u16 = match items[c].node { SqNode::Dir(_) => 1, SqNode::File(_) => 2, SqNode::Link(_) => 3 };
                dtab.extend_from_slice(&((ioff[c] % 8192) as u16).to_le_bytes());
                dtab.extend_from_slice(&((items[c].inum as i64 - base_inum as i64) as i16).to_le_bytes());
                dtab.extend_from_slice(&ty.to_le_bytes());
                dtab.extend_from_slice(&((names[k].len() - 1) as u16).to_le_bytes());
                dtab.extend_from_slice(names[k].as_bytes());
            }
        }
        dir_len[id] = dtab.len() - dir_off[id];
    }
    // inode table
    let mut itab: Vec<u8> = Vec::new();
    for (id, it) in items.iter().enumerate() {
        let (ty, mode): (u16, u16) = match it.node { SqNode::Dir(_) => (1, 0o755), SqNode::File(_) => (2, 0o644), SqNode::Link(_) => (3, 0o777) };
        itab.extend_from_slice(&ty.to_le_bytes());
        itab.extend_from_slice(&mode.to_le_bytes());
        itab.extend_from_slice(&[0u8; 4]);
        itab.extend_from_slice(&0u32.to_le_bytes());
        itab.extend_from_slice(&it.inum.to_le_bytes());
        match it.node {
            SqNode::Dir(_) => {
                itab.extend_from_slice(&(blk_pos(dir_off[id]) as u32).to_le_bytes());
                itab.extend_from_slice(&2u32.to_le_bytes());
                itab.extend_from_slice(&((dir_len[id] + 3) as u16).to_le_bytes());
                itab.extend_from_slice(&((dir_off[id] % 8192) as u16).to_le_bytes());
                itab.extend_from_slice(&1u32.to_le_bytes());
            }
            SqNode::File(d) => {
                let (start, words, fi, fo) = &file_info[&id];
                itab.extend_from_slice(&(*start as u32).to_le_bytes());
                itab.extend_from_slice(&fi.to_le_bytes());
                itab.extend_from_slice(&fo.to_le_bytes());
                itab.extend_from_slice(&(d.len() as u32).to_le_bytes());
                for w in words {
                    itab.extend_from_slice(&w.to_le_bytes());
                }
            }
            SqNode::Link(t) => {
                itab.extend_from_slice(&1u32.to_le_bytes());
                itab.extend_from_slice(&(t.len() as u32).to_le_bytes());
                itab.extend_from_slice(t.as_bytes());
            }
        }
    }
    let meta = |d: &[u8]| -> Vec<u8> {
        if d.len() >= 8192 {
            let mut o = Vec::new();
            for c in d.chunks(8192) {
                o.extend_from_slice(&(c.len() as u16 | 0x8000).to_le_bytes());
                o.extend_from_slice(c);
            }
            return o;
        }
        let (enc, raw) = sq_encode(comp, d);
        let mut o = (enc.len() as u16 | if raw { 0x8000 } else { 0 }).to_le_bytes().to_vec();
        o.extend_from_slice(&enc);
        o
    };
    let mut out = vec![0u8; data_base];
    out.extend_from_slice(&body);
    let inode_table = out.len() as u64;
    out.extend_from_slice(&meta(&itab));
    let dir_table = out.len() as u64;
    out.extend_from_slice(&meta(&dtab));
    let mut frag_table = u64::MAX;
    if let Some((start, word)) = frag_entry {
        let mut e = Vec::new();
        e.extend_from_slice(&start.to_le_bytes());
        e.extend_from_slice(&word.to_le_bytes());
        e.extend_from_slice(&0u32.to_le_bytes());
        let mb = out.len() as u64;
        out.extend_from_slice(&meta(&e));
        frag_table = out.len() as u64;
        out.extend_from_slice(&mb.to_le_bytes());
    }
    let sb = &mut out[0..96];
    sb[0..4].copy_from_slice(&0x7371_7368u32.to_le_bytes());
    sb[4..8].copy_from_slice(&(items.len() as u32).to_le_bytes());
    sb[12..16].copy_from_slice(&(bs as u32).to_le_bytes());
    sb[16..20].copy_from_slice(&(frag_entry.is_some() as u32).to_le_bytes());
    sb[20..22].copy_from_slice(&(match comp { "gzip" => 1u16, "xz" => 4, _ => 1 }).to_le_bytes());
    sb[22..24].copy_from_slice(&(bs.trailing_zeros() as u16).to_le_bytes());
    sb[26..28].copy_from_slice(&1u16.to_le_bytes());
    sb[28..30].copy_from_slice(&4u16.to_le_bytes());
    sb[32..40].copy_from_slice(&0u64.to_le_bytes()); // root inode: block 0, offset 0 (root is item 0)
    let total = out.len() as u64;
    out[40..48].copy_from_slice(&total.to_le_bytes());
    out[64..72].copy_from_slice(&inode_table.to_le_bytes());
    out[72..80].copy_from_slice(&dir_table.to_le_bytes());
    out[80..88].copy_from_slice(&frag_table.to_le_bytes());
    out[88..96].copy_from_slice(&u64::MAX.to_le_bytes());
    out
}
