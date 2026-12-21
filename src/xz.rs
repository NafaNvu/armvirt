//! Built-in `.xz` decoder (xz container + LZMA2), no dependencies, streaming (`Read`). Written so that `.tar.xz`
//! root filesystems and SquashFS-xz images can be read on machines without the `xz` tool, e.g. an Android phone.
//! Supported: any number of streams/blocks, LZMA2 with any lc/lp/pb, check types none/CRC32/CRC64/SHA-256 (the
//! check value is skipped, NOT verified), dictionaries up to 1.5 GiB (memory use is about 2x the dictionary).
//! Not supported (clear error): BCJ/delta filters, multi-filter chains, the legacy `.lzma` format.
use std::io::{self, Read};

fn err<T>(m: &str) -> io::Result<T> {
    Err(io::Error::new(io::ErrorKind::InvalidData, format!("xz: {}", m)))
}

const MAGIC: [u8; 6] = [0xFD, b'7', b'z', b'X', b'Z', 0];

// ----------------------------------------------------------------------------------------- LZMA
struct Rc<'a> {
    d: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
    over: bool,
}

impl<'a> Rc<'a> {
    fn new(d: &'a [u8]) -> Option<Rc<'a>> {
        if d.len() < 5 || d[0] != 0 {
            return None;
        }
        Some(Rc { d, pos: 5, range: 0xFFFF_FFFF, code: u32::from_be_bytes([d[1], d[2], d[3], d[4]]), over: false })
    }
    #[inline]
    fn norm(&mut self) {
        if self.range < (1 << 24) {
            self.range <<= 8;
            let b = match self.d.get(self.pos) {
                Some(&b) => b,
                None => {
                    self.over = true;
                    0
                }
            };
            self.pos += 1;
            self.code = (self.code << 8) | b as u32;
        }
    }
    #[inline]
    fn bit(&mut self, p: &mut u16) -> u32 {
        self.norm();
        let bound = (self.range >> 11) * (*p as u32);
        if self.code < bound {
            self.range = bound;
            *p += (2048 - *p) >> 5;
            0
        } else {
            self.range -= bound;
            self.code -= bound;
            *p -= *p >> 5;
            1
        }
    }
    fn direct(&mut self, n: u32) -> u32 {
        let mut r = 0u32;
        for _ in 0..n {
            self.norm();
            self.range >>= 1;
            let b = if self.code >= self.range {
                self.code -= self.range;
                1
            } else {
                0
            };
            r = (r << 1) | b;
        }
        r
    }
    fn tree(&mut self, probs: &mut [u16], bits: u32) -> u32 {
        let mut m = 1usize;
        for _ in 0..bits {
            m = (m << 1) | self.bit(&mut probs[m]) as usize;
        }
        (m - (1 << bits)) as u32
    }
    fn tree_rev(&mut self, probs: &mut [u16], bits: u32) -> u32 {
        let (mut m, mut sym) = (1usize, 0u32);
        for i in 0..bits {
            let b = self.bit(&mut probs[m]);
            m = (m << 1) | b as usize;
            sym |= b << i;
        }
        sym
    }
}

struct LenDec {
    choice: u16,
    choice2: u16,
    low: [u16; 16 * 8],
    mid: [u16; 16 * 8],
    high: [u16; 256],
}
impl LenDec {
    fn new() -> Self {
        LenDec { choice: 1024, choice2: 1024, low: [1024; 128], mid: [1024; 128], high: [1024; 256] }
    }
    fn decode(&mut self, rc: &mut Rc, ps: usize) -> u32 {
        if rc.bit(&mut self.choice) == 0 {
            rc.tree(&mut self.low[ps * 8..ps * 8 + 8], 3)
        } else if rc.bit(&mut self.choice2) == 0 {
            8 + rc.tree(&mut self.mid[ps * 8..ps * 8 + 8], 3)
        } else {
            16 + rc.tree(&mut self.high, 8)
        }
    }
}

struct Lzma {
    lc: u32,
    lp: u32,
    pb: u32,
    state: usize,
    rep: [u32; 4],
    is_match: [u16; 12 * 16],
    is_rep: [u16; 12],
    is_rep0: [u16; 12],
    is_rep1: [u16; 12],
    is_rep2: [u16; 12],
    is_rep0_long: [u16; 12 * 16],
    pos_slot: [u16; 4 * 64],
    pos_special: [u16; 130],
    align: [u16; 16],
    len: LenDec,
    rep_len: LenDec,
    lit: Vec<u16>,
}

impl Lzma {
    fn new() -> Lzma {
        Lzma { lc: 0, lp: 0, pb: 0, state: 0, rep: [0; 4], is_match: [1024; 192], is_rep: [1024; 12], is_rep0: [1024; 12], is_rep1: [1024; 12], is_rep2: [1024; 12], is_rep0_long: [1024; 192], pos_slot: [1024; 256], pos_special: [1024; 130], align: [1024; 16], len: LenDec::new(), rep_len: LenDec::new(), lit: vec![] }
    }
    fn set_props(&mut self, p: u8) -> bool {
        if p >= 9 * 5 * 5 {
            return false;
        }
        self.lc = (p % 9) as u32;
        self.lp = ((p / 9) % 5) as u32;
        self.pb = (p / 45) as u32;
        // LZMA2 requires lc + lp <= 4
        self.lc + self.lp <= 4
    }
    fn reset(&mut self) {
        let (lc, lp, pb) = (self.lc, self.lp, self.pb);
        *self = Lzma::new();
        self.lc = lc;
        self.lp = lp;
        self.pb = pb;
        self.lit = vec![1024; 0x300usize << (lc + lp)];
    }

    /// Decodes until `win` has grown to `limit` bytes. `base` = index in `win` where the dictionary starts.
    fn decode(&mut self, rc: &mut Rc, win: &mut Vec<u8>, base: usize, off: usize, limit: usize) -> Result<(), &'static str> {
        let pb_mask = (1usize << self.pb) - 1;
        let lp_mask = (1usize << self.lp) - 1;
        while win.len() < limit {
            if rc.over {
                return Err("compressed data ended early");
            }
            let avail = win.len() - base; // bytes that can be referenced
            let pos = avail + off; // position since the last dictionary reset (context for lp/pb)
            let ps = pos & pb_mask;
            let st = self.state;
            if rc.bit(&mut self.is_match[st * 16 + ps]) == 0 {
                // literal
                let prev = if avail == 0 { 0 } else { win[win.len() - 1] } as usize;
                let ls = ((pos & lp_mask) << self.lc) + (prev >> (8 - self.lc));
                let probs = &mut self.lit[0x300 * ls..0x300 * ls + 0x300];
                let mut sym = 1usize;
                if st >= 7 {
                    if self.rep[0] as usize >= avail {
                        return Err("bad match distance");
                    }
                    let mut mb = win[win.len() - 1 - self.rep[0] as usize] as usize;
                    let mut offs = 0x100usize;
                    while sym < 0x100 {
                        mb <<= 1;
                        let mbit = mb & offs;
                        let b = rc.bit(&mut probs[offs + mbit + sym]) as usize;
                        sym = (sym << 1) | b;
                        if b == 0 {
                            offs &= !mbit;
                        } else {
                            offs &= mbit;
                        }
                    }
                } else {
                    while sym < 0x100 {
                        sym = (sym << 1) | rc.bit(&mut probs[sym]) as usize;
                    }
                }
                win.push(sym as u8);
                self.state = if st < 4 {
                    0
                } else if st < 10 {
                    st - 3
                } else {
                    st - 6
                };
                continue;
            }
            let len;
            if rc.bit(&mut self.is_rep[st]) == 0 {
                // simple match
                self.rep[3] = self.rep[2];
                self.rep[2] = self.rep[1];
                self.rep[1] = self.rep[0];
                len = self.len.decode(rc, ps) as usize + 2;
                self.state = if st < 7 { 7 } else { 10 };
                let lps = if len < 6 { len - 2 } else { 3 };
                let slot = rc.tree(&mut self.pos_slot[lps * 64..lps * 64 + 64], 6);
                if slot < 4 {
                    self.rep[0] = slot;
                } else {
                    let nb = (slot >> 1) - 1;
                    let mut d = (2 | (slot & 1)) << nb;
                    if slot < 14 {
                        let base_i = (d - slot) as usize; // the array carries one extra leading element
                        d += rc.tree_rev(&mut self.pos_special[base_i..], nb);
                    } else {
                        d += rc.direct(nb - 4) << 4;
                        d += rc.tree_rev(&mut self.align, 4);
                    }
                    self.rep[0] = d;
                }
                if self.rep[0] == 0xFFFF_FFFF {
                    return Err("unexpected end marker");
                }
            } else {
                if avail == 0 {
                    return Err("repeat match at the start of the dictionary");
                }
                if rc.bit(&mut self.is_rep0[st]) == 0 {
                    if rc.bit(&mut self.is_rep0_long[st * 16 + ps]) == 0 {
                        // short rep: one byte from rep0
                        self.state = if st < 7 { 9 } else { 11 };
                        if self.rep[0] as usize >= avail {
                            return Err("bad match distance");
                        }
                        let b = win[win.len() - 1 - self.rep[0] as usize];
                        win.push(b);
                        continue;
                    }
                } else {
                    let d;
                    if rc.bit(&mut self.is_rep1[st]) == 0 {
                        d = self.rep[1];
                    } else {
                        if rc.bit(&mut self.is_rep2[st]) == 0 {
                            d = self.rep[2];
                        } else {
                            d = self.rep[3];
                            self.rep[3] = self.rep[2];
                        }
                        self.rep[2] = self.rep[1];
                    }
                    self.rep[1] = self.rep[0];
                    self.rep[0] = d;
                }
                len = self.rep_len.decode(rc, ps) as usize + 2;
                self.state = if st < 7 { 8 } else { 11 };
            }
            let dist = self.rep[0] as usize;
            if dist >= avail {
                return Err("bad match distance");
            }
            if len > limit - win.len() {
                return Err("match runs past the end of the chunk");
            }
            let start = win.len() - 1 - dist;
            if dist + 1 >= len {
                // no overlap: copy a slice
                win.extend_from_within(start..start + len);
            } else {
                for i in 0..len {
                    let b = win[start + i];
                    win.push(b);
                }
            }
        }
        Ok(())
    }
}

// ----------------------------------------------------------------------------------------- container
enum Stage {
    StreamHeader,
    Block,
    Done,
}

pub struct XzReader<R: Read> {
    r: R,
    peeked: Option<u8>,
    win: Vec<u8>,
    rd: usize,
    base: usize,
    dict: usize,
    lz: Lzma,
    stage: Stage,
    check_len: usize,
    in_block: Option<(usize, bool, bool)>, // (bytes consumed in the block so far, props set, dict reset seen)
    first_stream: bool,
    off: usize,
}

fn varint<R: Read>(x: &mut XzReader<R>, used: &mut usize) -> io::Result<u64> {
    let mut v = 0u64;
    for i in 0..9 {
        let b = x.byte()?.ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "xz: truncated"))?;
        *used += 1;
        v |= ((b & 0x7f) as u64) << (7 * i);
        if b & 0x80 == 0 {
            return Ok(v);
        }
    }
    err("bad variable-length integer")
}

impl<R: Read> XzReader<R> {
    pub fn new(r: R) -> Self {
        XzReader { r, peeked: None, win: vec![], rd: 0, base: 0, dict: 1 << 20, lz: Lzma::new(), stage: Stage::StreamHeader, check_len: 0, in_block: None, first_stream: true, off: 0 }
    }

    fn byte(&mut self) -> io::Result<Option<u8>> {
        if let Some(b) = self.peeked.take() {
            return Ok(Some(b));
        }
        let mut b = [0u8; 1];
        loop {
            match self.r.read(&mut b) {
                Ok(0) => return Ok(None),
                Ok(_) => return Ok(Some(b[0])),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
    fn exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        let mut i = 0;
        if i < buf.len() {
            if let Some(b) = self.peeked.take() {
                buf[0] = b;
                i = 1;
            }
        }
        self.r.read_exact(&mut buf[i..]).map_err(|e| if e.kind() == io::ErrorKind::UnexpectedEof { io::Error::new(io::ErrorKind::UnexpectedEof, "xz: truncated file") } else { e })
    }
    fn vec(&mut self, n: usize) -> io::Result<Vec<u8>> {
        let mut v = vec![0u8; n];
        self.exact(&mut v)?;
        Ok(v)
    }

    /// Produces more output into `win`; returns false at the end of all streams.
    fn fill(&mut self) -> io::Result<bool> {
        // drop history that can no longer be referenced
        let hist = self.win.len() - self.base;
        if self.rd == self.win.len() && hist > self.dict + (4 << 20) {
            let keep = self.dict;
            let cut = self.win.len() - keep;
            self.win.drain(..cut);
            self.off += cut - self.base.min(cut); // history bytes removed from the front keep counting for the context position
            self.base = 0;
            self.rd = self.win.len();
        }
        loop {
            match self.stage {
                Stage::Done => return Ok(false),
                Stage::StreamHeader => {
                    let first = match self.byte()? {
                        None => {
                            if self.first_stream {
                                return err("empty input");
                            }
                            self.stage = Stage::Done;
                            return Ok(false);
                        }
                        Some(b) => b,
                    };
                    if first == 0 && !self.first_stream {
                        continue; // stream padding (multiples of 4 zero bytes)
                    }
                    self.peeked = Some(first);
                    let h = self.vec(12)?;
                    if h[..6] != MAGIC {
                        return err("not an xz file (bad magic)");
                    }
                    self.check_len = match h[7] & 0x0F {
                        0 => 0,
                        1 => 4,
                        4 => 8,
                        10 => 32,
                        _ => return err("unsupported check type"),
                    };
                    self.first_stream = false;
                    self.stage = Stage::Block;
                }
                Stage::Block => {
                    if self.in_block.is_none() {
                        let b = self.byte()?.ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "xz: truncated file"))?;
                        if b == 0 {
                            // index + stream footer
                            let mut used = 1usize;
                            let n = varint(self, &mut used)?;
                            for _ in 0..n * 2 {
                                varint(self, &mut used)?;
                            }
                            let pad = (4 - used % 4) % 4;
                            self.vec(pad + 4 + 12)?;
                            self.stage = Stage::StreamHeader;
                            continue;
                        }
                        let hdr_size = (b as usize + 1) * 4;
                        let hdr = self.vec(hdr_size - 1)?;
                        let flags = hdr[0];
                        let mut p = 1usize;
                        let rv = |p: &mut usize| -> io::Result<u64> {
                            let mut v = 0u64;
                            for i in 0..9 {
                                let b = *hdr.get(*p).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "xz: bad block header"))?;
                                *p += 1;
                                v |= ((b & 0x7f) as u64) << (7 * i);
                                if b & 0x80 == 0 {
                                    return Ok(v);
                                }
                            }
                            err("bad block header")
                        };
                        if flags & 0x40 != 0 {
                            rv(&mut p)?;
                        }
                        if flags & 0x80 != 0 {
                            rv(&mut p)?;
                        }
                        if flags & 3 != 0 {
                            return err("unsupported filter chain (BCJ/delta + LZMA2 is not supported)");
                        }
                        let id = rv(&mut p)?;
                        let psz = rv(&mut p)?;
                        if id != 0x21 || psz != 1 {
                            return err(&format!("unsupported filter 0x{:x}", id));
                        }
                        let dp = *hdr.get(p).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "xz: bad block header"))?;
                        if dp > 40 {
                            return err("bad dictionary size");
                        }
                        self.dict = if dp == 40 { 0xFFFF_FFFF } else { (2usize | (dp as usize & 1)) << (dp as usize / 2 + 11) };
                        self.dict = self.dict.min(1536 << 20);
                        self.base = self.win.len(); // each block starts with an empty dictionary
                        self.off = 0;
                        self.in_block = Some((hdr_size, false, false));
                    }
                    let (mut used, mut props, mut reset) = self.in_block.unwrap();
                    let c = self.byte()?.ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "xz: truncated file"))?;
                    used += 1;
                    if c == 0 {
                        let pad = (4 - used % 4) % 4;
                        self.vec(pad + self.check_len)?;
                        self.in_block = None;
                        continue;
                    }
                    if c == 1 || c == 2 {
                        let h = self.vec(2)?;
                        let n = (((h[0] as usize) << 8) | h[1] as usize) + 1;
                        if c == 1 {
                            self.base = self.win.len();
                            self.off = 0;
                            reset = true;
                        } else if !reset {
                            return err("missing dictionary reset");
                        }
                        let d = self.vec(n)?;
                        self.win.extend_from_slice(&d);
                        used += 2 + n;
                        self.in_block = Some((used, props, reset));
                        return Ok(true);
                    }
                    if c < 0x80 {
                        return err("bad LZMA2 control byte");
                    }
                    let h = self.vec(4)?;
                    let unpacked = ((((c & 0x1F) as usize) << 16) | ((h[0] as usize) << 8) | h[1] as usize) + 1;
                    let packed = (((h[2] as usize) << 8) | h[3] as usize) + 1;
                    used += 4;
                    let mode = (c >> 5) & 3;
                    if mode == 3 {
                        self.base = self.win.len();
                        self.off = 0;
                        reset = true;
                    }
                    if !reset {
                        return err("missing dictionary reset");
                    }
                    if mode >= 2 {
                        let pb = self.vec(1)?[0];
                        used += 1;
                        if !self.lz.set_props(pb) {
                            return err("bad LZMA properties");
                        }
                        props = true;
                    } else if !props {
                        return err("missing LZMA properties");
                    }
                    if mode >= 1 {
                        self.lz.reset();
                    }
                    let comp = self.vec(packed)?;
                    used += packed;
                    let mut rc = match Rc::new(&comp) {
                        Some(r) => r,
                        None => return err("bad range coder header"),
                    };
                    let limit = self.win.len() + unpacked;
                    self.win.reserve(unpacked);
                    let base = self.base;
                    let res = self.lz.decode(&mut rc, &mut self.win, base, self.off, limit);
                    if let Err(m) = res {
                        return err(m);
                    }
                    self.in_block = Some((used, props, reset));
                    return Ok(true);
                }
            }
        }
    }
}

impl<R: Read> Read for XzReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.rd == self.win.len() {
            if !self.fill()? {
                return Ok(0);
            }
        }
        let n = out.len().min(self.win.len() - self.rd);
        out[..n].copy_from_slice(&self.win[self.rd..self.rd + n]);
        self.rd += n;
        Ok(n)
    }
}

/// Decodes a whole in-memory `.xz` file, at most `max` bytes of output.
pub fn decode_all(data: &[u8], max: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    XzReader::new(data).take(max as u64).read_to_end(&mut out)?;
    Ok(out)
}
