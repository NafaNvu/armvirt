//! Streaming DEFLATE / gzip decoder (RFC 1951/1952), std only. Used to look inside .tar.gz archives
//! without a compression crate. Decoding is bit-at-a-time (puff-style): correct and compact, not fast.
use std::io::{self, Read};

const LBASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEXT: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DBASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DEXT: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

struct Huff {
    count: [u16; 16],
    symbol: Vec<u16>,
}
fn build(lengths: &[u8]) -> Huff {
    let mut count = [0u16; 16];
    for &l in lengths {
        count[l as usize] += 1;
    }
    let mut offs = [0u16; 16];
    for i in 1..15 {
        offs[i + 1] = offs[i] + count[i];
    }
    let mut symbol = vec![0u16; lengths.len()];
    for (s, &l) in lengths.iter().enumerate() {
        if l != 0 {
            symbol[offs[l as usize] as usize] = s as u16;
            offs[l as usize] += 1;
        }
    }
    Huff { count, symbol }
}

enum State {
    BlockHeader,
    Stored(usize),
    Codes(Huff, Huff),
    Done,
}

pub struct Inflate<R: Read> {
    r: R,
    bitbuf: u32,
    bitcnt: u32,
    buf: Vec<u8>,
    pos: usize,
    state: State,
    last: bool,
}

fn bad(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.to_string())
}

impl<R: Read> Inflate<R> {
    pub fn new(r: R) -> Self {
        Inflate { r, bitbuf: 0, bitcnt: 0, buf: Vec::new(), pos: 0, state: State::BlockHeader, last: false }
    }
    fn bits(&mut self, n: u32) -> io::Result<u32> {
        while self.bitcnt < n {
            let mut b = [0u8; 1];
            self.r.read_exact(&mut b)?;
            self.bitbuf |= (b[0] as u32) << self.bitcnt;
            self.bitcnt += 8;
        }
        let v = self.bitbuf & ((1u32 << n) - 1);
        self.bitbuf = if n == 32 { 0 } else { self.bitbuf >> n };
        self.bitcnt -= n;
        Ok(v)
    }
    fn decode(&mut self, h: &Huff) -> io::Result<u16> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..16 {
            code |= self.bits(1)? as i32;
            let c = h.count[len] as i32;
            if code - c < first {
                return Ok(h.symbol[(index + (code - first)) as usize]);
            }
            index += c;
            first += c;
            first <<= 1;
            code <<= 1;
        }
        Err(bad("invalid Huffman code"))
    }
    fn fixed() -> (Huff, Huff) {
        let mut l = [0u8; 288];
        for (i, v) in l.iter_mut().enumerate() {
            *v = if i < 144 { 8 } else if i < 256 { 9 } else if i < 280 { 7 } else { 8 };
        }
        (build(&l), build(&[5u8; 30]))
    }
    fn dynamic(&mut self) -> io::Result<(Huff, Huff)> {
        let (nlen, ndist, ncode) = (self.bits(5)? as usize + 257, self.bits(5)? as usize + 1, self.bits(4)? as usize + 4);
        if nlen > 286 || ndist > 30 {
            return Err(bad("bad dynamic header"));
        }
        const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
        let mut cl = [0u8; 19];
        for &o in ORDER.iter().take(ncode) {
            cl[o] = self.bits(3)? as u8;
        }
        let ch = build(&cl);
        let mut lens = vec![0u8; nlen + ndist];
        let mut i = 0;
        while i < nlen + ndist {
            let sym = self.decode(&ch)?;
            if sym < 16 {
                lens[i] = sym as u8;
                i += 1;
            } else {
                let (prev, rep) = match sym {
                    16 => {
                        if i == 0 {
                            return Err(bad("repeat with no previous length"));
                        }
                        (lens[i - 1], 3 + self.bits(2)? as usize)
                    }
                    17 => (0, 3 + self.bits(3)? as usize),
                    _ => (0, 11 + self.bits(7)? as usize),
                };
                if i + rep > nlen + ndist {
                    return Err(bad("too many lengths"));
                }
                for _ in 0..rep {
                    lens[i] = prev;
                    i += 1;
                }
            }
        }
        Ok((build(&lens[..nlen]), build(&lens[nlen..])))
    }
    /// Decodes until at least ~32 KiB of new output exists or the stream ends.
    fn fill(&mut self) -> io::Result<()> {
        let target = self.buf.len() + 32768;
        while self.buf.len() < target {
            let state = std::mem::replace(&mut self.state, State::Done);
            match state {
                State::Done => return Ok(()),
                State::BlockHeader => {
                    if self.last {
                        return Ok(());
                    }
                    self.last = self.bits(1)? == 1;
                    self.state = match self.bits(2)? {
                        0 => {
                            self.bitbuf = 0;
                            self.bitcnt = 0;
                            let mut h = [0u8; 4];
                            self.r.read_exact(&mut h)?;
                            let len = u16::from_le_bytes([h[0], h[1]]);
                            if len != !u16::from_le_bytes([h[2], h[3]]) {
                                return Err(bad("stored block length mismatch"));
                            }
                            State::Stored(len as usize)
                        }
                        1 => {
                            let (a, b) = Self::fixed();
                            State::Codes(a, b)
                        }
                        2 => {
                            let (a, b) = self.dynamic()?;
                            State::Codes(a, b)
                        }
                        _ => return Err(bad("invalid block type")),
                    };
                }
                State::Stored(mut n) => {
                    let take = n.min(8192);
                    let mut tmp = vec![0u8; take];
                    self.r.read_exact(&mut tmp)?;
                    self.buf.extend(tmp);
                    n -= take;
                    self.state = if n == 0 { State::BlockHeader } else { State::Stored(n) };
                }
                State::Codes(lit, dist) => {
                    loop {
                        let sym = self.decode(&lit)? as usize;
                        if sym < 256 {
                            self.buf.push(sym as u8);
                        } else if sym == 256 {
                            self.state = State::BlockHeader;
                            break;
                        } else {
                            let s = sym - 257;
                            if s >= 29 {
                                return Err(bad("bad length symbol"));
                            }
                            let len = LBASE[s] as usize + self.bits(LEXT[s] as u32)? as usize;
                            let ds = self.decode(&dist)? as usize;
                            if ds >= 30 {
                                return Err(bad("bad distance symbol"));
                            }
                            let d = DBASE[ds] as usize + self.bits(DEXT[ds] as u32)? as usize;
                            if d > self.buf.len() {
                                return Err(bad("distance too far back"));
                            }
                            for _ in 0..len {
                                let b = self.buf[self.buf.len() - d];
                                self.buf.push(b);
                            }
                        }
                        if self.buf.len() >= target {
                            self.state = State::Codes(lit, dist);
                            break;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

impl<R: Read> Read for Inflate<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.buf.len() {
            self.fill()?;
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        if self.pos > 65536 {
            let cut = self.pos - 32768;
            self.buf.drain(..cut);
            self.pos -= cut;
        }
        Ok(n)
    }
}

/// Wraps a gzip stream: parses the header, then inflates the first member.
pub fn gunzip<R: Read>(mut r: R) -> io::Result<Inflate<R>> {
    let mut h = [0u8; 10];
    r.read_exact(&mut h)?;
    if h[0] != 0x1f || h[1] != 0x8b || h[2] != 8 {
        return Err(bad("not a gzip stream"));
    }
    let flg = h[3];
    if flg & 4 != 0 {
        let mut l = [0u8; 2];
        r.read_exact(&mut l)?;
        io::copy(&mut (&mut r).take(u16::from_le_bytes(l) as u64), &mut io::sink())?;
    }
    for bit in [8u8, 16] {
        if flg & bit != 0 {
            let mut b = [0u8; 1];
            loop {
                r.read_exact(&mut b)?;
                if b[0] == 0 {
                    break;
                }
            }
        }
    }
    if flg & 2 != 0 {
        let mut b = [0u8; 2];
        r.read_exact(&mut b)?;
    }
    Ok(Inflate::new(r))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn have(cmd: &str) -> bool {
        std::process::Command::new(cmd).arg("--version").output().is_ok()
    }

    /// Compresses with the system `gzip` at several levels and checks byte-exact round trips.
    #[test]
    fn matches_system_gzip() {
        if !have("gzip") {
            eprintln!("SKIPPED: gzip not installed");
            return;
        }
        let mut data = Vec::new();
        let mut x = 12345u32;
        for i in 0..300_000u32 {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            // mix of repetitive text and noise so stored, fixed and dynamic blocks all occur
            if i % 7 < 4 {
                data.extend(b"ArmBox universal ARM virtualization ");
            } else {
                data.push((x >> 24) as u8);
            }
        }
        for level in ["-1", "-6", "-9"] {
            let mut c = std::process::Command::new("gzip").args([level, "-c"]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap();
            let mut stdin = c.stdin.take().unwrap();
            let d2 = data.clone();
            let t = std::thread::spawn(move || {
                use std::io::Write;
                stdin.write_all(&d2).unwrap();
            });
            let out = c.wait_with_output().unwrap().stdout;
            t.join().unwrap();
            let mut dec = Vec::new();
            gunzip(Cursor::new(out)).unwrap().read_to_end(&mut dec).unwrap();
            assert!(dec == data, "level {} round trip differs ({} vs {} bytes)", level, dec.len(), data.len());
        }
        // incompressible data forces stored blocks
        let noise: Vec<u8> = (0..70_000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        let mut c = std::process::Command::new("gzip").args(["-1", "-c"]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap();
        use std::io::Write;
        c.stdin.take().unwrap().write_all(&noise).unwrap();
        let out = c.wait_with_output().unwrap().stdout;
        let mut dec = Vec::new();
        gunzip(Cursor::new(out)).unwrap().read_to_end(&mut dec).unwrap();
        assert!(dec == noise);
    }
    #[test]
    fn rejects_garbage() {
        assert!(gunzip(Cursor::new(vec![0u8; 20])).is_err());
        let mut v = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 0xff, 0xff, 0xff];
        v.extend([0u8; 8]);
        let mut o = Vec::new();
        assert!(gunzip(Cursor::new(v)).unwrap().read_to_end(&mut o).is_err());
    }
}
