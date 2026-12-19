//! Small helpers: safe little/big-endian readers, positional file reads, PATH lookup.
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

pub fn le16(b: &[u8], o: usize) -> u16 {
    b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]])).unwrap_or(0)
}
pub fn le32(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]])).unwrap_or(0)
}
pub fn le64(b: &[u8], o: usize) -> u64 {
    b.get(o..o + 8)
        .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
        .unwrap_or(0)
}
pub fn be32(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]])).unwrap_or(0)
}
pub fn be64(b: &[u8], o: usize) -> u64 {
    b.get(o..o + 8)
        .map(|s| u64::from_be_bytes(s.try_into().unwrap()))
        .unwrap_or(0)
}

/// ASCII/UTF-8 fixed-width field -> String, trimming NULs and trailing spaces.
pub fn fixed_str(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).trim_end().to_string()
}

/// A read-only block source that is not a plain file (e.g. the virtual disk inside a qcow2/VHD/VMDK).
pub trait BlockRead {
    /// Reads up to `len` bytes of *virtual* content at `off`; clamps at the end; empty on error.
    fn read_at(&self, off: u64, len: usize) -> Vec<u8>;
}

/// Read-only positional access to an image. Never writes.
pub struct Src {
    file: Option<File>,
    virt: Option<Box<dyn BlockRead>>,
    pub len: u64,
}

impl Src {
    pub fn open(p: &Path) -> Result<Src, String> {
        let file = File::open(p).map_err(|e| format!("cannot open {}: {}", p.display(), e))?;
        let len = file.metadata().map_err(|e| e.to_string())?.len();
        Ok(Src { file: Some(file), virt: None, len })
    }
    /// A source whose bytes are produced by a virtual-disk reader (length = virtual size).
    pub fn from_virtual(r: Box<dyn BlockRead>, len: u64) -> Src {
        Src { file: None, virt: Some(r), len }
    }
    /// Reads up to `len` bytes at `off`; clamps at EOF; returns empty on error.
    pub fn read_at(&self, off: u64, len: usize) -> Vec<u8> {
        if off >= self.len {
            return Vec::new();
        }
        let n = (len as u64).min(self.len - off) as usize;
        if let Some(v) = &self.virt {
            return v.read_at(off, n);
        }
        let mut buf = vec![0u8; n];
        match self.file.as_ref().map(|f| f.read_exact_at(&mut buf, off)) {
            Some(Ok(())) => buf,
            _ => Vec::new(),
        }
    }
}

pub fn human(n: u64) -> String {
    const U: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{} B", n)
    } else {
        format!("{:.1} {}", v, U[i])
    }
}

pub fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let p = dir.join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

pub fn read_to_string_opt(p: &str) -> Option<String> {
    std::fs::read_to_string(p).ok()
}

/// Runs a program with a wall-clock limit; returns stdout+stderr, or `None` if it could not start, timed out
/// (it is killed) or exited non-zero.
pub fn run_timeout(bin: &Path, args: &[&str], secs: u64) -> Option<String> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    let mut child = Command::new(bin).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().ok()?;
    let mut out = child.stdout.take()?;
    let mut err = child.stderr.take()?;
    let t1 = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = out.read_to_string(&mut s);
        s
    });
    let t2 = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = err.read_to_string(&mut s);
        s
    });
    let start = std::time::Instant::now();
    let status = loop {
        match child.try_wait().ok()? {
            Some(s) => break Some(s),
            None if start.elapsed().as_secs() >= secs => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            None => std::thread::sleep(std::time::Duration::from_millis(20)),
        }
    };
    let (o, e) = (t1.join().unwrap_or_default(), t2.join().unwrap_or_default());
    let st = status?;
    if st.success() {
        Some(o + &e)
    } else {
        None
    }
}

#[cfg(test)]
mod run_timeout_tests {
    use super::*;
    #[test]
    fn works_and_times_out() {
        assert_eq!(run_timeout(Path::new("/bin/echo"), &["hi"], 5).as_deref(), Some("hi\n"));
        let t = std::time::Instant::now();
        assert!(run_timeout(Path::new("/bin/sleep"), &["5"], 1).is_none());
        assert!(t.elapsed().as_secs() < 4);
        assert!(run_timeout(Path::new("/bin/false"), &[], 5).is_none());
        assert!(run_timeout(Path::new("/nonexistent/x"), &[], 1).is_none());
    }
}
