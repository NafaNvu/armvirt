//! Common read-only view of a Linux root filesystem inside an image (ext, SquashFS, EROFS, Btrfs).
use std::io::{Read, Write};
use std::process::{Command, Stdio};

pub trait RootFs {
    fn fs_name(&self) -> &'static str;
    /// Contents of a regular file (symlinks followed), at most `max` bytes. None if missing/unreadable/unsupported.
    fn read_path(&self, path: &str, max: usize) -> Option<Vec<u8>>;
    /// Names in a directory. None if the path is not a readable directory.
    fn list_names(&self, path: &str) -> Option<Vec<String>>;
    /// Does the path exist (any type)?
    fn exists(&self, path: &str) -> bool;
}

/// Decompresses `data` with a system tool (xz, zstd). Used where ArmBox has no built-in decoder.
pub fn pipe_decompress(tool: &str, args: &[&str], data: &[u8]) -> Result<Vec<u8>, String> {
    let mut c = Command::new(tool).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|_| format!("the '{}' tool is not installed (ArmBox has no built-in decoder for this compression)", tool))?;
    let mut stdin = c.stdin.take().ok_or("no stdin")?;
    let input = data.to_vec();
    let w = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let mut out = Vec::new();
    c.stdout.take().ok_or("no stdout")?.read_to_end(&mut out).map_err(|e| e.to_string())?;
    let _ = w.join();
    let st = c.wait().map_err(|e| e.to_string())?;
    if st.success() { Ok(out) } else { Err(format!("{} failed to decode the data", tool)) }
}

/// zlib stream (2-byte header + deflate + adler32) -> bytes. The checksum is not verified.
pub fn zlib_decode(data: &[u8], max: usize) -> Option<Vec<u8>> {
    if data.len() < 3 || data[0] & 0x0F != 8 {
        return None;
    }
    let mut inf = crate::inflate::Inflate::new(std::io::Cursor::new(&data[2..]));
    let mut out = Vec::new();
    inf.by_ref().take(max as u64).read_to_end(&mut out).ok()?;
    Some(out)
}
