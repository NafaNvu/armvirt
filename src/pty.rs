//! Minimal pseudo-terminal support (no crates): runs a command on a PTY and relays it to our stdin/stdout, so
//! interactive programs (a shell with a prompt, line editing, Ctrl-C) work when the caller is not a terminal
//! itself, e.g. the Android app talking to `armbox proot shell` through pipes.
use std::fs::File;
use std::io::{Read, Write};
use std::os::raw::{c_char, c_int, c_ulong};
use std::os::unix::io::FromRawFd;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

extern "C" {
    fn posix_openpt(flags: c_int) -> c_int;
    fn grantpt(fd: c_int) -> c_int;
    fn unlockpt(fd: c_int) -> c_int;
    fn ptsname_r(fd: c_int, buf: *mut c_char, len: usize) -> c_int;
    fn ioctl(fd: c_int, req: c_ulong, ...) -> c_int;
    fn setsid() -> c_int;
    fn isatty(fd: c_int) -> c_int;
}

const O_RDWR: c_int = 2;
const O_NOCTTY: c_int = 0o400;
const TIOCSCTTY: c_ulong = 0x540E;
const TIOCSWINSZ: c_ulong = 0x5414;

#[repr(C)]
struct Winsize {
    rows: u16,
    cols: u16,
    xpix: u16,
    ypix: u16,
}

pub fn stdin_is_tty() -> bool {
    unsafe { isatty(0) == 1 }
}

/// Runs `program args` with `env` (cleared first) on a new PTY of `cols`x`rows`; relays stdin/stdout; returns the exit code.
pub fn run_pty(program: &Path, args: &[String], env: &[(String, String)], cols: u16, rows: u16) -> Result<i32, String> {
    let master_fd = unsafe { posix_openpt(O_RDWR | O_NOCTTY) };
    if master_fd < 0 {
        return Err(format!("cannot open a pseudo-terminal: {}", std::io::Error::last_os_error()));
    }
    // From here the fd is owned by `master` and closed on drop.
    let master = unsafe { File::from_raw_fd(master_fd) };
    unsafe {
        if grantpt(master_fd) != 0 || unlockpt(master_fd) != 0 {
            return Err(format!("cannot set up the pseudo-terminal: {}", std::io::Error::last_os_error()));
        }
    }
    let mut buf = [0 as c_char; 128];
    if unsafe { ptsname_r(master_fd, buf.as_mut_ptr(), buf.len()) } != 0 {
        return Err("ptsname_r failed".into());
    }
    let name = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }.to_string_lossy().into_owned();
    let ws = Winsize { rows, cols, xpix: 0, ypix: 0 };
    unsafe {
        ioctl(master_fd, TIOCSWINSZ, &ws as *const Winsize);
    }
    let slave = std::fs::OpenOptions::new().read(true).write(true).open(&name).map_err(|e| format!("{}: {}", name, e))?;
    let mut c = Command::new(program);
    c.args(args).env_clear().envs(env.iter().cloned());
    c.stdin(Stdio::from(slave.try_clone().map_err(|e| e.to_string())?)).stdout(Stdio::from(slave.try_clone().map_err(|e| e.to_string())?)).stderr(Stdio::from(slave));
    unsafe {
        c.pre_exec(|| {
            setsid();
            ioctl(0, TIOCSCTTY, 0 as c_int);
            Ok(())
        });
    }
    let mut child = c.spawn().map_err(|e| format!("cannot start {}: {}", program.display(), e))?;
    drop(c); // closes the parent's copies of the slave side

    let done = Arc::new(AtomicBool::new(false));
    let mut out_src = master.try_clone().map_err(|e| e.to_string())?;
    let d2 = done.clone();
    let t_out = std::thread::spawn(move || {
        let mut b = vec![0u8; 8192];
        let so = std::io::stdout();
        loop {
            match out_src.read(&mut b) {
                Ok(0) | Err(_) => break, // EIO once the slave side is closed
                Ok(n) => {
                    let mut l = so.lock();
                    if l.write_all(&b[..n]).and_then(|_| l.flush()).is_err() {
                        break;
                    }
                }
            }
        }
        d2.store(true, Ordering::SeqCst);
    });
    let mut in_dst = master;
    std::thread::spawn(move || {
        let mut b = vec![0u8; 4096];
        let si = std::io::stdin();
        loop {
            match si.lock().read(&mut b) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if in_dst.write_all(&b[..n]).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let status = child.wait().map_err(|e| e.to_string())?;
    let t = Instant::now();
    while !done.load(Ordering::SeqCst) && t.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(10)); // let the last output drain
    }
    let _ = t_out;
    Ok(status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0)))
}
