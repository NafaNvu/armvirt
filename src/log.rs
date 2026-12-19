//! Minimal leveled logger writing to stderr and (optionally) a per-VM log file.
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

static SINK: Mutex<Option<File>> = Mutex::new(None);
static VERBOSE: AtomicBool = AtomicBool::new(false);

pub fn init(file: Option<&Path>, verbose: bool) {
    VERBOSE.store(verbose, Ordering::Relaxed);
    let f = file.and_then(|p| OpenOptions::new().create(true).append(true).open(p).ok());
    *SINK.lock().unwrap() = f;
}

pub fn timestamp() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // civil-from-days (Howard Hinnant)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, rem / 3600, rem % 3600 / 60, rem % 60)
}

pub fn emit(level: &str, msg: &str) {
    let line = format!("{} [{}] {}", timestamp(), level, msg);
    if level != "DEBUG" || VERBOSE.load(Ordering::Relaxed) {
        eprintln!("{}", line);
    }
    if let Some(f) = SINK.lock().unwrap().as_mut() {
        let _ = writeln!(f, "{}", line);
    }
}

#[macro_export]
macro_rules! info { ($($a:tt)*) => { $crate::log::emit("INFO", &format!($($a)*)) } }
#[macro_export]
macro_rules! warn { ($($a:tt)*) => { $crate::log::emit("WARN", &format!($($a)*)) } }
#[macro_export]
macro_rules! error { ($($a:tt)*) => { $crate::log::emit("ERROR", &format!($($a)*)) } }
#[macro_export]
macro_rules! debug { ($($a:tt)*) => { $crate::log::emit("DEBUG", &format!($($a)*)) } }
