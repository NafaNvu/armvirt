//! Minimal QMP (QEMU Machine Protocol) client over a Unix socket, std only.
//! Used to read the VMM's *own* view of vCPU count, RAM size and accelerator - independent of the guest.
//! JSON is not parsed generally: QMP replies for the few commands used are scanned with tolerant helpers.
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

pub struct Qmp {
    w: UnixStream,
    r: BufReader<UnixStream>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QmpFacts {
    pub cpus: usize,
    pub target: Option<String>,
    pub base_memory: Option<u64>,
    pub kvm_enabled: Option<bool>,
    pub status: Option<String>,
}

impl Qmp {
    /// Connects (retrying until `timeout`), reads the greeting and negotiates capabilities.
    pub fn connect(path: &Path, timeout: Duration) -> Result<Qmp, String> {
        let start = Instant::now();
        let stream = loop {
            match UnixStream::connect(path) {
                Ok(s) => break s,
                Err(e) if start.elapsed() < timeout => {
                    let _ = e;
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => return Err(format!("QMP socket {} not available after {:?}: {}", path.display(), timeout, e)),
            }
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let r = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
        let mut q = Qmp { w: stream, r };
        let mut greeting = String::new();
        q.r.read_line(&mut greeting).map_err(|e| format!("no QMP greeting: {}", e))?;
        if !greeting.contains("\"QMP\"") {
            return Err(format!("unexpected QMP greeting: {}", greeting.trim()));
        }
        q.execute("qmp_capabilities")?;
        Ok(q)
    }

    /// Sends `{"execute": cmd}` and returns the raw reply line (asynchronous events are skipped).
    pub fn execute(&mut self, cmd: &str) -> Result<String, String> {
        writeln!(self.w, "{{\"execute\":\"{}\"}}", cmd).map_err(|e| e.to_string())?;
        loop {
            let mut line = String::new();
            let n = self.r.read_line(&mut line).map_err(|e| format!("QMP read failed for {}: {}", cmd, e))?;
            if n == 0 {
                return Err(format!("QMP connection closed during {}", cmd));
            }
            if line.contains("\"error\"") {
                return Err(format!("QMP {} failed: {}", cmd, line.trim()));
            }
            if line.contains("\"return\"") {
                return Ok(line);
            }
            // "event" lines and anything else: keep reading
        }
    }

    /// Like `execute`, with a JSON object of arguments (caller supplies valid JSON, e.g. `{"value":1048576}`).
    pub fn execute_args(&mut self, cmd: &str, args_json: &str) -> Result<String, String> {
        writeln!(self.w, "{{\"execute\":\"{}\",\"arguments\":{}}}", cmd, args_json).map_err(|e| e.to_string())?;
        loop {
            let mut line = String::new();
            let n = self.r.read_line(&mut line).map_err(|e| format!("QMP read failed for {}: {}", cmd, e))?;
            if n == 0 {
                return Err(format!("QMP connection closed during {}", cmd));
            }
            if line.contains("\"error\"") {
                return Err(format!("QMP {} failed: {}", cmd, line.trim()));
            }
            if line.contains("\"return\"") {
                return Ok(line);
            }
        }
    }

    /// Current balloon size in bytes (`query-balloon`); fails when the VM has no virtio-balloon device.
    pub fn balloon_actual(&mut self) -> Result<u64, String> {
        let r = self.execute("query-balloon")?;
        json_u64(&r, "actual").ok_or_else(|| format!("unexpected query-balloon reply: {}", r.trim()))
    }

    /// Asks the guest to shrink/grow to `bytes` of usable RAM (QMP `balloon`). Needs the guest's virtio_balloon driver.
    pub fn set_balloon(&mut self, bytes: u64) -> Result<(), String> {
        self.execute_args("balloon", &format!("{{\"value\":{}}}", bytes)).map(|_| ())
    }

    /// Asks QEMU to make the guest's virtio-balloon driver report memory statistics every `secs` seconds.
    pub fn balloon_enable_stats(&mut self, dev_id: &str, secs: u32) -> Result<(), String> {
        self.execute_args("qom-set", &format!("{{\"path\":\"/machine/peripheral/{}\",\"property\":\"guest-stats-polling-interval\",\"value\":{}}}", dev_id, secs)).map(|_| ())
    }

    /// Latest guest-reported statistics (`qom-get guest-stats`); `None` fields were not reported by the guest.
    pub fn balloon_stats(&mut self, dev_id: &str) -> Result<GuestStats, String> {
        let r = self.execute_args("qom-get", &format!("{{\"path\":\"/machine/peripheral/{}\",\"property\":\"guest-stats\"}}", dev_id))?;
        Ok(parse_guest_stats(&r))
    }

    pub fn facts(&mut self) -> QmpFacts {
        let mut f = QmpFacts::default();
        if let Ok(r) = self.execute("query-cpus-fast") {
            f.cpus = json_count(&r, "cpu-index");
            f.target = json_str(&r, "target");
        }
        if let Ok(r) = self.execute("query-memory-size-summary") {
            f.base_memory = json_u64(&r, "base-memory");
        }
        if let Ok(r) = self.execute("query-kvm") {
            f.kvm_enabled = json_bool(&r, "enabled");
        }
        if let Ok(r) = self.execute("query-status") {
            f.status = json_str(&r, "status");
        }
        f
    }

    pub fn quit(&mut self) {
        let _ = writeln!(self.w, "{{\"execute\":\"quit\"}}");
    }
}

/// Memory statistics a guest balloon driver reports (all in MiB; `None` = not reported).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuestStats {
    pub last_update: Option<u64>,
    pub total_mb: Option<u64>,
    pub free_mb: Option<u64>,
    pub available_mb: Option<u64>,
}

/// Parses a `qom-get guest-stats` reply. QEMU reports unavailable counters as 2^64-1.
pub fn parse_guest_stats(reply: &str) -> GuestStats {
    let mb = |k: &str| json_u64(reply, k).filter(|v| *v != u64::MAX).map(|v| v >> 20);
    GuestStats { last_update: json_u64(reply, "last-update").filter(|v| *v > 0), total_mb: mb("stat-total-memory"), free_mb: mb("stat-free-memory"), available_mb: mb("stat-available-memory") }
}

/// Position just after `"key"` `:` and any whitespace.
fn after_key<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{}\"", key);
    let i = s.find(&pat)? + pat.len();
    let rest = s[i..].trim_start();
    Some(rest.strip_prefix(':')?.trim_start())
}

pub fn json_u64(s: &str, key: &str) -> Option<u64> {
    let v = after_key(s, key)?;
    let end = v.find(|c: char| !c.is_ascii_digit()).unwrap_or(v.len());
    v[..end].parse().ok()
}

pub fn json_i64(s: &str, key: &str) -> Option<i64> {
    let v = after_key(s, key)?;
    let end = v.char_indices().find(|(i, c)| !(c.is_ascii_digit() || (*i == 0 && *c == '-'))).map(|(i, _)| i).unwrap_or(v.len());
    v[..end].parse().ok()
}

pub fn json_bool(s: &str, key: &str) -> Option<bool> {
    let v = after_key(s, key)?;
    if v.starts_with("true") {
        Some(true)
    } else if v.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

pub fn json_str(s: &str, key: &str) -> Option<String> {
    let v = after_key(s, key)?.strip_prefix('"')?;
    Some(v[..v.find('"')?].to_string())
}

pub fn json_count(s: &str, key: &str) -> usize {
    s.matches(&format!("\"{}\"", key)).count()
}

#[cfg(test)]
mod tests {
    use super::*;
    // Reply shapes as documented for QEMU's QMP (note the spaces after ':' and ',').
    const CPUS: &str = r#"{"return": [{"cpu-index": 0, "qom-path": "/machine/unattached/device[0]", "thread-id": 4242, "target": "aarch64"}, {"cpu-index": 1, "qom-path": "/machine/unattached/device[1]", "thread-id": 4243, "target": "aarch64"}]}"#;
    #[test]
    fn guest_stats_parse() {
        let r = r#"{"return": {"last-update": 1700000000, "stats": {"stat-swap-in": 0, "stat-free-memory": 209715200, "stat-total-memory": 1073741824, "stat-available-memory": 524288000}}}"#;
        let g = parse_guest_stats(r);
        assert_eq!((g.total_mb, g.free_mb, g.available_mb, g.last_update), (Some(1024), Some(200), Some(500), Some(1700000000)));
        // driver without a counter: 2^64-1; never polled yet: last-update 0
        let r = r#"{"return": {"last-update": 0, "stats": {"stat-free-memory": 18446744073709551615, "stat-total-memory": 1073741824}}}"#;
        let g = parse_guest_stats(r);
        assert_eq!((g.free_mb, g.available_mb, g.last_update, g.total_mb), (None, None, None, Some(1024)));
    }

    #[test]
    fn scanners() {
        assert_eq!(json_count(CPUS, "cpu-index"), 2);
        assert_eq!(json_str(CPUS, "target").as_deref(), Some("aarch64"));
        assert_eq!(json_u64(r#"{"return": {"base-memory": 536870912, "plugged-memory": 0}}"#, "base-memory"), Some(536870912));
        assert_eq!(json_u64(r#"{"return":{"base-memory":1073741824}}"#, "base-memory"), Some(1073741824));
        assert_eq!(json_bool(r#"{"return": {"enabled": true, "present": true}}"#, "enabled"), Some(true));
        assert_eq!(json_bool(r#"{"return": {"enabled": false}}"#, "enabled"), Some(false));
        assert_eq!(json_str(r#"{"return": {"status": "running", "running": true}}"#, "status").as_deref(), Some("running"));
        assert_eq!(json_u64("{}", "x"), None);
    }
}
