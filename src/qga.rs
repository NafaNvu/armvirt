//! QEMU Guest Agent client (`armbox guest ...`): ping, guest information, file transfer, command execution.
//!
//! Protocol: line-delimited JSON over the virtio-serial socket that `agent = true` creates (`qga.sock` in the VM
//! directory). The agent (package `qemu-guest-agent`) must run inside the guest. Not validated against a real
//! guest in the development environment; exercised against `tests/fake/fake_qga.py`, which implements the
//! documented commands.
use crate::b64;
use crate::diag::json_str as jesc;
use crate::qmp::{json_bool, json_str, json_u64};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

pub const CHUNK: usize = 192 * 1024;

pub struct Qga {
    w: UnixStream,
    r: BufReader<UnixStream>,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct GuestInfo {
    pub agent_version: Option<String>,
    pub commands: usize,
    pub os_name: Option<String>,
    pub os_pretty: Option<String>,
    pub os_version: Option<String>,
    pub kernel: Option<String>,
    pub machine: Option<String>,
    pub hostname: Option<String>,
    pub time_ns: Option<u64>,
    /// (interface, IPv4 addresses)
    pub interfaces: Vec<(String, Vec<String>)>,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct ExecResult {
    pub exit_code: i64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Qga {
    pub fn connect(path: &Path, timeout: Duration) -> Result<Qga, String> {
        let s = UnixStream::connect(path).map_err(|e| format!("cannot connect to the guest-agent socket {}: {} (is the VM running with agent=true?)", path.display(), e))?;
        s.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
        s.set_write_timeout(Some(timeout)).map_err(|e| e.to_string())?;
        let r = BufReader::new(s.try_clone().map_err(|e| e.to_string())?);
        let mut q = Qga { w: s, r };
        q.sync()?;
        Ok(q)
    }

    fn line(&mut self) -> Result<String, String> {
        let mut l = String::new();
        match self.r.read_line(&mut l) {
            Ok(0) => Err("guest-agent connection closed".into()),
            Ok(_) => Ok(l),
            Err(e) => Err(format!("no answer from the guest agent ({}): is qemu-guest-agent running in the guest?", e)),
        }
    }

    /// Resynchronise the channel (discards stale replies left by an earlier, interrupted client).
    fn sync(&mut self) -> Result<(), String> {
        let id = std::process::id() ^ 0x5a5a_0000;
        writeln!(self.w, "{{\"execute\":\"guest-sync\",\"arguments\":{{\"id\":{}}}}}", id).map_err(|e| e.to_string())?;
        for _ in 0..16 {
            let l = self.line()?;
            if json_u64(&l, "return") == Some(id as u64) {
                return Ok(());
            }
        }
        Err("guest agent did not answer guest-sync".into())
    }

    pub fn call(&mut self, cmd: &str, args: Option<&str>) -> Result<String, String> {
        match args {
            Some(a) => writeln!(self.w, "{{\"execute\":\"{}\",\"arguments\":{}}}", cmd, a),
            None => writeln!(self.w, "{{\"execute\":\"{}\"}}", cmd),
        }
        .map_err(|e| e.to_string())?;
        let l = self.line()?;
        if l.contains("\"error\"") {
            return Err(format!("guest agent: {} failed: {}", cmd, json_str(&l, "desc").unwrap_or_else(|| l.trim().to_string())));
        }
        Ok(l)
    }

    pub fn ping(&mut self) -> Result<(), String> {
        self.call("guest-ping", None).map(|_| ())
    }

    pub fn info(&mut self) -> Result<GuestInfo, String> {
        let mut g = GuestInfo::default();
        let i = self.call("guest-info", None)?;
        g.agent_version = json_str(&i, "version");
        g.commands = i.matches("\"name\"").count();
        // optional commands: a guest may not implement them; that is not an error
        if let Ok(o) = self.call("guest-get-osinfo", None) {
            g.os_name = json_str(&o, "name");
            g.os_pretty = json_str(&o, "pretty-name");
            g.os_version = json_str(&o, "version");
            g.kernel = json_str(&o, "kernel-release");
            g.machine = json_str(&o, "machine");
        }
        if let Ok(h) = self.call("guest-get-host-name", None) {
            g.hostname = json_str(&h, "host-name");
        }
        if let Ok(t) = self.call("guest-get-time", None) {
            g.time_ns = json_u64(&t, "return");
        }
        if let Ok(n) = self.call("guest-network-get-interfaces", None) {
            g.interfaces = parse_interfaces(&n);
        }
        Ok(g)
    }

    /// Copies `src` (host) to `guest_path`. Returns bytes sent.
    pub fn push(&mut self, src: &mut dyn Read, guest_path: &str) -> Result<u64, String> {
        let r = self.call("guest-file-open", Some(&format!("{{\"path\":{},\"mode\":\"wb\"}}", jesc(guest_path))))?;
        let h = json_u64(&r, "return").ok_or("guest-file-open returned no handle")?;
        let mut total = 0u64;
        let mut buf = vec![0u8; CHUNK];
        let res = (|| -> Result<(), String> {
            loop {
                let n = src.read(&mut buf).map_err(|e| e.to_string())?;
                if n == 0 {
                    return Ok(());
                }
                let reply = self.call("guest-file-write", Some(&format!("{{\"handle\":{},\"buf-b64\":\"{}\"}}", h, b64::encode(&buf[..n]))))?;
                let wrote = json_u64(&reply, "count").ok_or("guest-file-write returned no count")?;
                if wrote != n as u64 {
                    return Err(format!("guest wrote {} of {} bytes (disk full?)", wrote, n));
                }
                total += n as u64;
            }
        })();
        let closed = self.call("guest-file-close", Some(&format!("{{\"handle\":{}}}", h)));
        res?;
        closed?;
        Ok(total)
    }

    /// Copies `guest_path` to `dst` (host). Returns bytes received.
    pub fn pull(&mut self, guest_path: &str, dst: &mut dyn Write) -> Result<u64, String> {
        let r = self.call("guest-file-open", Some(&format!("{{\"path\":{},\"mode\":\"rb\"}}", jesc(guest_path))))?;
        let h = json_u64(&r, "return").ok_or("guest-file-open returned no handle")?;
        let mut total = 0u64;
        let res = (|| -> Result<(), String> {
            loop {
                let reply = self.call("guest-file-read", Some(&format!("{{\"handle\":{},\"count\":{}}}", h, CHUNK)))?;
                let data = b64::decode(&json_str(&reply, "buf-b64").unwrap_or_default())?;
                dst.write_all(&data).map_err(|e| format!("host write failed: {}", e))?;
                total += data.len() as u64;
                if json_bool(&reply, "eof") == Some(true) || data.is_empty() {
                    return Ok(());
                }
            }
        })();
        let closed = self.call("guest-file-close", Some(&format!("{{\"handle\":{}}}", h)));
        res?;
        closed?;
        Ok(total)
    }

    /// Runs a program in the guest and waits (polling) for it to finish.
    pub fn exec(&mut self, path: &str, args: &[String], timeout: Duration) -> Result<ExecResult, String> {
        let a: Vec<String> = args.iter().map(|x| jesc(x)).collect();
        let r = self.call("guest-exec", Some(&format!("{{\"path\":{},\"arg\":[{}],\"capture-output\":true}}", jesc(path), a.join(","))))?;
        let pid = json_u64(&r, "pid").ok_or("guest-exec returned no pid")?;
        let start = std::time::Instant::now();
        loop {
            let s = self.call("guest-exec-status", Some(&format!("{{\"pid\":{}}}", pid)))?;
            if json_bool(&s, "exited") == Some(true) {
                let dec = |k: &str| b64::decode(&json_str(&s, k).unwrap_or_default());
                let code = crate::qmp::json_i64(&s, "exitcode").unwrap_or(-1);
                return Ok(ExecResult { exit_code: code, stdout: dec("out-data")?, stderr: dec("err-data")? });
            }
            if start.elapsed() > timeout {
                return Err(format!("guest command still running after {:?}", timeout));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

pub fn parse_interfaces(reply: &str) -> Vec<(String, Vec<String>)> {
    let mut out = vec![];
    // every interface object starts with its own "name" key; addresses carry "ip-address-type"
    for chunk in reply.split("{\"name\"").skip(1).chain(reply.split("{\"name\" ").skip(1)) {
        let name = chunk.trim_start_matches([':', ' ']).strip_prefix('"').and_then(|r| r.split('"').next()).unwrap_or("").to_string();
        if name.is_empty() || out.iter().any(|(n, _)| *n == name) {
            continue;
        }
        let mut ips = vec![];
        for a in chunk.split("\"ip-address-type\"").skip(1) {
            let v4 = a.trim_start_matches([':', ' ']).starts_with("\"ipv4\"");
            if let (true, Some(ip)) = (v4, json_str(a, "ip-address")) {
                ips.push(ip);
            }
        }
        out.push((name, ips));
    }
    out
}

pub fn info_text(g: &GuestInfo) -> String {
    let mut s = String::new();
    let mut l = |k: &str, v: &Option<String>| {
        if let Some(v) = v {
            s.push_str(&format!("  {:<12}: {}\n", k, v));
        }
    };
    l("agent", &g.agent_version);
    l("os", &g.os_pretty.clone().or(g.os_name.clone()));
    l("os version", &g.os_version);
    l("kernel", &g.kernel);
    l("machine", &g.machine);
    l("hostname", &g.hostname);
    for (n, ips) in &g.interfaces {
        s.push_str(&format!("  net {:<8}: {}\n", n, if ips.is_empty() { "-".into() } else { ips.join(", ") }));
    }
    s.push_str(&format!("  agent commands: {}\n", g.commands));
    s
}

pub fn guest_cmd(a: &mut Vec<String>) -> Result<i32, String> {
    use crate::cli::{flag, take};
    let verify = flag(a, "--verify");
    let timeout = take(a, "--timeout")?.map(|t| t.parse::<u64>().map_err(|_| "--timeout needs seconds".to_string())).transpose()?.unwrap_or(30);
    if a.len() < 2 {
        return Err("usage: armbox guest <vm> ping | info | exec -- CMD [ARGS..] | push HOST GUEST [--verify] | pull GUEST HOST".into());
    }
    let (name, sub) = (a[0].clone(), a[1].clone());
    let store = crate::store::Store::open()?;
    let cfg = crate::vm::load(&store, &name)?;
    if !cfg.extras.agent {
        return Err(format!("VM '{}' has no guest agent channel: run `armbox devices {} --agent on` (needs a restart)", name, name));
    }
    let sock = crate::integ::sock_path(&store.vm_dir(&name), "qga");
    let mut q = Qga::connect(&sock, Duration::from_secs(timeout))?;
    let rest = &a[2..];
    match sub.as_str() {
        "ping" => {
            q.ping()?;
            println!("guest agent answers");
        }
        "info" => {
            print!("VM '{}' (guest-reported):\n{}", name, info_text(&q.info()?));
        }
        "exec" => {
            let rest: Vec<String> = rest.iter().skip_while(|x| x.as_str() == "--").cloned().collect();
            let (prog, args) = rest.split_first().ok_or("exec needs a program path (absolute path inside the guest)")?;
            let r = q.exec(prog, args, Duration::from_secs(timeout))?;
            let _ = std::io::stdout().write_all(&r.stdout);
            let _ = std::io::stderr().write_all(&r.stderr);
            return Ok(r.exit_code.clamp(0, 255) as i32);
        }
        "push" => {
            let [src, dst] = rest else { return Err("push needs HOST_PATH GUEST_PATH".into()) };
            let mut f = std::fs::File::open(src).map_err(|e| format!("{}: {}", src, e))?;
            let want = crate::sha256::hex_of_reader(&mut std::fs::File::open(src).map_err(|e| e.to_string())?)?;
            let n = q.push(&mut f, dst)?;
            println!("sent {} bytes to {}", n, dst);
            if verify {
                let r = q.exec("/usr/bin/sha256sum", std::slice::from_ref(dst), Duration::from_secs(timeout))?;
                let got = String::from_utf8_lossy(&r.stdout).split_whitespace().next().unwrap_or("").to_string();
                if r.exit_code != 0 || got != want {
                    return Err(format!("verification FAILED: host sha256 {} vs guest {:?} (exit {})", want, got, r.exit_code));
                }
                println!("verified: guest sha256 matches ({})", want);
            }
        }
        "pull" => {
            let [src, dst] = rest else { return Err("pull needs GUEST_PATH HOST_PATH".into()) };
            let tmp = format!("{}.armbox-part", dst);
            let mut f = std::fs::File::create(&tmp).map_err(|e| format!("{}: {}", tmp, e))?;
            match q.pull(src, &mut f) {
                Ok(n) => {
                    drop(f);
                    std::fs::rename(&tmp, dst).map_err(|e| e.to_string())?;
                    println!("received {} bytes into {}", n, dst);
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
            }
        }
        other => return Err(format!("unknown guest subcommand '{}'", other)),
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn interface_parse() {
        let r = r#"{"return":[{"name":"lo","ip-addresses":[{"ip-address-type":"ipv4","ip-address":"127.0.0.1","prefix":8},{"ip-address-type":"ipv6","ip-address":"::1","prefix":128}],"hardware-address":"00:00:00:00:00:00"},{"name":"eth0","ip-addresses":[{"ip-address-type":"ipv4","ip-address":"10.0.2.15","prefix":24}],"hardware-address":"52:54:00:12:34:56"},{"name":"wlan9"}]}"#;
        assert_eq!(parse_interfaces(r), vec![("lo".into(), vec!["127.0.0.1".into()]), ("eth0".into(), vec!["10.0.2.15".into()]), ("wlan9".into(), vec![])]);
    }
}
