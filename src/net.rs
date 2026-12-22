//! ArmBox 0.8.1: `armbox net` - does THIS process have working DNS and internet? Written after a real-device report
//! (Alpine under proot: "DNS: non-recoverable failure"): the Android app had no INTERNET permission, which makes every
//! socket fail with EPERM/EACCES. The test runs in the same process/UID that proot uses, so its result applies to the guest.
use std::io::ErrorKind;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::Duration;

/// DNS query (A record, recursion desired) for `name`, with transaction id `id`.
pub fn build_query(id: u16, name: &str) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.').filter(|l| !l.is_empty()) {
        q.push(label.len().min(63) as u8);
        q.extend_from_slice(&label.as_bytes()[..label.len().min(63)]);
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}

/// Is `resp` a successful answer to the query with id `id`? Ok(number of answers) or why not.
pub fn check_response(id: u16, resp: &[u8]) -> Result<u16, String> {
    if resp.len() < 12 {
        return Err("reply too short".into());
    }
    if u16::from_be_bytes([resp[0], resp[1]]) != id {
        return Err("reply id does not match".into());
    }
    if resp[2] & 0x80 == 0 {
        return Err("not a response".into());
    }
    match resp[3] & 0x0f {
        0 => {}
        2 => return Err("server failure (SERVFAIL)".into()),
        3 => return Err("name does not exist (NXDOMAIN)".into()),
        5 => return Err("query refused".into()),
        c => return Err(format!("DNS error code {}", c)),
    }
    let n = u16::from_be_bytes([resp[6], resp[7]]);
    if n == 0 { Err("no answers".into()) } else { Ok(n) }
}

/// Human explanation of a socket error. EPERM/EACCES on Android means the app lacks the INTERNET permission.
pub fn explain(e: &std::io::Error) -> String {
    match e.kind() {
        ErrorKind::PermissionDenied => format!("{} - the process is not allowed to use the network (on Android: the app needs the INTERNET permission; in a sandbox: network is blocked)", e),
        ErrorKind::TimedOut | ErrorKind::WouldBlock => "no reply (timeout) - the server is unreachable or a firewall drops the packets".to_string(),
        ErrorKind::ConnectionRefused => format!("{} - reachable but nothing listens", e),
        _ => match e.raw_os_error() {
            Some(101) => format!("{} - no route: the device has no network (airplane mode / no Wi-Fi or data)", e),
            Some(113) => format!("{} - no route to host", e),
            _ => e.to_string(),
        },
    }
}

/// Nameserver addresses from resolv.conf text (IPv4/IPv6 literals).
pub fn nameservers(text: &str) -> Vec<String> {
    text.lines().filter_map(|l| l.trim().strip_prefix("nameserver")).map(|r| r.trim().to_string()).filter(|r| !r.is_empty() && !r.starts_with('#')).collect()
}

/// resolv.conf content a guest can really use: at least one non-loopback nameserver.
pub fn usable_resolv(text: &str) -> bool {
    nameservers(text).iter().any(|n| !(n.starts_with("127.") || n == "::1" || n == "0.0.0.0"))
}

pub struct Probe {
    pub what: String,
    pub ok: bool,
    pub detail: String,
}

fn dns_probe(server: &str, name: &str, timeout: Duration) -> Probe {
    let what = format!("DNS {} -> {}", server, name);
    let addr: SocketAddr = match (server, 53).to_socket_addrs().ok().and_then(|mut a| a.next()) {
        Some(a) => a,
        None => return Probe { what, ok: false, detail: "bad server address".into() },
    };
    let bind = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let id = (std::process::id() as u16) ^ 0x5a5a;
    let r = (|| -> Result<u16, String> {
        let s = UdpSocket::bind(bind).map_err(|e| explain(&e))?;
        s.set_read_timeout(Some(timeout)).ok();
        s.send_to(&build_query(id, name), addr).map_err(|e| explain(&e))?;
        let mut buf = [0u8; 512];
        let (n, _) = s.recv_from(&mut buf).map_err(|e| explain(&e))?;
        check_response(id, &buf[..n])
    })();
    match r {
        Ok(n) => Probe { what, ok: true, detail: format!("{} answer(s)", n) },
        Err(e) => Probe { what, ok: false, detail: e },
    }
}

fn tcp_probe(addr: &str, timeout: Duration) -> Probe {
    let what = format!("TCP connect {}", addr);
    let a = match addr.to_socket_addrs().ok().and_then(|mut a| a.next()) {
        Some(a) => a,
        None => return Probe { what, ok: false, detail: "bad address".into() },
    };
    match TcpStream::connect_timeout(&a, timeout) {
        Ok(_) => Probe { what, ok: true, detail: "connected".into() },
        Err(e) => Probe { what, ok: false, detail: explain(&e) },
    }
}

/// Runs the probes. `servers`: extra nameservers to try first.
pub fn run_probes(servers: &[String], timeout: Duration) -> Vec<Probe> {
    let mut v = vec![];
    let mut ns: Vec<String> = servers.to_vec();
    ns.extend(nameservers(&std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default()));
    for d in ["1.1.1.1", "8.8.8.8"] {
        ns.push(d.into());
    }
    ns.dedup();
    for s in ns.iter().take(5) {
        v.push(dns_probe(s, "example.com", timeout));
    }
    v.push(tcp_probe("1.1.1.1:443", timeout));
    v.push(tcp_probe("8.8.8.8:53", timeout));
    v
}

pub fn verdict(p: &[Probe]) -> (bool, String) {
    let dns = p.iter().any(|x| x.what.starts_with("DNS") && x.ok);
    let tcp = p.iter().any(|x| x.what.starts_with("TCP") && x.ok);
    let denied = p.iter().any(|x| x.detail.contains("not allowed to use the network"));
    match (dns, tcp) {
        (true, true) => (true, "network OK: DNS and TCP work for this process (and therefore for proot guests)".into()),
        _ if denied => (false, "network BLOCKED for this process: Android denies sockets without the INTERNET permission (reinstall the 0.8.1+ APK). Not a DNS problem inside the guest".into()),
        (false, true) => (false, "TCP works but DNS does not: the DNS servers are unreachable; set another one with `armbox proot config NAME dns=1` and edit /etc/resolv.conf".into()),
        (true, false) => (false, "DNS works but TCP connections fail (firewall, captive portal or VPN?)".into()),
        (false, false) => (false, "no network at all from this process: check Wi-Fi/mobile data, airplane mode, VPN/private DNS".into()),
    }
}

pub fn net_cmd(a: &mut Vec<String>) -> Result<i32, String> {
    let timeout = crate::cli::take(a, "--timeout")?.map(|s| s.parse::<u64>().map_err(|_| "--timeout must be seconds".to_string())).transpose()?.unwrap_or(3);
    let mut servers = vec![];
    while let Some(s) = crate::cli::take(a, "--dns")? {
        servers.push(s);
    }
    let p = run_probes(&servers, Duration::from_secs(timeout.clamp(1, 30)));
    for x in &p {
        println!("{:<4} {:<32} {}", if x.ok { "ok" } else { "FAIL" }, x.what, x.detail);
    }
    let (ok, msg) = verdict(&p);
    println!("{}", msg);
    Ok(if ok { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_layout_and_response_checks() {
        let q = build_query(0x1234, "example.com");
        assert_eq!(&q[..4], &[0x12, 0x34, 1, 0]);
        assert_eq!(&q[12..], b"\x07example\x03com\x00\x00\x01\x00\x01");
        let mut r = q.clone();
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 1;
        assert_eq!(check_response(0x1234, &r), Ok(1));
        assert!(check_response(0x9999, &r).unwrap_err().contains("id"));
        r[7] = 0;
        assert!(check_response(0x1234, &r).unwrap_err().contains("no answers"));
        r[3] = 0x83;
        assert!(check_response(0x1234, &r).unwrap_err().contains("NXDOMAIN"));
        assert!(check_response(1, &[0; 5]).is_err());
    }

    #[test]
    fn resolv_conf_usability() {
        assert!(!usable_resolv(""));
        assert!(!usable_resolv("# nothing\n"));
        assert!(!usable_resolv("nameserver 127.0.0.11\n"));
        assert!(!usable_resolv("nameserver ::1\n"));
        assert!(usable_resolv("search lan\nnameserver 127.0.0.1\nnameserver 192.168.1.1\n"));
        assert_eq!(nameservers("nameserver 1.1.1.1\n  nameserver 8.8.8.8 \noptions x\n"), vec!["1.1.1.1", "8.8.8.8"]);
    }

    #[test]
    fn permission_denied_is_explained_as_missing_internet_permission() {
        let e = std::io::Error::from_raw_os_error(13);
        assert!(explain(&e).contains("INTERNET permission"));
        let p = vec![Probe { what: "DNS 1.1.1.1 -> example.com".into(), ok: false, detail: explain(&e) }, Probe { what: "TCP connect 1.1.1.1:443".into(), ok: false, detail: explain(&e) }];
        let (ok, m) = verdict(&p);
        assert!(!ok && m.contains("INTERNET permission") && m.contains("Not a DNS problem"));
        let t = std::io::Error::from_raw_os_error(101);
        assert!(explain(&t).contains("no network"));
    }

    #[test]
    fn verdicts() {
        let ok = |w: &str| Probe { what: w.into(), ok: true, detail: String::new() };
        let bad = |w: &str| Probe { what: w.into(), ok: false, detail: "no reply (timeout)".into() };
        assert!(verdict(&[ok("DNS a"), ok("TCP b")]).0);
        assert!(verdict(&[bad("DNS a"), ok("TCP b")]).1.contains("TCP works but DNS"));
        assert!(verdict(&[ok("DNS a"), bad("TCP b")]).1.contains("DNS works but TCP"));
        assert!(verdict(&[bad("DNS a"), bad("TCP b")]).1.contains("no network at all"));
    }

    #[test]
    fn dns_probe_against_a_local_fake_server() {
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        // the probe always uses port 53; exercise query/response plumbing through the same helpers instead
        let port = srv.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let mut b = [0u8; 512];
            let (n, from) = srv.recv_from(&mut b).unwrap();
            let mut r = b[..n].to_vec();
            r[2] = 0x81;
            r[3] = 0x80;
            r[7] = 2;
            srv.send_to(&r, from).unwrap();
        });
        let c = UdpSocket::bind("127.0.0.1:0").unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        c.send_to(&build_query(77, "example.com"), ("127.0.0.1", port)).unwrap();
        let mut b = [0u8; 512];
        let (n, _) = c.recv_from(&mut b).unwrap();
        assert_eq!(check_response(77, &b[..n]), Ok(2));
        h.join().unwrap();
    }
}
