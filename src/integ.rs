//! 0.6 guest-integration devices: 9p shared folders, guest agent channel, clipboard (SPICE vdagent), USB, audio,
//! second serial/console channel, extra network modes and port forwards, initial display size.
//!
//! Everything here is *planning*: it turns optional `vm.conf` keys into QEMU arguments and refuses (instead of
//! pretending) when the machine or the installed QEMU cannot provide a feature. With every field at its default the
//! generated command line is byte-identical to 0.5's. None of it has run against a real QEMU/guest in the
//! development environment; see README "ArmBox 0.6".
use crate::config::VmConfig;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub const SECURITY_MODELS: [&str; 4] = ["mapped-xattr", "mapped-file", "passthrough", "none"];
pub const AUDIO_MODES: [&str; 7] = ["off", "null", "alsa", "pa", "pipewire", "sdl", "wav"];

#[derive(Debug, Clone, PartialEq)]
pub struct Share {
    pub host: PathBuf,
    pub tag: String,
    pub readonly: bool,
    pub security: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Forward {
    pub proto: String,
    pub bind: String,
    pub host_port: u16,
    pub guest_port: u16,
}

/// Optional 0.6 settings. `Extras::default()` = nothing requested = 0.5 behaviour.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Extras {
    pub shares: Vec<Share>,
    pub forwards: Vec<Forward>,
    pub agent: bool,
    pub clipboard: bool,
    pub usb: bool,
    pub usb_host: Vec<(u16, u16)>,
    /// "" or "off" = no audio device.
    pub audio: String,
    /// "" = none; `tcp:PORT` (127.0.0.1 only) or `unix` (socket in the VM directory).
    pub serial2: String,
    pub display: Option<(u32, u32)>,
    /// 0.9: show the guest screen on a local VNC server (127.0.0.1:PORT, PORT >= 5900); implies a virtio-gpu + USB keyboard/tablet.
    pub vnc: Option<u16>,
    pub mac: Option<String>,
    /// Keep a QMP control socket for this VM (needed by `suspend`/`resume`; balloon VMs already have one).
    pub qmp: bool,
}

impl Extras {
    pub fn is_default(&self) -> bool {
        *self == Extras::default()
    }
    pub fn audio_on(&self) -> bool {
        !self.audio.is_empty() && self.audio != "off"
    }
    /// Features that need virtio/PCI devices (the `virt` machine); Raspberry Pi boards have none.
    pub fn needs_virt(&self) -> Vec<&'static str> {
        let mut v = vec![];
        if !self.shares.is_empty() {
            v.push("shared folders (9p)");
        }
        if self.agent {
            v.push("guest agent");
        }
        if self.clipboard {
            v.push("clipboard");
        }
        if self.usb {
            v.push("USB controller");
        }
        if self.audio_on() {
            v.push("audio");
        }
        if !self.serial2.is_empty() {
            v.push("second serial channel");
        }
        if self.display.is_some() {
            v.push("display size");
        }
        if self.vnc.is_some() {
            v.push("VNC display");
        }
        v
    }

    pub fn to_lines(&self) -> Vec<(String, String)> {
        let mut v = vec![];
        for (i, s) in self.shares.iter().enumerate() {
            v.push((format!("share.{}", i), format!("{}|{}|{}|{}", s.host.display(), s.tag, if s.readonly { "ro" } else { "rw" }, s.security)));
        }
        for (i, f) in self.forwards.iter().enumerate() {
            v.push((format!("forward.{}", i), format!("{}|{}|{}|{}", f.proto, f.bind, f.host_port, f.guest_port)));
        }
        if self.agent {
            v.push(("agent".into(), "true".into()));
        }
        if self.clipboard {
            v.push(("clipboard".into(), "true".into()));
        }
        if self.usb {
            v.push(("usb".into(), "true".into()));
        }
        for (i, (vid, pid)) in self.usb_host.iter().enumerate() {
            v.push((format!("usb_host.{}", i), format!("{:04x}:{:04x}", vid, pid)));
        }
        if self.audio_on() {
            v.push(("audio".into(), self.audio.clone()));
        }
        if !self.serial2.is_empty() {
            v.push(("serial2".into(), self.serial2.clone()));
        }
        if let Some((w, h)) = self.display {
            v.push(("display".into(), format!("{}x{}", w, h)));
        }
        if let Some(p) = self.vnc {
            v.push(("vnc".into(), p.to_string()));
        }
        if let Some(m) = &self.mac {
            v.push(("mac".into(), m.clone()));
        }
        if self.qmp {
            v.push(("qmp".into(), "true".into()));
        }
        v
    }

    pub fn parse(m: &HashMap<String, String>) -> Result<Extras, String> {
        let mut e = Extras::default();
        for i in 0.. {
            let Some(v) = m.get(&format!("share.{}", i)) else { break };
            let p: Vec<&str> = v.split('|').collect();
            if p.len() != 4 {
                return Err(format!("share.{}: expected path|tag|ro|security", i));
            }
            e.shares.push(Share { host: PathBuf::from(p[0]), tag: p[1].into(), readonly: p[2] == "ro", security: p[3].into() });
        }
        for i in 0.. {
            let Some(v) = m.get(&format!("forward.{}", i)) else { break };
            let p: Vec<&str> = v.split('|').collect();
            if p.len() != 4 {
                return Err(format!("forward.{}: expected proto|bind|host_port|guest_port", i));
            }
            let port = |s: &str| s.parse::<u16>().map_err(|_| format!("forward.{}: bad port '{}'", i, s));
            e.forwards.push(Forward { proto: p[0].into(), bind: p[1].into(), host_port: port(p[2])?, guest_port: port(p[3])? });
        }
        let t = |k: &str| m.get(k).map(|v| v == "true").unwrap_or(false);
        e.agent = t("agent");
        e.clipboard = t("clipboard");
        e.usb = t("usb");
        for i in 0.. {
            let Some(v) = m.get(&format!("usb_host.{}", i)) else { break };
            e.usb_host.push(parse_usb_id(v)?);
        }
        e.audio = m.get("audio").cloned().unwrap_or_default();
        e.serial2 = m.get("serial2").cloned().unwrap_or_default();
        if let Some(d) = m.get("display") {
            e.display = Some(parse_display(d)?);
        }
        if let Some(v) = m.get("vnc") {
            e.vnc = Some(v.parse().map_err(|_| format!("vnc: bad port '{}'", v))?);
        }
        e.mac = m.get("mac").cloned();
        e.qmp = t("qmp");
        Ok(e)
    }

    pub fn validate(&self, net: &str, ssh_port: Option<u16>) -> Result<(), String> {
        let mut tags = std::collections::HashSet::new();
        for s in &self.shares {
            if !valid_tag(&s.tag) {
                return Err(format!("share tag '{}' must be 1-31 characters of [A-Za-z0-9_-]", s.tag));
            }
            if !tags.insert(&s.tag) {
                return Err(format!("duplicate share tag '{}'", s.tag));
            }
            let h = s.host.to_string_lossy();
            if !s.host.is_absolute() || h.contains('|') || h.contains('\n') {
                return Err(format!("share path '{}' must be absolute and must not contain '|' or newlines", h));
            }
            if !SECURITY_MODELS.contains(&s.security.as_str()) {
                return Err(format!("share security must be one of {}", SECURITY_MODELS.join("|")));
            }
        }
        let mut ports = std::collections::HashSet::new();
        if !self.forwards.is_empty() && net != "user" {
            return Err("port forwards need net=user (NAT); bridge/tap guests are reachable directly".into());
        }
        for f in &self.forwards {
            if f.proto != "tcp" && f.proto != "udp" {
                return Err(format!("forward protocol must be tcp|udp, got '{}'", f.proto));
            }
            if f.host_port == 0 || f.guest_port == 0 {
                return Err("forward ports must be 1-65535".into());
            }
            if f.bind.parse::<std::net::Ipv4Addr>().is_err() {
                return Err(format!("forward bind address '{}' must be an IPv4 address", f.bind));
            }
            if !ports.insert((f.proto.clone(), f.host_port)) || (f.proto == "tcp" && Some(f.host_port) == ssh_port) {
                return Err(format!("host {} port {} is forwarded twice (ssh_port counts)", f.proto, f.host_port));
            }
        }
        if !self.usb_host.is_empty() && !self.usb {
            return Err("usb_host needs usb = true".into());
        }
        if !self.audio.is_empty() && !AUDIO_MODES.contains(&self.audio.as_str()) {
            return Err(format!("audio must be {}", AUDIO_MODES.join("|")));
        }
        if !self.serial2.is_empty() && self.serial2 != "unix" {
            let ok = self.serial2.strip_prefix("tcp:").and_then(|p| p.parse::<u16>().ok()).map(|p| p > 0).unwrap_or(false);
            if !ok {
                return Err("serial2 must be unix or tcp:PORT".into());
            }
        }
        if let Some((w, h)) = self.display {
            if !(320..=7680).contains(&w) || !(200..=4320).contains(&h) {
                return Err("display must be between 320x200 and 7680x4320".into());
            }
        }
        if let Some(p) = self.vnc {
            if p < 5900 {
                return Err("vnc port must be 5900 or higher (display number = port - 5900)".into());
            }
        }
        if let Some(m) = &self.mac {
            parse_mac(m)?;
        }
        Ok(())
    }
}

pub fn valid_tag(t: &str) -> bool {
    !t.is_empty() && t.len() <= 31 && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

pub fn parse_usb_id(s: &str) -> Result<(u16, u16), String> {
    let (a, b) = s.split_once(':').ok_or("USB id must be VENDOR:PRODUCT (hex, as printed by lsusb)")?;
    let h = |x: &str| u16::from_str_radix(x.trim_start_matches("0x"), 16).map_err(|_| format!("bad USB id '{}'", s));
    Ok((h(a)?, h(b)?))
}

pub fn parse_display(s: &str) -> Result<(u32, u32), String> {
    let (w, h) = s.split_once(['x', 'X']).ok_or("display must be WIDTHxHEIGHT")?;
    Ok((w.parse().map_err(|_| "bad display width")?, h.parse().map_err(|_| "bad display height")?))
}

pub fn parse_mac(s: &str) -> Result<[u8; 6], String> {
    let p: Vec<&str> = s.split(':').collect();
    if p.len() != 6 {
        return Err(format!("MAC '{}' must be six hex pairs separated by ':'", s));
    }
    let mut m = [0u8; 6];
    for (i, x) in p.iter().enumerate() {
        m[i] = u8::from_str_radix(x, 16).map_err(|_| format!("bad MAC '{}'", s))?;
        if x.len() != 2 {
            return Err(format!("bad MAC '{}'", s));
        }
    }
    if m[0] & 1 == 1 {
        return Err("MAC must be unicast (first octet even)".into());
    }
    Ok(m)
}

/// Deterministic locally-administered MAC from a seed (VM name + purpose), QEMU's 52:54:00 prefix.
pub fn mac_from(seed: &str) -> String {
    let h = crate::sha256::hex_of(seed.as_bytes());
    format!("52:54:00:{}:{}:{}", &h[0..2], &h[2..4], &h[4..6])
}

/// `PATH[:TAG][:ro|:rw]` (as given to `armbox devices --add-share`); `index` names an untagged share.
pub fn parse_share_arg(arg: &str, index: usize) -> Result<Share, String> {
    let mut parts: Vec<&str> = arg.split(':').collect();
    let mut readonly = false;
    if matches!(parts.last(), Some(&"ro") | Some(&"rw")) && parts.len() > 1 {
        readonly = parts.pop() == Some("ro");
    }
    let (path, tag) = match parts.len() {
        1 => (parts[0].to_string(), format!("armbox{}", index)),
        2 => (parts[0].to_string(), parts[1].to_string()),
        _ => return Err("share must be PATH[:TAG][:ro|rw] (no ':' inside the path)".into()),
    };
    let host = std::fs::canonicalize(&path).map_err(|e| format!("{}: {}", path, e))?;
    if !host.is_dir() {
        return Err(format!("{} is not a directory", host.display()));
    }
    Ok(Share { host, tag, readonly, security: "mapped-xattr".into() })
}

/// `tcp:8080:80`, `udp:5353:53`, optionally `tcp:0.0.0.0:8080:80` to listen on all host addresses.
pub fn parse_forward_arg(arg: &str) -> Result<Forward, String> {
    let p: Vec<&str> = arg.split(':').collect();
    let port = |s: &str| s.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(|| format!("bad port '{}'", s));
    match p.as_slice() {
        [proto, h, g] => Ok(Forward { proto: proto.to_string(), bind: "127.0.0.1".into(), host_port: port(h)?, guest_port: port(g)? }),
        [proto, bind, h, g] => Ok(Forward { proto: proto.to_string(), bind: bind.to_string(), host_port: port(h)?, guest_port: port(g)? }),
        _ => Err("forward must be PROTO:HOSTPORT:GUESTPORT or PROTO:BINDADDR:HOSTPORT:GUESTPORT".into()),
    }
}

/// Valid `net` values: `user` (NAT), `none`, `bridge=NAME` (QEMU bridge helper), `tap=NAME` (existing tap device).
pub fn valid_net(net: &str) -> bool {
    let name = |n: &str| !n.is_empty() && n.len() <= 15 && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-');
    net == "user" || net == "none" || net.strip_prefix("bridge=").map(name).unwrap_or(false) || net.strip_prefix("tap=").map(name).unwrap_or(false)
}

/// Unix-socket path for a per-VM channel (`qga`, `spice`, `serial2`); long VM paths fall back to a stable temp name.
pub fn sock_path(vm_dir: &Path, what: &str) -> PathBuf {
    let p = vm_dir.join(format!("{}.sock", what));
    if p.as_os_str().len() < 100 {
        p
    } else {
        let h = crate::sha256::hex_of(vm_dir.to_string_lossy().as_bytes());
        std::env::temp_dir().join(format!("armbox-{}-{}.sock", what, &h[..16]))
    }
}

/// What the installed QEMU can do. `known = false` (probe produced nothing) disables gating: QEMU's own error
/// message is then what the user sees.
#[derive(Debug, Clone, Default)]
pub struct QemuCaps {
    pub known: bool,
    pub devices: Vec<String>,
    pub spice: bool,
}

pub fn probe_qemu(bin: &Path) -> QemuCaps {
    let devices = crate::backend::run_capture(bin, &["-device", "help"]).map(|t| crate::backend::qemu::parse_device_help(&t)).unwrap_or_default();
    let spice = crate::backend::run_capture(bin, &["-help"]).map(|t| t.contains("-spice")).unwrap_or(false);
    QemuCaps { known: !devices.is_empty(), devices, spice }
}

fn esc(p: &Path) -> String {
    p.display().to_string().replace(',', ",,")
}

#[derive(Debug, Default)]
pub struct Planned {
    pub args: Vec<String>,
    pub warnings: Vec<String>,
}

/// Networking arguments. With default extras and net=user/none this reproduces 0.5 exactly.
pub fn net_args(c: &VmConfig, raspi: bool) -> Vec<String> {
    if c.net == "none" {
        return vec![];
    }
    let netdev = if c.net == "user" {
        let mut f = c.ssh_port.map(|p| format!(",hostfwd=tcp::{}-:22", p)).unwrap_or_default();
        for x in &c.extras.forwards {
            f.push_str(&format!(",hostfwd={}:{}:{}-:{}", x.proto, x.bind, x.host_port, x.guest_port));
        }
        format!("user,id=net0{}", f)
    } else if let Some(br) = c.net.strip_prefix("bridge=") {
        format!("bridge,id=net0,br={}", br)
    } else {
        format!("tap,id=net0,ifname={},script=no,downscript=no", c.net.strip_prefix("tap=").unwrap_or(""))
    };
    let mac = c.extras.mac.as_ref().map(|m| format!(",mac={}", m)).unwrap_or_default();
    let dev = if raspi { format!("usb-net,netdev=net0{}", mac) } else { format!("virtio-net-pci,netdev=net0{}{}", mac, if std::env::var_os("ARMBOX_QEMU_NOROM").is_some() { ",romfile=" } else { "" }) };
    vec!["-netdev".into(), netdev, "-device".into(), dev]
}

/// Device arguments for the 0.6 features (everything except networking and the display size, which are applied
/// where those arguments are built). Empty for default extras.
pub fn qemu_plan(c: &VmConfig, vm_dir: &Path, raspi: bool, caps: &QemuCaps) -> Result<Planned, String> {
    let e = &c.extras;
    let mut p = Planned::default();
    if e.is_default() && c.net == "user" || e.is_default() && c.net == "none" {
        return Ok(p);
    }
    if raspi {
        let bad = e.needs_virt();
        if !bad.is_empty() {
            return Err(format!("{} not available on the {} machine (it has no virtio/PCI bus); use machine 'virt', which exists for AArch64 and ARMv7 guests only", bad.join(", "), c.machine));
        }
        if !e.usb_host.is_empty() {
            return Err("USB host passthrough is not available on Raspberry Pi machines".into());
        }
        return Ok(p);
    }
    let need = |dev: &str, what: &str| -> Result<(), String> {
        if caps.known && !caps.devices.iter().any(|d| d == dev) {
            Err(format!("{} needs the QEMU device '{}', which this QEMU build does not have", what, dev))
        } else {
            Ok(())
        }
    };
    let mut push = |xs: &[String]| p.args.extend(xs.iter().cloned());
    let s = |x: &str| x.to_string();
    for (i, sh) in e.shares.iter().enumerate() {
        need("virtio-9p-pci", "shared folders")?;
        if !sh.host.is_dir() {
            return Err(format!("shared folder {} does not exist", sh.host.display()));
        }
        push(&[s("-fsdev"), format!("local,id=fs{},path={},security_model={}{}", i, esc(&sh.host), sh.security, if sh.readonly { ",readonly=on" } else { "" })]);
        push(&[s("-device"), format!("virtio-9p-pci,fsdev=fs{},mount_tag={}", i, sh.tag)]);
        if sh.security == "passthrough" {
            p.warnings.push(format!("share '{}': security_model=passthrough needs QEMU to run as root to keep guest ownership", sh.tag));
        }
    }
    if !e.shares.is_empty() {
        p.warnings.push(format!("shared folders use 9p (virtfs): mount in the guest with `mount -t 9p -o trans=virtio,version=9p2000.L TAG /mnt` (guest needs 9p/virtio support; tags: {})", e.shares.iter().map(|x| x.tag.as_str()).collect::<Vec<_>>().join(", ")));
    }
    let serial_bus = e.agent || e.clipboard || !e.serial2.is_empty();
    if serial_bus {
        need("virtio-serial-pci", "the guest agent / clipboard / serial channel")?;
        push(&[s("-device"), s("virtio-serial-pci,id=vser0")]);
    }
    if e.agent {
        need("virtserialport", "the guest agent")?;
        push(&[s("-chardev"), format!("socket,id=armbox-qga,path={},server=on,wait=off", esc(&sock_path(vm_dir, "qga")))]);
        push(&[s("-device"), s("virtserialport,chardev=armbox-qga,name=org.qemu.guest_agent.0")]);
        p.warnings.push("guest agent: needs qemu-guest-agent running in the guest (package 'qemu-guest-agent'); `armbox guest <vm> ping` tells whether it answers".into());
    }
    if e.clipboard {
        if !c.graphics {
            return Err("clipboard sharing needs graphics (the SPICE agent works through the display); enable graphics on this VM".into());
        }
        if caps.known && !caps.spice {
            return Err("clipboard sharing needs a QEMU built with SPICE (-spice); this build has none".into());
        }
        push(&[s("-spice"), format!("unix=on,addr={},disable-ticketing=on", esc(&sock_path(vm_dir, "spice")))]);
        push(&[s("-chardev"), s("spicevmc,id=vdagent,name=vdagent")]);
        push(&[s("-device"), s("virtserialport,chardev=vdagent,name=com.redhat.spice.0")]);
        p.warnings.push("clipboard: needs spice-vdagent in the guest AND a SPICE client (e.g. remote-viewer) connected to the spice socket in the VM directory; ArmBox ships no client".into());
    }
    if !e.serial2.is_empty() {
        need("virtconsole", "the second serial channel")?;
        let ch = if e.serial2 == "unix" { format!("socket,id=ser2,path={},server=on,wait=off", esc(&sock_path(vm_dir, "serial2"))) } else { format!("socket,id=ser2,host=127.0.0.1,port={},server=on,wait=off", &e.serial2[4..]) };
        push(&[s("-chardev"), ch]);
        push(&[s("-device"), s("virtconsole,chardev=ser2")]);
        p.warnings.push("serial2: appears in the guest as /dev/hvc0 (virtio-console; needs the virtio_console driver)".into());
    }
    if e.usb {
        need("qemu-xhci", "USB")?;
        push(&[s("-device"), s("qemu-xhci,id=usb0"), s("-device"), s("usb-kbd,bus=usb0.0"), s("-device"), s("usb-tablet,bus=usb0.0")]);
        for (v, pid) in &e.usb_host {
            need("usb-host", "USB host passthrough")?;
            push(&[s("-device"), format!("usb-host,bus=usb0.0,vendorid=0x{:04x},productid=0x{:04x}", v, pid)]);
        }
        if !e.usb_host.is_empty() {
            p.warnings.push("usb_host: the host user needs permission on the USB device node (udev rule / root); QEMU detaches the device from the host while the VM runs".into());
        }
    }
    if e.audio_on() {
        need("ich9-intel-hda", "audio")?;
        need("hda-duplex", "audio")?;
        let drv = if e.audio == "null" {
            "none,id=armbox-snd".to_string()
        } else if e.audio == "wav" {
            format!("wav,id=armbox-snd,path={}", esc(&vm_dir.join("audio.wav")))
        } else {
            format!("{},id=armbox-snd", e.audio)
        };
        push(&[s("-audiodev"), drv, s("-device"), s("ich9-intel-hda,id=hda0"), s("-device"), s("hda-duplex,audiodev=armbox-snd")]);
    }
    Ok(p)
}

/// Appends `,xres=W,yres=H` to a virtio-gpu device string. Returns whether one was found.
pub fn apply_display(args: &mut [String], size: (u32, u32)) -> bool {
    let mut hit = false;
    for a in args.iter_mut() {
        if a.starts_with("virtio-gpu") && !a.contains("xres=") {
            a.push_str(&format!(",xres={},yres={}", size.0, size.1));
            hit = true;
        }
    }
    hit
}

/// `armbox devices <vm> [options]`: show or change the 0.6 device set of a stopped VM.
pub fn devices_cmd(a: &mut Vec<String>) -> Result<i32, String> {
    use crate::cli::{flag, take};
    let take_all = |a: &mut Vec<String>, k: &str| -> Result<Vec<String>, String> {
        let mut v = vec![];
        while let Some(x) = take(a, k)? {
            v.push(x);
        }
        Ok(v)
    };
    let add_share = take_all(a, "--add-share")?;
    let rm_share = take_all(a, "--remove-share")?;
    let add_fwd = take_all(a, "--add-forward")?;
    let rm_fwd = take_all(a, "--remove-forward")?;
    let add_usb = take_all(a, "--add-usb-host")?;
    let rm_usb = take_all(a, "--remove-usb-host")?;
    let (qmp, agent, clip, usb) = (take(a, "--qmp")?, take(a, "--agent")?, take(a, "--clipboard")?, take(a, "--usb")?);
    let (audio, serial2, display, net, mac) = (take(a, "--audio")?, take(a, "--serial2")?, take(a, "--display")?, take(a, "--net")?, take(a, "--mac")?);
    let vnc = take(a, "--vnc")?;
    let _ = flag(a, "--show");
    let name = a.first().cloned().ok_or("devices needs a VM name")?;
    let store = crate::store::Store::open()?;
    let mut cfg = crate::vm::load(&store, &name)?;
    let changing = !(add_share.is_empty() && rm_share.is_empty() && add_fwd.is_empty() && rm_fwd.is_empty() && add_usb.is_empty() && rm_usb.is_empty()) || [&qmp, &agent, &clip, &usb, &audio, &serial2, &display, &net, &mac, &vnc].iter().any(|o| o.is_some());
    if changing {
        let dir = store.vm_dir(&name);
        if crate::monitor::running_pid(&dir, &name).is_some() {
            return Err(format!("VM '{}' is running: stop it first (device changes apply at the next start)", name));
        }
        let onoff = |v: &Option<String>, cur: bool, k: &str| -> Result<bool, String> {
            match v.as_deref() {
                None => Ok(cur),
                Some("on") | Some("true") => Ok(true),
                Some("off") | Some("false") => Ok(false),
                Some(x) => Err(format!("{} takes on|off, got '{}'", k, x)),
            }
        };
        let e = &mut cfg.extras;
        for s in &add_share {
            let n = e.shares.len();
            let sh = parse_share_arg(s, n)?;
            e.shares.push(sh);
        }
        for t in &rm_share {
            let n = e.shares.len();
            e.shares.retain(|x| &x.tag != t);
            if e.shares.len() == n {
                return Err(format!("no share with tag '{}'", t));
            }
        }
        for f in &add_fwd {
            e.forwards.push(parse_forward_arg(f)?);
        }
        for p in &rm_fwd {
            let port: u16 = p.parse().map_err(|_| format!("bad port '{}'", p))?;
            let n = e.forwards.len();
            e.forwards.retain(|x| x.host_port != port);
            if e.forwards.len() == n {
                return Err(format!("no forward on host port {}", port));
            }
        }
        for u in &add_usb {
            e.usb_host.push(parse_usb_id(u)?);
        }
        for u in &rm_usb {
            let id = parse_usb_id(u)?;
            e.usb_host.retain(|x| *x != id);
        }
        e.qmp = onoff(&qmp, e.qmp, "--qmp")?;
        e.agent = onoff(&agent, e.agent, "--agent")?;
        e.clipboard = onoff(&clip, e.clipboard, "--clipboard")?;
        e.usb = onoff(&usb, e.usb, "--usb")?;
        if !e.usb {
            e.usb_host.clear();
        }
        if let Some(x) = audio {
            e.audio = if x == "off" { String::new() } else { x };
        }
        if let Some(x) = serial2 {
            e.serial2 = if x == "off" { String::new() } else { x };
        }
        if let Some(x) = vnc {
            e.vnc = if x == "off" { None } else { Some(x.parse().map_err(|_| "--vnc must be a port (5900+) or off")?) };
            if e.vnc.is_some() {
                cfg.graphics = true;
            }
        }
        if let Some(x) = display {
            e.display = if x == "off" { None } else { Some(parse_display(&x)?) };
        }
        if let Some(x) = mac {
            e.mac = match x.as_str() {
                "off" => None,
                "auto" => Some(mac_from(&name)),
                m => Some(m.to_string()),
            };
        }
        if let Some(n) = net {
            cfg.net = n;
        }
        cfg.validate()?;
        std::fs::write(dir.join("vm.conf"), cfg.to_text()).map_err(|e| e.to_string())?;
        println!("saved. Changes apply at the next start.");
    }
    println!("VM '{}' devices (net = {}, ssh_port = {:?}):", name, cfg.net, cfg.ssh_port);
    let e = &cfg.extras;
    for s in &e.shares {
        println!("  share    {} -> tag '{}' ({}, {})", s.host.display(), s.tag, if s.readonly { "read-only" } else { "read-write" }, s.security);
    }
    for f in &e.forwards {
        println!("  forward  {} {}:{} -> guest {}", f.proto, f.bind, f.host_port, f.guest_port);
    }
    println!("  qmp socket {}", e.qmp);
    println!("  agent {}, clipboard {}, usb {}{}", e.agent, e.clipboard, e.usb, e.usb_host.iter().map(|(v, p)| format!(" +host {:04x}:{:04x}", v, p)).collect::<String>());
    println!("  audio {}, serial2 {}, display {}, mac {}", if e.audio_on() { &e.audio } else { "off" }, if e.serial2.is_empty() { "off" } else { &e.serial2 }, e.display.map(|(w, h)| format!("{}x{}", w, h)).unwrap_or("auto".into()), e.mac.clone().unwrap_or("auto".into()));
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> VmConfig {
        let mut c = crate::diag::test_cfg("qemu", &crate::diag::DiagOpts::default(), Path::new("/tmp"), Path::new("/tmp/k"));
        c.net = "user".into();
        c.ssh_port = Some(2222);
        c
    }
    fn caps() -> QemuCaps {
        QemuCaps { known: true, devices: ["virtio-9p-pci", "virtio-serial-pci", "virtserialport", "virtconsole", "qemu-xhci", "usb-host", "ich9-intel-hda", "hda-duplex"].iter().map(|s| s.to_string()).collect(), spice: true }
    }

    #[test]
    fn default_extras_change_nothing() {
        let c = cfg();
        assert!(c.extras.is_default());
        assert!(qemu_plan(&c, Path::new("/v"), false, &caps()).unwrap().args.is_empty());
        assert_eq!(net_args(&c, false), vec!["-netdev", "user,id=net0,hostfwd=tcp::2222-:22", "-device", "virtio-net-pci,netdev=net0"]);
        assert_eq!(net_args(&c, true)[3], "usb-net,netdev=net0");
        let mut n = cfg();
        n.net = "none".into();
        assert!(net_args(&n, false).is_empty());
        assert!(c.extras.to_lines().is_empty());
    }

    #[test]
    fn config_keys_roundtrip() {
        let mut e = Extras::default();
        e.shares.push(Share { host: "/srv/x".into(), tag: "data".into(), readonly: true, security: "none".into() });
        e.forwards.push(Forward { proto: "tcp".into(), bind: "127.0.0.1".into(), host_port: 8080, guest_port: 80 });
        e.agent = true;
        e.clipboard = true;
        e.usb = true;
        e.usb_host.push((0x1d6b, 0x0002));
        e.audio = "pa".into();
        e.serial2 = "tcp:5555".into();
        e.display = Some((1280, 720));
        e.mac = Some("52:54:00:aa:bb:cc".into());
        let m: HashMap<String, String> = e.to_lines().into_iter().collect();
        assert_eq!(Extras::parse(&m).unwrap(), e);
        assert!(e.validate("user", Some(2222)).is_ok());
    }

    #[test]
    fn validation_rejects_bad_input() {
        let ok = |f: &dyn Fn(&mut Extras)| {
            let mut e = Extras::default();
            f(&mut e);
            e.validate("user", Some(2222))
        };
        let share = |tag: &str, host: &str| Share { host: host.into(), tag: tag.into(), readonly: false, security: "mapped-xattr".into() };
        assert!(ok(&|e| e.shares.push(share("bad tag", "/x"))).is_err());
        assert!(ok(&|e| e.shares.push(share("a", "relative"))).is_err());
        assert!(ok(&|e| e.shares.push(share("a", "/a|b"))).is_err());
        assert!(ok(&|e| e.shares.extend([share("a", "/x"), share("a", "/y")])).unwrap_err().contains("duplicate"));
        let fw = |p: u16| Forward { proto: "tcp".into(), bind: "127.0.0.1".into(), host_port: p, guest_port: 80 };
        assert!(ok(&|e| e.forwards.push(fw(2222))).unwrap_err().contains("twice"));
        assert!(ok(&|e| e.forwards.extend([fw(80), fw(80)])).is_err());
        assert!(ok(&|e| e.usb_host.push((1, 2))).is_err());
        assert!(ok(&|e| e.audio = "jack".into()).is_err());
        assert!(ok(&|e| e.serial2 = "tcp:0".into()).is_err());
        assert!(ok(&|e| e.display = Some((100, 100))).is_err());
        assert!(ok(&|e| e.mac = Some("53:54:00:00:00:00".into())).is_err());
        let mut e = Extras::default();
        e.forwards.push(fw(8080));
        assert!(e.validate("bridge=br0", None).unwrap_err().contains("net=user"));
        assert!(valid_net("bridge=br0") && valid_net("tap=tap0") && valid_net("user") && !valid_net("bridge=") && !valid_net("tap=a b") && !valid_net("host"));
    }

    #[test]
    fn arg_parsers() {
        assert_eq!(parse_forward_arg("tcp:8080:80").unwrap(), Forward { proto: "tcp".into(), bind: "127.0.0.1".into(), host_port: 8080, guest_port: 80 });
        assert_eq!(parse_forward_arg("udp:0.0.0.0:5353:53").unwrap().bind, "0.0.0.0");
        assert!(parse_forward_arg("tcp:0:80").is_err() && parse_forward_arg("tcp:80").is_err());
        assert_eq!(parse_usb_id("0x1d6b:0002").unwrap(), (0x1d6b, 2));
        assert!(parse_usb_id("zz").is_err());
        assert_eq!(parse_display("1920x1080").unwrap(), (1920, 1080));
        let m = mac_from("vm1");
        assert!(parse_mac(&m).is_ok() && m.starts_with("52:54:00:") && m == mac_from("vm1") && m != mac_from("vm2"));
        let d = std::env::temp_dir();
        let s = parse_share_arg(&format!("{}:docs:ro", d.display()), 0).unwrap();
        assert!(s.readonly && s.tag == "docs");
        assert_eq!(parse_share_arg(&d.display().to_string(), 3).unwrap().tag, "armbox3");
        assert!(parse_share_arg("/nonexistent-dir-xyz", 0).is_err());
    }

    #[test]
    fn qemu_args_for_every_feature() {
        let dir = std::env::temp_dir();
        let mut c = cfg();
        c.graphics = true;
        c.extras = Extras {
            shares: vec![Share { host: dir.clone(), tag: "data".into(), readonly: true, security: "mapped-xattr".into() }],
            forwards: vec![Forward { proto: "tcp".into(), bind: "127.0.0.1".into(), host_port: 8080, guest_port: 80 }],
            agent: true,
            clipboard: true,
            usb: true,
            usb_host: vec![(0x1d6b, 2)],
            audio: "wav".into(),
            serial2: "unix".into(),
            mac: Some("52:54:00:01:02:03".into()),
            ..Default::default()
        };
        let p = qemu_plan(&c, Path::new("/v"), false, &caps()).unwrap();
        let j = p.args.join(" ");
        for needle in [
            "-fsdev local,id=fs0,path=",
            "security_model=mapped-xattr,readonly=on",
            "virtio-9p-pci,fsdev=fs0,mount_tag=data",
            "virtio-serial-pci,id=vser0",
            "socket,id=armbox-qga,path=/v/qga.sock,server=on,wait=off",
            "virtserialport,chardev=armbox-qga,name=org.qemu.guest_agent.0",
            "-spice unix=on,addr=/v/spice.sock,disable-ticketing=on",
            "spicevmc,id=vdagent,name=vdagent",
            "name=com.redhat.spice.0",
            "socket,id=ser2,path=/v/serial2.sock",
            "virtconsole,chardev=ser2",
            "qemu-xhci,id=usb0",
            "usb-host,bus=usb0.0,vendorid=0x1d6b,productid=0x0002",
            "-audiodev wav,id=armbox-snd,path=/v/audio.wav",
            "hda-duplex,audiodev=armbox-snd",
        ] {
            assert!(j.contains(needle), "missing {:?} in {}", needle, j);
        }
        assert_eq!(j.matches("virtio-serial-pci").count(), 1, "one virtio-serial bus shared by agent/clipboard/serial2");
        assert!(p.warnings.iter().any(|w| w.contains("qemu-guest-agent")) && p.warnings.iter().any(|w| w.contains("SPICE client")));
        let n = net_args(&c, false).join(" ");
        assert!(n.contains("hostfwd=tcp::2222-:22,hostfwd=tcp:127.0.0.1:8080-:80") && n.contains("virtio-net-pci,netdev=net0,mac=52:54:00:01:02:03"), "{}", n);
        // tcp serial2 listens on loopback only
        c.extras.serial2 = "tcp:5555".into();
        assert!(qemu_plan(&c, Path::new("/v"), false, &caps()).unwrap().args.join(" ").contains("host=127.0.0.1,port=5555,server=on"));
        // bridge / tap
        c.net = "bridge=br0".into();
        c.extras.forwards.clear();
        assert!(net_args(&c, false)[1] == "bridge,id=net0,br=br0");
        c.net = "tap=tap7".into();
        assert!(net_args(&c, false)[1] == "tap,id=net0,ifname=tap7,script=no,downscript=no");
    }

    #[test]
    fn unsupported_is_refused_not_faked() {
        let mut c = cfg();
        c.extras.agent = true;
        // Raspberry Pi machines have no virtio/PCI
        c.machine = "raspi2b".into();
        let e = qemu_plan(&c, Path::new("/v"), true, &caps()).unwrap_err();
        assert!(e.contains("guest agent") && e.contains("raspi2b"), "{}", e);
        // ... but port forwards and a custom MAC are fine there (usb-net)
        let mut r = cfg();
        r.machine = "raspi2b".into();
        r.extras.forwards.push(Forward { proto: "tcp".into(), bind: "127.0.0.1".into(), host_port: 9000, guest_port: 9 });
        assert!(qemu_plan(&r, Path::new("/v"), true, &caps()).is_ok());
        // QEMU without the device
        let mut c = cfg();
        c.extras.usb = true;
        let mut cp = caps();
        cp.devices.retain(|d| d != "qemu-xhci");
        assert!(qemu_plan(&c, Path::new("/v"), false, &cp).unwrap_err().contains("qemu-xhci"));
        // unknown capabilities (probe produced nothing): not gated
        assert!(qemu_plan(&c, Path::new("/v"), false, &QemuCaps::default()).is_ok());
        // clipboard needs graphics and SPICE
        let mut c = cfg();
        c.extras.clipboard = true;
        assert!(qemu_plan(&c, Path::new("/v"), false, &caps()).unwrap_err().contains("graphics"));
        c.graphics = true;
        let mut cp = caps();
        cp.spice = false;
        assert!(qemu_plan(&c, Path::new("/v"), false, &cp).unwrap_err().contains("SPICE"));
        // missing shared directory
        let mut c = cfg();
        c.extras.shares.push(Share { host: "/nonexistent-armbox-dir".into(), tag: "x".into(), readonly: false, security: "none".into() });
        assert!(qemu_plan(&c, Path::new("/v"), false, &caps()).unwrap_err().contains("does not exist"));
    }

    #[test]
    fn display_size_applies_to_virtio_gpu_only() {
        let mut a = vec!["-device".to_string(), "virtio-gpu-gl-pci,hostmem=256M".into(), "-device".into(), "usb-kbd".into()];
        assert!(apply_display(&mut a, (1280, 720)));
        assert_eq!(a[1], "virtio-gpu-gl-pci,hostmem=256M,xres=1280,yres=720");
        assert_eq!(a[3], "usb-kbd");
        let mut none = vec!["-display".to_string(), "none".into()];
        assert!(!apply_display(&mut none, (800, 600)));
    }

    #[test]
    fn socket_path_fallback_is_stable() {
        let long = PathBuf::from(format!("/{}", "a".repeat(120)));
        assert_eq!(sock_path(&long, "qga"), sock_path(&long, "qga"));
        assert!(sock_path(&long, "qga").as_os_str().len() < 100);
        assert_eq!(sock_path(Path::new("/v"), "qga"), PathBuf::from("/v/qga.sock"));
    }
}
