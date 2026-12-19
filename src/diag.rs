//! Automated backend diagnostics (`armbox diagnose`) and the beacon benchmark (`armbox bench`).
//!
//! Every stage reports PASS / WARN / FAIL / SKIP and says what it actually ran. Nothing is assumed:
//! a backend is "ready" only when ArmBox really launched the bundled AArch64 beacon kernel on it and
//! read the beacon's output from the guest's UART. On a machine without the backend binaries the
//! report says so and every dependent stage is SKIP, never PASS.
use crate::backend::{self, crosvm, qemu, PlanOpts};
use crate::beacon::{self, Target};
use crate::config::VmConfig;
use crate::qmp::{Qmp, QmpFacts};
use crate::soc::HostInfo;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum St {
    Pass,
    Warn,
    Fail,
    Skip,
}
impl St {
    pub fn as_str(&self) -> &'static str {
        match self {
            St::Pass => "PASS",
            St::Warn => "WARN",
            St::Fail => "FAIL",
            St::Skip => "SKIP",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Check {
    pub name: &'static str,
    pub st: St,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct BackendReport {
    pub name: &'static str,
    pub checks: Vec<Check>,
    /// All mandatory stages passed, including the real beacon boot.
    pub ready: bool,
}

#[derive(Debug, Clone)]
pub struct Alt {
    pub name: &'static str,
    pub binary: Option<PathBuf>,
    pub version: Option<String>,
    pub verdict: &'static str,
}

#[derive(Debug, Clone)]
pub struct Report {
    pub host: String,
    pub backends: Vec<BackendReport>,
    pub alternatives: Vec<Alt>,
}

#[derive(Debug, Clone)]
pub struct DiagOpts {
    pub backend: Option<String>,
    pub no_boot: bool,
    pub cpus: u32,
    pub mem_mb: u64,
    /// Seconds to wait for the beacon (default 15 with KVM, 40 with TCG).
    pub timeout_s: Option<u64>,
}
impl Default for DiagOpts {
    fn default() -> Self {
        DiagOpts { backend: None, no_boot: false, cpus: 2, mem_mb: 256, timeout_s: None }
    }
}

/// Outcome of one supervised VMM run.
#[derive(Debug, Default)]
pub struct Run {
    pub exit: Option<i32>,
    pub exited_early: bool,
    pub serial: String,
    pub stderr: String,
    pub facts: Option<QmpFacts>,
    pub qmp_err: Option<String>,
    pub marker_at: Option<Duration>,
    /// (VmRSS, VmHWM) of the VMM process in KiB, sampled just before it was stopped.
    pub rss_kb: Option<(u64, u64)>,
}

fn proc_mem(pid: u32) -> Option<(u64, u64)> {
    let t = fs::read_to_string(format!("/proc/{}/status", pid)).ok()?;
    let get = |k: &str| t.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse::<u64>().ok());
    Some((get("VmRSS:")?, get("VmHWM:")?))
}

/// Starts the VMM described by `plan` and supervises it. With `paused` (QEMU `-S`) no guest code runs: the
/// command line is validated and the VMM's own vCPU/RAM view is read over QMP, then the VMM is quit.
pub fn run_plan(plan: &backend::LaunchPlan, dir: &Path, marker: Option<&str>, timeout: Duration, paused: bool) -> Result<Run, String> {
    let serial = dir.join("serial.log");
    let _ = fs::remove_file(&serial);
    let mut cmd = Command::new(&plan.program);
    cmd.args(&plan.args).stdin(Stdio::null());
    cmd.stderr(fs::File::create(dir.join("backend-stderr.log")).map_err(|e| e.to_string())?);
    if plan.serial_log.is_some() {
        cmd.stdout(Stdio::null());
    } else {
        cmd.stdout(fs::File::create(&serial).map_err(|e| e.to_string())?);
    }
    let start = Instant::now();
    let mut child = cmd.spawn().map_err(|e| format!("cannot start {}: {}", plan.program.display(), e))?;
    let mut run = Run::default();
    let deadline = start + timeout;
    let finish = |child: &mut std::process::Child, run: &mut Run| {
        if let Ok(Some(s)) = child.try_wait() {
            run.exit = s.code();
            run.exited_early = true;
        }
    };
    if let Some(q) = &plan.qmp_socket {
        loop {
            finish(&mut child, &mut run);
            if run.exited_early {
                break;
            }
            match Qmp::connect(q, Duration::from_millis(150)) {
                Ok(mut c) => {
                    run.facts = Some(c.facts());
                    if paused {
                        c.quit();
                    }
                    break;
                }
                Err(e) => {
                    if Instant::now() >= deadline {
                        run.qmp_err = Some(e);
                        break;
                    }
                }
            }
        }
    }
    if paused {
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(2) && child.try_wait().map(|s| s.is_none()).unwrap_or(false) {
            std::thread::sleep(Duration::from_millis(20));
        }
    } else {
        loop {
            finish(&mut child, &mut run);
            if run.exited_early {
                break;
            }
            run.serial = fs::read(&serial).map(|d| String::from_utf8_lossy(&d).into_owned()).unwrap_or_default();
            if let Some(m) = marker {
                if run.serial.contains(m) || run.serial.contains(beacon::MARKER_RAM_FAIL) {
                    run.marker_at = Some(start.elapsed());
                    break;
                }
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    if !run.exited_early {
        run.rss_kb = proc_mem(child.id());
    }
    let _ = child.kill();
    let _ = child.wait();
    run.serial = fs::read(&serial).map(|d| String::from_utf8_lossy(&d).into_owned()).unwrap_or_default();
    run.stderr = fs::read_to_string(dir.join("backend-stderr.log")).unwrap_or_default();
    Ok(run)
}

/// Turns a VMM's stderr (and what the guest printed) into one actionable sentence. Pure; unit-tested.
pub fn classify_failure(stderr: &str, serial: &str) -> String {
    let e = stderr.to_ascii_lowercase();
    let first = stderr.lines().find(|l| !l.trim().is_empty()).unwrap_or("").trim().to_string();
    let has = |p: &str| e.contains(p);
    if has("could not access kvm") || has("failed to initialize kvm") || has("/dev/kvm") && has("permission") {
        "KVM could not be opened: check /dev/kvm exists and your user is in the 'kvm' group, or use --accel tcg".into()
    } else if has("failed to retrieve host cpu features") {
        "-cpu host failed: the host CPU/KVM does not expose its features; set cpu_model to a named core (e.g. cortex-a72)".into()
    } else if has("unsupported machine type") || has("unknown machine type") {
        "this QEMU build does not have the requested machine type".into()
    } else if has("is not a valid device model name") || has("device") && has("not found") {
        format!("a device the command line needs is missing from this QEMU build: {}", first)
    } else if has("cannot allocate memory") || has("failed to allocate") || has("cannot set up guest memory") {
        "the host could not allocate the guest RAM: lower memory_mb or free host memory".into()
    } else if has("invalid option") || has("unknown option") || has("invalid parameter") || has("unexpected argument") || has("unrecognized") {
        format!("the VMM rejected the command line: {}", first)
    } else if serial.contains(beacon::MARKER_RAM_FAIL) {
        "guest started but the RAM probe at the end of guest memory failed: the VMM did not give the guest the amount of RAM it was asked for".into()
    } else if !first.is_empty() {
        format!("the VMM exited with: {}", first)
    } else {
        "the VMM exited without any message".into()
    }
}

pub(crate) fn test_cfg(backend: &str, o: &DiagOpts, _dir: &Path, kernel: &Path) -> VmConfig {
    VmConfig {
        name: "armbox-diag".into(),
        backend: backend.into(),
        accel: "auto".into(),
        cpus: o.cpus,
        memory_mb: o.mem_mb,
        cpu_model: "auto".into(),
        graphics: false,
        net: "none".into(),
        ssh_port: None,
        boot_mode: "kernel".into(),
        image: kernel.to_path_buf(),
        image_sha256: String::new(),
        cdrom: None,
        disk: None,
        disk_format: "raw".into(),
        kernel: Some(kernel.to_path_buf()),
        initrd: None,
        cmdline: "console=ttyAMA0".into(),
        arch: "aarch64".into(),
        firmware: None,
        machine: "virt".into(),
        dtb: None,
        firmware_mode: "pflash".into(),
        kernel_virtio: "unknown".into(),
        gpu: "2d".into(),
        io: "safe".into(),
        balloon: false,
        cpu_affinity: "none".into(), extras: Default::default(),
    }
}

fn push(v: &mut Vec<Check>, name: &'static str, st: St, detail: impl Into<String>) {
    v.push(Check { name, st, detail: detail.into() });
}

fn diag_backend(name: &'static str, host: &HostInfo, o: &DiagOpts, work: &Path) -> BackendReport {
    let mut c: Vec<Check> = Vec::new();
    let b = match backend::by_name(name) {
        Some(b) => b,
        None => {
            push(&mut c, "binary", St::Fail, "unknown backend");
            return BackendReport { name, checks: c, ready: false };
        }
    };
    let st = b.probe(host);
    let Some(bin) = st.binary.clone() else {
        push(&mut c, "binary", St::Fail, st.notes.first().cloned().unwrap_or_else(|| "not installed".into()));
        for n in ["capabilities", "command line", "cpu/ram", "beacon boot"] {
            push(&mut c, n, St::Skip, "backend binary missing");
        }
        return BackendReport { name, checks: c, ready: false };
    };
    push(&mut c, "binary", St::Pass, format!("{} {}", bin.display(), st.version.clone().unwrap_or_default()));
    for n in &st.notes {
        push(&mut c, "note", St::Warn, n.clone());
    }
    let accel = if st.usable_accel.iter().any(|a| a == "kvm") { "kvm" } else { "tcg" };
    push(&mut c, "accelerator", if accel == "kvm" { St::Pass } else { St::Warn }, if accel == "kvm" { "KVM usable (hardware virtualization)".to_string() } else if st.usable_accel.is_empty() { "none usable".to_string() } else { "software emulation (TCG) only - slow".to_string() });
    if st.usable_accel.is_empty() {
        for n in ["capabilities", "command line", "cpu/ram", "beacon boot"] {
            push(&mut c, n, St::Skip, "no usable accelerator");
        }
        return BackendReport { name, checks: c, ready: false };
    }

    let target = if name == "crosvm" { Target::crosvm(o.mem_mb) } else { Target::qemu_virt(o.mem_mb) };
    let kernel = work.join(format!("{}-beacon.Image", name));
    if let Err(e) = fs::write(&kernel, beacon::build(&target)) {
        push(&mut c, "beacon", St::Fail, format!("cannot write beacon: {}", e));
        return BackendReport { name, checks: c, ready: false };
    }
    let cfg = test_cfg(name, o, work, &kernel);

    // ---- capabilities
    if name == "qemu" {
        let caps = qemu::probe_capabilities(&bin);
        let mut miss: Vec<String> = Vec::new();
        if !caps.machines.iter().any(|m| m == "virt") {
            miss.push("machine virt".into());
        }
        let cpu = if accel == "kvm" { "host" } else { "cortex-a72" };
        if !caps.cpus.is_empty() && cpu != "host" && !caps.cpus.iter().any(|m| m == cpu) {
            miss.push(format!("cpu {}", cpu));
        }
        for d in qemu::required_devices(&cfg) {
            if !caps.devices.is_empty() && !caps.devices.iter().any(|x| x == d) {
                miss.push(format!("device {}", d));
            }
        }
        if caps.machines.is_empty() {
            push(&mut c, "capabilities", St::Warn, "could not read -machine help; not validated");
        } else if miss.is_empty() {
            push(&mut c, "capabilities", St::Pass, format!("{} machines, {} cpus, {} devices listed; virt + required virtio devices present", caps.machines.len(), caps.cpus.len(), caps.devices.len()));
        } else {
            push(&mut c, "capabilities", St::Fail, format!("missing: {}", miss.join(", ")));
        }
        push(&mut c, "raspi3b", if caps.machines.iter().any(|m| m == "raspi3b") { St::Pass } else { St::Warn }, if caps.machines.iter().any(|m| m == "raspi3b") { "machine available (Raspberry Pi 3 emulation, TCG)" } else { "machine absent: Pi images whose kernel lacks virtio cannot be booted" });
        match qemu::find_firmware() {
            Some(fw) => match crate::uefi::inspect_firmware(&fw) {
                Ok(i) if i.aarch64_plausible => push(&mut c, "firmware", St::Pass, format!("{} ({} bytes, AArch64 branch at entry; contents not boot-tested here)", fw.display(), i.size)),
                Ok(_) => push(&mut c, "firmware", St::Fail, format!("{} does not look like AArch64 UEFI", fw.display())),
                Err(e) => push(&mut c, "firmware", St::Fail, e),
            },
            None => push(&mut c, "firmware", St::Warn, "no AArch64 UEFI firmware found: ISO/EFI-disk VMs cannot boot, kernel-mode VMs can"),
        }
    } else {
        let known = !st.flags.is_empty();
        push(&mut c, "capabilities", if known { St::Pass } else { St::Warn }, if known { format!("{} flags parsed from `crosvm run --help`", st.flags.len()) } else { "`crosvm run --help` unreadable; command line unvalidated".to_string() });
    }

    // ---- command line + resources as seen by the VMM
    let qsock = work.join(format!("{}-qmp.sock", name));
    let _ = fs::remove_file(&qsock);
    let paused_ok = name == "qemu";
    let po = PlanOpts { qmp: if paused_ok { Some(qsock.clone()) } else { None }, paused: paused_ok };
    let plan = match b.plan_with(&cfg, host, &st, work, &po) {
        Ok(p) => p,
        Err(e) => {
            push(&mut c, "command line", St::Fail, format!("cannot build: {}", e));
            for n in ["cpu/ram", "beacon boot"] {
                push(&mut c, n, St::Skip, "no command line");
            }
            return BackendReport { name, checks: c, ready: false };
        }
    };
    let mut ready = true;
    if paused_ok {
        match run_plan(&plan, work, None, Duration::from_secs(10), true) {
            Ok(r) if r.facts.is_some() => {
                push(&mut c, "command line", St::Pass, "accepted by the real QEMU (started paused with -S, no guest code run)");
                let f = r.facts.unwrap();
                let mut bad = Vec::new();
                if f.cpus != cfg.cpus as usize {
                    bad.push(format!("QEMU reports {} vCPUs, asked {}", f.cpus, cfg.cpus));
                }
                if f.base_memory.map(|m| m != cfg.memory_mb << 20).unwrap_or(true) {
                    bad.push(format!("QEMU reports {:?} bytes RAM, asked {} MiB", f.base_memory, cfg.memory_mb));
                }
                if bad.is_empty() {
                    push(&mut c, "cpu/ram", St::Pass, format!("VMM allocated {} vCPUs / {} MiB as requested (QMP query-cpus-fast, query-memory-size-summary)", f.cpus, cfg.memory_mb));
                } else {
                    ready = false;
                    push(&mut c, "cpu/ram", St::Fail, bad.join("; "));
                }
            }
            Ok(r) => {
                ready = false;
                push(&mut c, "command line", St::Fail, classify_failure(&r.stderr, &r.serial));
                push(&mut c, "cpu/ram", St::Skip, "VMM did not start");
            }
            Err(e) => {
                ready = false;
                push(&mut c, "command line", St::Fail, e);
                push(&mut c, "cpu/ram", St::Skip, "VMM did not start");
            }
        }
    } else {
        push(&mut c, "command line", St::Pass, "built and checked against `crosvm run --help` flags (not executed in this stage)");
        push(&mut c, "cpu/ram", St::Skip, "crosvm offers no pre-boot resource query; checked via the guest beacon below");
    }

    // ---- real boot of the beacon
    if o.no_boot {
        push(&mut c, "beacon boot", St::Skip, "--no-boot");
        return BackendReport { name, checks: c, ready: false };
    }
    if !ready {
        push(&mut c, "beacon boot", St::Skip, "earlier stage failed");
        return BackendReport { name, checks: c, ready };
    }
    let plan = match b.plan_with(&cfg, host, &st, work, &PlanOpts::default()) {
        Ok(p) => p,
        Err(e) => {
            push(&mut c, "beacon boot", St::Fail, e);
            return BackendReport { name, checks: c, ready: false };
        }
    };
    let timeout = Duration::from_secs(o.timeout_s.unwrap_or(if accel == "kvm" { 15 } else { 40 }));
    match run_plan(&plan, work, Some(beacon::MARKER_OK), timeout, false) {
        Ok(r) if r.serial.contains(beacon::MARKER_OK) => {
            push(&mut c, "beacon boot", St::Pass, format!("guest ran AArch64 code and printed over its UART in {:.2}s ({}); RAM probe at end of {} MiB passed", r.marker_at.unwrap_or_default().as_secs_f64(), if accel == "kvm" { "KVM" } else { "TCG" }, cfg.memory_mb));
        }
        Ok(r) if r.serial.contains(beacon::MARKER_RAM_FAIL) => {
            ready = false;
            push(&mut c, "beacon boot", St::Fail, classify_failure("", &r.serial));
        }
        Ok(r) if r.exited_early => {
            ready = false;
            push(&mut c, "beacon boot", St::Fail, classify_failure(&r.stderr, &r.serial));
        }
        Ok(_) => {
            ready = false;
            let hint = if name == "crosvm" { "no UART output within the timeout: ArmBox assumes crosvm's aarch64 serial at 0x3f8 (from crosvm's memory-layout docs); a different crosvm version may use another address" } else { "no UART output within the timeout: the guest never printed (PL011 at 0x09000000 assumed for QEMU virt)" };
            push(&mut c, "beacon boot", St::Fail, hint);
        }
        Err(e) => {
            ready = false;
            push(&mut c, "beacon boot", St::Fail, e);
        }
    }
    BackendReport { name, checks: c, ready }
}

fn alternatives(host: &HostInfo) -> Vec<Alt> {
    let kvm = host.kvm_usable_for_aarch64().is_ok();
    let one = |name: &'static str, var: &str, bin: &str, v: &'static str| {
        let b = backend::env_or_path(var, bin);
        let version = b.as_ref().and_then(|p| backend::run_capture(p, &["--version"])).and_then(|s| s.lines().next().map(String::from));
        Alt { name, binary: b, version, verdict: v }
    };
    let _ = kvm;
    vec![
        one("cloud-hypervisor", "ARMBOX_CLOUDHV", "cloud-hypervisor", "candidate for UEFI + direct-kernel KVM guests (docs: aarch64 UEFI via edk2); not integrated in 0.2, never executed by ArmBox"),
        one("firecracker", "ARMBOX_FIRECRACKER", "firecracker", "rejected: direct kernel only, no UEFI, needs a virtio-mmio kernel; unsuitable for ISOs and Pi images"),
        one("lkvm", "ARMBOX_LKVM", "lkvm", "candidate (kvmtool): tiny KVM tool, direct-kernel; not integrated in 0.2, never executed by ArmBox"),
    ]
}

pub fn diagnose(o: &DiagOpts) -> Result<Report, String> {
    let host = HostInfo::detect();
    let work = std::env::temp_dir().join(format!("armbox-diag-{}", std::process::id()));
    fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let names: Vec<&'static str> = match o.backend.as_deref() {
        Some("qemu") => vec!["qemu"],
        Some("crosvm") => vec!["crosvm"],
        Some(x) => return Err(format!("unknown backend '{}'", x)),
        None => vec!["qemu", "crosvm"],
    };
    let backends = names.into_iter().map(|n| diag_backend(n, &host, o, &work)).collect();
    let r = Report {
        host: format!("{} {} cores, {} MiB RAM, kvm {}", host.cpu.arch, host.cpu.logical_cores, host.mem.total_mb, if host.kvm_usable_for_aarch64().is_ok() { "usable for AArch64 guests" } else { "NOT usable for AArch64 guests" }),
        backends,
        alternatives: alternatives(&host),
    };
    let _ = fs::remove_dir_all(&work);
    Ok(r)
}

impl Report {
    pub fn any_ready(&self) -> bool {
        self.backends.iter().any(|b| b.ready)
    }
    pub fn to_text(&self) -> String {
        let mut s = format!("Host: {}\n", self.host);
        for b in &self.backends {
            s.push_str(&format!("\n== {} : {}\n", b.name, if b.ready { "READY (beacon booted)" } else { "NOT ready" }));
            for c in &b.checks {
                s.push_str(&format!("  [{}] {:<13} {}\n", c.st.as_str(), c.name, c.detail));
            }
        }
        s.push_str("\n== alternatives (binary presence only; none are integrated in 0.2)\n");
        for a in &self.alternatives {
            s.push_str(&format!("  {:<17} {}{}\n      {}\n", a.name, a.binary.as_ref().map(|p| p.display().to_string()).unwrap_or("not installed".into()), a.version.as_ref().map(|v| format!("  {}", v)).unwrap_or_default(), a.verdict));
        }
        s
    }
    pub fn to_json(&self) -> String {
        let q = json_str;
        let mut s = format!("{{\"host\":{},\"ready\":{},\"backends\":[", q(&self.host), self.any_ready());
        for (i, b) in self.backends.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!("{{\"name\":{},\"ready\":{},\"checks\":[", q(b.name), b.ready));
            for (j, c) in b.checks.iter().enumerate() {
                if j > 0 {
                    s.push(',');
                }
                s.push_str(&format!("{{\"name\":{},\"status\":{},\"detail\":{}}}", q(c.name), q(c.st.as_str()), q(&c.detail)));
            }
            s.push_str("]}");
        }
        s.push_str("],\"alternatives\":[");
        for (i, a) in self.alternatives.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!("{{\"name\":{},\"installed\":{},\"verdict\":{}}}", q(a.name), a.binary.is_some(), q(a.verdict)));
        }
        s.push_str("]}");
        s
    }
}

pub fn json_str(v: &str) -> String {
    let mut o = String::from("\"");
    for ch in v.chars() {
        match ch {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

#[derive(Debug, Clone)]
pub struct BenchResult {
    pub backend: String,
    pub accel: String,
    pub times_ms: Vec<f64>,
    pub rss_kb: Vec<u64>,
    pub hwm_kb: Vec<u64>,
}

/// Boots the beacon `n` times and records time-to-first-guest-output and the VMM's memory use.
pub fn bench(n: usize, backend_req: Option<&str>) -> Result<BenchResult, String> {
    let host = HostInfo::detect();
    let o = DiagOpts::default();
    let work = std::env::temp_dir().join(format!("armbox-bench-{}", std::process::id()));
    fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let probe_cfg = test_cfg("auto", &o, &work, &work.join("x"));
    let (b, st) = backend::select(backend_req.unwrap_or("auto"), &probe_cfg, &host)?;
    let target = if b.name() == "crosvm" { Target::crosvm(o.mem_mb) } else { Target::qemu_virt(o.mem_mb) };
    let kernel = work.join("beacon.Image");
    fs::write(&kernel, beacon::build(&target)).map_err(|e| e.to_string())?;
    let cfg = test_cfg(b.name(), &o, &work, &kernel);
    let plan = b.plan_with(&cfg, &host, &st, &work, &PlanOpts::default())?;
    let mut r = BenchResult { backend: b.name().into(), accel: plan.accel.clone(), times_ms: vec![], rss_kb: vec![], hwm_kb: vec![] };
    for i in 0..n {
        let run = run_plan(&plan, &work, Some(beacon::MARKER_OK), Duration::from_secs(60), false)?;
        let Some(t) = run.marker_at.filter(|_| run.serial.contains(beacon::MARKER_OK)) else {
            let _ = fs::remove_dir_all(&work);
            return Err(format!("run {}: beacon did not complete: {}", i + 1, classify_failure(&run.stderr, &run.serial)));
        };
        r.times_ms.push(t.as_secs_f64() * 1000.0);
        if let Some((rss, hwm)) = run.rss_kb {
            r.rss_kb.push(rss);
            r.hwm_kb.push(hwm);
        }
    }
    let _ = fs::remove_dir_all(&work);
    Ok(r)
}

impl BenchResult {
    pub fn to_text(&self) -> String {
        let mut t = self.times_ms.clone();
        t.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let med = t[t.len() / 2];
        let mut s = format!("backend {} ({}), {} runs: time-to-beacon min {:.0} ms / median {:.0} ms / max {:.0} ms\n", self.backend, self.accel, t.len(), t[0], med, t[t.len() - 1]);
        if let Some(m) = self.hwm_kb.iter().max() {
            s.push_str(&format!("VMM peak RSS (VmHWM) {:.1} MiB; RSS at beacon {:.1} MiB\n", *m as f64 / 1024.0, *self.rss_kb.iter().max().unwrap_or(&0) as f64 / 1024.0));
        }
        s.push_str("note: beacon = 64-instruction bare-metal kernel; this measures VMM start-up, not an OS boot\n");
        s
    }
}

#[allow(dead_code)]
fn _uses(_: &crosvm::Crosvm) {}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn classify() {
        assert!(classify_failure("qemu-system-aarch64: failed to initialize kvm: Permission denied", "").contains("KVM"));
        assert!(classify_failure("qemu-system-aarch64: unsupported machine type", "").contains("machine type"));
        assert!(classify_failure("qemu-system-aarch64: -foo: invalid option", "").contains("rejected"));
        assert!(classify_failure("", beacon::MARKER_RAM_FAIL).contains("RAM probe"));
        assert!(classify_failure("", "").contains("without any message"));
        assert!(classify_failure("'virtio-blk-pci' is not a valid device model name", "").contains("device"));
    }
    #[test]
    fn json_escape() {
        assert_eq!(json_str("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
    }
}
