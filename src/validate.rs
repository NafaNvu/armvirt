//! `armbox validate` (0.5): staged checks that run on the *user's* hardware and say precisely what was proven.
//!
//! Every check ends as PASS, FAIL or SKIP(reason). A PASS carries an evidence line that names what was actually
//! executed. Nothing here is inferred from tables: a check either ran the thing or it is SKIP.
//! What a PASS does NOT prove is stated in `limits` (e.g. the GPU check proves QEMU accepts the command line,
//! not that a guest renders through the host GPU).

use crate::backend::{self, PlanOpts};
use crate::beacon::{self, MARKER_OK};
use crate::beacon32;
use crate::diag::{json_str, run_plan, test_cfg, DiagOpts};
use crate::qmp::Qmp;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Pass,
    Fail,
    Skip,
}

#[derive(Debug, Clone)]
pub struct Check {
    pub id: String,
    pub outcome: Outcome,
    /// What happened (evidence for PASS, cause for FAIL, reason for SKIP).
    pub detail: String,
    /// What this check does not prove.
    pub limits: &'static str,
}

impl Check {
    fn new(id: &str, outcome: Outcome, detail: impl Into<String>, limits: &'static str) -> Check {
        Check { id: id.into(), outcome, detail: detail.into(), limits }
    }
}

pub const ALL_IDS: [&str; 14] = [
    "kvm.host",
    "guest.aarch64.virt.tcg",
    "guest.aarch64.virt.kvm",
    "guest.armv7.virt.tcg",
    "guest.armv7.virt.kvm",
    "guest.armv7.raspi2b.tcg",
    "guest.armv6.raspi0.tcg",
    "gpu.virgl",
    "gpu.venus",
    "storage.profiles",
    "balloon.qmp",
    "integ.devices",
    "affinity.biglittle",
    "env.android",
];

pub struct Opts {
    pub only: Vec<String>,
    pub backend: Option<String>,
    pub timeout_s: u64,
}

impl Default for Opts {
    fn default() -> Self {
        Opts { only: vec![], backend: None, timeout_s: 120 }
    }
}

struct Target {
    arch: &'static str,
    machine: &'static str,
    accel: &'static str,
    kernel: Vec<u8>,
}

fn guest_target(id: &str) -> Option<Target> {
    let o = DiagOpts::default();
    Some(match id {
        "guest.aarch64.virt.tcg" => Target { arch: "aarch64", machine: "virt", accel: "tcg", kernel: beacon::build(&beacon::Target::qemu_virt(o.mem_mb)) },
        "guest.aarch64.virt.kvm" => Target { arch: "aarch64", machine: "virt", accel: "kvm", kernel: beacon::build(&beacon::Target::qemu_virt(o.mem_mb)) },
        "guest.armv7.virt.tcg" => Target { arch: "armv7", machine: "virt", accel: "tcg", kernel: beacon32::build(&beacon32::Target32::qemu_virt(o.mem_mb as u32)) },
        "guest.armv7.virt.kvm" => Target { arch: "armv7", machine: "virt", accel: "kvm", kernel: beacon32::build(&beacon32::Target32::qemu_virt(o.mem_mb as u32)) },
        "guest.armv7.raspi2b.tcg" => Target { arch: "armv7", machine: "raspi2b", accel: "tcg", kernel: beacon32::build(&beacon32::Target32::raspi_bcm2836()) },
        "guest.armv6.raspi0.tcg" => Target { arch: "armv6", machine: "raspi0", accel: "tcg", kernel: beacon32::build(&beacon32::Target32::raspi_bcm2835()) },
        _ => return None,
    })
}

const LIMIT_GUEST: &str = "proves a bare-metal beacon ran to completion in this VMM/accelerator; does not prove a full Linux boots";

fn workdir(tag: &str) -> Result<PathBuf, String> {
    let d = std::env::temp_dir().join(format!("armbox-validate-{}-{}", std::process::id(), tag));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).map_err(|e| e.to_string())?;
    Ok(d)
}

fn guest_cfg(t: &Target, work: &Path, kernel: &Path) -> crate::config::VmConfig {
    let mut cfg = test_cfg("qemu", &DiagOpts::default(), work, kernel);
    cfg.arch = t.arch.into();
    cfg.machine = t.machine.into();
    cfg.accel = t.accel.into();
    if t.machine != "virt" {
        cfg.cmdline = String::new();
    } else if t.arch != "aarch64" {
        cfg.cmdline = "console=ttyAMA0".into();
    }
    cfg
}

fn check_guest(id: &str, o: &Opts, host: &crate::soc::HostInfo) -> Check {
    let t = guest_target(id).expect("guest id");
    let work = match workdir(id) {
        Ok(w) => w,
        Err(e) => return Check::new(id, Outcome::Skip, e, LIMIT_GUEST),
    };
    let done = |c: Check| {
        let _ = std::fs::remove_dir_all(&work);
        c
    };
    let kernel = work.join("beacon.bin");
    if let Err(e) = std::fs::write(&kernel, &t.kernel) {
        return done(Check::new(id, Outcome::Skip, e.to_string(), LIMIT_GUEST));
    }
    let cfg = guest_cfg(&t, &work, &kernel);
    let (b, st) = match backend::select(o.backend.as_deref().unwrap_or("qemu"), &cfg, host) {
        Ok(x) => x,
        Err(e) => return done(Check::new(id, Outcome::Skip, e, LIMIT_GUEST)),
    };
    let qsock = work.join("q.sock");
    let plan = match b.plan_with(&cfg, host, &st, &work, &PlanOpts { qmp: b.caps().qmp.then(|| qsock.clone()), paused: false }) {
        Ok(p) => p,
        Err(e) => return done(Check::new(id, Outcome::Skip, e, LIMIT_GUEST)),
    };
    if plan.accel != t.accel {
        return done(Check::new(id, Outcome::Skip, format!("backend chose '{}' instead of '{}'; not substituting", plan.accel, t.accel), LIMIT_GUEST));
    }
    let run = match run_plan(&plan, &work, Some(MARKER_OK), Duration::from_secs(o.timeout_s), false) {
        Ok(r) => r,
        Err(e) => return done(Check::new(id, Outcome::Fail, e, LIMIT_GUEST)),
    };
    let ok_marker = run.serial.contains(MARKER_OK);
    let confirmed = run.facts.as_ref().and_then(|f| f.kvm_enabled);
    let accel_ok = match (t.accel, confirmed) {
        ("kvm", Some(k)) => k,
        ("tcg", Some(k)) => !k,
        (_, Some(_)) => false,
        (_, None) => !b.caps().qmp, // no QMP to ask: cannot confirm, do not fail a backend that has none
    };
    let ram_bad = run.serial.contains(beacon::MARKER_RAM_FAIL);
    if ok_marker && accel_ok && !ram_bad {
        let how = match confirmed {
            Some(_) => format!("accelerator confirmed by QMP query-kvm ({})", t.accel),
            None => "accelerator not confirmable (backend has no QMP)".to_string(),
        };
        done(Check::new(id, Outcome::Pass, format!("{} {} guest ran under {} in {:?}; {}", t.arch, t.machine, b.name(), run.marker_at.unwrap_or_default(), how), LIMIT_GUEST))
    } else {
        let why = if ram_bad {
            "guest RAM probe failed".to_string()
        } else if !ok_marker {
            crate::diag::classify_failure(&run.stderr, &run.serial)
        } else {
            format!("marker seen but the VMM reports kvm enabled = {:?}, wanted {}", confirmed, t.accel)
        };
        done(Check::new(id, Outcome::Fail, why, LIMIT_GUEST))
    }
}

/// Starts a VMM from `plan`, connects to its QMP socket, runs `f`, then quits it.
fn with_qemu<T>(plan: &backend::LaunchPlan, work: &Path, f: impl FnOnce(&mut Qmp) -> Result<T, String>) -> Result<T, String> {
    let sock = plan.qmp_socket.clone().ok_or("plan has no QMP socket")?;
    let _ = std::fs::remove_file(&sock);
    let err = std::fs::File::create(work.join("validate-stderr.log")).map_err(|e| e.to_string())?;
    let mut child = Command::new(&plan.program).args(&plan.args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(err).spawn().map_err(|e| format!("cannot start {}: {}", plan.program.display(), e))?;
    let start = Instant::now();
    let res = loop {
        if let Ok(Some(s)) = child.try_wait() {
            let e = std::fs::read_to_string(work.join("validate-stderr.log")).unwrap_or_default();
            break Err(format!("VMM exited early ({}): {}", s, e.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim()));
        }
        match Qmp::connect(&sock, Duration::from_millis(200)) {
            Ok(mut q) => {
                let r = f(&mut q);
                q.quit();
                break r;
            }
            Err(e) if start.elapsed() > Duration::from_secs(20) => break Err(format!("QMP never came up: {}", e)),
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    for _ in 0..30 {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return res;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    res
}

/// Builds a plan for an AArch64 `virt` beacon VM with the supplied tweaks.
fn virt_plan(
    tag: &str,
    o: &Opts,
    host: &crate::soc::HostInfo,
    paused: bool,
    tweak: impl FnOnce(&mut crate::config::VmConfig, &Path),
) -> Result<(backend::LaunchPlan, PathBuf), String> {
    let work = workdir(tag)?;
    let kernel = work.join("beacon.bin");
    std::fs::write(&kernel, beacon::build(&beacon::Target::qemu_virt(DiagOpts::default().mem_mb))).map_err(|e| e.to_string())?;
    let mut cfg = test_cfg("qemu", &DiagOpts::default(), &work, &kernel);
    tweak(&mut cfg, &work);
    let (b, st) = backend::select(o.backend.as_deref().unwrap_or("qemu"), &cfg, host).inspect_err(|_| {
        let _ = std::fs::remove_dir_all(&work);
    })?;
    if !b.caps().qmp {
        let _ = std::fs::remove_dir_all(&work);
        return Err(format!("{} has no QMP", b.name()));
    }
    let sock = work.join("q.sock");
    let plan = b.plan_with(&cfg, host, &st, &work, &PlanOpts { qmp: Some(sock), paused }).inspect_err(|_| {
        let _ = std::fs::remove_dir_all(&work);
    })?;
    Ok((plan, work))
}

const LIMIT_GPU: &str = "proves QEMU accepts the virgl/venus command line and creates the VM; does NOT prove a guest renders through the host GPU (needs a guest with Mesa virtio-gpu and a GL/Vulkan workload)";

fn check_gpu(id: &str, mode: &str, o: &Opts, host: &crate::soc::HostInfo) -> Check {
    let (plan, work) = match virt_plan(id, o, host, true, |c, _| {
        c.graphics = true;
        c.gpu = mode.into();
    }) {
        Ok(x) => x,
        Err(e) => return Check::new(id, Outcome::Skip, e, LIMIT_GPU),
    };
    let r = with_qemu(&plan, &work, |q| {
        let f = q.facts();
        Ok(f.status)
    });
    let c = match r {
        Ok(st) => Check::new(id, Outcome::Pass, format!("QEMU started paused with {} (status {:?}); host GPU stack: {}", mode, st, plan.warnings.first().cloned().unwrap_or_else(|| "no warnings".into())), LIMIT_GPU),
        Err(e) => Check::new(id, Outcome::Fail, e, LIMIT_GPU),
    };
    let _ = std::fs::remove_dir_all(&work);
    c
}

const LIMIT_STORAGE: &str = "proves QEMU accepts each I/O profile's drive options on this host; performance benefit is measured separately by `armbox bench io` and is not part of this check";

fn check_storage(o: &Opts, host: &crate::soc::HostInfo) -> Check {
    let id = "storage.profiles";
    let mut seen = vec![];
    for prof in ["safe", "fast"] {
        let (plan, work) = match virt_plan(id, o, host, true, |c, w| {
            let d = w.join("disk.raw");
            if let Ok(f) = std::fs::File::create(&d) {
                let _ = f.set_len(16 << 20);
            }
            c.disk = Some(d);
            c.io = prof.into();
        }) {
            Ok(x) => x,
            Err(e) => return Check::new(id, Outcome::Skip, e, LIMIT_STORAGE),
        };
        let r = with_qemu(&plan, &work, |q| Ok(q.facts().status));
        let _ = std::fs::remove_dir_all(&work);
        match r {
            Ok(_) => seen.push(prof),
            Err(e) => return Check::new(id, Outcome::Fail, format!("profile '{}': {}", prof, e), LIMIT_STORAGE),
        }
    }
    Check::new(id, Outcome::Pass, format!("QEMU accepted profiles: {}", seen.join(", ")), LIMIT_STORAGE)
}

const LIMIT_BALLOON: &str = "proves the balloon device exists and QEMU accepts a resize request over QMP; the guest's virtio_balloon driver honouring it is NOT tested (the beacon has no driver)";

fn check_balloon(o: &Opts, host: &crate::soc::HostInfo) -> Check {
    let id = "balloon.qmp";
    let (plan, work) = match virt_plan(id, o, host, false, |c, _| c.balloon = true) {
        Ok(x) => x,
        Err(e) => return Check::new(id, Outcome::Skip, e, LIMIT_BALLOON),
    };
    let mem = DiagOpts::default().mem_mb;
    let r = with_qemu(&plan, &work, |q| {
        let before = q.balloon_actual()?;
        q.set_balloon((mem / 2) << 20)?;
        Ok((before >> 20, q.balloon_actual().map(|b| b >> 20)))
    });
    let _ = std::fs::remove_dir_all(&work);
    match r {
        Ok((before, after)) => Check::new(id, Outcome::Pass, format!("query-balloon {} MiB; resize to {} MiB accepted; reads back {:?}", before, mem / 2, after.ok()), LIMIT_BALLOON),
        Err(e) => Check::new(id, Outcome::Fail, e, LIMIT_BALLOON),
    }
}

const LIMIT_INTEG: &str = "proves QEMU accepts the 9p / virtio-serial (agent, second channel) / USB / audio command line and creates the VM; does NOT prove a guest mounts the share, runs the agent, hears audio or sees USB devices (needs a real guest)";

fn check_integ(o: &Opts, host: &crate::soc::HostInfo) -> Check {
    let id = "integ.devices";
    let (plan, work) = match virt_plan(id, o, host, true, |c, w| {
        let share = w.join("share");
        let _ = std::fs::create_dir_all(&share);
        c.extras.shares.push(crate::integ::Share { host: share, tag: "armbox0".into(), readonly: false, security: "mapped-xattr".into() });
        c.extras.agent = true;
        c.extras.usb = true;
        c.extras.audio = "null".into();
        c.extras.serial2 = "unix".into();
        c.extras.qmp = true;
    }) {
        Ok(x) => x,
        Err(e) => return Check::new(id, Outcome::Skip, e, LIMIT_INTEG),
    };
    let r = with_qemu(&plan, &work, |q| Ok(q.facts().status));
    let _ = std::fs::remove_dir_all(&work);
    match r {
        Ok(st) => Check::new(id, Outcome::Pass, format!("QEMU started paused with 9p share, guest-agent channel, USB, null audio and a second serial channel (status {:?})", st), LIMIT_INTEG),
        Err(e) => Check::new(id, Outcome::Fail, e, LIMIT_INTEG),
    }
}

const LIMIT_AFFINITY: &str = "proves vCPU threads were pinned 1:1 by their QMP thread ids and the kernel reports the new masks; whether it improves performance or thermals is not measured";

fn check_affinity(o: &Opts, host: &crate::soc::HostInfo) -> Check {
    let id = "affinity.biglittle";
    let topo = crate::hw::detect().topo;
    if !topo.heterogeneous() {
        return Check::new(id, Outcome::Skip, "host CPU is not heterogeneous (single core class): nothing to place", LIMIT_AFFINITY);
    }
    let (plan, work) = match virt_plan(id, o, host, false, |c, _| c.cpus = 2) {
        Ok(x) => x,
        Err(e) => return Check::new(id, Outcome::Skip, e, LIMIT_AFFINITY),
    };
    let want = crate::monitor::plan_vcpu_pinning(&topo, 2, crate::monitor::AffinityPolicy::Performance, crate::monitor::Level::Ok);
    let r = with_qemu(&plan, &work, |q| {
        let th = crate::monitor::parse_vcpu_threads(&q.execute("query-cpus-fast")?);
        let tids: Vec<i32> = th.iter().map(|t| t.1).collect();
        let cpus = want.clone().ok_or("no placement plan")?;
        crate::monitor::pin_one_to_one(&tids, &cpus)?;
        let mut got = vec![];
        for t in &tids {
            got.push(crate::sys::get_affinity(*t)?);
        }
        Ok((cpus, got))
    });
    let _ = std::fs::remove_dir_all(&work);
    match r {
        Ok((cpus, got)) if got.iter().zip(&cpus).all(|(g, c)| g == &vec![*c]) => Check::new(id, Outcome::Pass, format!("{} vCPU thread(s) pinned to CPUs {:?}; kernel masks match", got.len(), cpus), LIMIT_AFFINITY),
        Ok((cpus, got)) => Check::new(id, Outcome::Fail, format!("wanted {:?}, kernel reports {:?}", cpus, got), LIMIT_AFFINITY),
        Err(e) => Check::new(id, Outcome::Fail, e, LIMIT_AFFINITY),
    }
}

fn check_kvm_host(host: &crate::soc::HostInfo) -> Check {
    const L: &str = "proves KVM_CREATE_VM works for this user; a running guest is checked by guest.*.kvm";
    match host.kvm_usable_for_aarch64() {
        Ok(()) => Check::new("kvm.host", Outcome::Pass, format!("/dev/kvm usable; API {:?}; KVM_CREATE_VM {:?}; probed via {}", host.kvm.api_version, host.kvm.create_vm_ok, host.kvm.via), L),
        Err(e) => Check::new("kvm.host", Outcome::Skip, e, L),
    }
}

fn check_android(host: &crate::soc::HostInfo) -> Check {
    const L: &str = "only a thin Java process client exists (no Android app or service); this only reports how an ArmBox binary in a shell sees the device";
    if !host.is_android {
        return Check::new("env.android", Outcome::Skip, "not an Android host", L);
    }
    let h = crate::hw::detect();
    let kvm = if std::path::Path::new("/dev/kvm").exists() { "present" } else { "absent" };
    Check::new("env.android", Outcome::Pass, format!("Android shell; model {:?}; /dev/kvm {}; store at {}", h.board.android.as_ref().and_then(|a| a.model.clone()), kvm, crate::store::default_root(&|k| std::env::var_os(k)).map(|p| p.display().to_string()).unwrap_or_else(|e| e)), L)
}

pub fn run(o: &Opts) -> Vec<Check> {
    let host = crate::soc::HostInfo::detect();
    let want = |id: &str| o.only.is_empty() || o.only.iter().any(|x| id == x || id.starts_with(&format!("{}.", x)) || id.starts_with(x.as_str()) && x.ends_with('.'));
    let mut v = Vec::new();
    for id in ALL_IDS {
        if !want(id) {
            continue;
        }
        v.push(match id {
            "kvm.host" => check_kvm_host(&host),
            "gpu.virgl" => check_gpu(id, "virgl", o, &host),
            "gpu.venus" => check_gpu(id, "venus", o, &host),
            "storage.profiles" => check_storage(o, &host),
            "balloon.qmp" => check_balloon(o, &host),
            "integ.devices" => check_integ(o, &host),
            "affinity.biglittle" => check_affinity(o, &host),
            "env.android" => check_android(&host),
            g => check_guest(g, o, &host),
        });
    }
    v
}

pub fn to_text(v: &[Check]) -> String {
    let mut s = String::new();
    for c in v {
        let tag = match c.outcome {
            Outcome::Pass => "PASS",
            Outcome::Fail => "FAIL",
            Outcome::Skip => "SKIP",
        };
        s.push_str(&format!("[{}] {}\n       {}\n", tag, c.id, c.detail));
        if c.outcome == Outcome::Pass {
            s.push_str(&format!("       not proven: {}\n", c.limits));
        }
    }
    let n = |o: Outcome| v.iter().filter(|c| c.outcome == o).count();
    s.push_str(&format!("\n{} passed, {} failed, {} skipped. SKIP means the check could not run here (reason above), not that it works.\n", n(Outcome::Pass), n(Outcome::Fail), n(Outcome::Skip)));
    s
}

pub fn to_json(v: &[Check]) -> String {
    let items: Vec<String> = v
        .iter()
        .map(|c| format!("{{\"id\":{},\"outcome\":{},\"detail\":{},\"not_proven\":{}}}", json_str(&c.id), json_str(&format!("{:?}", c.outcome).to_lowercase()), json_str(&c.detail), json_str(c.limits)))
        .collect();
    format!("{{\"schema\":\"armbox-validate/1\",\"armbox\":{},\"checks\":[{}]}}\n", json_str(env!("CARGO_PKG_VERSION")), items.join(","))
}

pub fn exit_code(v: &[Check]) -> i32 {
    if v.iter().any(|c| c.outcome == Outcome::Fail) {
        1
    } else {
        0
    }
}

pub fn validate_cmd(a: &mut Vec<String>) -> Result<i32, String> {
    let json = crate::cli::flag(a, "--json");
    let backend = crate::cli::take(a, "--backend")?;
    let only = crate::cli::take(a, "--only")?;
    let timeout = crate::cli::take(a, "--timeout")?.map(|t| t.parse::<u64>().map_err(|_| "--timeout needs seconds".to_string())).transpose()?;
    let o = Opts { only: only.map(|s| s.split(',').map(String::from).collect()).unwrap_or_default(), backend, timeout_s: timeout.unwrap_or(120) };
    for x in &o.only {
        if !ALL_IDS.iter().any(|i| i == x || i.starts_with(&format!("{}.", x))) {
            return Err(format!("unknown check '{}'; known: {}", x, ALL_IDS.join(", ")));
        }
    }
    let v = run(&o);
    print!("{}", if json { to_json(&v) } else { to_text(&v) });
    Ok(exit_code(&v))
}
