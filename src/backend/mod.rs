//! Modular virtualization backend abstraction.
//! A backend turns an ArmBox `VmConfig` + host facts into a concrete launch plan.
//! Backends never fake capabilities: unsupported combinations are errors.
pub mod crosvm;
pub mod qemu;

use crate::config::VmConfig;
use crate::soc::HostInfo;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct Caps {
    pub firmware_boot: bool,
    pub direct_kernel: bool,
    pub qcow2: bool,
    pub graphics: bool,
    pub user_net: bool,
    /// Can run an AArch64 guest on a non-AArch64 host (software emulation).
    pub software_emulation: bool,
    pub hardware_accel: bool,
    /// Can emulate Raspberry Pi board models (QEMU `raspi3b`).
    pub raspi_machine: bool,
    /// Offers a machine-protocol socket for querying vCPU/RAM from outside the guest (QMP).
    pub qmp: bool,
    /// Can run 32-bit ARM (ARMv6/ARMv7) guests (0.3).
    pub arm32: bool,
}

#[derive(Debug, Clone)]
pub struct Status {
    pub name: &'static str,
    pub binary: Option<PathBuf>,
    pub version: Option<String>,
    /// Accelerators this binary + host can really use for an AArch64 guest.
    pub usable_accel: Vec<String>,
    pub notes: Vec<String>,
    /// Command-line flags the installed binary advertises (parsed from its own help output).
    pub flags: Vec<String>,
    /// Was the generated command line verified against a real binary in ArmBox's test runs?
    pub verified_cmdline: bool,
}

impl Status {
    pub fn available(&self) -> bool {
        self.binary.is_some() && !self.usable_accel.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct LaunchPlan {
    pub backend: &'static str,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub accel: String,
    pub serial_log: Option<PathBuf>,
    pub warnings: Vec<String>,
    /// Unix socket where the VMM serves QMP (only when requested through `PlanOpts`).
    pub qmp_socket: Option<PathBuf>,
}

/// Extra options for building a launch plan (diagnostics, verification).
#[derive(Debug, Clone, Default)]
pub struct PlanOpts {
    pub qmp: Option<PathBuf>,
    /// Start the guest CPUs paused (`-S`): used to validate a command line without running guest code.
    pub paused: bool,
}

impl LaunchPlan {
    pub fn command_line(&self) -> String {
        let mut s = self.program.display().to_string();
        for a in &self.args {
            s.push(' ');
            if a.is_empty() || a.contains(|c: char| c.is_whitespace() || "\"'$&;|<>()".contains(c)) {
                s.push_str(&format!("'{}'", a.replace('\'', "'\\''")));
            } else {
                s.push_str(a);
            }
        }
        s
    }
}

pub trait Backend {
    fn name(&self) -> &'static str;
    fn caps(&self) -> Caps;
    fn probe(&self, host: &HostInfo) -> Status;
    fn plan_with(&self, cfg: &VmConfig, host: &HostInfo, status: &Status, vm_dir: &Path, opts: &PlanOpts) -> Result<LaunchPlan, String>;
    fn plan(&self, cfg: &VmConfig, host: &HostInfo, status: &Status, vm_dir: &Path) -> Result<LaunchPlan, String> {
        self.plan_with(cfg, host, status, vm_dir, &PlanOpts::default())
    }
}

pub fn all() -> Vec<Box<dyn Backend>> {
    vec![Box::new(qemu::Qemu), Box::new(crosvm::Crosvm)]
}

pub fn by_name(n: &str) -> Option<Box<dyn Backend>> {
    all().into_iter().find(|b| b.name() == n)
}

/// Can KVM run this guest on this host? AArch64 guests need an AArch64 host with a usable /dev/kvm.
/// 32-bit guests additionally need cores that implement AArch32 at EL1; ArmBox knows this only from a
/// table of core names (a heuristic) unless the kernel answers `KVM_CAP_ARM_EL1_32BIT`, so `Unknown` is reported as such.
pub fn kvm_for_guest(host: &HostInfo, arch: &str, machine: &str) -> Result<Option<String>, String> {
    host.kvm_usable_for_aarch64()?;
    if arch == "aarch64" {
        return Ok(None);
    }
    if machine != "virt" {
        return Err(format!("machine {} is a software-emulated board model", machine));
    }
    // 0.4: the kernel's own answer (KVM_CAP_ARM_EL1_32BIT) beats the core-name table.
    match host.kvm.el1_32bit {
        Some(true) => return Ok(None),
        Some(false) => return Err("KVM reports no AArch32-at-EL1 support (KVM_CAP_ARM_EL1_32BIT=0): a 32-bit guest kernel cannot run under KVM on this host".into()),
        None => {}
    }
    match crate::exec::el1_for_host(&host.cpu.core_types) {
        crate::bootcheck::Tri::Yes => Ok(None),
        crate::bootcheck::Tri::No => Err("host cores do not implement AArch32 at EL1: KVM cannot run a 32-bit kernel (32-bit userland may still run natively)".into()),
        crate::bootcheck::Tri::Unknown => Ok(Some("host cores are not in ArmBox's AArch32-EL1 table: KVM for a 32-bit guest is unconfirmed".into())),
    }
}

/// One backend's standing for a configuration, as ranked by `rank`.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub name: &'static str,
    pub tier: crate::exec::Tier,
    pub usable: bool,
    pub why: String,
    pub status: Status,
}

fn footprint_order() -> Vec<String> {
    match std::env::var("ARMBOX_BACKEND_ORDER") {
        Ok(v) if !v.trim().is_empty() => v.split(',').map(|x| x.trim().to_string()).collect(),
        _ => vec!["crosvm".into(), "qemu".into()],
    }
}

/// Ranks every backend for `cfg`: hardware virtualization (KVM) before software emulation, and within a
/// tier the smaller VMM first (crosvm before QEMU; override with ARMBOX_BACKEND_ORDER=qemu,crosvm).
/// `auto` skips backends that would silently drop a requested feature (user-mode networking).
pub fn rank(requested: &str, cfg: &VmConfig, host: &HostInfo) -> Vec<Candidate> {
    use crate::exec::Tier;
    let order = footprint_order();
    let mut v: Vec<Candidate> = Vec::new();
    for b in all() {
        if requested != "auto" && requested != b.name() {
            continue;
        }
        let st = b.probe(host);
        let c = b.caps();
        let raspi = crate::resources::is_raspi(&cfg.machine);
        let arm32 = cfg.arch != "aarch64";
        let kvm_ok = !raspi && st.usable_accel.iter().any(|a| a == "kvm") && kvm_for_guest(host, &cfg.arch, &cfg.machine).is_ok();
        let tier = if kvm_ok && cfg.accel != "tcg" { Tier::Kvm } else { Tier::Emulation };
        let mut why = String::new();
        let mut bad = |m: String| if why.is_empty() { why = m };
        if !st.available() {
            bad(st.notes.join("; "));
        } else if arm32 && !c.arm32 {
            bad(format!("{} has no 32-bit ARM guest support", b.name()));
        } else if raspi && !c.raspi_machine {
            bad(format!("cannot emulate the {} machine", cfg.machine));
        } else if cfg.boot_mode == "firmware" && !c.firmware_boot {
            bad("no UEFI firmware boot support".into());
        } else if cfg.boot_mode == "kernel" && !c.direct_kernel {
            bad("no direct kernel boot support".into());
        } else if cfg.disk_format == "qcow2" && !c.qcow2 {
            bad("cannot use qcow2 overlay disks".into());
        } else if requested == "auto" && cfg.net == "user" && !c.user_net {
            bad("skipped in auto mode: no user-mode networking (request it with backend=".to_string() + b.name() + ")");
        } else if tier == Tier::Emulation && !c.software_emulation {
            bad(format!("needs KVM and cannot emulate ({})", kvm_for_guest(host, &cfg.arch, &cfg.machine).err().unwrap_or_else(|| "accel=tcg requested".into())));
        }
        let usable = why.is_empty();
        if usable {
            why = if tier == Tier::Kvm { "hardware virtualization (KVM)".into() } else { "software emulation (TCG)".into() };
        }
        v.push(Candidate { name: b.name(), tier, usable, why, status: st });
    }
    let pos = |n: &str| order.iter().position(|x| x == n).unwrap_or(usize::MAX);
    v.sort_by_key(|c| (!c.usable, c.tier as u8, pos(c.name)));
    v
}

/// Picks the best usable backend (see `rank`). Errors list why each backend was rejected.
pub fn select(requested: &str, cfg: &VmConfig, host: &HostInfo) -> Result<(Box<dyn Backend>, Status), String> {
    let ranked = rank(requested, cfg, host);
    if let Some(c) = ranked.iter().find(|c| c.usable) {
        let b = by_name(c.name).ok_or("backend vanished")?;
        return Ok((b, c.status.clone()));
    }
    let reasons: Vec<String> = ranked.iter().map(|c| format!("{}: {}", c.name, c.why)).collect();
    Err(format!("no usable backend ({}): {}", requested, reasons.join(" | ")))
}

/// Resolves the accelerator honestly: never claims KVM unless it works.
pub fn resolve_accel(requested: &str, host: &HostInfo, st: &Status) -> Result<(String, Vec<String>), String> {
    resolve_accel_for(requested, host, st, "aarch64", "virt")
}

pub fn resolve_accel_for(requested: &str, host: &HostInfo, st: &Status, arch: &str, machine: &str) -> Result<(String, Vec<String>), String> {
    let mut kvm_note = None;
    let kvm = kvm_for_guest(host, arch, machine).and_then(|n| {
        kvm_note = n;
        if st.usable_accel.iter().any(|a| a == "kvm") { Ok(()) } else { Err(format!("{} build has no KVM support", st.name)) }
    });
    let tcg_ok = st.usable_accel.iter().any(|a| a == "tcg");
    match requested {
        "kvm" => kvm.map(|_| ("kvm".to_string(), kvm_note.into_iter().collect())).map_err(|e| format!("accel=kvm requested but unavailable: {}", e)),
        "tcg" if tcg_ok => Ok(("tcg".into(), vec!["software emulation (TCG): expect a large slowdown versus native".into()])),
        "tcg" => Err(format!("{} cannot do software emulation", st.name)),
        _ => match kvm {
            // auto never gambles on an unconfirmed 32-bit KVM: it falls back to TCG when it can
            Ok(()) if kvm_note.is_some() && tcg_ok => Ok(("tcg".into(), vec![format!("{}; using software emulation (set accel=kvm to try KVM)", kvm_note.unwrap_or_default())])),
            Ok(()) => Ok(("kvm".into(), kvm_note.into_iter().collect())),
            Err(e) if tcg_ok => Ok(("tcg".into(), vec![format!("falling back to software emulation (TCG): {}", e)])),
            Err(e) => Err(format!("no accelerator available: {}", e)),
        },
    }
}

pub fn env_or_path(var: &str, bin: &str) -> Option<PathBuf> {
    if let Some(p) = std::env::var_os(var) {
        let p = PathBuf::from(p);
        return if p.is_file() { Some(p) } else { None };
    }
    crate::util::find_in_path(bin)
}

pub fn run_capture(bin: &Path, args: &[&str]) -> Option<String> {
    let o = std::process::Command::new(bin).args(args).output().ok()?;
    let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&o.stderr));
    Some(s)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    pub error: bool,
    pub msg: String,
}

/// CPU/RAM sanity checks before launch. Errors must stop the launch; warnings are logged.
pub fn preflight(cfg: &VmConfig, host: &HostInfo, accel: &str) -> Vec<Issue> {
    let mut v = Vec::new();
    let mut add = |error: bool, msg: String| v.push(Issue { error, msg });
    if let Some(r) = crate::resources::raspi_spec(&cfg.machine) {
        if cfg.cpus != r.cpus || cfg.memory_mb != r.mem_mb {
            add(true, format!("{} has a fixed {} CPUs / {} MiB, not {} / {}", r.machine, r.cpus, r.mem_mb, cfg.cpus, cfg.memory_mb));
        }
    }
    if cfg.arch != "aarch64" && cfg.memory_mb > 3072 && cfg.machine == "virt" {
        add(false, format!("{} MiB for a 32-bit guest: above 3 GiB needs a LPAE (large-memory) kernel", cfg.memory_mb));
    }
    if host.mem.total_mb > 0 && cfg.memory_mb > host.mem.total_mb {
        add(true, format!("VM memory {} MiB exceeds the host's total RAM ({} MiB)", cfg.memory_mb, host.mem.total_mb));
    } else if host.mem.available_mb > 0 && cfg.memory_mb > host.mem.available_mb {
        add(false, format!("VM memory {} MiB exceeds currently available host RAM ({} MiB): the host may swap or kill the VM", cfg.memory_mb, host.mem.available_mb));
    }
    if accel == "kvm" {
        if let Some(max) = host.kvm.max_vcpus {
            if cfg.cpus as i32 > max {
                add(true, format!("{} vCPUs requested but KVM allows at most {}", cfg.cpus, max));
            }
        }
        if cfg.cpus > 8 {
            add(false, format!("{} vCPUs: hosts with only a GICv2 interrupt controller (e.g. Raspberry Pi 4/5) support at most 8", cfg.cpus));
        }
    }
    if host.cpu.logical_cores > 0 && cfg.cpus as usize > host.cpu.logical_cores {
        add(false, format!("{} vCPUs exceed the {} host cores: guest CPUs will be time-sliced", cfg.cpus, host.cpu.logical_cores));
    }
    if cfg.cdrom.is_some() && cfg.memory_mb < 1024 {
        add(false, format!("{} MiB is low for an installer ISO (most need >= 1024 MiB)", cfg.memory_mb));
    }
    v
}
