//! Thermal and memory-pressure monitoring (0.4), a pure governor that turns readings into actions, and the
//! mechanisms that apply them to a running QEMU VM: virtio-balloon (RAM, through QMP) and CPU affinity of the
//! vCPU threads (big.LITTLE aware). Readers take a root directory so tests use synthetic /sys and /proc.
//!
//! What is verified: parsing, the governor decisions, affinity on real threads, and the QMP balloon exchange
//! against a fake QMP server. NOT verified: the effect on a real guest (no QEMU/Arm hardware was available).
use crate::hw::Topology;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    /// (zone type, degrees C)
    pub temps: Vec<(String, f64)>,
    /// CPUs whose `scaling_max_freq` is below `cpuinfo_max_freq`: the kernel is capping them (thermal/power).
    pub capped_cpus: Vec<usize>,
    /// Raspberry Pi firmware bits from `vcgencmd get_throttled`, if available.
    pub pi_throttled: Option<u32>,
    pub mem_total_mb: u64,
    pub mem_available_mb: u64,
    pub swap_total_mb: u64,
    pub swap_free_mb: u64,
    /// PSI `some avg10` for memory (% of time tasks stalled), if the kernel has PSI.
    pub psi_mem_some_avg10: Option<f64>,
    pub psi_mem_full_avg10: Option<f64>,
}

impl Snapshot {
    pub fn max_temp(&self) -> Option<f64> {
        self.temps.iter().map(|t| t.1).fold(None, |m, t| Some(m.map_or(t, |x: f64| x.max(t))))
    }
    pub fn mem_available_pct(&self) -> Option<f64> {
        (self.mem_total_mb > 0).then(|| self.mem_available_mb as f64 * 100.0 / self.mem_total_mb as f64)
    }
    pub fn swap_used_mb(&self) -> u64 {
        self.swap_total_mb.saturating_sub(self.swap_free_mb)
    }
}

fn rd(root: &Path, rel: &str) -> Option<String> {
    std::fs::read_to_string(root.join(rel)).ok().map(|s| s.trim().to_string())
}

/// `some avg10=1.23 avg60=... total=...` -> 1.23
pub fn parse_psi(text: &str, kind: &str) -> Option<f64> {
    let l = text.lines().find(|l| l.starts_with(kind))?;
    l.split_whitespace().find_map(|w| w.strip_prefix("avg10=")).and_then(|v| v.parse().ok())
}

/// `throttled=0x50005` -> 0x50005
pub fn parse_throttled(text: &str) -> Option<u32> {
    let v = text.trim().strip_prefix("throttled=")?.trim().trim_start_matches("0x");
    u32::from_str_radix(v, 16).ok()
}

pub fn describe_throttled(bits: u32) -> Vec<&'static str> {
    let mut v = Vec::new();
    for (b, t) in [(0, "under-voltage NOW"), (1, "ARM frequency capped NOW"), (2, "throttled NOW"), (3, "soft temperature limit NOW"), (16, "under-voltage occurred"), (17, "frequency cap occurred"), (18, "throttling occurred"), (19, "soft temp limit occurred")] {
        if bits & (1 << b) != 0 {
            v.push(t);
        }
    }
    v
}

pub fn read_snapshot(root: &Path, run_tools: bool) -> Snapshot {
    let mut s = Snapshot::default();
    if let Ok(rd_) = std::fs::read_dir(root.join("sys/class/thermal")) {
        let mut zones: Vec<PathBuf> = rd_.flatten().map(|e| e.path()).filter(|p| p.file_name().map(|n| n.to_string_lossy().starts_with("thermal_zone")).unwrap_or(false)).collect();
        zones.sort();
        for z in zones {
            let t = std::fs::read_to_string(z.join("temp")).ok().and_then(|v| v.trim().parse::<i64>().ok());
            if let Some(t) = t {
                let ty = std::fs::read_to_string(z.join("type")).map(|x| x.trim().to_string()).unwrap_or_else(|_| "?".into());
                // millidegrees; ignore sensor garbage (-274000, 0 on unwired zones is kept only if plausible)
                if t > -100_000 && t < 200_000 {
                    s.temps.push((ty, t as f64 / 1000.0));
                }
            }
        }
    }
    if let Ok(rd_) = std::fs::read_dir(root.join("sys/devices/system/cpu")) {
        for e in rd_.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            let Some(id) = n.strip_prefix("cpu").and_then(|x| x.parse::<usize>().ok()) else { continue };
            let num = |f: &str| std::fs::read_to_string(e.path().join("cpufreq").join(f)).ok().and_then(|v| v.trim().parse::<u64>().ok());
            if let (Some(max), Some(cap)) = (num("cpuinfo_max_freq"), num("scaling_max_freq")) {
                if cap < max {
                    s.capped_cpus.push(id);
                }
            }
        }
        s.capped_cpus.sort();
    }
    let mi = rd(root, "proc/meminfo").unwrap_or_default();
    let kb = |k: &str| mi.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0) / 1024;
    s.mem_total_mb = kb("MemTotal:");
    s.mem_available_mb = kb("MemAvailable:");
    s.swap_total_mb = kb("SwapTotal:");
    s.swap_free_mb = kb("SwapFree:");
    if let Some(p) = rd(root, "proc/pressure/memory") {
        s.psi_mem_some_avg10 = parse_psi(&p, "some");
        s.psi_mem_full_avg10 = parse_psi(&p, "full");
    }
    if run_tools && root == Path::new("/") {
        if let Some(p) = crate::util::find_in_path("vcgencmd") {
            s.pi_throttled = crate::util::run_timeout(&p, &["get_throttled"], 3).and_then(|t| parse_throttled(&t));
        }
    }
    s
}

pub fn snapshot() -> Snapshot {
    read_snapshot(Path::new("/"), true)
}

// ------------------------------------------------------------------ assessment
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Ok,
    Elevated,
    Critical,
}

impl Level {
    pub fn as_str(&self) -> &'static str {
        match self {
            Level::Ok => "ok",
            Level::Elevated => "elevated",
            Level::Critical => "CRITICAL",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub temp_warn_c: f64,
    pub temp_crit_c: f64,
    /// MemAvailable below these percentages of MemTotal.
    pub mem_warn_pct: f64,
    pub mem_crit_pct: f64,
    /// PSI memory `some avg10` thresholds.
    pub psi_warn: f64,
    pub psi_crit: f64,
    /// Fraction used for the memory/PSI levels: a level only drops once the reading is this far below its threshold.
    pub hysteresis: f64,
    /// Degrees C below a temperature threshold before the level drops (avoids flapping around it).
    pub temp_hysteresis_c: f64,
}

impl Default for Policy {
    fn default() -> Self {
        // 80 C is where Raspberry Pi firmware starts soft-throttling; most Arm SoCs throttle between 80 and 95.
        Policy { temp_warn_c: 70.0, temp_crit_c: 80.0, mem_warn_pct: 15.0, mem_crit_pct: 7.0, psi_warn: 10.0, psi_crit: 30.0, hysteresis: 0.15, temp_hysteresis_c: 5.0 }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Assessment {
    pub thermal: Level,
    pub memory: Level,
    pub reasons: Vec<String>,
}

fn level_high(v: f64, warn: f64, crit: f64, prev: Level, hyst: f64) -> Level {
    // hysteresis: stay at the previous level until the value is `hyst` (fraction) below its threshold
    let hold = |t: f64| v >= t * (1.0 - hyst);
    if v >= crit || (prev == Level::Critical && hold(crit)) {
        Level::Critical
    } else if v >= warn || (prev >= Level::Elevated && hold(warn)) {
        Level::Elevated
    } else {
        Level::Ok
    }
}

pub fn assess(s: &Snapshot, p: &Policy, prev: (Level, Level)) -> Assessment {
    let mut reasons = Vec::new();
    let mut thermal = Level::Ok;
    if let Some(t) = s.max_temp() {
        // hysteresis in degrees: shift the hold thresholds down by temp_hysteresis_c
        thermal = if t >= p.temp_crit_c || (prev.0 == Level::Critical && t >= p.temp_crit_c - p.temp_hysteresis_c) {
            Level::Critical
        } else if t >= p.temp_warn_c || (prev.0 >= Level::Elevated && t >= p.temp_warn_c - p.temp_hysteresis_c) {
            Level::Elevated
        } else {
            Level::Ok
        };
        if thermal > Level::Ok {
            reasons.push(format!("temperature {:.1} C", t));
        }
    }
    if let Some(b) = s.pi_throttled {
        if b & 0xF != 0 {
            thermal = thermal.max(Level::Elevated);
            reasons.push(format!("firmware reports: {}", describe_throttled(b & 0xF).join(", ")));
        }
    }
    if !s.capped_cpus.is_empty() && thermal == Level::Ok && s.max_temp().map(|t| t >= p.temp_warn_c * 0.9).unwrap_or(false) {
        thermal = Level::Elevated;
        reasons.push(format!("kernel capped frequency of cpu {:?} while hot", s.capped_cpus));
    }
    let mut memory = Level::Ok;
    if let Some(pct) = s.mem_available_pct() {
        // low availability is "bad": invert so the same helper applies
        let inv = 100.0 - pct;
        memory = level_high(inv, 100.0 - p.mem_warn_pct, 100.0 - p.mem_crit_pct, prev.1, p.hysteresis * 0.1);
        if memory > Level::Ok {
            reasons.push(format!("only {:.0}% of RAM available ({} MiB)", pct, s.mem_available_mb));
        }
    }
    if let Some(psi) = s.psi_mem_some_avg10 {
        let l = level_high(psi, p.psi_warn, p.psi_crit, prev.1, p.hysteresis);
        if l > Level::Ok {
            reasons.push(format!("memory pressure (PSI some avg10) {:.1}%", psi));
        }
        memory = memory.max(l);
    }
    Assessment { thermal, memory, reasons }
}

// ------------------------------------------------------------------ governor
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Set the guest's balloon target (usable RAM) in MiB.
    Balloon { target_mb: u64 },
    /// Pin the vCPU threads to these host CPUs.
    Pin { cpus: Vec<usize>, why: &'static str },
    /// Restore the vCPU threads' original affinity.
    Unpin,
}

#[derive(Debug, Clone, Default)]
pub struct GovState {
    pub configured_mb: u64,
    pub current_mb: u64,
    pub pinned: bool,
    pub balloon_available: bool,
    /// What the guest's balloon driver reports (None = no stats: device without id, driver not loaded, not polled yet).
    pub guest: Option<crate::qmp::GuestStats>,
    /// Seconds (any monotonic origin) of the last balloon change ArmBox requested, and its target.
    pub last_balloon_s: Option<f64>,
    pub last_target_mb: Option<u64>,
    pub now_s: f64,
}

/// Tunables of the balloon manager.
pub const BALLOON_MIN_INTERVAL_S: f64 = 10.0;
/// Largest change per decision, as a fraction of the configured RAM (the guest needs time to react).
pub const BALLOON_MAX_STEP: f64 = 0.20;
/// Changes smaller than this fraction of configured RAM are not worth a request.
pub const BALLOON_DEADBAND: f64 = 0.05;
/// Extra RAM kept above what the guest reports as used (fraction of used) plus a fixed reserve.
pub const BALLOON_HEADROOM: f64 = 0.25;
pub const BALLOON_RESERVE_MB: u64 = 128;

/// Balloon target in MiB, or None to leave it alone. Pure.
///
/// With guest statistics the target follows the guest's real use (used * 1.25 + 128 MiB); without them only host
/// pressure moves it. Safety rules: never below a quarter of the configured size (min 256 MiB); never shrink while
/// the guest itself has < 10% available memory; one request at a time (wait until the previous one has been
/// honoured or 60 s passed); at most 20% of configured RAM per step; no request more often than every 10 s.
pub fn plan_balloon(level: Level, st: &GovState) -> Option<u64> {
    let cfg = st.configured_mb;
    let floor = (cfg / 4).max(256).min(cfg);
    let cur = st.current_mb;
    if let (Some(t), Some(at)) = (st.last_target_mb, st.last_balloon_s) {
        let age = st.now_s - at;
        if age < BALLOON_MIN_INTERVAL_S {
            return None;
        }
        if age < 60.0 && cur.abs_diff(t) > (cfg as f64 * BALLOON_DEADBAND) as u64 {
            return None; // previous request not yet honoured
        }
    }
    let g = st.guest.as_ref().filter(|g| g.last_update.is_some());
    let guest_tight = g.and_then(|g| Some(g.available_mb? * 10 < g.total_mb?)).unwrap_or(false);
    let mut want = match g.and_then(|g| Some((g.total_mb?, g.available_mb?))) {
        Some((total, avail)) => {
            let used = total.saturating_sub(avail);
            ((used as f64 * (1.0 + BALLOON_HEADROOM)) as u64 + BALLOON_RESERVE_MB).clamp(floor, cfg)
        }
        None => match level {
            Level::Critical => (cur * 6 / 10).max(floor),
            Level::Elevated => (cur * 8 / 10).max(floor),
            Level::Ok => cfg, // blind mode only ever gives memory back
        },
    };
    // host pressure squeezes further, but a guest that is itself short of memory is never shrunk
    if g.is_some() && level == Level::Critical {
        want = want.min((cur * 8 / 10).max(floor));
    } else if g.is_some() && level == Level::Elevated {
        want = want.min(cur.max(floor)); // no growth while the host is under pressure
    }
    if want < cur && guest_tight {
        return None;
    }
    let step = (cfg as f64 * BALLOON_MAX_STEP) as u64;
    let target = if want > cur { (cur + step).min(want) } else { cur.saturating_sub(step).max(want) };
    if target.abs_diff(cur) < ((cfg as f64 * BALLOON_DEADBAND) as u64).max(1) && target != cfg && target != floor {
        return None;
    }
    (target != cur).then_some(target)
}

/// Pure decision function: no I/O.
pub fn decide(a: &Assessment, st: &GovState, topo: &Topology) -> Vec<Action> {
    let mut v = Vec::new();
    if st.balloon_available {
        if let Some(t) = plan_balloon(a.memory, st) {
            v.push(Action::Balloon { target_mb: t });
        }
    }
    // ---- thermal
    match a.thermal {
        Level::Ok => {
            if st.pinned {
                v.push(Action::Unpin);
            }
        }
        Level::Elevated | Level::Critical => {
            let crit = a.thermal == Level::Critical;
            let eff = topo.role_cpus("efficiency");
            let online = topo.online();
            let (cpus, why) = if topo.heterogeneous() && !eff.is_empty() {
                if crit {
                    (eff, "thermal critical: efficiency cores only")
                } else {
                    let perf = topo.role_cpus("performance");
                    let rest: Vec<usize> = online.iter().copied().filter(|c| !perf.contains(c)).collect();
                    (if rest.is_empty() { eff } else { rest }, "thermal elevated: performance cores released")
                }
            } else if crit && online.len() > 1 {
                (online[..online.len().div_ceil(2)].to_vec(), "thermal critical: half of the cores")
            } else {
                (vec![], "")
            };
            if !cpus.is_empty() && !(st.pinned && !crit) {
                v.push(Action::Pin { cpus, why });
            }
        }
    }
    v
}

// ------------------------------------------------------------------ applying actions
/// Thread ids of a process whose thread name starts with "CPU " (QEMU names vCPU threads "CPU 0/KVM", "CPU 1/TCG").
pub fn vcpu_tids(proc_root: &Path, pid: u32) -> Vec<i32> {
    let mut v = Vec::new();
    if let Ok(rd_) = std::fs::read_dir(proc_root.join(pid.to_string()).join("task")) {
        for e in rd_.flatten() {
            let comm = std::fs::read_to_string(e.path().join("comm")).unwrap_or_default();
            if comm.starts_with("CPU ") {
                if let Ok(t) = e.file_name().to_string_lossy().parse::<i32>() {
                    v.push(t);
                }
            }
        }
    }
    v.sort();
    v
}

/// How vCPUs are placed on a heterogeneous (big.LITTLE / DynamicIQ) host. `none` (the default) never pins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AffinityPolicy {
    None,
    /// performance cluster first
    Performance,
    /// efficiency cluster first
    Efficiency,
    /// alternate between the performance and efficiency clusters
    Balanced,
    /// follow the thermal level: Ok -> Performance (Balanced if more vCPUs than big cores), Elevated -> Balanced
    /// without the performance cluster, Critical -> Efficiency
    Auto,
}

impl AffinityPolicy {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "none" => Self::None,
            "performance" => Self::Performance,
            "efficiency" => Self::Efficiency,
            "balanced" => Self::Balanced,
            "auto" => Self::Auto,
            _ => return None,
        })
    }
}

pub const AFFINITY_MODES: [&str; 5] = ["none", "auto", "performance", "efficiency", "balanced"];

/// Host CPU for each vCPU (index = vCPU number), or `None` when pinning would not help or is not requested
/// (homogeneous CPU, policy none, no online cores). One vCPU per core while cores last, then wrapping.
/// Does not look at SMT sibling pairs (the sysfs view used here does not tell which ids share a core).
pub fn plan_vcpu_pinning(topo: &Topology, vcpus: usize, pol: AffinityPolicy, thermal: Level) -> Option<Vec<usize>> {
    if pol == AffinityPolicy::None || vcpus == 0 || !topo.heterogeneous() {
        return None;
    }
    let (perf, mid, eff) = (topo.role_cpus("performance"), topo.role_cpus("mid"), topo.role_cpus("efficiency"));
    let cat = |parts: &[&Vec<usize>]| parts.iter().flat_map(|p| p.iter().copied()).collect::<Vec<usize>>();
    let pol = if pol == AffinityPolicy::Auto {
        match thermal {
            Level::Critical => AffinityPolicy::Efficiency,
            Level::Elevated => AffinityPolicy::Balanced,
            Level::Ok if vcpus <= perf.len() + mid.len() => AffinityPolicy::Performance,
            Level::Ok => AffinityPolicy::Balanced,
        }
    } else {
        pol
    };
    let elevated_auto = pol == AffinityPolicy::Balanced && thermal == Level::Elevated;
    let order: Vec<usize> = match pol {
        AffinityPolicy::Performance => cat(&[&perf, &mid, &eff]),
        AffinityPolicy::Efficiency => cat(&[&eff, &mid, &perf]),
        AffinityPolicy::Balanced if elevated_auto => cat(&[&mid, &eff]), // keep the hottest cluster idle
        AffinityPolicy::Balanced => {
            let (a, b) = (cat(&[&perf, &mid]), eff.clone());
            let mut o = Vec::new();
            for i in 0..a.len().max(b.len()) {
                o.extend(a.get(i).copied());
                o.extend(b.get(i).copied());
            }
            o
        }
        _ => return None,
    };
    let order = if order.is_empty() { cat(&[&perf, &mid, &eff]) } else { order };
    if order.is_empty() {
        return None;
    }
    Some((0..vcpus).map(|i| order[i % order.len()]).collect())
}

/// vCPU index -> host thread id, from QMP `query-cpus-fast` (exact; does not rely on thread names).
pub fn parse_vcpu_threads(reply: &str) -> Vec<(usize, i32)> {
    let mut v = Vec::new();
    for chunk in reply.split("\"cpu-index\"").skip(1) {
        let idx = crate::qmp::json_u64(&format!("\"x\"{}", chunk.trim_start_matches(|c: char| c != ':')), "x");
        let tid = crate::qmp::json_u64(chunk, "thread-id");
        if let (Some(i), Some(t)) = (idx, tid) {
            v.push((i as usize, t as i32));
        }
    }
    v.sort();
    v
}

/// Pins thread i to the single CPU `cpus[i]` (1:1); returns the previous masks for restoring.
pub fn pin_one_to_one(tids: &[i32], cpus: &[usize]) -> Result<Vec<(i32, Vec<usize>)>, String> {
    if tids.is_empty() || cpus.is_empty() {
        return Err("no vCPU threads / CPUs to pin".into());
    }
    let mut saved = Vec::new();
    for (i, &t) in tids.iter().enumerate() {
        saved.push((t, crate::sys::get_affinity(t)?));
        crate::sys::set_affinity(t, &[cpus[i % cpus.len()]]).map_err(|e| format!("tid {}: {}", t, e))?;
    }
    Ok(saved)
}

/// Pins the given threads; returns each thread's previous CPU list so it can be restored.
pub fn pin_threads(tids: &[i32], cpus: &[usize]) -> Result<Vec<(i32, Vec<usize>)>, String> {
    if tids.is_empty() {
        return Err("no vCPU threads found (is the VM running? are thread names 'CPU n/...'?)".into());
    }
    let mut saved = Vec::new();
    for &t in tids {
        saved.push((t, crate::sys::get_affinity(t)?));
        crate::sys::set_affinity(t, cpus).map_err(|e| format!("tid {}: {}", t, e))?;
    }
    Ok(saved)
}

pub fn restore_threads(saved: &[(i32, Vec<usize>)]) -> Result<(), String> {
    for (t, c) in saved {
        crate::sys::set_affinity(*t, c).map_err(|e| format!("tid {}: {}", t, e))?;
    }
    Ok(())
}

/// `cpu.max` line for a cgroup v2 CPU quota: `percent` of one CPU (200 = two cores) per 100 ms period.
pub fn cpu_max_line(percent: u32) -> Result<String, String> {
    if percent == 0 || percent > 100 * 1024 {
        return Err("cpu quota must be 1..102400 (percent of one CPU)".into());
    }
    Ok(format!("{} 100000", percent as u64 * 1000))
}

/// Applies a cgroup v2 CPU quota to `pid` in a child cgroup. Needs a writable (delegated) cgroup2 hierarchy;
/// on cgroup v1 or without delegation it fails with the reason. NOT verified on a real system by ArmBox.
pub fn apply_cgroup_quota(vm: &str, pid: u32, percent: u32) -> Result<PathBuf, String> {
    let line = cpu_max_line(percent)?;
    let cg = std::fs::read_to_string("/proc/self/cgroup").map_err(|e| e.to_string())?;
    let rel = cg.lines().find_map(|l| l.strip_prefix("0::")).ok_or("cgroup v2 is not the unified hierarchy on this host (cgroup v1/hybrid): CPU quota not supported; use CPU pinning instead")?;
    let base = PathBuf::from("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
    let ctl = std::fs::read_to_string(base.join("cgroup.controllers")).map_err(|e| format!("cannot read {}: {}", base.display(), e))?;
    if !ctl.split_whitespace().any(|c| c == "cpu") {
        return Err("the cpu controller is not delegated to this cgroup (run under `systemd-run --user --scope -p Delegate=yes`)".into());
    }
    let dir = base.join(format!("armbox-{}", vm));
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create cgroup {}: {} (needs a delegated cgroup)", dir.display(), e))?;
    std::fs::write(dir.join("cpu.max"), &line).map_err(|e| format!("cpu.max: {}", e))?;
    std::fs::write(dir.join("cgroup.procs"), pid.to_string()).map_err(|e| format!("cgroup.procs: {}", e))?;
    Ok(dir)
}

// ------------------------------------------------------------------ running VM handles
pub fn run_pid_path(vm_dir: &Path) -> PathBuf {
    vm_dir.join("run.pid")
}

/// Does /proc/<pid>/cmdline contain `name` as a whole argument (QEMU: `-name <vm>`)?
pub fn cmdline_has_arg(proc_root: &Path, pid: u32, name: &str) -> bool {
    std::fs::read(proc_root.join(pid.to_string()).join("cmdline")).map(|b| b.split(|&c| c == 0).any(|a| a == name.as_bytes())).unwrap_or(false)
}

/// PID of the running VMM of VM `vm`: run.pid must name a live process whose command line carries the VM's
/// name, so a stale pid file whose number was reused by an unrelated process is never trusted.
pub fn running_pid(vm_dir: &Path, vm: &str) -> Option<u32> {
    let p: u32 = std::fs::read_to_string(run_pid_path(vm_dir)).ok()?.trim().parse().ok()?;
    let proc_root = Path::new("/proc");
    (proc_root.join(p.to_string()).exists() && cmdline_has_arg(proc_root, p, vm)).then_some(p)
}

pub fn format_line(s: &Snapshot, a: &Assessment) -> String {
    let t = s.max_temp().map(|t| format!("{:.1}C", t)).unwrap_or("n/a".into());
    let psi = s.psi_mem_some_avg10.map(|p| format!("{:.1}%", p)).unwrap_or("n/a".into());
    format!(
        "temp {:>6} [{}]  mem {}/{} MiB avail ({}) swap used {} MiB  psi {}  [{}]{}{}",
        t,
        a.thermal.as_str(),
        s.mem_available_mb,
        s.mem_total_mb,
        s.mem_available_pct().map(|p| format!("{:.0}%", p)).unwrap_or("?".into()),
        s.swap_used_mb(),
        psi,
        a.memory.as_str(),
        if s.capped_cpus.is_empty() { String::new() } else { format!("  freq-capped cpus {:?}", s.capped_cpus) },
        s.pi_throttled.filter(|b| *b != 0).map(|b| format!("  pi-throttle {:#x} ({})", b, describe_throttled(b).join(", "))).unwrap_or_default()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hw::{Cluster, Core};
    use std::fs;

    fn put(root: &Path, rel: &str, c: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, c).unwrap();
    }

    fn snap(temp: f64, avail_mb: u64) -> Snapshot {
        Snapshot { temps: vec![("cpu".into(), temp)], mem_total_mb: 4000, mem_available_mb: avail_mb, ..Default::default() }
    }

    fn topo_bl() -> Topology {
        let cores = (0..8).map(|i| Core { id: i, online: true, ..Default::default() }).collect();
        Topology {
            cores,
            clusters: vec![
                Cluster { role: "performance", cores: vec![4, 5, 6, 7], capacity: Some(1024), ..Default::default() },
                Cluster { role: "efficiency", cores: vec![0, 1, 2, 3], capacity: Some(446), ..Default::default() },
            ],
            smt: false,
            packages: 1,
        }
    }
    fn topo_uniform(n: usize) -> Topology {
        Topology { cores: (0..n).map(|i| Core { id: i, online: true, ..Default::default() }).collect(), clusters: vec![Cluster { role: "uniform", cores: (0..n).collect(), ..Default::default() }], smt: false, packages: 1 }
    }

    #[test]
    fn parsers() {
        assert_eq!(parse_psi("some avg10=2.50 avg60=1.00 avg300=0.50 total=123\nfull avg10=0.75 avg60=0.1 avg300=0 total=5\n", "some"), Some(2.5));
        assert_eq!(parse_psi("some avg10=2.50 avg60=1.00\nfull avg10=0.75 avg60=0.1\n", "full"), Some(0.75));
        assert_eq!(parse_psi("", "some"), None);
        assert_eq!(parse_throttled("throttled=0x50005\n"), Some(0x50005));
        assert_eq!(parse_throttled("garbage"), None);
        assert_eq!(describe_throttled(0x50005), vec!["under-voltage NOW", "throttled NOW", "under-voltage occurred", "throttling occurred"]);
    }

    #[test]
    fn snapshot_from_fixture() {
        let d = std::env::temp_dir().join(format!("armbox-mon-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        put(&d, "sys/class/thermal/thermal_zone0/temp", "62500\n");
        put(&d, "sys/class/thermal/thermal_zone0/type", "cpu-thermal\n");
        put(&d, "sys/class/thermal/thermal_zone1/temp", "-274000\n");
        put(&d, "sys/class/thermal/thermal_zone1/type", "broken\n");
        put(&d, "sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq", "2400000\n");
        put(&d, "sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq", "1500000\n");
        put(&d, "sys/devices/system/cpu/cpu1/cpufreq/cpuinfo_max_freq", "2400000\n");
        put(&d, "sys/devices/system/cpu/cpu1/cpufreq/scaling_max_freq", "2400000\n");
        put(&d, "proc/meminfo", "MemTotal: 4096000 kB\nMemAvailable: 1024000 kB\nSwapTotal: 2048000 kB\nSwapFree: 1024000 kB\n");
        put(&d, "proc/pressure/memory", "some avg10=12.00 avg60=3.00 avg300=1.00 total=9\nfull avg10=1.00 avg60=0 avg300=0 total=1\n");
        let s = read_snapshot(&d, false);
        assert_eq!(s.temps, vec![("cpu-thermal".to_string(), 62.5)], "sensor garbage dropped");
        assert_eq!(s.capped_cpus, vec![0]);
        assert_eq!((s.mem_total_mb, s.mem_available_mb, s.swap_used_mb()), (4000, 1000, 1000));
        assert_eq!(s.psi_mem_some_avg10, Some(12.0));
        assert!((s.mem_available_pct().unwrap() - 25.0).abs() < 0.01);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn missing_sources_do_not_panic() {
        let s = read_snapshot(Path::new("/nonexistent-armbox"), false);
        assert!(s.temps.is_empty() && s.max_temp().is_none() && s.mem_available_pct().is_none());
        let a = assess(&s, &Policy::default(), (Level::Ok, Level::Ok));
        assert_eq!((a.thermal, a.memory), (Level::Ok, Level::Ok));
    }

    #[test]
    fn levels_and_hysteresis() {
        let p = Policy::default();
        assert_eq!(assess(&snap(60.0, 3000), &p, (Level::Ok, Level::Ok)).thermal, Level::Ok);
        assert_eq!(assess(&snap(72.0, 3000), &p, (Level::Ok, Level::Ok)).thermal, Level::Elevated);
        assert_eq!(assess(&snap(81.0, 3000), &p, (Level::Ok, Level::Ok)).thermal, Level::Critical);
        // 76 C after being critical stays critical (within 5 C of 80); 72 C drops to elevated; 66 C after elevated holds, 64 drops
        assert_eq!(assess(&snap(76.0, 3000), &p, (Level::Critical, Level::Ok)).thermal, Level::Critical);
        assert_eq!(assess(&snap(72.0, 3000), &p, (Level::Critical, Level::Ok)).thermal, Level::Elevated);
        assert_eq!(assess(&snap(66.0, 3000), &p, (Level::Elevated, Level::Ok)).thermal, Level::Elevated);
        assert_eq!(assess(&snap(64.0, 3000), &p, (Level::Elevated, Level::Ok)).thermal, Level::Ok);

        // memory: 10% available = elevated, 5% = critical, 50% = ok
        assert_eq!(assess(&snap(40.0, 400), &p, (Level::Ok, Level::Ok)).memory, Level::Elevated);
        assert_eq!(assess(&snap(40.0, 200), &p, (Level::Ok, Level::Ok)).memory, Level::Critical);
        assert_eq!(assess(&snap(40.0, 2000), &p, (Level::Ok, Level::Ok)).memory, Level::Ok);
        // PSI alone can raise memory level even when RAM looks free
        let mut s = snap(40.0, 3000);
        s.psi_mem_some_avg10 = Some(35.0);
        assert_eq!(assess(&s, &p, (Level::Ok, Level::Ok)).memory, Level::Critical);
        // firmware throttle bit
        let mut s = snap(50.0, 3000);
        s.pi_throttled = Some(0x4);
        assert_eq!(assess(&s, &p, (Level::Ok, Level::Ok)).thermal, Level::Elevated);
        s.pi_throttled = Some(0x50000); // only "has occurred" bits
        assert_eq!(assess(&s, &p, (Level::Ok, Level::Ok)).thermal, Level::Ok);
    }

    fn st(cfg: u64, cur: u64, pinned: bool) -> GovState {
        GovState { configured_mb: cfg, current_mb: cur, pinned, balloon_available: true, ..Default::default() }
    }
    fn a(t: Level, m: Level) -> Assessment {
        Assessment { thermal: t, memory: m, reasons: vec![] }
    }

    fn guest(total: u64, avail: u64) -> Option<crate::qmp::GuestStats> {
        Some(crate::qmp::GuestStats { last_update: Some(1), total_mb: Some(total), free_mb: Some(avail / 2), available_mb: Some(avail) })
    }

    #[test]
    fn governor_memory_blind_mode_steps_are_limited() {
        let t = topo_uniform(4);
        // no guest statistics: host pressure only; at most 20% of configured RAM (409 MiB of 2048) per step
        assert_eq!(decide(&a(Level::Ok, Level::Critical), &st(2048, 2048, false), &t), vec![Action::Balloon { target_mb: 1639 }]);
        assert_eq!(decide(&a(Level::Ok, Level::Elevated), &st(2048, 2048, false), &t), vec![Action::Balloon { target_mb: 1639 }]);
        // the floor (a quarter of configured RAM) is never crossed
        assert_eq!(decide(&a(Level::Ok, Level::Critical), &st(2048, 600, false), &t), vec![Action::Balloon { target_mb: 512 }]);
        assert_eq!(decide(&a(Level::Ok, Level::Critical), &st(2048, 512, false), &t), vec![]);
        assert_eq!(decide(&a(Level::Ok, Level::Critical), &st(512, 512, false), &t), vec![Action::Balloon { target_mb: 410 }]);
        // recovery gives memory back in steps, capped at configured
        assert_eq!(decide(&a(Level::Ok, Level::Ok), &st(2048, 1200, false), &t), vec![Action::Balloon { target_mb: 1609 }]);
        assert_eq!(decide(&a(Level::Ok, Level::Ok), &st(2048, 1900, false), &t), vec![Action::Balloon { target_mb: 2048 }]);
        assert_eq!(decide(&a(Level::Ok, Level::Ok), &st(2048, 2048, false), &t), vec![]);
        // no balloon device: no action rather than a pretend one
        let mut s = st(2048, 2048, false);
        s.balloon_available = false;
        assert_eq!(decide(&a(Level::Ok, Level::Critical), &s, &t), vec![]);
    }

    #[test]
    fn balloon_follows_guest_usage_when_stats_exist() {
        // guest uses 400 of 2048 MiB -> wants 400*1.25+128 = 628, reached in 20%-steps
        let mut s = st(2048, 2048, false);
        s.guest = guest(2048, 1648);
        assert_eq!(plan_balloon(Level::Ok, &s), Some(1639));
        s.current_mb = 800;
        assert_eq!(plan_balloon(Level::Ok, &s), Some(628));
        // inside the 5% deadband (102 MiB) nothing is requested
        s.current_mb = 700;
        assert_eq!(plan_balloon(Level::Ok, &s), None);
        // guest grows its use: the balloon deflates (gives memory back) without any host event
        s.current_mb = 628;
        s.guest = guest(628, 100); // 528 used -> wants 788; but 100/628 = 16% available: not tight
        assert_eq!(plan_balloon(Level::Ok, &s), Some(788));
        // a guest with < 10% available is never shrunk, even under critical host pressure
        s.current_mb = 1000;
        s.guest = guest(1000, 90);
        assert_eq!(plan_balloon(Level::Critical, &s), None);
        // elevated host pressure blocks growth: guest wants 1000 but the balloon stays put
        s.current_mb = 900;
        s.guest = guest(900, 100); // 800 used -> wants 1128, but not above current while Elevated
        assert_eq!(plan_balloon(Level::Elevated, &s), None);
        s.guest = guest(900, 400); // 500 used -> wants 753
        assert_eq!(plan_balloon(Level::Elevated, &s), Some(753));
        // stats that were never polled (last_update 0/None) are ignored: blind mode
        let mut s = st(2048, 2048, false);
        s.guest = Some(crate::qmp::GuestStats::default());
        assert_eq!(plan_balloon(Level::Ok, &s), None, "blind mode never shrinks at Ok");
    }

    #[test]
    fn balloon_is_rate_limited_and_waits_for_the_guest() {
        let mut s = st(2048, 2048, false);
        s.now_s = 100.0;
        assert!(plan_balloon(Level::Critical, &s).is_some());
        // just asked: wait the minimum interval
        s.last_balloon_s = Some(95.0);
        s.last_target_mb = Some(1639);
        assert_eq!(plan_balloon(Level::Critical, &s), None);
        // interval over but the guest has not honoured the request yet (still at 2048): keep waiting...
        s.now_s = 120.0;
        assert_eq!(plan_balloon(Level::Critical, &s), None);
        // ...for at most 60 s, after which ArmBox tries again
        s.now_s = 170.0;
        assert!(plan_balloon(Level::Critical, &s).is_some());
        // request honoured: next step allowed
        s.now_s = 120.0;
        s.current_mb = 1639;
        assert_eq!(plan_balloon(Level::Critical, &s), Some(1230));
    }

    #[test]
    fn pinning_plans_for_big_little() {
        let bl = topo_bl(); // cpus 4-7 performance, 0-3 efficiency
        assert_eq!(plan_vcpu_pinning(&bl, 4, AffinityPolicy::Performance, Level::Ok), Some(vec![4, 5, 6, 7]));
        assert_eq!(plan_vcpu_pinning(&bl, 2, AffinityPolicy::Efficiency, Level::Ok), Some(vec![0, 1]));
        assert_eq!(plan_vcpu_pinning(&bl, 4, AffinityPolicy::Balanced, Level::Ok), Some(vec![4, 0, 5, 1]));
        // more vCPUs than the preferred cluster has spill into the next cluster; beyond all cores they wrap
        assert_eq!(plan_vcpu_pinning(&bl, 6, AffinityPolicy::Efficiency, Level::Ok), Some(vec![0, 1, 2, 3, 4, 5]));
        // auto follows the thermal state
        assert_eq!(plan_vcpu_pinning(&bl, 2, AffinityPolicy::Auto, Level::Ok), Some(vec![4, 5]));
        assert_eq!(plan_vcpu_pinning(&bl, 6, AffinityPolicy::Auto, Level::Ok), Some(vec![4, 0, 5, 1, 6, 2]));
        assert_eq!(plan_vcpu_pinning(&bl, 2, AffinityPolicy::Auto, Level::Critical), Some(vec![0, 1]));
        // homogeneous host, policy none, zero vCPUs: no pinning
        assert_eq!(plan_vcpu_pinning(&topo_uniform(4), 4, AffinityPolicy::Auto, Level::Ok), None);
        assert_eq!(plan_vcpu_pinning(&bl, 4, AffinityPolicy::None, Level::Ok), None);
        assert_eq!(plan_vcpu_pinning(&bl, 0, AffinityPolicy::Auto, Level::Ok), None);
        // an offline core is never chosen
        let mut off = topo_bl();
        off.cores[4].online = false;
        assert_eq!(plan_vcpu_pinning(&off, 3, AffinityPolicy::Performance, Level::Ok), Some(vec![5, 6, 7]));
        assert_eq!(AffinityPolicy::parse("balanced"), Some(AffinityPolicy::Balanced));
        assert_eq!(AffinityPolicy::parse("turbo"), None);
    }

    #[test]
    fn qmp_thread_ids() {
        let r = r#"{"return": [{"cpu-index": 1, "qom-path": "/m", "thread-id": 4243, "target": "aarch64"}, {"cpu-index": 0, "qom-path": "/m", "thread-id": 4242, "target": "aarch64"}]}"#;
        assert_eq!(parse_vcpu_threads(r), vec![(0, 4242), (1, 4243)]);
        assert!(parse_vcpu_threads("{\"return\": []}").is_empty());
    }

    #[test]
    fn one_to_one_pinning_on_real_threads() {
        let cpus = crate::sys::get_affinity(0).unwrap();
        if cpus.len() < 2 {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let hs: Vec<_> = (0..2)
            .map(|_| {
                let tx = tx.clone();
                std::thread::spawn(move || tx.send(unsafe_gettid()).unwrap())
            })
            .collect();
        // short-lived threads would exit: use parked ones instead
        for h in hs {
            h.join().unwrap();
        }
        while rx.try_recv().is_ok() {}
        let (tid_tx, tid_rx) = std::sync::mpsc::channel();
        let stop = std::sync::Arc::new(std::sync::Mutex::new(stop_rx));
        let hs: Vec<_> = (0..2)
            .map(|_| {
                let (tid_tx, stop) = (tid_tx.clone(), stop.clone());
                std::thread::spawn(move || {
                    tid_tx.send(unsafe_gettid()).unwrap();
                    let _ = stop.lock().unwrap().recv();
                })
            })
            .collect();
        let mut tids: Vec<i32> = (0..2).map(|_| tid_rx.recv().unwrap()).collect();
        tids.sort();
        let saved = pin_one_to_one(&tids, &[cpus[0], cpus[1]]).unwrap();
        assert_eq!(crate::sys::get_affinity(tids[0]).unwrap(), vec![cpus[0]]);
        assert_eq!(crate::sys::get_affinity(tids[1]).unwrap(), vec![cpus[1]]);
        restore_threads(&saved).unwrap();
        assert_eq!(crate::sys::get_affinity(tids[0]).unwrap(), cpus);
        drop(stop_tx);
        let _ = hs;
        assert!(pin_one_to_one(&[], &[0]).is_err());
    }

    #[test]
    fn governor_thermal() {
        let bl = topo_bl();
        assert_eq!(decide(&a(Level::Critical, Level::Ok), &st(1024, 1024, false), &bl), vec![Action::Pin { cpus: vec![0, 1, 2, 3], why: "thermal critical: efficiency cores only" }]);
        assert_eq!(decide(&a(Level::Elevated, Level::Ok), &st(1024, 1024, false), &bl), vec![Action::Pin { cpus: vec![0, 1, 2, 3], why: "thermal elevated: performance cores released" }]);
        assert_eq!(decide(&a(Level::Ok, Level::Ok), &st(1024, 1024, true), &bl), vec![Action::Unpin]);
        assert_eq!(decide(&a(Level::Ok, Level::Ok), &st(1024, 1024, false), &bl), vec![]);
        // already pinned and only elevated: no churn
        assert_eq!(decide(&a(Level::Elevated, Level::Ok), &st(1024, 1024, true), &bl), vec![]);
        // homogeneous CPU: only critical acts, by halving the cores
        let u = topo_uniform(4);
        assert_eq!(decide(&a(Level::Elevated, Level::Ok), &st(1024, 1024, false), &u), vec![]);
        assert_eq!(decide(&a(Level::Critical, Level::Ok), &st(1024, 1024, false), &u), vec![Action::Pin { cpus: vec![0, 1], why: "thermal critical: half of the cores" }]);
        // a single core cannot be reduced
        assert_eq!(decide(&a(Level::Critical, Level::Ok), &st(1024, 1024, false), &topo_uniform(1)), vec![]);
    }

    #[test]
    fn vcpu_thread_discovery_from_fixture() {
        let d = std::env::temp_dir().join(format!("armbox-mon-proc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        put(&d, "4242/task/4242/comm", "qemu-system-aar\n");
        put(&d, "4242/task/4243/comm", "CPU 0/KVM\n");
        put(&d, "4242/task/4244/comm", "CPU 1/KVM\n");
        put(&d, "4242/task/4245/comm", "IO mon_iothread\n");
        assert_eq!(vcpu_tids(&d, 4242), vec![4243, 4244]);
        assert!(vcpu_tids(&d, 1).is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn real_thread_pinning_and_restore() {
        // pin a real, separate thread (stand-in for a vCPU thread) and read the affinity back from the kernel
        let (tx, rx) = std::sync::mpsc::channel();
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let h = std::thread::spawn(move || {
            let tid = crate::sys::get_affinity(0).map(|_| unsafe_gettid()).unwrap();
            tx.send(tid).unwrap();
            let _ = stop_rx.recv();
        });
        let tid = rx.recv().unwrap();
        let orig = crate::sys::get_affinity(tid).unwrap();
        let saved = pin_threads(&[tid], &[orig[0]]).unwrap();
        assert_eq!(crate::sys::get_affinity(tid).unwrap(), vec![orig[0]]);
        restore_threads(&saved).unwrap();
        assert_eq!(crate::sys::get_affinity(tid).unwrap(), orig);
        assert!(pin_threads(&[], &[0]).is_err());
        assert!(pin_threads(&[tid], &[100000]).is_err(), "a CPU that does not exist must be rejected by the kernel");
        stop_tx.send(()).unwrap();
        h.join().unwrap();
    }

    fn unsafe_gettid() -> i32 {
        extern "C" {
            fn syscall(n: std::os::raw::c_long, ...) -> std::os::raw::c_long;
        }
        #[cfg(target_arch = "x86_64")]
        const SYS_GETTID: std::os::raw::c_long = 186;
        #[cfg(target_arch = "aarch64")]
        const SYS_GETTID: std::os::raw::c_long = 178;
        #[cfg(target_arch = "arm")]
        const SYS_GETTID: std::os::raw::c_long = 224;
        // SAFETY: gettid takes no arguments.
        unsafe { syscall(SYS_GETTID) as i32 }
    }

    #[test]
    fn cgroup_line() {
        assert_eq!(cpu_max_line(200).unwrap(), "200000 100000");
        assert_eq!(cpu_max_line(50).unwrap(), "50000 100000");
        assert!(cpu_max_line(0).is_err());
    }

    #[test]
    fn balloon_over_fake_qmp() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        let sock = std::env::temp_dir().join(format!("armbox-fakeqmp-{}.sock", std::process::id()));
        let _ = fs::remove_file(&sock);
        let l = UnixListener::bind(&sock).unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen2 = seen.clone();
        let h = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            c.write_all(b"{\"QMP\": {\"version\": {}, \"capabilities\": []}}\n").unwrap();
            let mut r = BufReader::new(c.try_clone().unwrap());
            for _ in 0..3 {
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                seen2.lock().unwrap().push(line.trim().to_string());
                let reply = if line.contains("query-balloon") { "{\"return\": {\"actual\": 1073741824}}\n" } else { "{\"return\": {}}\n" };
                c.write_all(b"{\"event\": \"NOISE\"}\n").unwrap();
                c.write_all(reply.as_bytes()).unwrap();
            }
        });
        let mut q = crate::qmp::Qmp::connect(&sock, std::time::Duration::from_secs(2)).unwrap();
        assert_eq!(q.balloon_actual().unwrap(), 1073741824);
        q.set_balloon(536870912).unwrap();
        h.join().unwrap();
        let s = seen.lock().unwrap().clone();
        assert!(s[0].contains("qmp_capabilities"));
        assert!(s[1].contains("query-balloon"));
        assert!(s[2].contains("\"execute\":\"balloon\"") && s[2].contains("\"arguments\":{\"value\":536870912}"), "{}", s[2]);
        let _ = fs::remove_file(&sock);
    }
}
