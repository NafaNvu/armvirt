//! Hardware detection (0.4): CPU topology (clusters, big.LITTLE, SMT, frequencies), SoC / board identification,
//! virtualization capability, and the execution ladder (native > KVM > lightweight > emulation) per guest architecture.
//! Every reader takes a root directory so tests can feed synthetic /sys and /proc trees; the real entry
//! point `detect()` passes "/". Nothing here is guessed from names alone when the kernel can be asked.
use crate::bootcheck::Tri;
use crate::exec::{self, Facts, Scope};
use crate::hwdb;
use crate::image::Arch;
use crate::soc::{arm_core_name_pub, HostInfo};
use crate::sys;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

fn rd(root: &Path, rel: &str) -> Option<String> {
    std::fs::read_to_string(root.join(rel.trim_start_matches('/'))).ok().map(|s| s.trim().to_string())
}

/// Parses a kernel CPU list such as "0-3,6,8-9".
pub fn parse_cpu_list(s: &str) -> Vec<usize> {
    let mut v = Vec::new();
    for part in s.trim().split(',').filter(|p| !p.is_empty()) {
        match part.split_once('-') {
            Some((a, b)) => {
                if let (Ok(a), Ok(b)) = (a.trim().parse::<usize>(), b.trim().parse::<usize>()) {
                    if a <= b && b - a < 4096 {
                        v.extend(a..=b);
                    }
                }
            }
            None => v.extend(part.trim().parse::<usize>()),
        }
    }
    v
}

#[derive(Debug, Clone, Default)]
pub struct Core {
    pub id: usize,
    pub online: bool,
    /// `cpu_capacity` (0..1024, relative performance) when the kernel exports it (Arm DynamIQ/big.LITTLE).
    pub capacity: Option<u32>,
    pub max_khz: Option<u64>,
    pub min_khz: Option<u64>,
    pub cur_khz: Option<u64>,
    pub governor: Option<String>,
    pub model: Option<String>,
    pub package: Option<u32>,
    pub threads_per_core: usize,
}

#[derive(Debug, Clone, Default)]
pub struct Cluster {
    /// "uniform" | "performance" | "mid" | "efficiency"
    pub role: &'static str,
    pub cores: Vec<usize>,
    pub capacity: Option<u32>,
    pub max_khz: Option<u64>,
    pub model: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Topology {
    pub cores: Vec<Core>,
    pub clusters: Vec<Cluster>,
    pub smt: bool,
    pub packages: usize,
}

impl Topology {
    pub fn online(&self) -> Vec<usize> {
        self.cores.iter().filter(|c| c.online).map(|c| c.id).collect()
    }
    pub fn heterogeneous(&self) -> bool {
        self.clusters.len() > 1
    }
    /// CPUs of the cluster with the given role, if any.
    pub fn role_cpus(&self, role: &str) -> Vec<usize> {
        self.clusters.iter().find(|c| c.role == role).map(|c| c.cores.iter().copied().filter(|i| self.cores.iter().any(|k| k.id == *i && k.online)).collect()).unwrap_or_default()
    }
}

/// Per-processor model names from /proc/cpuinfo text (Arm: implementer+part table; x86: "model name").
pub fn per_cpu_models(cpuinfo: &str) -> BTreeMap<usize, String> {
    let mut out = BTreeMap::new();
    for block in cpuinfo.split("\n\n") {
        let (mut id, mut imp, mut part, mut name) = (None, 0u32, 0u32, None);
        for l in block.lines() {
            let Some((k, v)) = l.split_once(':') else { continue };
            let (k, v) = (k.trim(), v.trim());
            let hex = |s: &str| u32::from_str_radix(s.trim_start_matches("0x"), 16).unwrap_or(0);
            match k {
                "processor" => id = v.parse::<usize>().ok(),
                "CPU implementer" => imp = hex(v),
                "CPU part" => part = hex(v),
                "model name" => name = Some(v.to_string()),
                _ => {}
            }
        }
        if let Some(i) = id {
            let m = if imp != 0 { Some(arm_core_name_pub(imp, part).map(String::from).unwrap_or(format!("implementer {:#x} part {:#x}", imp, part))) } else { name };
            if let Some(m) = m {
                out.insert(i, m);
            }
        }
    }
    out
}

/// Reads `<root>/sys/devices/system/cpu` and groups cores into clusters.
pub fn read_topology(root: &Path, cpuinfo: &str) -> Topology {
    let models = per_cpu_models(cpuinfo);
    let base = root.join("sys/devices/system/cpu");
    let mut ids: Vec<usize> = std::fs::read_dir(&base)
        .map(|d| d.flatten().filter_map(|e| e.file_name().to_string_lossy().strip_prefix("cpu").and_then(|n| n.parse::<usize>().ok())).collect())
        .unwrap_or_default();
    ids.sort();
    let mut t = Topology::default();
    let mut pkgs = std::collections::BTreeSet::new();
    for id in ids {
        let d = format!("sys/devices/system/cpu/cpu{}", id);
        let num = |f: &str| rd(root, &format!("{}/{}", d, f)).and_then(|s| s.parse::<u64>().ok());
        let siblings = rd(root, &format!("{}/topology/thread_siblings_list", d)).map(|s| parse_cpu_list(&s).len()).unwrap_or(1).max(1);
        let package = num("topology/physical_package_id").map(|p| p as u32);
        if let Some(p) = package {
            pkgs.insert(p);
        }
        t.cores.push(Core {
            id,
            online: rd(root, &format!("{}/online", d)).map(|s| s != "0").unwrap_or(true),
            capacity: num("cpu_capacity").map(|c| c as u32),
            max_khz: num("cpufreq/cpuinfo_max_freq"),
            min_khz: num("cpufreq/cpuinfo_min_freq"),
            cur_khz: num("cpufreq/scaling_cur_freq"),
            governor: rd(root, &format!("{}/cpufreq/scaling_governor", d)),
            model: models.get(&id).cloned(),
            package,
            threads_per_core: siblings,
        });
    }
    t.smt = t.cores.iter().any(|c| c.threads_per_core > 1);
    t.packages = pkgs.len().max(1);
    // cluster = same (capacity, max frequency, model)
    let mut groups: BTreeMap<(u32, u64, String), Vec<usize>> = BTreeMap::new();
    for c in &t.cores {
        groups.entry((c.capacity.unwrap_or(0), c.max_khz.unwrap_or(0), c.model.clone().unwrap_or_default())).or_default().push(c.id);
    }
    let mut cl: Vec<Cluster> = groups
        .into_iter()
        .map(|((cap, khz, model), cores)| Cluster { role: "uniform", cores, capacity: if cap > 0 { Some(cap) } else { None }, max_khz: if khz > 0 { Some(khz) } else { None }, model: if model.is_empty() { None } else { Some(model) } })
        .collect();
    cl.sort_by_key(|c| std::cmp::Reverse((c.capacity, c.max_khz)));
    let n = cl.len();
    if n > 1 {
        for (i, c) in cl.iter_mut().enumerate() {
            c.role = if i == 0 {
                "performance"
            } else if i == n - 1 {
                "efficiency"
            } else {
                "mid"
            };
        }
    }
    t.clusters = cl;
    t
}

/// Notable CPU feature flags (Arm Features / x86 flags), in a stable order.
pub fn notable_features(cpuinfo: &str, arch: &str) -> Vec<String> {
    let line = cpuinfo.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        matches!(k.trim(), "Features" | "flags").then(|| v.to_string())
    });
    let have: std::collections::BTreeSet<&str> = line.as_deref().unwrap_or("").split_whitespace().collect();
    let want: &[&str] = match arch {
        "aarch64" => &["fp", "asimd", "aes", "pmull", "sha1", "sha2", "sha3", "crc32", "atomics", "asimddp", "fphp", "sve", "sve2", "bf16", "i8mm", "sb"],
        "arm" => &["vfp", "vfpv3", "vfpv4", "neon", "idiva", "idivt", "aes", "crc32", "edsp"],
        _ => &["vmx", "svm", "avx2", "avx512f", "aes", "sse4_2"],
    };
    want.iter().filter(|f| have.contains(*f)).map(|s| s.to_string()).collect()
}

// ------------------------------------------------------------------ board / SoC identity
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AndroidProps {
    pub model: Option<String>,
    pub platform: Option<String>,
    pub soc_model: Option<String>,
    pub soc_manufacturer: Option<String>,
}

/// Parses `getprop`-style or build.prop text (`key=value` or `[key]: [value]`).
pub fn parse_android_props(text: &str) -> AndroidProps {
    let mut p = AndroidProps::default();
    for l in text.lines() {
        let l = l.trim();
        let (k, v) = if let Some((k, v)) = l.split_once("]: [") { (k.trim_start_matches('['), v.trim_end_matches(']')) } else if let Some(kv) = l.split_once('=') { kv } else { continue };
        let v = v.trim().to_string();
        if v.is_empty() {
            continue;
        }
        match k.trim() {
            "ro.product.model" => p.model = Some(v),
            "ro.board.platform" => p.platform = Some(v),
            "ro.soc.model" => p.soc_model = Some(v),
            "ro.soc.manufacturer" => p.soc_manufacturer = Some(v),
            _ => {}
        }
    }
    p
}

#[derive(Debug, Clone, Default)]
pub struct Board {
    pub model: Option<String>,
    pub compatible: Vec<String>,
    pub soc: Option<String>,
    /// Decoded Raspberry Pi revision, when applicable.
    pub pi: Option<String>,
    pub android: Option<AndroidProps>,
    pub db: Option<&'static hwdb::Entry>,
    pub sources: Vec<String>,
}

pub fn read_board(root: &Path, cpuinfo: &str, arch: &str) -> Board {
    let mut b = Board::default();
    let dt = |f: &str| std::fs::read(root.join("proc/device-tree").join(f)).ok();
    b.model = dt("model").map(|v| crate::util::fixed_str(&v)).filter(|s| !s.is_empty());
    b.compatible = dt("compatible").map(|v| v.split(|&c| c == 0).filter(|s| !s.is_empty()).map(|s| String::from_utf8_lossy(s).into_owned()).collect()).unwrap_or_default();
    if b.model.is_some() || !b.compatible.is_empty() {
        b.sources.push("device tree (/proc/device-tree)".into());
    }
    let arm = exec::parse_arm_cpuinfo(cpuinfo);
    if b.model.is_none() {
        b.model = arm.model.clone();
        if b.model.is_some() {
            b.sources.push("/proc/cpuinfo Model".into());
        }
    }
    if let Some(m) = arm.revision.and_then(exec::pi_revision) {
        b.pi = Some(format!("{} ({}, up to {})", m.name, m.soc, m.max_arch));
        b.sources.push("Raspberry Pi revision code (/proc/cpuinfo)".into());
    }
    b.soc = crate::soc::soc_from_compatible(&b.compatible).map(String::from).or_else(|| arm.hardware.clone());
    if let Some(txt) = rd(root, "system/build.prop") {
        let p = parse_android_props(&txt);
        if p.model.is_some() || p.platform.is_some() {
            b.sources.push("Android build.prop".into());
            if b.soc.is_none() {
                b.soc = p.soc_model.clone().or_else(|| p.platform.clone());
            }
            b.android = Some(p);
        }
    }
    // Android 8+ may deny reading /system/build.prop to shell apps; `getprop` is the supported interface
    if b.android.is_none() && root == Path::new("/") && std::env::var_os("ANDROID_ROOT").is_some() {
        for bin in ["/system/bin/getprop", "/bin/getprop"] {
            if let Some(t) = crate::util::run_timeout(Path::new(bin), &[], 5) {
                let p = parse_android_props(&t);
                if p.model.is_some() || p.platform.is_some() {
                    b.sources.push("Android getprop".into());
                    if b.soc.is_none() {
                        b.soc = p.soc_model.clone().or_else(|| p.platform.clone());
                    }
                    b.android = Some(p);
                    break;
                }
            }
        }
    }
    b.db = hwdb::lookup(b.model.as_deref(), &b.compatible, arch).or_else(|| {
        if b.android.is_some() {
            hwdb::by_id("android")
        } else if arm.cpu_architecture == Some(7) || arm.cpu_architecture == Some(6) {
            hwdb::by_id("armv7-soc").filter(|_| arm.cpu_architecture == Some(7))
        } else {
            None
        }
    });
    b
}

// ------------------------------------------------------------------ virtualization capability
#[derive(Debug, Clone)]
pub struct Verdict {
    pub state: Tri,
    pub why: String,
}

#[derive(Debug, Clone)]
pub struct VirtReport {
    pub kvm_aarch64_guest: Verdict,
    pub kvm_arm32_guest: Verdict,
    pub notes: Vec<String>,
}

pub fn virt_report(host: &HostInfo) -> VirtReport {
    let mut notes = Vec::new();
    let k = &host.kvm;
    let a64 = match host.kvm_usable_for_aarch64() {
        Ok(()) => Verdict { state: Tri::Yes, why: format!("/dev/kvm usable (API {}, KVM_CREATE_VM {}; probed via {})", k.api_version.map(|v| v.to_string()).unwrap_or("?".into()), match k.create_vm_ok { Some(true) => "succeeded", Some(false) => "failed", None => "not tried" }, k.via) },
        Err(e) => Verdict { state: Tri::No, why: if host.is_android { format!("{}; on Android /dev/kvm is normally closed to apps and shell users by SELinux (needs root + permissive/allowed policy, or a platform-signed component)", e) } else { e } },
    };
    let a32 = if a64.state != Tri::Yes {
        Verdict { state: Tri::No, why: "needs working KVM for AArch64 first".into() }
    } else {
        match crate::backend::kvm_for_guest(host, "armv7", "virt") {
            Ok(None) => Verdict { state: Tri::Yes, why: match k.el1_32bit { Some(true) => "kernel reports KVM_CAP_ARM_EL1_32BIT".into(), _ => "host cores implement AArch32 at EL1 (core table)".into() } },
            Ok(Some(n)) => Verdict { state: Tri::Unknown, why: n },
            Err(e) => Verdict { state: Tri::No, why: e },
        }
    };
    if host.is_aarch64() {
        if let Some(b) = k.ipa_bits {
            notes.push(format!("guest physical address space: {} bits", b));
        }
        if k.pmu_v3 == Some(true) {
            notes.push("KVM can expose a virtual PMUv3 to guests".into());
        }
        if k.sve == Some(true) {
            notes.push("KVM supports SVE guests".into());
        }
    } else if host.cpu.arch == "arm" && k.accessible {
        notes.push("32-bit ARM host with a working /dev/kvm (kernel older than 5.7): ArmBox 0.4 detects it but does not drive 32-bit-host KVM".into());
    }
    VirtReport { kvm_aarch64_guest: a64, kvm_arm32_guest: a32, notes }
}

// ------------------------------------------------------------------ execution ladder
#[derive(Debug, Clone)]
pub struct LadderRow {
    pub guest: Arch,
    /// Best available way to run the guest's *userland* (programs), and to boot the guest as a *machine*.
    pub userland: Option<(exec::Tier, &'static str)>,
    pub vm: Option<(exec::Tier, &'static str)>,
    pub vm_why_not_better: String,
}

pub fn ladder(host: &HostInfo) -> Vec<LadderRow> {
    let f = Facts::detect(host);
    [Arch::Aarch64, Arch::Armv7, Arch::Armv6]
        .into_iter()
        .map(|g| {
            let machine = if g == Arch::Armv6 { "raspi0" } else { "virt" };
            let opts = exec::plan(&f, g, machine);
            let pick = |s: Scope| exec::best(&opts, s).map(|o| (o.tier, o.method));
            let vm = pick(Scope::Vm);
            let why = opts.iter().filter(|o| o.scope == Scope::Vm && o.available != Tri::Yes && vm.map(|(t, _)| o.tier < t).unwrap_or(true)).map(|o| format!("{}: {}", o.tier.label(), o.reason)).collect::<Vec<_>>().join(" | ");
            LadderRow { guest: g, userland: pick(Scope::Userland), vm, vm_why_not_better: why }
        })
        .collect()
}

// ------------------------------------------------------------------ the report
pub struct HwReport {
    pub host: HostInfo,
    pub topo: Topology,
    pub features: Vec<String>,
    pub board: Board,
    pub virt: VirtReport,
    pub ladder: Vec<LadderRow>,
}

pub fn detect() -> HwReport {
    detect_at(Path::new("/"), HostInfo::detect())
}

pub fn detect_at(root: &Path, host: HostInfo) -> HwReport {
    let cpuinfo = rd(root, "proc/cpuinfo").unwrap_or_default();
    let topo = read_topology(root, &cpuinfo);
    let features = notable_features(&cpuinfo, &host.cpu.arch);
    let board = read_board(root, &cpuinfo, &host.cpu.arch);
    let virt = virt_report(&host);
    let ladder = ladder(&host);
    HwReport { host, topo, features, board, virt, ladder }
}

fn khz(k: Option<u64>) -> String {
    k.map(|k| format!("{} MHz", k / 1000)).unwrap_or_else(|| "?".into())
}

impl HwReport {
    pub fn to_text(&self) -> String {
        let mut s = String::new();
        let h = &self.host;
        let _ = writeln!(s, "Host        : {} {} (kernel {}){}", h.cpu.arch, h.cpu.model_name.as_deref().unwrap_or(""), h.kernel, if h.is_android { ", Android" } else { "" });
        let _ = writeln!(s, "Board       : {}", self.board.model.as_deref().unwrap_or("unknown"));
        let _ = writeln!(s, "SoC         : {}", self.board.soc.as_deref().unwrap_or("unknown"));
        if let Some(p) = &self.board.pi {
            let _ = writeln!(s, "Pi revision : {}", p);
        }
        if let Some(e) = self.board.db {
            let _ = writeln!(s, "Database    : {} [{}] (documentation-based, not verified on hardware by ArmBox)", e.name, e.id);
        } else {
            let _ = writeln!(s, "Database    : no matching entry (see `armbox hwdb`)");
        }
        let _ = writeln!(s, "Memory      : {} MiB total, {} MiB available", h.mem.total_mb, h.mem.available_mb);
        let t = &self.topo;
        let _ = writeln!(s, "CPU         : {} logical ({} online), {} package(s), SMT {}", t.cores.len().max(h.cpu.logical_cores), t.online().len(), t.packages, if t.smt { "yes" } else { "no" });
        for c in &t.clusters {
            let _ = writeln!(
                s,
                "  cluster {:<11} cpus {:<10} {}  max {}{}",
                c.role,
                compact_list(&c.cores),
                c.model.as_deref().unwrap_or("?"),
                khz(c.max_khz),
                c.capacity.map(|c| format!("  capacity {}", c)).unwrap_or_default()
            );
        }
        if !self.features.is_empty() {
            let _ = writeln!(s, "Features    : {}", self.features.join(" "));
        }
        let k = &h.kvm;
        let _ = writeln!(s, "KVM         : {}", if k.accessible { format!("accessible (API {:?}, max vCPUs {:?}, create-VM {:?}, via {})", k.api_version, k.max_vcpus, k.create_vm_ok, k.via) } else { k.error.clone().unwrap_or_default() });
        let _ = writeln!(s, "  AArch64 guest under KVM : {} - {}", self.virt.kvm_aarch64_guest.state.as_str(), self.virt.kvm_aarch64_guest.why);
        let _ = writeln!(s, "  32-bit guest under KVM  : {} - {}", self.virt.kvm_arm32_guest.state.as_str(), self.virt.kvm_arm32_guest.why);
        for n in &self.virt.notes {
            let _ = writeln!(s, "  note: {}", n);
        }
        let _ = writeln!(s, "C shim      : {}", if sys::c_shim() { "compiled in (KVM probe + CPU affinity)" } else { "not compiled (pure-Rust fallback in use)" });
        let _ = writeln!(s, "\nExecution priority per guest (native > KVM > lightweight > emulation):");
        for r in &self.ladder {
            let f = |o: Option<(exec::Tier, &str)>| o.map(|(t, m)| format!("{} - {}", t.label(), m)).unwrap_or_else(|| "none available".into());
            let _ = writeln!(s, "  {:<8} userland: {}", r.guest.as_str(), f(r.userland));
            let _ = writeln!(s, "  {:<8} machine : {}", "", f(r.vm));
            if !r.vm_why_not_better.is_empty() {
                let _ = writeln!(s, "  {:<8} better tiers unavailable: {}", "", r.vm_why_not_better);
            }
        }
        s
    }
}

pub fn compact_list(v: &[usize]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < v.len() {
        let mut j = i;
        while j + 1 < v.len() && v[j + 1] == v[j] + 1 {
            j += 1;
        }
        out.push(if j > i { format!("{}-{}", v[i], v[j]) } else { v[i].to_string() });
        i = j + 1;
    }
    out.join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn put(root: &Path, rel: &str, content: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    }

    /// 4x A55 (capacity 446) + 3x A76 (824) + 1x X1-like top core (1024), cpu7 offline.
    fn biglittle(root: &Path) -> String {
        let mut info = String::new();
        for i in 0..8 {
            let (cap, khz, part) = match i {
                0..=3 => (446, 1_800_000, "0xd05"),
                4..=6 => (824, 2_400_000, "0xd0b"),
                _ => (1024, 3_000_000, "0xd0b"),
            };
            let d = format!("sys/devices/system/cpu/cpu{}", i);
            put(root, &format!("{}/cpu_capacity", d), &format!("{}\n", cap));
            put(root, &format!("{}/cpufreq/cpuinfo_max_freq", d), &format!("{}\n", khz));
            put(root, &format!("{}/cpufreq/scaling_cur_freq", d), "1000000\n");
            put(root, &format!("{}/cpufreq/scaling_governor", d), "schedutil\n");
            put(root, &format!("{}/topology/thread_siblings_list", d), &format!("{}\n", i));
            put(root, &format!("{}/topology/physical_package_id", d), "0\n");
            if i == 7 {
                put(root, &format!("{}/online", d), "0\n");
            }
            info.push_str(&format!("processor\t: {}\nCPU implementer\t: 0x41\nCPU part\t: {}\n\n", i, part));
        }
        info
    }

    #[test]
    fn cpu_lists() {
        assert_eq!(parse_cpu_list("0-3,6,8-9\n"), vec![0, 1, 2, 3, 6, 8, 9]);
        assert_eq!(parse_cpu_list(""), Vec::<usize>::new());
        assert_eq!(parse_cpu_list("5-2,x,7"), vec![7]);
        assert_eq!(compact_list(&[0, 1, 2, 3, 6, 8, 9]), "0-3,6,8-9");
    }

    #[test]
    fn big_little_clusters() {
        let d = std::env::temp_dir().join(format!("armbox-hw-bl-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let info = biglittle(&d);
        let t = read_topology(&d, &info);
        assert_eq!(t.cores.len(), 8);
        assert!(t.heterogeneous() && !t.smt);
        assert_eq!(t.clusters.len(), 3);
        assert_eq!(t.clusters[0].role, "performance");
        assert_eq!(t.clusters[0].cores, vec![7]);
        assert_eq!(t.clusters[1].role, "mid");
        assert_eq!(t.clusters[2].role, "efficiency");
        assert_eq!(t.clusters[2].cores, vec![0, 1, 2, 3]);
        assert_eq!(t.clusters[2].model.as_deref(), Some("Cortex-A55"));
        assert_eq!(t.online(), vec![0, 1, 2, 3, 4, 5, 6]);
        assert_eq!(t.role_cpus("performance"), Vec::<usize>::new(), "an offline core is not usable");
        assert_eq!(t.role_cpus("efficiency"), vec![0, 1, 2, 3]);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn uniform_and_smt() {
        let d = std::env::temp_dir().join(format!("armbox-hw-smt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        for i in 0..4 {
            put(&d, &format!("sys/devices/system/cpu/cpu{}/topology/thread_siblings_list", i), if i < 2 { "0-1\n" } else { "2-3\n" });
        }
        let t = read_topology(&d, "processor : 0\nmodel name : F\n\nprocessor : 1\nmodel name : F\n\nprocessor : 2\nmodel name : F\n\nprocessor : 3\nmodel name : F\n");
        assert!(t.smt);
        assert_eq!(t.clusters.len(), 1);
        assert_eq!(t.clusters[0].role, "uniform");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn missing_sysfs_is_empty_not_a_panic() {
        let t = read_topology(Path::new("/nonexistent-armbox"), "");
        assert!(t.cores.is_empty() && t.clusters.is_empty());
    }

    #[test]
    fn features() {
        let f = notable_features("Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics cpuid\n", "aarch64");
        assert_eq!(f, vec!["fp", "asimd", "aes", "pmull", "sha1", "sha2", "crc32", "atomics"]);
        assert_eq!(notable_features("Features\t: half thumb fastmult vfp edsp neon vfpv3 tls vfpv4 idiva idivt\n", "arm"), vec!["vfp", "vfpv3", "vfpv4", "neon", "idiva", "idivt", "edsp"]);
    }

    #[test]
    fn android_props() {
        let p = parse_android_props("[ro.product.model]: [Pixel 8]\n[ro.board.platform]: [zuma]\nro.soc.model=Tensor G3\n");
        assert_eq!((p.model.as_deref(), p.platform.as_deref(), p.soc_model.as_deref()), (Some("Pixel 8"), Some("zuma"), Some("Tensor G3")));
    }

    #[test]
    fn pi4_board_identification() {
        let d = std::env::temp_dir().join(format!("armbox-hw-pi4-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        put(&d, "proc/device-tree/model", "Raspberry Pi 4 Model B Rev 1.4\0");
        put(&d, "proc/device-tree/compatible", "raspberrypi,4-model-b\0brcm,bcm2711\0");
        let b = read_board(&d, "Hardware\t: BCM2835\nRevision\t: c03114\nModel\t\t: Raspberry Pi 4 Model B Rev 1.4\n", "aarch64");
        assert_eq!(b.db.map(|e| e.id), Some("pi4"));
        assert!(b.soc.as_deref().unwrap().contains("BCM2711"));
        assert!(b.pi.as_deref().unwrap().contains("4"), "{:?}", b.pi);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn live_detect_does_not_panic_and_reports_host() {
        let r = detect();
        assert!(!r.to_text().is_empty());
        assert_eq!(r.ladder.len(), 3);
    }

    #[test]
    fn x86_host_has_no_native_arm_but_emulation_is_reported_honestly() {
        let mut host = HostInfo::default();
        host.cpu.arch = "x86_64".into();
        let rows = ladder(&host);
        for r in rows {
            assert!(r.userland.map(|(t, _)| t != exec::Tier::Native).unwrap_or(true), "x86 cannot run Arm natively");
            assert!(r.vm.map(|(t, _)| t != exec::Tier::Kvm).unwrap_or(true));
        }
    }
}
