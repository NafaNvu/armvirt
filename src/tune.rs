//! `armbox hw|hwdb|compat|gpu|monitor|tune|bench io` command implementations (0.4).
use crate::cli::{flag, num, take};
use crate::hw;
use crate::hwdb;
use crate::monitor::{self, Action, GovState, Level, Policy};
use crate::qmp::Qmp;
use crate::storage;
use crate::store::Store;
use std::path::PathBuf;
use std::time::Duration;

pub fn hw_cmd() -> Result<i32, String> {
    print!("{}", hw::detect().to_text());
    Ok(0)
}

pub fn hwdb_cmd(args: &[String]) -> Result<i32, String> {
    match args.first() {
        None => {
            println!("ArmBox hardware compatibility database ({} entries, documentation-based, NOT verified on hardware by ArmBox):\n", hwdb::DB.len());
            for e in hwdb::DB {
                println!("  {:<10} {}  [{}; KVM aarch64: {}, 32-bit kernel: {}]", e.id, e.name, e.cores, e.kvm_aarch64.as_str(), e.kvm_arm32.as_str());
            }
            println!("\nDetails: armbox hwdb <id|text>");
            Ok(0)
        }
        Some(q) => {
            let found = hwdb::by_id(q).map(|e| vec![e]).unwrap_or_else(|| hwdb::search(q));
            if found.is_empty() {
                return Err(format!("no entry matches '{}' (try `armbox hwdb`)", q));
            }
            for e in found {
                println!("{}", e);
            }
            Ok(0)
        }
    }
}

/// Compares what the database predicts for this board with what the live kernel reports.
pub fn compat_text(r: &hw::HwReport) -> String {
    use crate::bootcheck::Tri;
    use std::fmt::Write as _;
    let mut s = String::new();
    let Some(e) = r.board.db else {
        return "This host matches no database entry (see `armbox hwdb`): only live detection is available (`armbox hw`).\n".into();
    };
    let _ = write!(s, "Matched: {}\n\n", e);
    let live64 = r.virt.kvm_aarch64_guest.state;
    let pred = |sup: hwdb::Support| sup.as_str();
    let _ = writeln!(s, "KVM, AArch64 guest : database says {:<11} live says {}", pred(e.kvm_aarch64), live64.as_str());
    let _ = writeln!(s, "KVM, 32-bit kernel : database says {:<11} live says {}", pred(e.kvm_arm32), r.virt.kvm_arm32_guest.state.as_str());
    let contradiction = (e.kvm_aarch64 == hwdb::Support::No && live64 == Tri::Yes) || (e.kvm_aarch64 == hwdb::Support::Yes && live64 == Tri::No);
    if contradiction {
        let _ = writeln!(s, "\nThe live kernel disagrees with the database for this board. ArmBox trusts the live result ({}); the database entry may be wrong or this kernel/firmware differs.", r.virt.kvm_aarch64_guest.why);
    } else if live64 == Tri::No && matches!(e.kvm_aarch64, hwdb::Support::Yes | hwdb::Support::Conditional) {
        let _ = writeln!(s, "\nHardware can do KVM but it is not usable right now: {}", r.virt.kvm_aarch64_guest.why);
    } else {
        let _ = writeln!(s, "\nNo contradiction between database and live detection.");
    }
    s
}

pub fn compat_cmd() -> Result<i32, String> {
    print!("{}", compat_text(&hw::detect()));
    Ok(0)
}

pub fn gpu_cmd() -> Result<i32, String> {
    let g = crate::gfx::detect();
    print!("{}", g.to_text());
    // what each virtual GPU mode would do on this host (QEMU capabilities are checked if QEMU is installed)
    let bin = crate::backend::env_or_path("ARMBOX_QEMU", "qemu-system-aarch64");
    let q = bin.as_ref().map(|b| crate::gfx::probe_qemu_gfx(b, crate::backend::run_capture(b, &["--version"]).and_then(|t| crate::backend::qemu::parse_version(&t)))).unwrap_or_default();
    println!("\nVirtual GPU modes for QEMU guests ({}):", if bin.is_some() { "QEMU found" } else { "QEMU not installed: capabilities unknown, every GL mode is refused" });
    let win = std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some();
    for m in ["2d", "virgl", "venus", "auto"] {
        match crate::gfx::plan_gpu(m, true, 2048, &g, &q, win) {
            Ok(p) => println!("  {:<6} -> {}{}", m, p.mode, if p.mode == "2d" && m != "2d" { "  (no host GPU acceleration possible; see `armbox create --gpu`)" } else { "" }),
            Err(e) => println!("  {:<6} -> refused: {}", m, e),
        }
    }
    println!("\nNo physical GPU passthrough is implemented or planned: acceleration is only through virtio-gpu (virgl/venus) on the host's render node.");
    Ok(0)
}

pub fn bench_io_cmd(a: &mut Vec<String>) -> Result<i32, String> {
    let mb: u64 = num(take(a, "--mb")?, "--mb")?.unwrap_or(64);
    let dir = match take(a, "--path")? {
        Some(p) => PathBuf::from(p),
        None => Store::open()?.root.clone(),
    };
    let existed = dir.exists();
    println!("{}", storage::detect(&dir).to_text());
    let b = storage::bench(&dir, mb, 2000);
    if !existed {
        let _ = std::fs::remove_dir(&dir); // only the directory this run created (fails harmlessly if not empty)
    }
    print!("{}", b?.to_text());
    Ok(0)
}

pub fn storage_cmd(a: &[String]) -> Result<i32, String> {
    let p = match a.first() {
        Some(p) => PathBuf::from(p),
        None => Store::open()?.root.clone(),
    };
    println!("{}", storage::detect(&p).to_text());
    Ok(0)
}

// ------------------------------------------------------------------ live VM access
struct Live {
    pid: u32,
    qmp: Option<Qmp>,
    cfg: crate::config::VmConfig,
}

fn open_live(name: &str) -> Result<Live, String> {
    let store = Store::open()?;
    let cfg = crate::vm::load(&store, name)?;
    let dir = store.vm_dir(name);
    let pid = monitor::running_pid(&dir, name).ok_or_else(|| format!("VM '{}' is not running (no live process in run.pid)", name))?;
    let sock = crate::vm::qmp_socket_path(&dir);
    let qmp = if sock.exists() { Qmp::connect(&sock, Duration::from_secs(3)).ok() } else { None };
    Ok(Live { pid, qmp, cfg })
}

/// Connects to a running VM's QMP socket and pins vCPU i to one core (policy from `cpu_affinity`), using the exact
/// thread ids QEMU reports. `Ok(None)` = nothing to do (homogeneous host). Real effect only on a heterogeneous host.
pub fn apply_affinity(sock: &std::path::Path, cfg: &crate::config::VmConfig, pol: monitor::AffinityPolicy) -> Result<Option<String>, String> {
    let topo = hw::detect().topo;
    let Some(cpus) = monitor::plan_vcpu_pinning(&topo, cfg.cpus as usize, pol, Level::Ok) else { return Ok(None) };
    let mut q = crate::qmp::Qmp::connect(sock, std::time::Duration::from_secs(15))?;
    let reply = q.execute("query-cpus-fast")?;
    let threads = monitor::parse_vcpu_threads(&reply);
    if threads.is_empty() {
        return Err("QMP reported no vCPU thread ids".into());
    }
    let tids: Vec<i32> = threads.iter().map(|t| t.1).collect();
    monitor::pin_one_to_one(&tids, &cpus)?;
    Ok(Some(format!("{} vCPU(s) pinned 1:1 to CPUs {}", tids.len(), cpus.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(","))))
}

pub fn tune_cmd(a: &mut Vec<String>) -> Result<i32, String> {
    let mem: Option<u64> = num(take(a, "--mem")?, "--mem")?;
    let pin = take(a, "--pin")?;
    let quota: Option<u32> = num(take(a, "--cpu-quota")?, "--cpu-quota")?;
    let unpin = flag(a, "--unpin");
    let affinity = take(a, "--affinity")?;
    let name = a.first().cloned().ok_or("tune needs a VM name")?;
    let mut live = open_live(&name)?;
    let tids = monitor::vcpu_tids(std::path::Path::new("/proc"), live.pid);
    let mut did = false;
    if let Some(mb) = mem {
        if !live.cfg.balloon {
            return Err("this VM has no virtio-balloon device (balloon=false): recreate it with --balloon to adjust RAM live".into());
        }
        if mb > live.cfg.memory_mb || mb < 64 {
            return Err(format!("--mem must be 64..{} MiB (the configured size: a balloon can only give memory back, not add to it)", live.cfg.memory_mb));
        }
        let q = live.qmp.as_mut().ok_or("QMP socket not reachable (was the VM started by this ArmBox version with the qemu backend?)")?;
        q.set_balloon(mb << 20)?;
        println!("balloon target set to {} MiB (the guest needs its virtio_balloon driver to honour it; check with `armbox tune {}`)", mb, name);
        did = true;
    }
    if let Some(p) = pin {
        let cpus = hw::parse_cpu_list(&p);
        monitor::pin_threads(&tids, &cpus)?;
        println!("pinned {} vCPU thread(s) to CPUs {}", tids.len(), hw::compact_list(&cpus));
        did = true;
    }
    if let Some(p) = affinity {
        let pol = monitor::AffinityPolicy::parse(&p).filter(|x| *x != monitor::AffinityPolicy::None).ok_or("--affinity must be auto|performance|efficiency|balanced")?;
        let topo = hw::detect().topo;
        let cpus = monitor::plan_vcpu_pinning(&topo, live.cfg.cpus as usize, pol, Level::Ok).ok_or("this host is not heterogeneous (single CPU class): nothing to place; use --pin for a manual mask")?;
        let q = live.qmp.as_mut().ok_or("QMP socket not reachable")?;
        let th = monitor::parse_vcpu_threads(&q.execute("query-cpus-fast")?);
        let ids: Vec<i32> = th.iter().map(|t| t.1).collect();
        monitor::pin_one_to_one(&ids, &cpus)?;
        println!("{} vCPU(s) pinned 1:1 to CPUs {}", ids.len(), hw::compact_list(&cpus));
        did = true;
    }
    if unpin {
        // every online CPU (from sysfs), not the calling process's own mask
        let mut all = hw::detect().topo.online();
        if all.is_empty() {
            all = (0..std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1)).collect();
        }
        monitor::pin_threads(&tids, &all)?;
        println!("vCPU threads may run on any CPU again");
        did = true;
    }
    if let Some(pct) = quota {
        let d = monitor::apply_cgroup_quota(&name, live.pid, pct)?;
        println!("cgroup {} created: cpu.max = {}% of one CPU", d.display(), pct);
        did = true;
    }
    if !did {
        println!("VM '{}': pid {}, {} vCPU thread(s)", name, live.pid, tids.len());
        for t in &tids {
            println!("  tid {} allowed CPUs {}", t, crate::sys::get_affinity(*t).map(|c| hw::compact_list(&c)).unwrap_or("?".into()));
        }
        match live.qmp.as_mut().map(|q| q.balloon_actual()) {
            Some(Ok(b)) => {
                println!("  balloon: guest currently has {} MiB of {} MiB", b >> 20, live.cfg.memory_mb);
                if let Some(q) = live.qmp.as_mut() {
                    let _ = q.balloon_enable_stats("armbox-balloon", 2);
                    match q.balloon_stats("armbox-balloon") {
                        Ok(g) if g.last_update.is_some() => println!("  guest memory: total {:?} MiB, available {:?} MiB (reported by the guest driver)", g.total_mb, g.available_mb),
                        _ => println!("  guest memory: no statistics yet (needs a VM created/started by 0.5 and the guest virtio_balloon driver)"),
                    }
                }
            }
            Some(Err(e)) => println!("  balloon: {}", e),
            None => println!("  balloon: no QMP connection"),
        }
    }
    Ok(0)
}

pub fn monitor_cmd(a: &mut Vec<String>) -> Result<i32, String> {
    let once = flag(a, "--once");
    let auto = flag(a, "--auto");
    let interval: u64 = num(take(a, "--interval")?, "--interval")?.unwrap_or(5);
    let count: Option<u64> = num(take(a, "--count")?, "--count")?;
    let vm = take(a, "--vm")?;
    if auto && vm.is_none() {
        return Err("--auto needs --vm NAME (the governor acts on one running VM)".into());
    }
    let policy = Policy::default();
    let topo = hw::detect().topo;
    let mut live = match &vm {
        Some(n) => Some(open_live(n)?),
        None => None,
    };
    let mut prev = (Level::Ok, Level::Ok);
    let mut saved: Option<Vec<(i32, Vec<usize>)>> = None;
    let mut stats_on = false;
    let mut last_balloon: Option<(f64, u64)> = None;
    let started = std::time::Instant::now();
    let mut n = 0u64;
    loop {
        let snap = monitor::snapshot();
        let asm = monitor::assess(&snap, &policy, prev);
        prev = (asm.thermal, asm.memory);
        println!("{}", monitor::format_line(&snap, &asm));
        for r in &asm.reasons {
            println!("    reason: {}", r);
        }
        if let (true, Some(l)) = (auto, live.as_mut()) {
            // re-check the VM is still alive
            if !std::path::Path::new("/proc").join(l.pid.to_string()).exists() {
                println!("VM exited; governor stopping");
                return Ok(0);
            }
            let current = l.qmp.as_mut().and_then(|q| q.balloon_actual().ok()).map(|b| b >> 20);
            // guest statistics (needs the balloon device id from 0.5; older VMs simply stay in host-pressure-only mode)
            if !stats_on && current.is_some() {
                stats_on = l.qmp.as_mut().map(|q| q.balloon_enable_stats("armbox-balloon", 2).is_ok()).unwrap_or(false);
            }
            let guest = if stats_on { l.qmp.as_mut().and_then(|q| q.balloon_stats("armbox-balloon").ok()) } else { None };
            let gs = GovState {
                configured_mb: l.cfg.memory_mb,
                current_mb: current.unwrap_or(l.cfg.memory_mb),
                pinned: saved.is_some(),
                balloon_available: current.is_some(),
                guest,
                last_balloon_s: last_balloon.map(|(t, _)| t),
                last_target_mb: last_balloon.map(|(_, m)| m),
                now_s: started.elapsed().as_secs_f64(),
            };
            for act in monitor::decide(&asm, &gs, &topo) {
                match act {
                    Action::Balloon { target_mb } => match l.qmp.as_mut().map(|q| q.set_balloon(target_mb << 20)) {
                        Some(Ok(())) => {
                            last_balloon = Some((gs.now_s, target_mb));
                            println!("    action: balloon {} -> {} MiB", gs.current_mb, target_mb)
                        }
                        Some(Err(e)) => println!("    action FAILED: balloon: {}", e),
                        None => {}
                    },
                    Action::Pin { cpus, why } => {
                        let tids = monitor::vcpu_tids(std::path::Path::new("/proc"), l.pid);
                        match monitor::pin_threads(&tids, &cpus) {
                            Ok(s) => {
                                if saved.is_none() {
                                    saved = Some(s);
                                }
                                println!("    action: pin vCPUs to {} ({})", hw::compact_list(&cpus), why);
                            }
                            Err(e) => println!("    action FAILED: pin: {}", e),
                        }
                    }
                    Action::Unpin => {
                        if let Some(s) = saved.take() {
                            match monitor::restore_threads(&s) {
                                Ok(()) => println!("    action: vCPU affinity restored"),
                                Err(e) => println!("    action FAILED: unpin: {}", e),
                            }
                        }
                    }
                }
            }
        }
        n += 1;
        if once || count.map(|c| n >= c).unwrap_or(false) {
            return Ok(0);
        }
        std::thread::sleep(Duration::from_secs(interval.max(1)));
    }
}

pub fn bench_exec_cmd(a: &mut Vec<String>) -> Result<i32, String> {
    let mode = take(a, "--mode")?.unwrap_or_else(|| "all".into());
    let iters: Option<u64> = num(take(a, "--iters")?, "--iters")?;
    let runs: usize = num(take(a, "--runs")?, "--runs")?.unwrap_or(5);
    let pin: Option<usize> = num(take(a, "--pin")?, "--pin")?;
    let backend = take(a, "--backend")?;
    let json = flag(a, "--json");
    let modes: Vec<&str> = if mode == "all" { vec!["native", "kvm", "tcg"] } else { mode.split(',').collect() };
    let r = crate::bench::run_all(&modes, iters, runs.max(1), pin, backend.as_deref())?;
    if json {
        print!("{}", r.to_json());
    } else {
        print!("{}", r.to_text());
    }
    Ok(if r.modes.iter().any(|m| m.status == "failed" || (m.status == "ok" && !m.checksum_ok)) { 1 } else { 0 })
}
