//! ArmBox 0.8: pi mode - ArmBox running ON a Raspberry Pi (or any ARM board), picking the best way to run an OS file.
//!   armbox pi info              what this board is, whether KVM/qemu/proot work, power/thermal state, advice
//!   armbox pi plan FILE         which routes exist for FILE on this board (userland via proot, whole OS via VM)
//!   armbox pi up FILE [--name N] [--vm] [--dry-run] [options]
//!                               userland (default): import FILE as a rootfs and open a shell in it (proot, no root)
//!                               --vm: create + boot a VM from a bootable disk image (KVM when the board allows it)
//! Everything is read from /proc, /sys and `vcgencmd`; nothing is guessed. The board knowledge below (which cores can run
//! 32-bit kernels under KVM, throttle bits) comes from Arm/Raspberry Pi documentation; the live KVM probe always wins.
use crate::exec::{self, Facts, PiModel};
use crate::image::{self, Arch, Kind};
use crate::soc::HostInfo;
use crate::util::*;
use std::fmt::Write as _;
use std::path::Path;

pub use crate::bootcheck::Tri;

#[derive(Debug, Clone)]
pub struct Board {
    pub is_pi: bool,
    /// Device-tree model ("Raspberry Pi 4 Model B Rev 1.4") or /proc/cpuinfo "Model".
    pub model: String,
    pub revision: Option<u32>,
    pub pi: Option<PiModel>,
    pub soc: Option<String>,
    pub kernel: String,
    pub host_arch: String,
    pub cores: Vec<String>,
    pub core_count: usize,
    pub max_mhz: Option<u64>,
    pub mem_total_mb: u64,
    pub mem_avail_mb: u64,
    pub kvm: Result<(), String>,
    /// Can KVM run a 32-bit guest *kernel* (AArch32 at EL1)?
    pub el1_32: Tri,
    /// Can this kernel+CPU run 32-bit ARM programs directly?
    pub aarch32_native: Tri,
    pub throttled: Option<u32>,
    pub temp_c: Option<f64>,
    pub proot: bool,
    pub qemu64: bool,
    pub qemu32: bool,
}

/// `vcgencmd get_throttled` -> bits. Accepts "throttled=0x50005".
pub fn parse_throttled(s: &str) -> Option<u32> {
    let v = s.trim().split('=').next_back()?.trim().trim_start_matches("0x");
    u32::from_str_radix(v, 16).ok()
}

/// `vcgencmd measure_temp` -> degrees. Accepts "temp=52.1'C".
pub fn parse_temp(s: &str) -> Option<f64> {
    s.trim().strip_prefix("temp=")?.trim_end_matches("'C").parse().ok()
}

/// (happening now, happened since boot) from the Raspberry Pi firmware throttle bits.
pub fn throttle_flags(bits: u32) -> (Vec<&'static str>, Vec<&'static str>) {
    let now = [(0, "under-voltage (weak power supply)"), (1, "ARM frequency capped"), (2, "currently throttled"), (3, "soft temperature limit active")];
    let past = [(16, "under-voltage occurred"), (17, "frequency capping occurred"), (18, "throttling occurred"), (19, "soft temperature limit occurred")];
    (now.iter().filter(|(b, _)| bits & (1 << b) != 0).map(|x| x.1).collect(), past.iter().filter(|(b, _)| bits & (1 << b) != 0).map(|x| x.1).collect())
}

fn run_text(cmd: &str, args: &[&str]) -> Option<String> {
    let bin = find_in_path(cmd)?;
    let o = std::process::Command::new(bin).args(args).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}

impl Board {
    pub fn detect() -> Board {
        let host = HostInfo::detect();
        let facts = Facts::detect(&host);
        let cpuinfo = read_to_string_opt("/proc/cpuinfo").unwrap_or_default();
        let arm = exec::parse_arm_cpuinfo(&cpuinfo);
        let model = host.soc.board.clone().or(arm.model.clone()).unwrap_or_default();
        let pi = arm.revision.and_then(exec::pi_revision);
        let is_pi = model.contains("Raspberry Pi") || pi.is_some();
        let temp_c = run_text("vcgencmd", &["measure_temp"]).and_then(|t| parse_temp(&t)).or_else(|| read_to_string_opt("/sys/class/thermal/thermal_zone0/temp").and_then(|t| t.trim().parse::<f64>().ok()).map(|m| m / 1000.0));
        Board {
            is_pi,
            model,
            revision: arm.revision,
            pi,
            soc: host.soc.soc.clone(),
            kernel: host.kernel.clone(),
            host_arch: host.cpu.arch.clone(),
            cores: host.cpu.core_types.clone(),
            core_count: host.cpu.logical_cores,
            max_mhz: host.cpu.max_mhz,
            mem_total_mb: host.mem.total_mb,
            mem_avail_mb: host.mem.available_mb,
            kvm: facts.kvm_for_aarch64.clone(),
            el1_32: facts.aarch32_el1,
            aarch32_native: facts.aarch32_native,
            throttled: run_text("vcgencmd", &["get_throttled"]).and_then(|t| parse_throttled(&t)),
            temp_c,
            proot: crate::proot::find_proot().is_some(),
            qemu64: facts.qemu_aarch64.is_some(),
            qemu32: facts.qemu_arm.is_some(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Route {
    pub name: &'static str,
    pub ok: bool,
    pub speed: &'static str,
    pub why: String,
}

/// Routes for running a `guest` OS here. `vm_source`: the file is a bootable disk/kernel image (not just a rootfs).
pub fn routes(b: &Board, guest: Arch, vm_source: bool) -> Vec<Route> {
    let mut v = vec![];
    // ---- userland through proot
    let (ok, speed, why) = if !b.proot {
        (false, "-", "proot not found (the Android app bundles it; on Linux: apt install proot, or set ARMBOX_PROOT)".to_string())
    } else if guest == Arch::Aarch64 {
        if b.host_arch == "aarch64" {
            (true, "native", "AArch64 programs run directly on this kernel".to_string())
        } else {
            (false, "-", format!("this board runs a {} kernel: AArch64 programs cannot run (install a 64-bit OS)", b.host_arch))
        }
    } else if guest.is_arm32() {
        match b.aarch32_native {
            Tri::Yes => (true, "native", "32-bit ARM programs run directly on this kernel".to_string()),
            Tri::No => (false, "-", "this CPU/kernel cannot run 32-bit ARM programs directly".to_string()),
            Tri::Unknown => (true, "native (unverified)", "32-bit execution was not proven here; try `armbox pi up` and see".to_string()),
        }
    } else {
        (false, "-", format!("guest architecture {} is not ARM", guest.as_str()))
    };
    v.push(Route { name: "userland (proot)", ok, speed, why });
    // ---- whole OS in a VM
    let q = if guest == Arch::Aarch64 { b.qemu64 } else { b.qemu64 || b.qemu32 };
    let (ok, speed, why) = if !vm_source {
        (false, "-", "the source is not a bootable disk/kernel image (a root filesystem has no kernel to boot)".to_string())
    } else if !q {
        (false, "-", "qemu-system not found (apt install qemu-system-arm)".to_string())
    } else {
        let kvm_ok = b.kvm.is_ok() && (guest == Arch::Aarch64 || b.el1_32 == Tri::Yes);
        if kvm_ok {
            (true, "KVM (near native)", "hardware virtualisation is usable for this guest".to_string())
        } else {
            let r = match (&b.kvm, guest.is_arm32(), b.el1_32) {
                (Err(e), _, _) => format!("KVM unavailable ({}): software emulation", e),
                (Ok(()), true, Tri::No) => "KVM cannot run 32-bit kernels on this CPU (no AArch32 at EL1): software emulation".to_string(),
                _ => "KVM not proven for this guest: software emulation".to_string(),
            };
            (true, "TCG (slow)", r)
        }
    };
    v.push(Route { name: "whole OS (VM)", ok, speed, why });
    v
}

pub fn advice(b: &Board) -> Vec<String> {
    let mut a = vec![];
    if !b.is_pi {
        a.push("this machine does not identify as a Raspberry Pi: everything below is generic ARM-board information".to_string());
    }
    if let Some(bits) = b.throttled {
        let (now, past) = throttle_flags(bits);
        if !now.is_empty() {
            a.push(format!("RIGHT NOW: {}: fix the power supply/cooling before benchmarking or running VMs", now.join(", ")));
        } else if !past.is_empty() {
            a.push(format!("since boot: {} (results may have been affected)", past.join(", ")));
        }
    }
    if let Some(t) = b.temp_c {
        if t >= 80.0 {
            a.push(format!("{:.1} C: the board is about to throttle; add cooling", t));
        }
    }
    if let Some(p) = &b.pi {
        if p.max_arch == "aarch64" && b.host_arch != "aarch64" {
            a.push(format!("{} is a 64-bit board but runs a {} kernel: AArch64 guests and KVM need a 64-bit OS (Raspberry Pi OS 64-bit)", p.name, b.host_arch));
        }
        if p.max_arch != "aarch64" {
            a.push(format!("{} ({}) is {} only: AArch64 guests are impossible; use 32-bit ARM rootfs images with proot", p.name, p.soc, p.max_arch));
        }
    }
    if b.host_arch == "aarch64" {
        if let Err(e) = &b.kvm {
            a.push(format!("KVM unavailable: {}. Pi 4/400/CM4/5 normally support it with a 64-bit kernel booted in EL2 (check `dmesg | grep -i kvm` and group `kvm`); Pi 3 and older lack GIC virtualisation, so KVM is usually impossible there", e));
        }
        if b.el1_32 == Tri::No {
            a.push("these cores have no AArch32 at EL1: 32-bit guest KERNELS cannot use KVM here; 32-bit programs still run natively (proot) and 64-bit guests can use KVM".to_string());
        }
    }
    if b.mem_total_mb > 0 && b.mem_total_mb < 2000 {
        a.push(format!("only {} MiB RAM: keep VMs at 512 MiB or less, prefer proot", b.mem_total_mb));
    }
    if !b.proot {
        a.push("proot not found: `armbox pi up` (userland) will not work until it is installed (apt install proot)".to_string());
    }
    if !b.qemu64 && !b.qemu32 {
        a.push("qemu-system not found: whole-OS VMs unavailable (apt install qemu-system-arm)".to_string());
    }
    a
}

pub fn report(b: &Board) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "== Board ==");
    let _ = writeln!(o, "Model     : {}", if b.model.is_empty() { "unknown" } else { &b.model });
    if let Some(p) = &b.pi {
        let _ = writeln!(o, "Revision  : {:x}  ->  {}, {}, up to {}", b.revision.unwrap_or(0), p.name, p.soc, p.max_arch);
    }
    if let Some(s) = &b.soc {
        let _ = writeln!(o, "SoC       : {}", s);
    }
    let cores = if b.cores.is_empty() { "unknown cores".to_string() } else { b.cores.join("/") };
    let _ = writeln!(o, "CPU       : {} x {}{}, {} kernel {}", b.core_count, cores, b.max_mhz.map(|m| format!(" @ {} MHz", m)).unwrap_or_default(), b.host_arch, b.kernel);
    let _ = writeln!(o, "Memory    : {} MiB total, {} MiB available", b.mem_total_mb, b.mem_avail_mb);
    let _ = writeln!(o, "KVM       : {}", match &b.kvm { Ok(()) => "usable".to_string(), Err(e) => format!("no ({})", e) });
    let _ = writeln!(o, "32-bit VMs: KVM can run 32-bit kernels: {}; 32-bit programs natively: {}", b.el1_32.as_str(), b.aarch32_native.as_str());
    let health = match b.throttled {
        Some(bits) => {
            let (now, past) = throttle_flags(bits);
            if now.is_empty() && past.is_empty() { "ok (0x0)".to_string() } else { format!("0x{:x}: {}", bits, now.iter().chain(past.iter()).cloned().collect::<Vec<_>>().join(", ")) }
        }
        None => "unknown (vcgencmd not available)".to_string(),
    };
    let _ = writeln!(o, "Power     : {}", health);
    if let Some(t) = b.temp_c {
        let _ = writeln!(o, "Temp      : {:.1} C", t);
    }
    let _ = writeln!(o, "Tools     : proot {}, qemu-system-aarch64 {}, qemu-system-arm {}", yn(b.proot), yn(b.qemu64), yn(b.qemu32));
    let _ = writeln!(o, "\n== What this board can run ==");
    for (g, vm) in [(Arch::Aarch64, true), (Arch::Armv7, true)] {
        for r in routes(b, g, vm) {
            let _ = writeln!(o, "  {:<8} {:<18} {:<5} {:<20} {}", g.as_str(), r.name, if r.ok { "yes" } else { "no" }, r.speed, r.why);
        }
    }
    let adv = advice(b);
    if !adv.is_empty() {
        let _ = writeln!(o, "\n== Advice ==");
        for x in adv {
            let _ = writeln!(o, "  - {}", x);
        }
    }
    o
}

fn yn(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

fn guest_arch(path: &Path) -> (Arch, Option<image::Inspection>) {
    if path.is_dir() {
        let a = crate::proot::detect_arch(path).and_then(Arch::parse).unwrap_or(Arch::Unknown);
        return (a, None);
    }
    match image::inspect(path) {
        Ok(i) => (i.arch, Some(i)),
        Err(_) => (Arch::Unknown, None),
    }
}

fn is_vm_source(i: &Option<image::Inspection>) -> bool {
    matches!(i.as_ref().map(|i| &i.kind), Some(Kind::Disk | Kind::Qcow2 | Kind::Iso9660 | Kind::KernelImage | Kind::ZImage | Kind::UImage))
}

pub fn plan_text(b: &Board, path: &Path) -> String {
    let (arch, ins) = guest_arch(path);
    let mut o = String::new();
    let _ = writeln!(o, "{}  ({} {}, {})", if b.model.is_empty() { "this machine" } else { &b.model }, b.core_count, b.cores.first().cloned().unwrap_or_default(), b.host_arch);
    let _ = writeln!(o, "Source    : {}", path.display());
    let _ = writeln!(o, "Kind      : {}", if path.is_dir() { "directory".to_string() } else { ins.as_ref().map(|i| i.kind.as_str().to_string()).unwrap_or("not recognised by the image inspector (may still be a rootfs archive)".into()) });
    let _ = writeln!(o, "Guest arch: {}", arch.as_str());
    let g = if arch.is_arm() { arch } else if b.host_arch == "aarch64" { Arch::Aarch64 } else { Arch::Armv7 };
    let vm = is_vm_source(&ins);
    let rs = routes(b, g, vm);
    let _ = writeln!(o, "\nRoutes:");
    for r in &rs {
        let _ = writeln!(o, "  {:<18} {:<4} {:<20} {}", r.name, if r.ok { "yes" } else { "no" }, r.speed, r.why);
    }
    let _ = writeln!(o, "\nNext:");
    match (rs[0].ok, rs[1].ok) {
        (true, true) => {
            let _ = writeln!(o, "  armbox pi up {}        userland shell (fast, no kernel)\n  armbox pi up {} --vm   whole OS with its own kernel", path.display(), path.display());
        }
        (true, false) => {
            let _ = writeln!(o, "  armbox pi up {}", path.display());
        }
        (false, true) => {
            let _ = writeln!(o, "  armbox pi up {} --vm", path.display());
        }
        (false, false) => {
            let _ = writeln!(o, "  nothing works for this file on this board: see the reasons above");
        }
    }
    o
}

pub const USAGE: &str = "usage: armbox pi <info | plan FILE | up FILE [--name N] [--vm] [--dry-run] [options]>
  info   board model/revision, KVM, 32-bit support, power/thermal state, what can run, advice (exit 2 if not a Pi)
  plan   routes available for FILE on this board
  up     default: import FILE as a rootfs and open a shell in it (proot). --vm: create+boot a VM from a bootable disk image.
         other options are passed on (proot run options, or `armbox create` options with --vm: --mem --cpus --kernel --dtb ...)";

pub fn pi_cmd(a: &mut Vec<String>) -> Result<i32, String> {
    if a.is_empty() {
        return Err(USAGE.into());
    }
    let sub = a.remove(0);
    match sub.as_str() {
        "info" => {
            let b = Board::detect();
            print!("{}", report(&b));
            Ok(if b.is_pi { 0 } else { 2 })
        }
        "plan" => {
            let f = a.first().ok_or("pi plan needs a file or directory")?;
            print!("{}", plan_text(&Board::detect(), Path::new(f)));
            Ok(0)
        }
        "up" => {
            let vm = crate::cli::flag(a, "--vm");
            let dry = crate::cli::flag(a, "--dry-run");
            let name = crate::cli::take(a, "--name")?;
            if a.is_empty() {
                return Err(USAGE.into());
            }
            let file = a.remove(0);
            let p = Path::new(&file);
            if !p.exists() {
                return Err(format!("{}: no such file or directory", file));
            }
            let b = Board::detect();
            let (arch, ins) = guest_arch(p);
            let g = if arch.is_arm() { arch } else if b.host_arch == "aarch64" { Arch::Aarch64 } else { Arch::Armv7 };
            let rs = routes(&b, g, is_vm_source(&ins));
            if vm {
                if !is_vm_source(&ins) {
                    return Err(format!("{} is not a bootable disk image (kind: {}): use `armbox pi up {}` for a rootfs, or give a Raspberry Pi OS / distro .img", file, ins.as_ref().map(|i| i.kind.as_str()).unwrap_or("unknown"), file));
                }
                if !rs[1].ok {
                    return Err(format!("cannot run a VM here: {}", rs[1].why));
                }
                eprintln!("armbox pi: VM route: {} - {}", rs[1].speed, rs[1].why);
                let n = name.unwrap_or_else(|| crate::proot::name_from_path(p));
                let mut create = vec!["armbox".to_string(), "create".into(), "--image".into(), file.clone(), n.clone()];
                create.append(a);
                let code = crate::cli::run(create);
                if code != 0 {
                    return Ok(code);
                }
                let mut boot = vec!["armbox".to_string(), "boot".into(), n];
                if dry {
                    boot.push("--dry-run".into());
                }
                return Ok(crate::cli::run(boot));
            }
            if !rs[0].ok {
                return Err(format!("cannot run this as userland here: {}{}", rs[0].why, if rs[1].ok { format!("\nit is a bootable image: try `armbox pi up {} --vm`", file) } else { String::new() }));
            }
            eprintln!("armbox pi: userland route: {} - {}", rs[0].speed, rs[0].why);
            let mut args = vec!["boot".to_string(), file];
            if let Some(n) = name {
                args.push("--name".into());
                args.push(n);
            }
            if dry {
                args.push("--dry-run".into());
            }
            args.append(a);
            crate::proot::proot_cmd(&mut args)
        }
        _ => Err(USAGE.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn board(pi: &str, arch: &str, cores: &str, kvm: Result<(), String>, el1: Tri, mem: u64) -> Board {
        let rev = match pi {
            "4" => 0xc03114,
            "5" => 0xd04170,
            "3" => 0xa02082,
            "zero" => 0x9000c1,
            _ => 0,
        };
        Board {
            is_pi: rev != 0,
            model: format!("Raspberry Pi {}", pi),
            revision: Some(rev),
            pi: exec::pi_revision(rev),
            soc: None,
            kernel: "6.6.31".into(),
            host_arch: arch.into(),
            cores: vec![cores.into(); 4],
            core_count: 4,
            max_mhz: Some(1800),
            mem_total_mb: mem,
            mem_avail_mb: mem / 2,
            kvm,
            el1_32: el1,
            aarch32_native: Tri::Yes,
            throttled: None,
            temp_c: Some(45.0),
            proot: true,
            qemu64: true,
            qemu32: false,
        }
    }

    #[test]
    fn parsers() {
        assert_eq!(parse_throttled("throttled=0x50005\n"), Some(0x50005));
        assert_eq!(parse_throttled("throttled=0x0"), Some(0));
        assert_eq!(parse_throttled("garbage"), None);
        assert_eq!(parse_temp("temp=52.1'C\n"), Some(52.1));
        assert_eq!(parse_temp("nope"), None);
        let (now, past) = throttle_flags(0x50005);
        assert_eq!(now.len(), 2);
        assert!(now[0].contains("under-voltage") && now[1].contains("throttled"));
        assert_eq!(past.len(), 2);
        assert_eq!(throttle_flags(0), (vec![], vec![]));
    }

    #[test]
    fn pi4_with_kvm_runs_64bit_guests_native_and_32bit_userland() {
        let b = board("4", "aarch64", "Cortex-A72", Ok(()), Tri::Yes, 4096);
        assert_eq!(b.pi.as_ref().unwrap().soc, "BCM2711");
        let r = routes(&b, Arch::Aarch64, true);
        assert!(r[0].ok && r[0].speed == "native");
        assert!(r[1].ok && r[1].speed.starts_with("KVM"));
        // 32-bit guest kernel: A72 has AArch32 at EL1 but qemu-system-arm is absent: qemu-system-aarch64 serves it
        let r = routes(&b, Arch::Armv7, true);
        assert!(r[1].ok && r[1].speed.starts_with("KVM"), "{:?}", r[1]);
        let rep = report(&b);
        assert!(rep.contains("BCM2711") && rep.contains("KVM       : usable"), "{}", rep);
        assert!(advice(&b).is_empty(), "{:?}", advice(&b));
    }

    #[test]
    fn pi5_32bit_kernels_cannot_use_kvm() {
        let b = board("5", "aarch64", "Cortex-A76", Ok(()), Tri::No, 8192);
        let r = routes(&b, Arch::Armv7, true);
        assert!(r[0].ok, "32-bit userland still native");
        assert!(r[1].ok && r[1].speed.starts_with("TCG") && r[1].why.contains("AArch32 at EL1"), "{:?}", r[1]);
        assert!(routes(&b, Arch::Aarch64, true)[1].speed.starts_with("KVM"));
        assert!(advice(&b).iter().any(|a| a.contains("32-bit guest KERNELS")));
    }

    #[test]
    fn pi3_without_kvm_and_a_rootfs_only_source() {
        let b = board("3", "aarch64", "Cortex-A53", Err("/dev/kvm missing".into()), Tri::Yes, 1024);
        let r = routes(&b, Arch::Aarch64, true);
        assert!(r[1].ok && r[1].speed.starts_with("TCG") && r[1].why.contains("/dev/kvm missing"));
        let r = routes(&b, Arch::Aarch64, false);
        assert!(!r[1].ok && r[1].why.contains("not a bootable"));
        let adv = advice(&b);
        assert!(adv.iter().any(|a| a.contains("Pi 3 and older lack GIC")), "{:?}", adv);
        assert!(adv.iter().any(|a| a.contains("only 1024 MiB")));
    }

    #[test]
    fn zero_is_armv6_only_and_32bit_kernel_blocks_aarch64() {
        let b = board("zero", "arm", "ARM1176", Err("not aarch64".into()), Tri::No, 512);
        assert!(advice(&b).iter().any(|a| a.contains("armv6 only")));
        assert!(!routes(&b, Arch::Aarch64, false)[0].ok);
        assert!(routes(&b, Arch::Armv6, false)[0].ok);
        let mut b4 = board("4", "arm", "Cortex-A72", Err("x".into()), Tri::No, 4096);
        b4.proot = true;
        assert!(advice(&b4).iter().any(|a| a.contains("runs a arm kernel")));
        assert!(routes(&b4, Arch::Aarch64, false)[0].why.contains("64-bit OS"));
    }

    #[test]
    fn power_problems_are_loud_and_missing_tools_explained() {
        let mut b = board("4", "aarch64", "Cortex-A72", Ok(()), Tri::Yes, 4096);
        b.throttled = Some(0x50005);
        b.temp_c = Some(84.0);
        b.proot = false;
        b.qemu64 = false;
        let a = advice(&b);
        assert!(a[0].starts_with("RIGHT NOW") && a.iter().any(|x| x.contains("84.0 C")) && a.iter().any(|x| x.contains("proot not found")) && a.iter().any(|x| x.contains("qemu-system not found")));
        assert!(!routes(&b, Arch::Aarch64, true)[0].ok && !routes(&b, Arch::Aarch64, true)[1].ok);
        let mut b2 = board("4", "aarch64", "Cortex-A72", Ok(()), Tri::Yes, 4096);
        b2.throttled = Some(0x50000);
        assert!(advice(&b2)[0].starts_with("since boot"));
        assert!(report(&b).contains("under-voltage"));
    }

    #[test]
    fn not_a_pi_is_reported() {
        let mut b = board("4", "x86_64", "", Err("host is x86_64".into()), Tri::Unknown, 16000);
        b.is_pi = false;
        b.pi = None;
        b.model = String::new();
        assert!(advice(&b)[0].contains("does not identify as a Raspberry Pi"));
        assert!(!routes(&b, Arch::Aarch64, true)[0].ok);
    }
}
