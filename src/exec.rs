//! Execution planning for ARM guests, in ArmBox's priority order:
//!   1. native execution (same-architecture binaries on the host kernel),
//!   2. hardware virtualization (KVM),
//!   3. lightweight virtualization (transparent qemu-user via binfmt_misc, minimal VMMs such as crosvm),
//!   4. software emulation (QEMU TCG).
//!
//! Every option is reported with whether it is available HERE and why/why not. Facts come from the host
//! (probes that really run a tiny binary, /proc, /sys, installed tools), never from assumptions about the arch name.
use crate::bootcheck::Tri;
use crate::image::Arch;
use crate::soc::HostInfo;
use crate::util::*;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    Native = 1,
    Kvm = 2,
    Lightweight = 3,
    Emulation = 4,
}
impl Tier {
    pub fn label(&self) -> &'static str {
        match self {
            Tier::Native => "1 native",
            Tier::Kvm => "2 kvm",
            Tier::Lightweight => "3 lightweight",
            Tier::Emulation => "4 emulation",
        }
    }
}

/// What an option runs: a program's userland, or a whole machine (kernel + OS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Userland,
    Vm,
}

#[derive(Debug, Clone)]
pub struct ExecOption {
    pub tier: Tier,
    pub scope: Scope,
    pub method: &'static str,
    pub available: Tri,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKind {
    Aarch64,
    Armv7,
    Armv6,
    Other,
}

#[derive(Debug, Clone)]
pub struct Facts {
    pub host_kind: HostKind,
    pub host_arch: String,
    /// Can the host kernel+CPU execute 32-bit ARM binaries? (probe result; `Yes` on 32-bit ARM hosts)
    pub aarch32_native: Tri,
    pub aarch32_detail: String,
    /// Can the host CPU run a 32-bit *kernel* in a KVM guest (AArch32 at EL1)?
    pub aarch32_el1: Tri,
    pub kvm_for_aarch64: Result<(), String>,
    /// binfmt_misc handlers registered for ARM binaries ("qemu-arm", "qemu-aarch64", ...).
    pub binfmt: Vec<String>,
    pub qemu_aarch64: Option<PathBuf>,
    pub qemu_arm: Option<PathBuf>,
    pub crosvm: Option<PathBuf>,
}

// ------------------------------------------------------------------ tiny probe binaries
/// 108-byte ELF32 ARM (EABI5) executable: `exit(42)`.
pub fn probe_elf_arm32() -> Vec<u8> {
    let code: [u32; 3] = [0xE3A0002A, 0xE3A07001, 0xEF000000]; // mov r0,#42 ; mov r7,#1 ; svc #0
    let mut e = vec![0u8; 52 + 32];
    e[0..4].copy_from_slice(b"\x7fELF");
    e[4] = 1;
    e[5] = 1;
    e[6] = 1;
    e[16..18].copy_from_slice(&2u16.to_le_bytes());
    e[18..20].copy_from_slice(&40u16.to_le_bytes());
    e[20..24].copy_from_slice(&1u32.to_le_bytes());
    e[24..28].copy_from_slice(&0x10054u32.to_le_bytes());
    e[28..32].copy_from_slice(&52u32.to_le_bytes());
    e[36..40].copy_from_slice(&0x0500_0000u32.to_le_bytes());
    e[40..42].copy_from_slice(&52u16.to_le_bytes());
    e[42..44].copy_from_slice(&32u16.to_le_bytes());
    e[44..46].copy_from_slice(&1u16.to_le_bytes());
    let total = 84 + 12;
    let ph = 52;
    e[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
    e[ph + 8..ph + 12].copy_from_slice(&0x10000u32.to_le_bytes());
    e[ph + 12..ph + 16].copy_from_slice(&0x10000u32.to_le_bytes());
    e[ph + 16..ph + 20].copy_from_slice(&(total as u32).to_le_bytes());
    e[ph + 20..ph + 24].copy_from_slice(&(total as u32).to_le_bytes());
    e[ph + 24..ph + 28].copy_from_slice(&5u32.to_le_bytes());
    e[ph + 28..ph + 32].copy_from_slice(&0x1000u32.to_le_bytes());
    for c in code {
        e.extend(c.to_le_bytes());
    }
    e
}

/// 132-byte ELF64 AArch64 executable: `exit(42)`.
pub fn probe_elf_aarch64() -> Vec<u8> {
    let code: [u32; 3] = [0xD2800540, 0xD2800BA8, 0xD4000001]; // mov x0,#42 ; mov x8,#93 ; svc #0
    let mut e = vec![0u8; 64 + 56];
    e[0..4].copy_from_slice(b"\x7fELF");
    e[4] = 2;
    e[5] = 1;
    e[6] = 1;
    e[16..18].copy_from_slice(&2u16.to_le_bytes());
    e[18..20].copy_from_slice(&183u16.to_le_bytes());
    e[20..24].copy_from_slice(&1u32.to_le_bytes());
    e[24..32].copy_from_slice(&0x400078u64.to_le_bytes());
    e[32..40].copy_from_slice(&64u64.to_le_bytes());
    e[52..54].copy_from_slice(&64u16.to_le_bytes());
    e[54..56].copy_from_slice(&56u16.to_le_bytes());
    e[56..58].copy_from_slice(&1u16.to_le_bytes());
    let total = 120 + 12;
    let ph = 64;
    e[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
    e[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes());
    e[ph + 16..ph + 24].copy_from_slice(&0x400000u64.to_le_bytes());
    e[ph + 24..ph + 32].copy_from_slice(&0x400000u64.to_le_bytes());
    e[ph + 32..ph + 40].copy_from_slice(&(total as u64).to_le_bytes());
    e[ph + 40..ph + 48].copy_from_slice(&(total as u64).to_le_bytes());
    e[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    for c in code {
        e.extend(c.to_le_bytes());
    }
    e
}

/// Really runs a probe binary on the host. Returns (can it run, explanation).
pub fn run_probe(elf: &[u8], what: &str) -> (Tri, String) {
    use std::os::unix::fs::PermissionsExt;
    let p = std::env::temp_dir().join(format!("armbox-probe-{}-{}", std::process::id(), what));
    if std::fs::write(&p, elf).is_err() {
        return (Tri::Unknown, "cannot write the probe binary to the temp directory".into());
    }
    let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755));
    let r = std::process::Command::new(&p).status();
    let _ = std::fs::remove_file(&p);
    match r {
        Ok(s) if s.code() == Some(42) => (Tri::Yes, format!("a {} test binary ran and exited with 42", what)),
        Ok(s) => (Tri::No, format!("the {} test binary ran but ended unexpectedly ({})", what, s)),
        Err(e) => match e.raw_os_error() {
            Some(8) => (Tri::No, format!("kernel/CPU cannot execute {} binaries (Exec format error, no binfmt handler)", what)),
            Some(2) => (Tri::No, format!("{} test binary needs an interpreter that is missing (ENOENT)", what)),
            Some(13) | Some(26) => (Tri::Unknown, format!("temp directory does not allow executing files ({})", e)),
            _ => (Tri::Unknown, format!("could not run the {} probe: {}", what, e)),
        },
    }
}

// ------------------------------------------------------------------ host facts
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArmCpuFacts {
    /// "CPU architecture:" (6, 7, 8 ...) on 32-bit ARM kernels.
    pub cpu_architecture: Option<u32>,
    pub hardware: Option<String>,
    pub revision: Option<u32>,
    pub model: Option<String>,
}

pub fn parse_arm_cpuinfo(text: &str) -> ArmCpuFacts {
    let mut f = ArmCpuFacts::default();
    for l in text.lines() {
        let Some((k, v)) = l.split_once(':') else { continue };
        let (k, v) = (k.trim(), v.trim());
        match k {
            "CPU architecture" => f.cpu_architecture = f.cpu_architecture.or(v.parse().ok()),
            "Hardware" => f.hardware = Some(v.to_string()),
            "Revision" => f.revision = u32::from_str_radix(v, 16).ok(),
            "Model" => f.model = Some(v.to_string()),
            _ => {}
        }
    }
    f
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PiModel {
    pub name: String,
    pub soc: &'static str,
    /// Newest ISA level the SoC offers: "armv6", "armv7" or "aarch64".
    pub max_arch: &'static str,
}

/// Decodes a Raspberry Pi board revision code (`/proc/cpuinfo` "Revision").
pub fn pi_revision(code: u32) -> Option<PiModel> {
    let rev = code & 0x00ff_ffff; // bit 24 = over-voltage on very old boards
    if rev & (1 << 23) != 0 {
        let typ = (rev >> 4) & 0xff;
        let proc_ = (rev >> 12) & 0xf;
        let name = match typ {
            0x00 => "A",
            0x01 => "B",
            0x02 => "A+",
            0x03 => "B+",
            0x04 => "2B",
            0x06 => "Compute Module 1",
            0x08 => "3B",
            0x09 => "Zero",
            0x0a => "Compute Module 3",
            0x0c => "Zero W",
            0x0d => "3B+",
            0x0e => "3A+",
            0x10 => "Compute Module 3+",
            0x11 => "4B",
            0x12 => "Zero 2 W",
            0x13 => "400",
            0x14 => "Compute Module 4",
            0x15 => "Compute Module 4S",
            0x17 => "5",
            _ => return None,
        };
        let (soc, max_arch) = match proc_ {
            0 => ("BCM2835", "armv6"),
            1 => ("BCM2836", "armv7"),
            2 => ("BCM2837", "aarch64"),
            3 => ("BCM2711", "aarch64"),
            4 => ("BCM2712", "aarch64"),
            _ => return None,
        };
        let mem = match (rev >> 20) & 7 {
            0 => "256 MiB",
            1 => "512 MiB",
            2 => "1 GiB",
            3 => "2 GiB",
            4 => "4 GiB",
            5 => "8 GiB",
            _ => "?",
        };
        return Some(PiModel { name: format!("Raspberry Pi {} ({})", name, mem), soc, max_arch });
    }
    let name = match rev {
        0x2 | 0x3 => "B (rev 1)",
        0x4..=0x6 | 0xd..=0xf => "B (rev 2)",
        0x7..=0x9 => "A",
        0x10 | 0x13 => "B+",
        0x11 | 0x14 => "Compute Module 1",
        0x12 | 0x15 => "A+",
        _ => return None,
    };
    Some(PiModel { name: format!("Raspberry Pi {}", name), soc: "BCM2835", max_arch: "armv6" })
}

/// Cores that can run a 32-bit kernel at EL1 under KVM (Arm TRMs: AArch32 at all exception levels).
/// Cores listed as `No` implement AArch32 at EL0 only or not at all. Anything else is `Unknown`.
pub fn core_aarch32_el1(core: &str) -> Tri {
    match core {
        "Cortex-A53" | "Cortex-A35" | "Cortex-A57" | "Cortex-A72" | "Cortex-A73" => Tri::Yes,
        "Cortex-A76" | "Cortex-A77" | "Cortex-A78" | "Cortex-X1" | "Neoverse-N1" | "Neoverse-V1" | "Neoverse-N2" | "Cortex-A710" | "Cortex-A715" | "Cortex-A510" | "Cortex-X2" | "Cortex-X3" => Tri::No,
        _ => Tri::Unknown,
    }
}

pub fn el1_for_host(cores: &[String]) -> Tri {
    if cores.is_empty() {
        return Tri::Unknown;
    }
    let all: Vec<Tri> = cores.iter().map(|c| core_aarch32_el1(c)).collect();
    if all.iter().all(|t| *t == Tri::Yes) {
        Tri::Yes
    } else if all.contains(&Tri::No) {
        Tri::No
    } else {
        Tri::Unknown
    }
}

fn binfmt_handlers() -> Vec<String> {
    let mut v = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/proc/sys/fs/binfmt_misc") {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if n.starts_with("qemu-arm") || n.starts_with("qemu-aarch64") || n.contains("arm") && n != "register" && n != "status" {
                let t = read_to_string_opt(&e.path().to_string_lossy()).unwrap_or_default();
                if t.lines().next().map(|l| l.trim() == "enabled").unwrap_or(false) {
                    v.push(n);
                }
            }
        }
    }
    v.sort();
    v
}

impl Facts {
    pub fn detect(host: &HostInfo) -> Facts {
        let arm = parse_arm_cpuinfo(&read_to_string_opt("/proc/cpuinfo").unwrap_or_default());
        let host_kind = match host.cpu.arch.as_str() {
            "aarch64" => HostKind::Aarch64,
            "arm" => match arm.cpu_architecture {
                Some(n) if n >= 7 => HostKind::Armv7,
                Some(6) => HostKind::Armv6,
                _ => HostKind::Other,
            },
            _ => HostKind::Other,
        };
        let (aarch32_native, aarch32_detail) = match host_kind {
            HostKind::Aarch64 => run_probe(&probe_elf_arm32(), "32-bit ARM"),
            HostKind::Armv7 | HostKind::Armv6 => (Tri::Yes, "host is a 32-bit ARM system".into()),
            HostKind::Other => (Tri::No, format!("host is {}", host.cpu.arch)),
        };
        Facts {
            host_kind,
            host_arch: host.cpu.arch.clone(),
            aarch32_native,
            aarch32_detail,
            aarch32_el1: match (host_kind, host.kvm.el1_32bit) {
                (HostKind::Aarch64, Some(true)) => Tri::Yes,
                (HostKind::Aarch64, Some(false)) => Tri::No,
                (HostKind::Aarch64, None) => el1_for_host(&host.cpu.core_types),
                _ => Tri::No,
            },
            kvm_for_aarch64: host.kvm_usable_for_aarch64(),
            binfmt: binfmt_handlers(),
            qemu_aarch64: crate::backend::env_or_path("ARMBOX_QEMU", "qemu-system-aarch64"),
            qemu_arm: crate::backend::env_or_path("ARMBOX_QEMU_ARM", "qemu-system-arm"),
            crosvm: crate::backend::env_or_path("ARMBOX_CROSVM", "crosvm"),
        }
    }
}

// ------------------------------------------------------------------ planning
fn opt(tier: Tier, scope: Scope, method: &'static str, available: Tri, reason: impl Into<String>) -> ExecOption {
    ExecOption { tier, scope, method, available, reason: reason.into() }
}

fn binfmt_name(a: Arch) -> &'static str {
    if a == Arch::Aarch64 { "qemu-aarch64" } else { "qemu-arm" }
}

/// All four tiers for a guest architecture. `machine` is the QEMU machine the VM would use (raspi* = TCG only).
pub fn plan(f: &Facts, guest: Arch, machine: &str) -> Vec<ExecOption> {
    let mut v = Vec::new();
    let g32 = guest.is_arm32();
    let gname = guest.as_str();

    // ---- 1. native (userland of the guest on the host kernel)
    let native = match (guest, f.host_kind) {
        (Arch::Aarch64, HostKind::Aarch64) => (Tri::Yes, "same architecture: guest binaries run directly on the host kernel".to_string()),
        (Arch::Aarch64, _) => (Tri::No, format!("host is {}: it cannot execute AArch64 code natively", f.host_arch)),
        (_, HostKind::Other) => (Tri::No, format!("host is {}: it cannot execute 32-bit ARM code natively", f.host_arch)),
        (Arch::Armv6, HostKind::Armv6 | HostKind::Armv7) => (Tri::Yes, "ARMv6 code runs on ARMv6 and newer 32-bit ARM CPUs".into()),
        (Arch::Armv7 | Arch::Arm32, HostKind::Armv7) => (Tri::Yes, "ARMv7 host runs ARMv7 binaries natively".into()),
        (Arch::Armv7, HostKind::Armv6) => (Tri::No, "the host CPU is ARMv6; ARMv7 binaries need an ARMv7 CPU".into()),
        (Arch::Arm32, HostKind::Armv6) => (Tri::Unknown, "ARMv6 host: runs the guest only if it was built for ARMv6".into()),
        (_, HostKind::Aarch64) => (f.aarch32_native, format!("AArch64 host running 32-bit code: {}", f.aarch32_detail)),
        _ => (Tri::No, "incompatible host".into()),
    };
    v.push(opt(Tier::Native, Scope::Userland, "run guest binaries / chroot on the host kernel", native.0, native.1));
    v.push(opt(
        Tier::Native,
        Scope::Vm,
        "boot the guest OS natively",
        Tri::No,
        "a full OS (its own kernel) cannot run 'natively' beside the host kernel; only its userland can (above). Use KVM or emulation for the kernel",
    ));

    // ---- 2. KVM
    let qemu_for = |a: Arch| if a.is_arm32() { f.qemu_arm.is_some() || f.qemu_aarch64.is_some() } else { f.qemu_aarch64.is_some() };
    let kvm = if crate::resources::is_raspi(machine) {
        (Tri::No, format!("{} is a fixed Raspberry Pi board model: QEMU emulates it in software only", machine))
    } else {
        match (guest, f.host_kind) {
            (_, HostKind::Other) => (Tri::No, format!("host is {}: KVM only accelerates guests of the host's own architecture", f.host_arch)),
            (_, HostKind::Armv6 | HostKind::Armv7) => (Tri::No, "32-bit ARM hosts cannot host KVM guests (Linux dropped that support in 5.7)".into()),
            (Arch::Armv6, HostKind::Aarch64) => (Tri::No, "ARMv6 guests exist only as Pi 0/1 board models (QEMU raspi0/raspi1ap), which are TCG-only".into()),
            (_, HostKind::Aarch64) => match &f.kvm_for_aarch64 {
                Err(e) => (Tri::No, format!("KVM unavailable: {}", e)),
                Ok(()) if !qemu_for(guest) => (Tri::No, "KVM works but no QEMU is installed to drive it (install qemu-system-aarch64)".into()),
                Ok(()) if !g32 => (Tri::Yes, "AArch64 host with a usable /dev/kvm".into()),
                Ok(()) => match f.aarch32_el1 {
                    Tri::Yes => (Tri::Yes, "KVM present and the host cores implement AArch32 at EL1; QEMU 'virt' with -cpu host,aarch64=off (not verified on hardware by ArmBox)".into()),
                    Tri::No => (Tri::No, "the host cores run 32-bit code at EL0 only: a 32-bit guest *kernel* cannot run under KVM here".into()),
                    Tri::Unknown => (Tri::Unknown, "KVM present but AArch32-at-EL1 support of these cores is unknown; try --accel kvm explicitly, ArmBox falls back to emulation otherwise".into()),
                },
            },
        }
    };
    v.push(opt(Tier::Kvm, Scope::Vm, "KVM via QEMU (-accel kvm)", kvm.0, kvm.1));

    // ---- 3. lightweight
    let bn = binfmt_name(guest);
    let user_light = if f.binfmt.iter().any(|b| b == bn) {
        (Tri::Yes, format!("binfmt_misc handler '{}' is registered: foreign ELF binaries run transparently under qemu-user (userland only, no kernel, far lighter than a VM)", bn))
    } else {
        (Tri::No, format!("no binfmt_misc handler '{}' (install qemu-user-static + binfmt support)", bn))
    };
    v.push(opt(Tier::Lightweight, Scope::Userland, "qemu-user through binfmt_misc", user_light.0, user_light.1));
    let crosvm = match (guest, f.host_kind, &f.kvm_for_aarch64, &f.crosvm) {
        (a, _, _, _) if a != Arch::Aarch64 => (Tri::No, "crosvm runs AArch64 guests only".to_string()),
        (_, HostKind::Aarch64, Ok(()), Some(_)) if !crate::resources::is_raspi(machine) => (Tri::Yes, "crosvm installed, KVM usable (direct-kernel, raw disk guests; its command line is unverified)".into()),
        (_, HostKind::Aarch64, Ok(()), None) => (Tri::No, "crosvm not installed".into()),
        (_, HostKind::Aarch64, Err(e), _) => (Tri::No, format!("crosvm needs KVM: {}", e)),
        _ => (Tri::No, "crosvm needs an AArch64 host with KVM".into()),
    };
    v.push(opt(Tier::Lightweight, Scope::Vm, "crosvm (minimal KVM VMM)", crosvm.0, crosvm.1));

    // ---- 4. emulation
    let emu = if qemu_for(guest) {
        (Tri::Yes, "QEMU system emulation (TCG) is installed: works on any host, much slower than 1-3".to_string())
    } else {
        (Tri::No, format!("no QEMU installed (qemu-system-{})", if g32 { "arm or qemu-system-aarch64" } else { "aarch64" }))
    };
    v.push(opt(Tier::Emulation, Scope::Vm, "QEMU TCG", emu.0, emu.1));
    let _ = gname;
    v
}

/// Highest-priority option that is available for the scope.
pub fn best(opts: &[ExecOption], scope: Scope) -> Option<&ExecOption> {
    opts.iter().filter(|o| o.scope == scope && o.available == Tri::Yes).min_by_key(|o| o.tier)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(kind: HostKind) -> Facts {
        Facts {
            host_kind: kind,
            host_arch: match kind {
                HostKind::Aarch64 => "aarch64",
                HostKind::Other => "x86_64",
                _ => "arm",
            }
            .into(),
            aarch32_native: Tri::No,
            aarch32_detail: "probe".into(),
            aarch32_el1: Tri::No,
            kvm_for_aarch64: Err("no /dev/kvm".into()),
            binfmt: vec![],
            qemu_aarch64: None,
            qemu_arm: None,
            crosvm: None,
        }
    }

    #[test]
    fn probe_encodings_match_llvm() {
        if std::process::Command::new("llvm-mc").arg("--version").output().is_err() {
            eprintln!("SKIPPED: llvm-mc missing");
            return;
        }
        let run = |triple: &str, asm: &str| -> Vec<u32> {
            use std::io::Write;
            let mut c = std::process::Command::new("llvm-mc").args(["-triple", triple, "-show-encoding"]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap();
            c.stdin.take().unwrap().write_all(asm.as_bytes()).unwrap();
            let out = String::from_utf8(c.wait_with_output().unwrap().stdout).unwrap();
            out.lines()
                .filter_map(|l| l.split("encoding: [").nth(1))
                .map(|e| {
                    let b: Vec<u8> = e.trim_end_matches(']').split(',').map(|x| u8::from_str_radix(x.trim().trim_start_matches("0x"), 16).unwrap()).collect();
                    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
                })
                .collect()
        };
        let a32 = probe_elf_arm32();
        let words32: Vec<u32> = a32[84..].chunks(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
        assert_eq!(words32, run("armv7-linux-gnueabihf", "mov r0, #42\nmov r7, #1\nsvc #0\n"));
        let a64 = probe_elf_aarch64();
        let words64: Vec<u32> = a64[120..].chunks(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
        assert_eq!(words64, run("aarch64-linux-gnu", "mov x0, #42\nmov x8, #93\nsvc #0\n"));
        // headers are what ArmBox's own ELF analyser expects
        assert_eq!(crate::arm::analyze_elf(&a32).unwrap().machine, 40);
        assert_eq!(crate::arm::analyze_elf(&a64).unwrap().machine, 183);
    }

    #[test]
    fn probe_on_this_host_is_honest() {
        // On an x86 host an ARM binary must NOT run (unless qemu-user/binfmt is registered); on ARM hosts it may.
        let (t, why) = run_probe(&probe_elf_arm32(), "32-bit ARM");
        if std::env::consts::ARCH == "x86_64" && !binfmt_handlers().iter().any(|b| b.contains("arm")) {
            assert_eq!(t, Tri::No, "{}", why);
        }
        let (t2, _) = run_probe(&probe_elf_aarch64(), "AArch64");
        if std::env::consts::ARCH == "x86_64" && !binfmt_handlers().iter().any(|b| b.contains("aarch64")) {
            assert_eq!(t2, Tri::No);
        }
    }

    #[test]
    fn pi_revisions() {
        let m = |c| pi_revision(c).unwrap();
        assert_eq!((m(0xa02082).name.as_str(), m(0xa02082).soc), ("Raspberry Pi 3B (1 GiB)", "BCM2837"));
        assert_eq!(m(0xc03111).soc, "BCM2711");
        assert!(m(0xc03111).name.contains("4B") && m(0xc03111).name.contains("4 GiB"));
        assert_eq!((m(0x9000c1).soc, m(0x9000c1).max_arch), ("BCM2835", "armv6"));
        assert!(m(0x9000c1).name.contains("Zero W"));
        assert_eq!((m(0xa21041).soc, m(0xa21041).max_arch), ("BCM2836", "armv7"));
        assert!(m(0x902120).name.contains("Zero 2 W") && m(0x902120).soc == "BCM2837");
        assert!(m(0xd04170).name.contains("5") && m(0xd04170).soc == "BCM2712");
        assert_eq!(m(0x0010).name, "Raspberry Pi B+");
        assert_eq!(m(0x1000002).name, "Raspberry Pi B (rev 1)", "over-volt bit ignored");
        assert!(pi_revision(0xdeadbeef).is_none());
    }

    #[test]
    fn cpuinfo_32bit() {
        let t = "processor\t: 0\nmodel name\t: ARMv7 Processor rev 4 (v7l)\nFeatures\t: half thumb fastmult vfp edsp neon vfpv3 tls vfpv4 idiva idivt vfpd32 lpae evtstrm crc32\nCPU implementer\t: 0x41\nCPU architecture: 7\nCPU variant\t: 0x0\nCPU part\t: 0xd03\n\nHardware\t: BCM2835\nRevision\t: a02082\nSerial\t\t: 00000000\nModel\t\t: Raspberry Pi 3 Model B Rev 1.2\n";
        let f = parse_arm_cpuinfo(t);
        assert_eq!((f.cpu_architecture, f.hardware.as_deref(), f.revision), (Some(7), Some("BCM2835"), Some(0xa02082)));
        assert_eq!(f.model.as_deref(), Some("Raspberry Pi 3 Model B Rev 1.2"));
    }

    #[test]
    fn x86_host_only_emulation() {
        let mut f = facts(HostKind::Other);
        f.qemu_aarch64 = Some("/usr/bin/qemu-system-aarch64".into());
        for g in [Arch::Aarch64, Arch::Armv7, Arch::Armv6] {
            let o = plan(&f, g, "virt");
            assert_eq!(best(&o, Scope::Userland).map(|x| x.tier), None, "{:?}", g);
            assert_eq!(best(&o, Scope::Vm).map(|x| x.tier), Some(Tier::Emulation), "{:?}", g);
            assert!(o.iter().find(|x| x.tier == Tier::Kvm).unwrap().reason.contains("x86_64"));
        }
        // no QEMU at all: nothing available, and the reasons say so
        let o = plan(&facts(HostKind::Other), Arch::Armv7, "virt");
        assert!(best(&o, Scope::Vm).is_none());
        assert!(o.last().unwrap().reason.contains("no QEMU"));
    }

    #[test]
    fn aarch64_host_priorities() {
        let mut f = facts(HostKind::Aarch64);
        f.kvm_for_aarch64 = Ok(());
        f.qemu_aarch64 = Some("/q".into());
        f.crosvm = Some("/c".into());
        f.aarch32_native = Tri::Yes;
        f.aarch32_el1 = Tri::Yes;
        let o = plan(&f, Arch::Aarch64, "virt");
        assert_eq!(best(&o, Scope::Userland).unwrap().tier, Tier::Native);
        assert_eq!(best(&o, Scope::Vm).unwrap().tier, Tier::Kvm);
        // 32-bit guest on A72-class host: native userland yes, KVM possible
        let o = plan(&f, Arch::Armv7, "virt");
        assert_eq!(best(&o, Scope::Userland).unwrap().tier, Tier::Native);
        assert_eq!(best(&o, Scope::Vm).unwrap().tier, Tier::Kvm);
        assert!(o.iter().any(|x| x.method.starts_with("crosvm") && x.available == Tri::No && x.reason.contains("AArch64 guests only")));
        // Cortex-A76-class host (EL0-only AArch32): no KVM for a 32-bit kernel, falls to emulation
        f.aarch32_el1 = Tri::No;
        let o = plan(&f, Arch::Armv7, "virt");
        assert_eq!(best(&o, Scope::Vm).unwrap().tier, Tier::Emulation);
        assert!(o.iter().find(|x| x.tier == Tier::Kvm).unwrap().reason.contains("EL0 only"));
        // ARMv6 guest: Pi 0/1 board models only
        let o = plan(&f, Arch::Armv6, "raspi0");
        assert!(o.iter().find(|x| x.tier == Tier::Kvm).unwrap().reason.contains("fixed Raspberry Pi board"));
        // 32-bit kernel not runnable natively: probe says no
        f.aarch32_native = Tri::No;
        f.aarch32_detail = "Exec format error".into();
        assert_eq!(best(&plan(&f, Arch::Armv7, "virt"), Scope::Userland).map(|x| x.tier), None);
    }

    #[test]
    fn arm32_hosts() {
        let mut f = facts(HostKind::Armv7);
        f.aarch32_native = Tri::Yes;
        f.qemu_arm = Some("/q".into());
        let o = plan(&f, Arch::Armv7, "virt");
        assert_eq!(best(&o, Scope::Userland).unwrap().tier, Tier::Native);
        assert!(o.iter().find(|x| x.tier == Tier::Kvm).unwrap().reason.contains("5.7"));
        assert_eq!(best(&o, Scope::Vm).unwrap().tier, Tier::Emulation);
        assert_eq!(plan(&f, Arch::Aarch64, "virt")[0].available, Tri::No);
        let f6 = facts(HostKind::Armv6);
        assert_eq!(plan(&f6, Arch::Armv7, "virt")[0].available, Tri::No);
        assert_eq!(plan(&f6, Arch::Armv6, "virt")[0].available, Tri::Yes);
        // binfmt gives a lightweight userland path
        let mut fx = facts(HostKind::Other);
        fx.binfmt = vec!["qemu-arm".into()];
        assert_eq!(best(&plan(&fx, Arch::Armv7, "virt"), Scope::Userland).unwrap().tier, Tier::Lightweight);
    }

    #[test]
    fn el1_table() {
        assert_eq!(core_aarch32_el1("Cortex-A72"), Tri::Yes);
        assert_eq!(core_aarch32_el1("Cortex-A76"), Tri::No);
        assert_eq!(core_aarch32_el1("Apple M1"), Tri::Unknown);
        assert_eq!(el1_for_host(&["Cortex-A72".into()]), Tri::Yes);
        assert_eq!(el1_for_host(&["Cortex-A53".into(), "Cortex-A76".into()]), Tri::No);
        assert_eq!(el1_for_host(&[]), Tri::Unknown);
    }
}
