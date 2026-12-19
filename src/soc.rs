//! Host SoC / CPU / RAM / GPU / KVM capability detection (Linux & Android hosts).
//! Everything is read from /proc, /sys and the device tree; nothing is guessed.
use crate::sys::{probe_kvm, KvmProbe};
use crate::util::*;
use std::collections::BTreeSet;
use std::fmt;

#[derive(Debug, Clone, Default)]
pub struct CpuInfo {
    pub arch: String,
    pub model_name: Option<String>,
    pub logical_cores: usize,
    pub core_types: Vec<String>,
    pub features: Vec<String>,
    pub max_mhz: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct MemInfo {
    pub total_mb: u64,
    pub available_mb: u64,
}

#[derive(Debug, Clone, Default)]
pub struct GpuInfo {
    pub card: String,
    pub driver: Option<String>,
    pub name: String,
    pub render_node: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SocInfo {
    pub board: Option<String>,
    pub compatible: Vec<String>,
    pub soc: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct HostInfo {
    pub kernel: String,
    pub is_android: bool,
    pub cpu: CpuInfo,
    pub mem: MemInfo,
    pub gpus: Vec<GpuInfo>,
    pub soc: SocInfo,
    pub kvm: KvmProbe,
}

impl HostInfo {
    pub fn detect() -> HostInfo {
        let cpu = parse_cpuinfo(&read_to_string_opt("/proc/cpuinfo").unwrap_or_default(), std::env::consts::ARCH);
        let mut cpu = cpu;
        cpu.logical_cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(cpu.logical_cores.max(1));
        cpu.max_mhz = read_to_string_opt("/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|khz| khz / 1000);
        let board = std::fs::read("/proc/device-tree/model").ok().map(|b| fixed_str(&b)).filter(|s| !s.is_empty());
        let compatible: Vec<String> = std::fs::read("/proc/device-tree/compatible")
            .map(|b| b.split(|&c| c == 0).filter(|s| !s.is_empty()).map(|s| String::from_utf8_lossy(s).into_owned()).collect())
            .unwrap_or_default();
        let soc = soc_from_compatible(&compatible).map(String::from);
        HostInfo {
            kernel: read_to_string_opt("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string(),
            is_android: std::env::var_os("ANDROID_ROOT").is_some() || std::path::Path::new("/system/build.prop").exists(),
            cpu,
            mem: parse_meminfo(&read_to_string_opt("/proc/meminfo").unwrap_or_default()),
            gpus: detect_gpus(),
            soc: SocInfo { board, compatible, soc },
            kvm: probe_kvm(),
        }
    }

    pub fn is_aarch64(&self) -> bool {
        self.cpu.arch == "aarch64"
    }

    /// Hardware virtualization usable for an AArch64 guest: needs an AArch64 host AND KVM.
    pub fn kvm_usable_for_aarch64(&self) -> Result<(), String> {
        if !self.is_aarch64() {
            return Err(format!("host is {}, hardware acceleration of an AArch64 guest needs an AArch64 host", self.cpu.arch));
        }
        if !self.kvm.present || !self.kvm.accessible {
            return Err(self.kvm.error.clone().unwrap_or_else(|| "KVM unavailable".into()));
        }
        if self.kvm.create_vm_ok == Some(false) {
            return Err(self.kvm.error.clone().unwrap_or_else(|| "KVM_CREATE_VM failed".into()));
        }
        match self.kvm.api_version {
            Some(12) | None => Ok(()),
            Some(v) => Err(format!("unsupported KVM API version {} (expected 12)", v)),
        }
    }
}

pub fn arm_core_name_pub(implementer: u32, part: u32) -> Option<&'static str> {
    arm_core_name(implementer, part)
}

fn arm_core_name(implementer: u32, part: u32) -> Option<&'static str> {
    if implementer != 0x41 {
        return None;
    }
    Some(match part {
        0xb02 => "ARM11 MPCore",
        0xb36 => "ARM1136",
        0xb56 => "ARM1156",
        0xb76 => "ARM1176",
        0xc05 => "Cortex-A5",
        0xc07 => "Cortex-A7",
        0xc08 => "Cortex-A8",
        0xc09 => "Cortex-A9",
        0xc0d => "Cortex-A12",
        0xc0e => "Cortex-A17",
        0xc0f => "Cortex-A15",
        0xd03 => "Cortex-A53",
        0xd04 => "Cortex-A35",
        0xd05 => "Cortex-A55",
        0xd07 => "Cortex-A57",
        0xd08 => "Cortex-A72",
        0xd09 => "Cortex-A73",
        0xd0a => "Cortex-A75",
        0xd0b => "Cortex-A76",
        0xd0c => "Neoverse-N1",
        0xd0d => "Cortex-A77",
        0xd40 => "Neoverse-V1",
        0xd41 => "Cortex-A78",
        0xd44 => "Cortex-X1",
        0xd46 => "Cortex-A510",
        0xd47 => "Cortex-A710",
        0xd48 => "Cortex-X2",
        0xd49 => "Neoverse-N2",
        0xd4d => "Cortex-A715",
        0xd4e => "Cortex-X3",
        _ => return None,
    })
}

fn hex(s: &str) -> u32 {
    u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).unwrap_or(0)
}

pub fn parse_cpuinfo(text: &str, arch: &str) -> CpuInfo {
    let mut c = CpuInfo { arch: arch.to_string(), ..Default::default() };
    let (mut imp, mut types) = (0u32, BTreeSet::new());
    let mut procs = 0usize;
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        let (k, v) = (k.trim(), v.trim());
        match k {
            "processor" => procs += 1,
            "model name" | "Hardware" | "Model" if c.model_name.is_none() || k == "Model" => {
                if k == "Model" || c.model_name.is_none() {
                    c.model_name = Some(v.to_string());
                }
            }
            "Features" | "flags" if c.features.is_empty() => c.features = v.split_whitespace().map(String::from).collect(),
            "CPU implementer" => imp = hex(v),
            "CPU part" => {
                let part = hex(v);
                types.insert(arm_core_name(imp, part).map(String::from).unwrap_or(format!("implementer {:#x} part {:#x}", imp, part)));
            }
            _ => {}
        }
    }
    c.logical_cores = procs;
    c.core_types = types.into_iter().collect();
    c
}

pub fn parse_meminfo(text: &str) -> MemInfo {
    let kb = |key: &str| {
        text.lines()
            .find(|l| l.starts_with(key))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
    };
    MemInfo { total_mb: kb("MemTotal:") / 1024, available_mb: kb("MemAvailable:") / 1024 }
}

pub fn soc_from_compatible(compat: &[String]) -> Option<&'static str> {
    const TABLE: &[(&str, &str)] = &[
        ("brcm,bcm2712", "Broadcom BCM2712 (Raspberry Pi 5, 4x Cortex-A76)"),
        ("brcm,bcm2711", "Broadcom BCM2711 (Raspberry Pi 4, 4x Cortex-A72)"),
        ("brcm,bcm2837", "Broadcom BCM2837 (Raspberry Pi 3, 4x Cortex-A53)"),
        ("brcm,bcm2710", "Broadcom BCM2710 (Raspberry Pi 3/Zero 2, Cortex-A53)"),
        ("rockchip,rk3588", "Rockchip RK3588 (4x A76 + 4x A55)"),
        ("rockchip,rk3399", "Rockchip RK3399 (2x A72 + 4x A53)"),
        ("rockchip,rk3568", "Rockchip RK3568 (4x A55)"),
        ("allwinner,sun50i-h618", "Allwinner H618 (4x Cortex-A53)"),
        ("allwinner,sun50i-h616", "Allwinner H616 (4x Cortex-A53)"),
        ("allwinner,sun50i-h6", "Allwinner H6 (4x Cortex-A53)"),
        ("allwinner,sun50i-a64", "Allwinner A64 (4x Cortex-A53)"),
        ("amlogic,", "Amlogic SoC"),
        ("allwinner,", "Allwinner SoC"),
        ("qcom,", "Qualcomm SoC"),
        ("mediatek,", "MediaTek SoC"),
        ("apple,", "Apple Silicon"),
        ("nvidia,tegra", "NVIDIA Tegra"),
        ("fsl,imx8", "NXP i.MX8"),
        ("ti,am62", "TI AM62x"),
    ];
    for c in compat {
        for (p, name) in TABLE {
            if c.starts_with(p) {
                return Some(name);
            }
        }
    }
    None
}

pub fn gpu_from_uevent(card: &str, uevent: &str, render_node: bool) -> GpuInfo {
    let get = |k: &str| uevent.lines().find_map(|l| l.strip_prefix(k)).map(|s| s.trim().to_string());
    let driver = get("DRIVER=");
    let pci = get("PCI_ID=");
    let compat = get("OF_COMPATIBLE_0=");
    let name = match driver.as_deref().unwrap_or("") {
        "vc4" | "vc4-drm" | "v3d" => "Broadcom VideoCore (VC4/V3D)",
        "panfrost" | "panthor" | "mali" => "ARM Mali",
        "msm" | "msm_drm" => "Qualcomm Adreno",
        "etnaviv" => "Vivante GC",
        "lima" => "ARM Mali (Utgard)",
        "asahi" | "apple" => "Apple AGX",
        "nouveau" | "nvidia" => "NVIDIA",
        "amdgpu" | "radeon" => "AMD",
        "i915" | "xe" => "Intel",
        "virtio_gpu" | "virtio-pci" => "virtio-gpu (virtual)",
        _ => "unidentified GPU/display controller",
    };
    let mut n = name.to_string();
    if let Some(p) = pci {
        n.push_str(&format!(" [pci {}]", p));
    } else if let Some(c) = compat {
        n.push_str(&format!(" [{}]", c));
    }
    GpuInfo { card: card.to_string(), driver, name: n, render_node }
}

fn detect_gpus() -> Vec<GpuInfo> {
    let mut out = Vec::new();
    let render = std::fs::read_dir("/dev/dri")
        .map(|d| d.flatten().any(|e| e.file_name().to_string_lossy().starts_with("renderD")))
        .unwrap_or(false);
    if let Ok(rd) = std::fs::read_dir("/sys/class/drm") {
        let mut cards: Vec<String> = rd
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("card") && n[4..].chars().all(|c| c.is_ascii_digit()))
            .collect();
        cards.sort();
        for c in cards {
            let ue = read_to_string_opt(&format!("/sys/class/drm/{}/device/uevent", c)).unwrap_or_default();
            out.push(gpu_from_uevent(&c, &ue, render));
        }
    }
    out
}

impl fmt::Display for HostInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Host kernel : {}{}", self.kernel, if self.is_android { " (Android)" } else { "" })?;
        writeln!(f, "Host arch   : {}", self.cpu.arch)?;
        if let Some(b) = &self.soc.board {
            writeln!(f, "Board       : {}", b)?;
        }
        if let Some(s) = &self.soc.soc {
            writeln!(f, "SoC         : {}", s)?;
        } else if !self.soc.compatible.is_empty() {
            writeln!(f, "SoC (dt)    : {}", self.soc.compatible.join(", "))?;
        }
        writeln!(f, "CPU         : {}", self.cpu.model_name.as_deref().unwrap_or("unknown"))?;
        writeln!(f, "Cores       : {} logical{}", self.cpu.logical_cores, self.cpu.max_mhz.map(|m| format!(", max {} MHz", m)).unwrap_or_default())?;
        if !self.cpu.core_types.is_empty() {
            writeln!(f, "Core types  : {}{}", self.cpu.core_types.join(", "), if self.cpu.core_types.len() > 1 { " (heterogeneous)" } else { "" })?;
        }
        if self.is_aarch64() {
            let has = |n: &str| self.cpu.features.iter().any(|x| x == n);
            let flags: Vec<String> = [("atomics", "LSE"), ("sve", "SVE"), ("sve2", "SVE2"), ("paca", "PAuth"), ("bti", "BTI"), ("mte", "MTE"), ("aes", "AES"), ("sha2", "SHA2"), ("crc32", "CRC32")]
                .iter()
                .map(|(k, n)| format!("{}={}", n, if has(k) { "yes" } else { "no" }))
                .collect();
            writeln!(f, "ARM features: {}", flags.join(" "))?;
        }
        writeln!(f, "RAM         : {} MiB total, {} MiB available", self.mem.total_mb, self.mem.available_mb)?;
        if self.gpus.is_empty() {
            writeln!(f, "GPU         : none detected via DRM")?;
        }
        for g in &self.gpus {
            writeln!(f, "GPU         : {} ({}) driver={} render-node={}", g.name, g.card, g.driver.as_deref().unwrap_or("?"), g.render_node)?;
        }
        write!(f, "KVM         : ")?;
        if self.kvm.accessible {
            write!(f, "usable (API {}, max vCPUs {})", self.kvm.api_version.map(|v| v.to_string()).unwrap_or("?".into()), self.kvm.max_vcpus.map(|v| v.to_string()).unwrap_or("?".into()))?;
        } else {
            write!(f, "NOT usable - {}", self.kvm.error.as_deref().unwrap_or("unknown"))?;
        }
        writeln!(f)?;
        match self.kvm_usable_for_aarch64() {
            Ok(()) => writeln!(f, "AArch64 VM  : hardware-accelerated (KVM) possible"),
            Err(e) => writeln!(f, "AArch64 VM  : software emulation only (TCG, slow) - {}", e),
        }?;
        writeln!(f, "GPU for VM  : no host GPU passthrough/acceleration in 0.1 (guest gets software virtio-gpu at most)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const PI4: &str = "processor\t: 0\nBogoMIPS\t: 108.00\nFeatures\t: fp asimd evtstrm crc32 cpuid\nCPU implementer\t: 0x41\nCPU architecture: 8\nCPU variant\t: 0x0\nCPU part\t: 0xd08\nCPU revision\t: 3\n\nprocessor\t: 1\nCPU implementer\t: 0x41\nCPU part\t: 0xd08\n\nHardware\t: BCM2835\nModel\t\t: Raspberry Pi 4 Model B Rev 1.4\n";
    #[test]
    fn pi4_cpuinfo() {
        let c = parse_cpuinfo(PI4, "aarch64");
        assert_eq!(c.logical_cores, 2);
        assert_eq!(c.core_types, vec!["Cortex-A72"]);
        assert_eq!(c.model_name.as_deref(), Some("Raspberry Pi 4 Model B Rev 1.4"));
        assert!(c.features.contains(&"crc32".to_string()));
    }
    #[test]
    fn meminfo() {
        let m = parse_meminfo("MemTotal:  8192000 kB\nMemFree: 1 kB\nMemAvailable: 4096000 kB\n");
        assert_eq!((m.total_mb, m.available_mb), (8000, 4000));
    }
    #[test]
    fn soc_table() {
        assert!(soc_from_compatible(&["raspberrypi,4-model-b".into(), "brcm,bcm2711".into()]).unwrap().contains("Raspberry Pi 4"));
        assert!(soc_from_compatible(&["foo,bar".into()]).is_none());
    }
    #[test]
    fn gpu_uevent() {
        let g = gpu_from_uevent("card0", "DRIVER=vc4-drm\nOF_COMPATIBLE_0=brcm,bcm2711-vc5\n", true);
        assert!(g.name.contains("VideoCore"));
    }
}
