//! CPU / RAM management: what a guest machine can have, what the host can spare, and what ArmBox
//! allocates by default. Enforcement is by the VMM (`-smp` / `-m`); ArmBox 0.3 does not use cgroups.
use crate::image::Arch;
use crate::soc::HostInfo;

/// A fixed-hardware QEMU Raspberry Pi board model.
#[derive(Debug, Clone, Copy)]
pub struct RaspiSpec {
    pub machine: &'static str,
    pub cpus: u32,
    pub mem_mb: u64,
    pub arch: &'static str,
    pub core: &'static str,
    /// Device trees (names on a Pi boot partition) usable with this board, best first.
    pub dtbs: &'static [&'static str],
    /// Pi kernel file names for this board, best first.
    pub kernels: &'static [&'static str],
}

/// CPU/RAM figures are from QEMU's raspi documentation; the dtb/kernel names are Pi OS file names
/// (their pairing with QEMU's boards is NOT verified by a real boot).
pub const RASPI: [RaspiSpec; 5] = [
    RaspiSpec { machine: "raspi0", cpus: 1, mem_mb: 512, arch: "armv6", core: "ARM1176JZF-S", dtbs: &["bcm2708-rpi-zero.dtb", "bcm2708-rpi-zero-w.dtb", "bcm2708-rpi-b.dtb"], kernels: &["kernel.img"] },
    RaspiSpec { machine: "raspi1ap", cpus: 1, mem_mb: 512, arch: "armv6", core: "ARM1176JZF-S", dtbs: &["bcm2708-rpi-b-plus.dtb", "bcm2708-rpi-b.dtb"], kernels: &["kernel.img"] },
    RaspiSpec { machine: "raspi2b", cpus: 4, mem_mb: 1024, arch: "armv7", core: "Cortex-A7", dtbs: &["bcm2709-rpi-2-b.dtb", "bcm2710-rpi-3-b.dtb"], kernels: &["kernel7.img", "kernel7l.img"] },
    RaspiSpec { machine: "raspi3ap", cpus: 4, mem_mb: 512, arch: "aarch64", core: "Cortex-A53", dtbs: &["bcm2710-rpi-3-b-plus.dtb", "bcm2710-rpi-3-b.dtb", "bcm2837-rpi-3-b.dtb"], kernels: &["kernel8.img"] },
    RaspiSpec { machine: "raspi3b", cpus: 4, mem_mb: 1024, arch: "aarch64", core: "Cortex-A53", dtbs: &["bcm2710-rpi-3-b-plus.dtb", "bcm2710-rpi-3-b.dtb", "bcm2837-rpi-3-b.dtb"], kernels: &["kernel8.img"] },
];

pub fn raspi_spec(machine: &str) -> Option<&'static RaspiSpec> {
    RASPI.iter().find(|s| s.machine == machine)
}
pub fn is_raspi(machine: &str) -> bool {
    raspi_spec(machine).is_some()
}

/// Config-level name of an architecture ("aarch64" | "armv7" | "armv6"); generic 32-bit maps to armv7.
pub fn arch_key(a: Arch) -> &'static str {
    match a {
        Arch::Aarch64 => "aarch64",
        Arch::Armv6 => "armv6",
        _ => "armv7",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alloc {
    pub cpus: u32,
    pub memory_mb: u64,
    pub notes: Vec<String>,
}

/// Decides vCPUs and RAM. `default_mem` is the guest-type default (e.g. 1024 for kernel boots).
/// Defaults never exceed what the host can spare; explicit requests are validated, never silently changed.
pub fn recommend(host: &HostInfo, arch_key: &str, machine: &str, req_cpus: Option<u32>, req_mem: Option<u64>, default_mem: u64) -> Result<Alloc, String> {
    let mut notes = Vec::new();
    if let Some(r) = raspi_spec(machine) {
        if r.arch != arch_key {
            return Err(format!("machine {} emulates an {} board, the guest is {}", machine, r.arch, arch_key));
        }
        if req_cpus.map(|c| c != r.cpus).unwrap_or(false) || req_mem.map(|m| m != r.mem_mb).unwrap_or(false) {
            return Err(format!("machine {} has fixed hardware: {} CPU(s) / {} MiB (requested {} / {})", machine, r.cpus, r.mem_mb, req_cpus.map(|c| c.to_string()).unwrap_or("-".into()), req_mem.map(|m| m.to_string()).unwrap_or("-".into())));
        }
        notes.push(format!("{} has fixed hardware: {} x {} / {} MiB", machine, r.cpus, r.core, r.mem_mb));
        return Ok(Alloc { cpus: r.cpus, memory_mb: r.mem_mb, notes });
    }
    let arm32 = arch_key != "aarch64";
    let max_cpus: u32 = if arm32 { 8 } else { 255 };
    let host_cores = host.cpu.logical_cores.max(1) as u32;
    let cpus = match req_cpus {
        Some(0) => return Err("vCPU count must be at least 1".into()),
        Some(c) if c > max_cpus => return Err(format!("{} vCPUs requested; the {} 'virt' machine supports at most {} (GICv2 limit for 32-bit guests)", c, arch_key, max_cpus)),
        Some(c) => {
            if c > host_cores {
                notes.push(format!("{} vCPUs exceed the {} host cores: guest CPUs will be time-sliced", c, host_cores));
            }
            c
        }
        None => {
            let c = 2.min(host_cores);
            if c < 2 {
                notes.push("single-core host: 1 vCPU".into());
            }
            c
        }
    };
    let (total, avail) = (host.mem.total_mb, host.mem.available_mb);
    let memory_mb = match req_mem {
        Some(m) if m < 64 => return Err("memory must be at least 64 MiB".into()),
        Some(m) if total > 0 && m > total => return Err(format!("{} MiB requested but the host has only {} MiB", m, total)),
        Some(m) => {
            if avail > 0 && m > avail {
                notes.push(format!("{} MiB exceeds the {} MiB currently available on the host", m, avail));
            }
            if arm32 && m > 3072 {
                notes.push(format!("{} MiB for a 32-bit guest: kernels without LPAE/highmem use at most ~3 GiB", m));
            }
            m
        }
        None => {
            // leave at least half of the available RAM to the host, never go below 128 MiB
            let cap = if avail > 0 { (avail / 2).max(128) } else { default_mem };
            let m = default_mem.min(cap);
            if m < default_mem {
                notes.push(format!("default memory reduced from {} to {} MiB to leave RAM for the host ({} MiB available)", default_mem, m, avail));
            }
            m
        }
    };
    Ok(Alloc { cpus, memory_mb, notes })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn host(cores: usize, total: u64, avail: u64) -> HostInfo {
        let mut h = HostInfo::default();
        h.cpu.logical_cores = cores;
        h.mem.total_mb = total;
        h.mem.available_mb = avail;
        h
    }
    #[test]
    fn defaults_follow_host() {
        let a = recommend(&host(8, 8192, 6000), "aarch64", "virt", None, None, 2048).unwrap();
        assert_eq!((a.cpus, a.memory_mb), (2, 2048));
        let a = recommend(&host(1, 512, 300), "armv7", "virt", None, None, 1024).unwrap();
        assert_eq!((a.cpus, a.memory_mb), (1, 150), "small board: half of available RAM");
        assert!(a.notes.iter().any(|n| n.contains("reduced")));
    }
    #[test]
    fn explicit_requests_validated() {
        let h = host(4, 2048, 1500);
        assert!(recommend(&h, "armv7", "virt", Some(9), None, 1024).unwrap_err().contains("at most 8"));
        assert!(recommend(&h, "aarch64", "virt", None, Some(4096), 1024).unwrap_err().contains("host has only"));
        assert!(recommend(&h, "aarch64", "virt", Some(0), None, 1024).is_err());
        let a = recommend(&h, "aarch64", "virt", Some(6), Some(1800), 1024).unwrap();
        assert!(a.notes.len() == 2, "{:?}", a.notes);
        let a = recommend(&host(2, 8192, 8000), "armv7", "virt", None, Some(3500), 1024).unwrap();
        assert!(a.notes.iter().any(|n| n.contains("LPAE")));
    }
    #[test]
    fn raspi_boards_are_fixed() {
        let h = host(4, 4096, 3000);
        let a = recommend(&h, "armv6", "raspi0", None, None, 1024).unwrap();
        assert_eq!((a.cpus, a.memory_mb), (1, 512));
        assert!(recommend(&h, "armv6", "raspi0", Some(2), None, 1024).unwrap_err().contains("fixed hardware"));
        assert!(recommend(&h, "armv7", "raspi0", None, None, 1024).unwrap_err().contains("armv6 board"));
        assert_eq!(raspi_spec("raspi2b").unwrap().cpus, 4);
        assert!(raspi_spec("virt").is_none());
    }
}
