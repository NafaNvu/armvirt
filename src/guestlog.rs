//! Reads what the guest said on its serial console: extracts CPU/RAM facts and classifies
//! boot failures with actionable hints. Pure text analysis - testable without any VM.
use crate::soc::arm_core_name_pub;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sev {
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub sev: Sev,
    pub code: &'static str,
    pub message: String,
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct GuestReport {
    pub kernel_version: Option<String>,
    pub cpus: Option<usize>,
    /// Total RAM the kernel sees, in KiB (the figure after the '/' in "Memory: A/B K available").
    pub mem_total_kb: Option<u64>,
    pub cpu_model: Option<String>,
    pub reached_userspace: bool,
    pub findings: Vec<Finding>,
}

fn find(sev: Sev, code: &'static str, msg: &str, hint: &str) -> Finding {
    Finding { sev, code, message: msg.into(), hint: if hint.is_empty() { None } else { Some(hint.into()) } }
}

fn parse_midr(line: &str) -> Option<String> {
    // "Booting Linux on physical CPU 0x0000000000 [0x410fd083]"
    let i = line.rfind("[0x")? + 3;
    let h = line[i..].split(']').next()?;
    let v = u32::from_str_radix(h, 16).ok()?;
    let (imp, part) = (v >> 24, (v >> 4) & 0xfff);
    Some(arm_core_name_pub(imp, part).map(String::from).unwrap_or(format!("implementer {:#x} part {:#x}", imp, part)))
}

/// `cmdline` is the kernel command line ArmBox passed (used to tailor hints).
pub fn analyze(log: &str, cmdline: &str) -> GuestReport {
    let mut r = GuestReport::default();
    let root_dev = cmdline.split_whitespace().find_map(|t| t.strip_prefix("root=")).unwrap_or("").to_string();
    let virtio_root = root_dev.starts_with("/dev/vd");
    let mmc_root = root_dev.starts_with("/dev/mmcblk");
    let mut seen = std::collections::BTreeSet::new();
    let mut push = |r: &mut GuestReport, f: Finding| {
        if seen.insert(f.code) {
            r.findings.push(f);
        }
    };
    for line in log.lines() {
        let l = line.trim_end_matches('\r');
        if let Some(i) = l.find("Linux version ") {
            r.kernel_version.get_or_insert_with(|| l[i + 14..].split_whitespace().next().unwrap_or("").to_string());
        }
        if l.contains("Booting Linux on physical CPU") && r.cpu_model.is_none() {
            r.cpu_model = parse_midr(l);
        }
        if let Some(i) = l.find("smp: Brought up") {
            // "smp: Brought up 1 node, 4 CPUs"
            let t = &l[i..];
            if let Some(j) = t.find(" CPU") {
                r.cpus = t[..j].split_whitespace().last().and_then(|n| n.parse().ok());
            }
        }
        if let Some(i) = l.find("Memory: ") {
            let t = &l[i + 8..];
            if let (Some(sl), Some(av)) = (t.find('/'), t.find("K available")) {
                if sl < av {
                    r.mem_total_kb = t[sl + 1..av].trim_end_matches('K').trim().parse().ok();
                }
            }
        }
        if l.contains("Run /") && l.contains(" as init process") || l.contains("systemd[1]:") || l.contains(" login:") {
            r.reached_userspace = true;
        }
        // ---- failures
        if l.contains("Cannot open root device") || l.contains("Unable to mount root fs on unknown-block(0,0)") {
            let hint = if virtio_root {
                "The kernel has no driver for the VM's disk (root=/dev/vdX needs virtio-blk + virtio-pci built into the kernel, or an initramfs that loads them). Use a kernel with CONFIG_VIRTIO_BLK=y CONFIG_VIRTIO_PCI=y, pass --initrd with the modules, or (Raspberry Pi OS) recreate the VM with --pi-machine raspi3b."
            } else if mmc_root {
                "The kernel does not see the SD card. Check that the DTB matches the machine and that the SD image size is a power of two (ArmBox pads it automatically)."
            } else {
                "The kernel cannot find its root device; check root= and that the needed storage driver is built in."
            };
            push(&mut r, find(Sev::Error, "root-no-driver", "kernel could not open the root device (unknown-block(0,0): no block driver bound)", hint));
        } else if l.contains("Unable to mount root fs on unknown-block(") {
            push(&mut r, find(Sev::Error, "root-mount-failed", "root device found but the root filesystem could not be mounted", "Check rootfstype= and that the filesystem driver (e.g. ext4) is built in or in the initrd."));
        }
        if l.contains("Waiting for root device") {
            push(&mut r, find(Sev::Warn, "root-waiting", "kernel is waiting for the root device to appear", "If this never completes, the disk driver is missing (see root-no-driver) or root= is wrong."));
        }
        if l.contains("Kernel panic - not syncing") {
            push(&mut r, find(Sev::Error, "kernel-panic", l.trim(), ""));
        }
        if l.contains("Unable to handle kernel") || l.contains("Internal error: Oops") {
            push(&mut r, find(Sev::Error, "kernel-oops", l.trim(), "A kernel bug or a device-tree/machine mismatch; try another machine profile or kernel."));
        }
        if l.contains("No working init found") || l.contains("Failed to execute /init") {
            push(&mut r, find(Sev::Error, "no-init", l.trim(), "The root filesystem has no usable /sbin/init (wrong partition as root?)."));
        }
        if l.contains("Press ESC in") && l.contains("startup.nsh") {
            push(&mut r, find(Sev::Warn, "uefi-shell", "UEFI firmware dropped to the EFI shell countdown: no bootable entry was found", "Check that the ISO/disk has EFI/BOOT/BOOTAA64.EFI and that it is attached (bootindex)."));
        }
        if l.contains("No bootable option or device was found") || l.contains("failed to load Boot") {
            push(&mut r, find(Sev::Error, "uefi-no-boot", l.trim(), "Firmware found nothing to boot. Verify the image with `armbox inspect` and that the boot media is attached."));
        }
        if l.contains("EFI stub: ERROR") {
            push(&mut r, find(Sev::Error, "efi-stub", l.trim(), ""));
        }
        if l.contains("Synchronous External Abort") {
            push(&mut r, find(Sev::Error, "sea", l.trim(), "The guest touched an address the machine does not provide (wrong DTB/machine for this kernel)."));
        }
    }
    if r.kernel_version.is_some() && !r.reached_userspace && r.findings.iter().all(|f| f.sev != Sev::Error) {
        push(&mut r, find(Sev::Info, "no-userspace-yet", "kernel started but userspace was not seen in the captured output", "Boot may still be in progress or the console is on another serial port."));
    }
    r
}

/// Compare guest-reported figures with the VM configuration. Returns mismatch descriptions.
pub fn compare_resources(g: &GuestReport, cpus: u32, memory_mb: u64) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(c) = g.cpus {
        if c != cpus as usize {
            out.push(format!("guest reports {} CPUs, configured {}", c, cpus));
        }
    }
    if let Some(kb) = g.mem_total_kb {
        let want = memory_mb * 1024;
        let tol = want / 50; // 2 %
        if kb + tol < want || kb > want + tol {
            out.push(format!("guest reports {} MiB of RAM, configured {} MiB", kb / 1024, memory_mb));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    const OK: &str = "[    0.000000] Booting Linux on physical CPU 0x0000000000 [0x410fd083]\n[    0.000000] Linux version 6.6.31+rpt-rpi-v8 (serge@raspberrypi.com) (gcc)\n[    0.000000] Memory: 1913592K/2097152K available (13440K kernel code, 2150K rwdata)\n[    0.150000] smp: Brought up 1 node, 4 CPUs\n[    1.2] Run /sbin/init as init process\n";
    #[test]
    fn extracts_facts() {
        let r = analyze(OK, "root=/dev/vda2");
        assert_eq!(r.kernel_version.as_deref(), Some("6.6.31+rpt-rpi-v8"));
        assert_eq!(r.cpus, Some(4));
        assert_eq!(r.mem_total_kb, Some(2097152));
        assert_eq!(r.cpu_model.as_deref(), Some("Cortex-A72"));
        assert!(r.reached_userspace);
        assert!(r.findings.is_empty(), "{:?}", r.findings);
        assert!(compare_resources(&r, 4, 2048).is_empty());
        let m = compare_resources(&r, 2, 1024);
        assert_eq!(m.len(), 2, "{:?}", m);
    }
    #[test]
    fn missing_virtio_is_diagnosed() {
        let log = "[    0.5] VFS: Cannot open root device \"vda2\" or unknown-block(0,0): error -6\n[    0.5] Please append a correct \"root=\" boot option; here are the available partitions:\n[    0.5] Kernel panic - not syncing: VFS: Unable to mount root fs on unknown-block(0,0)\n";
        let r = analyze(log, "root=/dev/vda2 rootwait");
        let codes: Vec<_> = r.findings.iter().map(|f| f.code).collect();
        assert_eq!(codes, vec!["root-no-driver", "kernel-panic"]);
        assert!(r.findings[0].hint.as_ref().unwrap().contains("raspi3b"));
        assert!(!r.reached_userspace);
        let r = analyze(log, "root=/dev/mmcblk0p2");
        assert!(r.findings[0].hint.as_ref().unwrap().contains("SD card"));
    }
    #[test]
    fn uefi_and_misc() {
        let r = analyze("Press ESC in 5 seconds to skip startup.nsh or any other key to continue.\n", "");
        assert_eq!(r.findings[0].code, "uefi-shell");
        let r = analyze("Waiting for root device /dev/vda2...\n", "root=/dev/vda2");
        assert_eq!(r.findings[0].code, "root-waiting");
        let r = analyze("Linux version 6.1 foo\n", "");
        assert_eq!(r.findings[0].code, "no-userspace-yet");
        assert!(analyze("", "").findings.is_empty());
    }
}
