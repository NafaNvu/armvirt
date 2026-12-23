//! QEMU backend: `qemu-system-aarch64` with a minimal device set (`-nodefaults`).
//! Machines: `virt` (generic; KVM on AArch64 hosts, TCG elsewhere; UEFI or direct-kernel boot) and
//! Raspberry Pi boards `raspi0|raspi1ap|raspi2b|raspi3ap|raspi3b` (TCG only; Pi kernels with their own device tree).
//! 0.3 adds 32-bit ARM guests (ARMv6 on raspi0/raspi1ap, ARMv7 on raspi2b or `virt`).
use super::*;
use crate::uefi;

pub struct Qemu;

/// Standard locations of AArch64 UEFI firmware (edk2/AAVMF).
pub const FIRMWARE_CANDIDATES: &[&str] = &[
    "/usr/share/AAVMF/AAVMF_CODE.fd",
    "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd",
    "/usr/share/edk2/aarch64/QEMU_EFI.fd",
    "/usr/share/edk2/aarch64/QEMU_EFI-pflash.raw",
    "/usr/share/qemu/edk2-aarch64-code.fd",
    "/usr/share/edk2-ovmf/aarch64/QEMU_EFI.fd",
    "/opt/homebrew/share/qemu/edk2-aarch64-code.fd",
];

pub fn find_firmware() -> Option<PathBuf> {
    std::env::var_os("ARMBOX_FIRMWARE")
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .or_else(|| FIRMWARE_CANDIDATES.iter().map(PathBuf::from).find(|p| p.is_file()))
}

/// QEMU binary for a guest architecture: `qemu-system-arm` for 32-bit guests when installed, otherwise the
/// AArch64 binary (it also emulates the 32-bit machines; `qemu-system-arm` is deprecated since QEMU 8.0).
pub fn binary_for(arch: &str, aarch64_bin: &Path) -> PathBuf {
    if arch != "aarch64" {
        if let Some(p) = env_or_path("ARMBOX_QEMU_ARM", "qemu-system-arm") {
            return p;
        }
    }
    aarch64_bin.to_path_buf()
}

pub fn qemu_img() -> Option<PathBuf> {
    env_or_path("ARMBOX_QEMU_IMG", "qemu-img")
}

/// QEMU option values treat ',' as a separator; a literal comma is written ",,".
fn esc(p: &Path) -> String {
    p.display().to_string().replace(',', ",,")
}

pub fn parse_accels(help: &str) -> Vec<String> {
    help.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.to_ascii_lowercase().starts_with("accelerators"))
        .map(String::from)
        .collect()
}

/// "QEMU emulator version 9.0.2 (Debian ...)" -> (9, 0, 2)
pub fn parse_version(line: &str) -> Option<(u32, u32, u32)> {
    let i = line.find("version ")? + 8;
    let mut it = line[i..].split(|c: char| !c.is_ascii_digit() && c != '.').next()?.split('.');
    Some((it.next()?.parse().ok()?, it.next().and_then(|x| x.parse().ok()).unwrap_or(0), it.next().and_then(|x| x.parse().ok()).unwrap_or(0)))
}

/// Capabilities of the installed QEMU build, from its own `-machine/-cpu/-device help`.
#[derive(Debug, Clone, Default)]
pub struct QemuCaps {
    pub machines: Vec<String>,
    pub cpus: Vec<String>,
    pub devices: Vec<String>,
}

pub fn parse_machine_help(t: &str) -> Vec<String> {
    t.lines().filter(|l| !l.trim().is_empty() && !l.starts_with("Supported")).filter_map(|l| l.split_whitespace().next()).map(String::from).collect()
}
pub fn parse_cpu_help(t: &str) -> Vec<String> {
    t.lines().filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with("Available") && !l.starts_with("Recognized")).filter_map(|l| l.split_whitespace().next()).map(String::from).collect()
}
/// `-device help` prints entries like: name "virtio-blk-pci", bus PCI, alias "virtio-blk"
pub fn parse_device_help(t: &str) -> Vec<String> {
    let mut v = Vec::new();
    for l in t.lines() {
        if let Some(i) = l.find("name \"") {
            if let Some(n) = l[i + 6..].split('"').next() {
                v.push(n.to_string());
            }
        }
    }
    v
}

pub fn probe_capabilities(bin: &Path) -> QemuCaps {
    QemuCaps {
        machines: run_capture(bin, &["-machine", "help"]).map(|t| parse_machine_help(&t)).unwrap_or_default(),
        cpus: run_capture(bin, &["-cpu", "help"]).map(|t| parse_cpu_help(&t)).unwrap_or_default(),
        devices: run_capture(bin, &["-device", "help"]).map(|t| parse_device_help(&t)).unwrap_or_default(),
    }
}

/// Devices the generated command line needs for a configuration.
pub fn required_devices(c: &VmConfig) -> Vec<&'static str> {
    let mut d = Vec::new();
    if crate::resources::is_raspi(&c.machine) {
        if c.net == "user" {
            d.push("usb-net");
        }
        return d;
    }
    if c.disk.is_some() {
        d.push("virtio-blk-pci");
    }
    if c.cdrom.is_some() {
        d.extend(["virtio-scsi-pci", "scsi-cd"]);
    }
    if c.net == "user" {
        d.push("virtio-net-pci");
    }
    d.push("virtio-rng-pci");
    if c.balloon {
        d.push("virtio-balloon-pci");
    }
    // virgl/venus/auto are checked (with reasons) by gfx::plan_gpu against this QEMU's own device list
    if c.graphics && c.gpu == "2d" {
        d.extend(["virtio-gpu-pci", "qemu-xhci", "usb-kbd", "usb-tablet"]);
    }
    d
}

impl Backend for Qemu {
    fn name(&self) -> &'static str {
        "qemu"
    }
    fn caps(&self) -> Caps {
        Caps { firmware_boot: true, direct_kernel: true, qcow2: true, graphics: true, user_net: true, software_emulation: true, hardware_accel: true, raspi_machine: true, qmp: true, arm32: true }
    }
    fn probe(&self, host: &HostInfo) -> Status {
        let mut st = Status { name: "qemu", binary: None, version: None, usable_accel: vec![], notes: vec![], flags: vec![], verified_cmdline: false };
        let Some(bin) = env_or_path("ARMBOX_QEMU", "qemu-system-aarch64") else {
            st.notes.push("qemu-system-aarch64 not found in PATH (set ARMBOX_QEMU to override)".into());
            return st;
        };
        st.version = run_capture(&bin, &["--version"]).and_then(|s| s.lines().next().map(String::from));
        if let Some((maj, _, _)) = st.version.as_deref().and_then(parse_version) {
            if maj < 7 {
                st.notes.push(format!("QEMU {} is older than the recommended 7.0", maj));
            }
        }
        let accels = run_capture(&bin, &["-accel", "help"]).map(|s| parse_accels(&s)).unwrap_or_default();
        if accels.iter().any(|a| a == "tcg") || accels.is_empty() {
            st.usable_accel.push("tcg".into());
        }
        if accels.iter().any(|a| a == "kvm") && host.kvm_usable_for_aarch64().is_ok() {
            st.usable_accel.push("kvm".into());
        } else if let Err(e) = host.kvm_usable_for_aarch64() {
            st.notes.push(format!("no KVM: {}", e));
        }
        if find_firmware().is_none() {
            st.notes.push("no AArch64 UEFI firmware found (install qemu-efi-aarch64/AAVMF or set ARMBOX_FIRMWARE); only kernel-mode VMs can boot".into());
        }
        if qemu_img().is_none() {
            st.notes.push("qemu-img not found: disk images will be full copies instead of qcow2 overlays".into());
        }
        st.binary = Some(bin);
        st
    }

    fn plan_with(&self, c: &VmConfig, host: &HostInfo, st: &Status, vm_dir: &Path, po: &PlanOpts) -> Result<LaunchPlan, String> {
        let spec = crate::resources::raspi_spec(&c.machine);
        let raspi = spec.is_some();
        let arm32 = c.arch != "aarch64";
        let (accel, mut warnings) = if raspi {
            if c.accel == "kvm" {
                return Err(format!("accel=kvm requested but unavailable: the {} machine is software-emulated only", c.machine));
            }
            if !st.usable_accel.iter().any(|a| a == "tcg") {
                return Err(format!("qemu build has no TCG: cannot emulate {}", c.machine));
            }
            ("tcg".to_string(), vec![format!("{} machine is TCG-only (software emulation): slow, but boots Raspberry Pi kernels with their own device tree", c.machine)])
        } else {
            resolve_accel_for(&c.accel, host, st, &c.arch, &c.machine)?
        };
        // 0.4: virtual GPU plan (needs the machine option for venus, so it is computed first)
        let gpu_plan = if raspi {
            None
        } else {
            let needs_probe = matches!(c.gpu.as_str(), "virgl" | "venus" | "auto");
            let (gi, qc) = if needs_probe {
                let bin = st.binary.as_ref().ok_or("qemu binary missing")?;
                (crate::gfx::detect(), crate::gfx::probe_qemu_gfx(bin, st.version.as_deref().and_then(parse_version)))
            } else {
                Default::default()
            };
            let win = std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some();
            Some(crate::gfx::plan_gpu(&c.gpu, c.graphics, c.memory_mb, &gi, &qc, win)?)
        };
        let mut a: Vec<String> = Vec::new();
        let mut push = |xs: &[&str]| a.extend(xs.iter().map(|s| s.to_string()));
        push(&["-name", &c.name, "-nodefaults"]);
        if let Some(d) = std::env::var_os("ARMBOX_QEMU_DATA").map(PathBuf::from).filter(|d| d.is_dir()) {
            // a bundled QEMU (Android app) keeps keymaps/option ROMs outside its compiled-in prefix
            push(&["-L", &d.display().to_string()]);
        }
        push(&["-machine"]);
        if raspi {
            push(&[&format!("{},accel=tcg", c.machine), "-m", &c.memory_mb.to_string()]);
        } else {
            let cpu = match (c.cpu_model.as_str(), accel.as_str(), arm32) {
                ("auto", "kvm", false) => "host".to_string(),
                ("auto", "kvm", true) => "host,aarch64=off".to_string(),
                ("auto", _, false) => "cortex-a72".to_string(),
                ("auto", _, true) => "cortex-a15".to_string(),
                (m, "kvm", true) if !m.contains("aarch64=off") => format!("{},aarch64=off", m),
                (m, _, _) => m.to_string(),
            };
            if accel == "kvm" && !cpu.starts_with("host") {
                warnings.push(format!("cpu_model '{}' with KVM: guest sees a different CPU than host; 'host' is the only fully supported model", cpu));
            }
            // 32-bit guests: GICv2 (max 8 vCPUs) is the interrupt controller 32-bit Linux kernels support everywhere
            let gic = if arm32 { "2" } else { "max" };
            let mopts = gpu_plan.as_ref().map(|g| g.machine_opts.clone()).unwrap_or_default();
            push(&[&format!("virt,accel={},gic-version={}{}", accel, gic, mopts)]);
            push(&["-cpu", &cpu, "-smp", &c.cpus.to_string(), "-m", &c.memory_mb.to_string()]);
            if arm32 {
                warnings.push(format!("32-bit ARM guest on 'virt' ({}): the kernel must be built with virtio-mmio/PCI, PL011 and GICv2 support; this command line has not been run against a real QEMU by ArmBox", if accel == "kvm" { "KVM, unconfirmed on this host class" } else { "TCG, Cortex-A15" }));
            }
        }

        // Serial console on stdio, mirrored to serial.log (diagnostics); QEMU monitor muxed on Ctrl-A c.
        let serial_log = vm_dir.join("serial.log");
        push(&["-chardev", &format!("stdio,id=ser0,mux=on,signal=off,logfile={}", esc(&serial_log)), "-serial", "chardev:ser0", "-mon", "chardev=ser0,mode=readline"]);
        if raspi {
            // second UART (mini-UART) -> file, so a kernel that picks it still leaves a trace
            let l1 = vm_dir.join("serial-uart1.log");
            push(&["-chardev", &format!("file,id=ser1,path={}", esc(&l1)), "-serial", "chardev:ser1"]);
        }
        if let Some(q) = &po.qmp {
            push(&["-qmp", &format!("unix:{},server,nowait", esc(q))]);
        }
        if po.paused {
            push(&["-S"]);
        }

        if let Some(g) = &gpu_plan {
            let mut gargs = g.args.clone();
            if let Some(sz) = c.extras.display {
                if !crate::integ::apply_display(&mut gargs, sz) {
                    warnings.push(format!("display {}x{}: applies to virtio-gpu only (this graphics mode has none)", sz.0, sz.1));
                }
            }
            let v: Vec<&str> = gargs.iter().map(String::as_str).collect();
            push(&v);
            if let Some(port) = c.extras.vnc {
                push(&["-display", "none", "-vnc", &format!("127.0.0.1:{}", port - 5900)]);
            } else if let Some(d) = &g.display {
                let v: Vec<&str> = d.iter().map(String::as_str).collect();
                push(&v);
            }
            for w in &g.warnings {
                warnings.push(w.clone());
            }
        } else {
            if c.graphics {
                warnings.push(format!("graphics ignored on {}", c.machine));
            }
            match c.extras.vnc {
                Some(port) => push(&["-display", "none", "-vnc", &format!("127.0.0.1:{}", port - 5900)]),
                None => push(&["-display", "none"]),
            }
        }

        match c.boot_mode.as_str() {
            "firmware" => {
                let fw = c.firmware.clone().filter(|p| p.is_file()).or_else(find_firmware).ok_or("UEFI firmware not found: install qemu-efi-aarch64 / edk2-aarch64 (AAVMF) or set ARMBOX_FIRMWARE / firmware= in vm.conf")?;
                let info = uefi::inspect_firmware(&fw)?;
                if !info.aarch64_plausible {
                    return Err(format!("{} does not look like AArch64 UEFI firmware (first instruction is not an AArch64 branch); an x86 OVMF file?", fw.display()));
                }
                if c.firmware_mode == "bios" {
                    push(&["-bios", &fw.display().to_string()]);
                    warnings.push("UEFI variables are not persisted (firmware_mode=bios)".into());
                } else {
                    let (code_copy, vars) = uefi::vm_paths(vm_dir);
                    let code = if info.size == uefi::PFLASH_SIZE { fw.clone() } else { code_copy };
                    push(&["-drive", &format!("if=pflash,format=raw,unit=0,readonly=on,file={}", esc(&code)), "-drive", &format!("if=pflash,format=raw,unit=1,file={}", esc(&vars))]);
                }
            }
            "kernel" => {
                let k = c.kernel.as_ref().ok_or("kernel_mode VM without kernel path")?;
                push(&["-kernel", &k.display().to_string()]);
                if let Some(i) = &c.initrd {
                    push(&["-initrd", &i.display().to_string()]);
                }
                if let Some(d) = &c.dtb {
                    push(&["-dtb", &d.display().to_string()]);
                }
                push(&["-append", &c.cmdline]);
            }
            _ => return Err("bad boot_mode".into()),
        }

        if let Some(cd) = &c.cdrom {
            push(&["-device", "virtio-scsi-pci,id=scsi0", "-drive", &format!("if=none,id=cd0,media=cdrom,readonly=on,file={}", esc(cd)), "-device", "scsi-cd,drive=cd0,bootindex=0"]);
        }
        if let Some(d) = &c.disk {
            if raspi {
                push(&["-drive", &format!("file={},if=sd,format={}", esc(d), c.disk_format)]);
            } else {
                // 0.4: I/O profile from the backing storage (io=safe reproduces the 0.3 options exactly)
                let sinfo = crate::storage::detect(d);
                let prof = crate::storage::recommend(&c.io, &sinfo, c.cpus, host.cpu.logical_cores, &c.disk_format)?;
                if c.io != "safe" {
                    for n in &prof.notes {
                        warnings.push(format!("io: {}", n));
                    }
                }
                let (dev_extra, objs) = crate::storage::device_opts(&prof);
                let o: Vec<&str> = objs.iter().map(String::as_str).collect();
                push(&o);
                push(&["-drive", &format!("if=none,id=hd0,format={},file={}{}", c.disk_format, esc(d), crate::storage::drive_opts(&prof)), "-device", &format!("virtio-blk-pci,drive=hd0,bootindex=1{}", dev_extra)]);
            }
        }
        {
            let n = crate::integ::net_args(c, raspi);
            let v: Vec<&str> = n.iter().map(String::as_str).collect();
            push(&v);
        }
        if !raspi {
            push(&["-object", "rng-random,filename=/dev/urandom,id=rng0", "-device", "virtio-rng-pci,rng=rng0"]);
            if c.balloon {
                // deflate-on-oom: the guest may take memory back instead of OOM-killing when ArmBox shrinks it too far
                push(&["-device", "virtio-balloon-pci,id=armbox-balloon,deflate-on-oom=on"]);
            }
        }

        // 0.6: guest-integration devices (shared folders, agent, clipboard, USB, audio, serial channel)
        if !c.extras.is_default() {
            let caps = if raspi { Default::default() } else { crate::integ::probe_qemu(st.binary.as_ref().ok_or("qemu binary missing")?) };
            let ip = crate::integ::qemu_plan(c, vm_dir, raspi, &caps)?;
            a.extend(ip.args);
            warnings.extend(ip.warnings);
        }
        Ok(LaunchPlan { backend: "qemu", program: binary_for(&c.arch, st.binary.as_ref().ok_or("qemu binary missing")?), args: a, accel, serial_log: Some(serial_log), warnings, qmp_socket: po.qmp.clone() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accel_parse() {
        assert_eq!(parse_accels("Accelerators supported in QEMU binary:\ntcg\nkvm\n"), vec!["tcg", "kvm"]);
    }
    #[test]
    fn comma_escape() {
        assert_eq!(esc(Path::new("/a,b/c")), "/a,,b/c");
    }
    #[test]
    fn version_parse() {
        assert_eq!(parse_version("QEMU emulator version 9.0.2 (Debian 1:9.0.2+ds-4)"), Some((9, 0, 2)));
        assert_eq!(parse_version("QEMU emulator version 7.2"), Some((7, 2, 0)));
        assert_eq!(parse_version("garbage"), None);
    }
    #[test]
    fn help_parsers() {
        let m = "Supported machines are:\nraspi3b              Raspberry Pi 3B (revision 1.2)\nvirt                 QEMU 9.0 ARM Virtual Machine (alias of virt-9.0)\nvirt-9.0             QEMU 9.0 ARM Virtual Machine\n";
        assert_eq!(parse_machine_help(m), vec!["raspi3b", "virt", "virt-9.0"]);
        let c = "Available CPUs:\n  a64fx                ARM A64FX\n  cortex-a72           ARM Cortex-A72\n  max                  QEMU 'max' CPU\n";
        assert_eq!(parse_cpu_help(c), vec!["a64fx", "cortex-a72", "max"]);
        let d = "Storage devices:\nname \"virtio-blk-pci\", bus PCI, alias \"virtio-blk\"\nname \"scsi-cd\", bus SCSI\n";
        assert_eq!(parse_device_help(d), vec!["virtio-blk-pci", "scsi-cd"]);
    }
}
