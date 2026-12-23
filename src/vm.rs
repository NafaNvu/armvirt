//! VM lifecycle: create (inspect -> import -> plan boot -> materialise disk/kernel -> vm.conf)
//! and boot (probe host -> select backend -> plan -> launch -> diagnostics).
use crate::backend::{self, qemu, LaunchPlan, PlanOpts};
use crate::bootcheck::{self, Tri};
use crate::guestlog::{self, Finding, GuestReport, Sev};
use crate::image::kernel::{self as kern, KProbe};
use crate::qmp::{Qmp, QmpFacts};
use crate::uefi;
use crate::config::VmConfig;
use crate::image::{self, Arch, Kind, Verdict};
use crate::resources;
use crate::soc::HostInfo;
use crate::store::{self, valid_name, Store};
use crate::util::human;
use crate::{error, info, log, warn};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default)]
pub struct CreateOpts {
    pub name: String,
    pub image: PathBuf,
    pub cpus: Option<u32>,
    pub memory_mb: Option<u64>,
    pub disk_gb: Option<u64>,
    pub backend: String,
    pub accel: String,
    pub graphics: bool,
    pub cmdline: Option<String>,
    pub initrd: Option<PathBuf>,
    pub ssh_port: Option<u16>,
    pub cpu_model: Option<String>,
    pub force: bool,
    pub no_copy: bool,
    /// Machine: "auto" (default), "virt", or a Raspberry Pi board (raspi0|raspi1ap|raspi2b|raspi3ap|raspi3b).
    pub pi_machine: String,
    pub firmware_mode: Option<String>,
    /// 0.3: guest architecture override (aarch64|armv7|armv6); default = detected.
    pub arch: Option<String>,
    /// 0.3: external kernel for images that carry only a root filesystem or a bootloader ArmBox cannot run.
    pub kernel: Option<PathBuf>,
    /// 0.3: device tree for the external kernel (required for Raspberry Pi board machines).
    pub dtb: Option<PathBuf>,
    /// 0.4: virtual GPU `none|auto|2d|virgl|venus` (default `2d`).
    pub gpu: Option<String>,
    /// 0.9: serve the guest screen on 127.0.0.1:PORT over VNC (PORT >= 5900); implies graphics with the 2d virtio-gpu.
    pub vnc: Option<u16>,
    /// 0.4: disk I/O profile `auto|safe|fast` (default `auto` for new VMs).
    pub io: Option<String>,
    /// 0.4: virtio-balloon + QMP for live RAM adjustment (default: on for the `virt` machine).
    pub balloon: Option<bool>,
    /// 0.5: `none|auto|performance|efficiency|balanced` (default none).
    pub cpu_affinity: Option<String>,
}

const GIB: u64 = 1 << 30;
const DEFAULT_KERNEL_CMDLINE: &str = "console=ttyAMA0 earlycon";

/// Builds the guest kernel command line from a Raspberry Pi `cmdline.txt`:
/// root is redirected to the virtio disk and the Pi-specific serial alias
/// (`serial0`/`ttyS0`/`ttyAMA10`) is mapped to the PL011 UART QEMU's virt machine provides.
pub fn pi_cmdline(orig: &str, root_dev: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    for t in orig.split_whitespace() {
        if t.starts_with("root=") {
            continue;
        }
        if let Some(rest) = t.strip_prefix("console=") {
            let (dev, opts) = rest.split_once(',').map(|(d, o)| (d, format!(",{}", o))).unwrap_or((rest, String::new()));
            if matches!(dev, "serial0" | "ttyS0" | "ttyAMA0" | "ttyAMA10" | "serial1") {
                out.push(format!("console=ttyAMA0{}", opts));
                continue;
            }
        }
        out.push(t.to_string());
    }
    out.insert(0, format!("root={}", root_dev));
    if !out.iter().any(|t| t == "rootwait") {
        out.push("rootwait".into());
    }
    if !out.iter().any(|t| t.starts_with("console=ttyAMA0")) {
        out.push("console=ttyAMA0".into());
    }
    out.join(" ")
}

/// Command line for the QEMU `raspi3b` machine: root on the emulated SD card, and both Pi UARTs as consoles
/// (PL011 = ttyAMA0 is QEMU's first serial port; the mini-UART ttyS0 is the second). Which one a given
/// Pi OS kernel picks is not verified here, so both are enabled and both are captured.
pub fn pi_cmdline_raspi(orig: &str, root_dev: &str) -> String {
    let mut out: Vec<String> = vec![format!("root={}", root_dev)];
    for t in orig.split_whitespace() {
        if t.starts_with("root=") {
            continue;
        }
        if let Some(rest) = t.strip_prefix("console=") {
            let dev = rest.split(',').next().unwrap_or("");
            if matches!(dev, "serial0" | "serial1" | "ttyS0" | "ttyAMA0" | "ttyAMA10") {
                continue;
            }
        }
        out.push(t.to_string());
    }
    if !out.iter().any(|t| t == "rootwait") {
        out.push("rootwait".into());
    }
    if !out.iter().any(|t| t.starts_with("rootfstype=")) {
        out.push("rootfstype=ext4".into());
    }
    out.push("console=ttyS0,115200".into());
    out.push("console=ttyAMA0,115200".into());
    out.join(" ")
}

/// Picks the device tree QEMU's raspi3b model needs from the Pi boot partition's .dtb files.
pub fn pick_raspi3_dtb(dtbs: &[String]) -> Option<String> {
    ["bcm2710-rpi-3-b-plus.dtb", "bcm2710-rpi-3-b.dtb", "bcm2837-rpi-3-b.dtb", "bcm2837-rpi-3-b-plus.dtb"]
        .iter()
        .find_map(|w| dtbs.iter().find(|d| d.rsplit('/').next().map(|b| b.eq_ignore_ascii_case(w)).unwrap_or(false)).cloned())
}

pub fn next_pow2(n: u64) -> u64 {
    n.max(1).next_power_of_two()
}

fn make_disk(dir: &Path, backing: Option<(&Path, &str)>, size_bytes: Option<u64>) -> Result<(PathBuf, &'static str), String> {
    match backing {
        None => {
            let p = dir.join("disk.raw");
            let f = fs::File::create(&p).map_err(|e| e.to_string())?;
            let sz = size_bytes.unwrap_or(16 * GIB);
            f.set_len(sz).map_err(|e| e.to_string())?; // sparse
            info!("created blank sparse disk {} ({} virtual)", p.display(), human(sz));
            Ok((p, "raw"))
        }
        Some((base, fmt)) => {
            if let Some(qi) = qemu::qemu_img() {
                let p = dir.join("disk.qcow2");
                let mut cmd = Command::new(qi);
                cmd.args(["create", "-q", "-f", "qcow2", "-b"]).arg(base).args(["-F", fmt]).arg(&p);
                if let Some(g) = size_bytes {
                    cmd.arg(g.to_string());
                }
                let o = cmd.output().map_err(|e| e.to_string())?;
                if !o.status.success() {
                    return Err(format!("qemu-img failed: {}", String::from_utf8_lossy(&o.stderr).trim()));
                }
                info!("created qcow2 copy-on-write overlay {} backed by read-only {}", p.display(), base.display());
                Ok((p, "qcow2"))
            } else {
                if fmt != "raw" {
                    return Err("qemu-img is required to use a qcow2 image without modifying it".into());
                }
                let p = dir.join("disk.raw");
                warn!("qemu-img not found: making a full writable copy of the image ({} extra storage)", human(fs::metadata(base).map(|m| m.len()).unwrap_or(0)));
                fs::copy(base, &p).map_err(|e| format!("copy failed: {}", e))?;
                let mut perm = fs::metadata(&p).map_err(|e| e.to_string())?.permissions();
                std::os::unix::fs::PermissionsExt::set_mode(&mut perm, 0o644);
                fs::set_permissions(&p, perm).map_err(|e| e.to_string())?;
                if let Some(g) = size_bytes {
                    let f = fs::OpenOptions::new().write(true).open(&p).map_err(|e| e.to_string())?;
                    if g > f.metadata().map_err(|e| e.to_string())?.len() {
                        f.set_len(g).map_err(|e| e.to_string())?;
                    }
                }
                Ok((p, "raw"))
            }
        }
    }
}

fn describe_kernel(data: &[u8]) {
    match kern::probe(&data[..data.len().min(4096)]) {
        KProbe::Arm64Image(h) => {
            for n in bootcheck::kernel_notes(&h, data.len() as u64) {
                info!("kernel: {}", n);
            }
        }
        KProbe::Gzip => info!("kernel: gzip-compressed Image (virtio support cannot be scanned)"),
        _ => {}
    }
}

pub fn create(store: &Store, o: &CreateOpts) -> Result<VmConfig, String> {
    if !valid_name(&o.name) {
        return Err("VM name must be 1-64 chars of [A-Za-z0-9_-]".into());
    }
    let dir = store.vm_dir(&o.name);
    if dir.exists() {
        return Err(format!("VM '{}' already exists", o.name));
    }
    let ins = image::inspect(&o.image)?;
    info!("inspected {}: kind={} arch={}", o.image.display(), ins.kind.as_str(), ins.arch.as_str());
    let host = HostInfo::detect();
    if ins.kind == Kind::Archive {
        return Err(format!("{} is a root-filesystem archive, not a bootable image: it holds files only (no kernel/bootloader). Run a single ARM program from it with `armbox run`, or unpack it onto a disk image and give ArmBox the disk plus `--kernel FILE`", o.image.display()));
    }
    let ext_kernel = o.kernel.is_some();
    if let Some(u) = &ins.unreadable {
        if !ext_kernel {
            return Err(format!("{}; ArmBox cannot look inside this image. If you know the guest architecture and have a kernel, pass `--kernel FILE --arch aarch64|armv7|armv6` (QEMU can still open the container)", u));
        }
        warn!("image content not inspectable ({}); relying on --kernel/--arch", u);
    }
    // guest architecture: explicit > detected
    let garch = match &o.arch {
        Some(a) => Arch::parse(a).filter(|x| x.is_arm()).ok_or_else(|| format!("--arch must be aarch64|armv7|armv6, got '{}'", a))?,
        None => ins.arch,
    };
    match &ins.verdict {
        Verdict::Unsupported(r) if o.arch.is_none() || !ext_kernel => return Err(r.clone()),
        Verdict::Unsupported(r) => warn!("image reported as unsupported ({}) but --arch/--kernel were given", r),
        Verdict::Unknown(r) if !o.force && !ext_kernel => return Err(format!("{}; pass --force to assume an AArch64 guest, or give `--kernel FILE --arch ...`", r)),
        Verdict::Unknown(r) if !ext_kernel => warn!("--force: assuming AArch64 guest despite: {}", r),
        _ => {}
    }
    let garch = if garch == Arch::Unknown || garch == Arch::X86 || garch == Arch::X86_64 { Arch::Aarch64 } else { garch };
    let ak = resources::arch_key(garch);
    info!("guest architecture: {}", ak);
    let cont_fmt: &'static str = ins.container.as_ref().map(|c| c.qemu_format()).unwrap_or("raw");

    // Decide the boot path before touching the disk, so failures leave nothing behind.
    enum Mode {
        IsoFirmware,
        DiskFirmware { fmt: &'static str },
        PiKernel,
        BareKernel,
        ExternalKernel,
    }
    // 0.3: a disk whose ext root filesystem carries /boot/vmlinuz*, Image, zImage... can be booted with that kernel
    let root_kernel: Option<image::RootBoot> = if ins.kind == Kind::Disk && ins.pi.is_none() && !ins.uefi_aa64 && !ext_kernel && garch.is_arm() {
        ins.root_boot.iter().filter(|r| r.kind == "kernel").max_by_key(|r| r.path.len()).cloned()
    } else {
        None
    };
    let mode = if (ext_kernel || root_kernel.is_some()) && matches!(ins.kind, Kind::Disk | Kind::Qcow2 | Kind::Unknown) {
        Mode::ExternalKernel
    } else {
        match ins.kind {
            Kind::Iso9660 if garch != Arch::Aarch64 => return Err("32-bit ARM ISO: ArmBox has no 32-bit UEFI firmware support, so ISO boot is AArch64-only. Boot the contents with an external kernel instead".into()),
            Kind::Iso9660 if ins.uefi_aa64 => Mode::IsoFirmware,
            Kind::Iso9660 => return Err("AArch64 ISO has no UEFI boot path (EFI/BOOT/BOOTAA64.EFI); legacy/direct-kernel ISO boot is not supported".into()),
            Kind::Disk if ins.pi.is_some() => Mode::PiKernel,
            Kind::Disk if garch != Arch::Aarch64 && ins.uefi_aa64 => return Err("image has an AArch64 EFI loader but a 32-bit guest was requested".into()),
            Kind::Disk if ins.uefi_aa64 => Mode::DiskFirmware { fmt: cont_fmt },
            Kind::Disk => {
                let bl: Vec<String> = ins.bootloaders.iter().map(|b| b.name.to_string()).collect();
                return Err(format!("disk image has no boot path ArmBox can run (needs Raspberry Pi firmware layout, or an EFI System Partition with BOOTAA64.EFI){}. Boot it with its own kernel instead: `--kernel FILE [--dtb FILE] --arch {}`; ArmBox does not execute on-disk bootloaders (U-Boot/GRUB/extlinux)", if bl.is_empty() { String::new() } else { format!(" — detected bootloader: {}", bl.join(", ")) }, ak));
            }
            Kind::Qcow2 => Mode::DiskFirmware { fmt: "qcow2" },
            Kind::KernelImage | Kind::Gzip | Kind::ZImage | Kind::UImage => Mode::BareKernel,
            Kind::Elf if garch.is_arm() => Mode::BareKernel,
            Kind::EfiApp => return Err("bare EFI applications cannot be booted".into()),
            _ => return Err("unsupported image type".into()),
        }
    };
    if let Mode::PiKernel = mode {
        if ins.pi.as_ref().and_then(|p| p.root_partition).is_none() {
            return Err("Raspberry Pi image: cannot determine the root partition".into());
        }
    }
    // machine choice that does not depend on image contents
    let pm = if o.pi_machine.is_empty() { "auto" } else { o.pi_machine.as_str() };
    if pm != "auto" && pm != "virt" && !resources::is_raspi(pm) {
        return Err(format!("--pi-machine must be auto|virt|raspi0|raspi1ap|raspi2b|raspi3ap|raspi3b, got '{}'", pm));
    }
    if let Some(r) = resources::raspi_spec(pm) {
        if r.arch != ak {
            return Err(format!("machine {} emulates an {} board but the guest is {} (use --arch, or another --pi-machine)", pm, r.arch, ak));
        }
    }
    if let Some(k) = &o.kernel {
        if !k.is_file() {
            return Err(format!("--kernel {} is not a file", k.display()));
        }
    }
    if let Some(d) = &o.dtb {
        if !d.is_file() {
            return Err(format!("--dtb {} is not a file", d.display()));
        }
    }

    let imp = store.import(&o.image, !o.no_copy)?;
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    log::init(Some(&dir.join("armbox.log")), false);
    info!("creating VM '{}' from {} (sha256 {})", o.name, imp.path.display(), imp.sha256);
    let result = (|| -> Result<VmConfig, String> {
        let pi = ins.pi.clone();
        let (mem_default, boot_mode) = match mode {
            Mode::IsoFirmware | Mode::DiskFirmware { .. } => (2048, "firmware"),
            _ => (1024, "kernel"),
        };
        let mut cfg = VmConfig {
            name: o.name.clone(),
            backend: if o.backend.is_empty() { "auto".into() } else { o.backend.clone() },
            accel: if o.accel.is_empty() { "auto".into() } else { o.accel.clone() },
            cpus: 1,
            memory_mb: 128,
            cpu_model: o.cpu_model.clone().unwrap_or_else(|| "auto".into()),
            graphics: o.graphics,
            net: "user".into(),
            ssh_port: o.ssh_port,
            boot_mode: boot_mode.into(),
            image: imp.path.clone(),
            image_sha256: imp.sha256.clone(),
            cdrom: None,
            disk: None,
            disk_format: "raw".into(),
            kernel: None,
            initrd: o.initrd.clone(),
            cmdline: o.cmdline.clone().unwrap_or_default(),
            firmware: None,
            machine: "virt".into(),
            dtb: None,
            firmware_mode: o.firmware_mode.clone().unwrap_or_else(|| "pflash".into()),
            kernel_virtio: "unknown".into(),
        gpu: "2d".into(),
        io: "safe".into(),
        balloon: false,
        cpu_affinity: "none".into(), extras: Default::default(),
            arch: ak.into(),
        };
        if let Some(port) = o.vnc {
            cfg.extras.vnc = Some(port);
            cfg.graphics = true;
            cfg.gpu = "2d".into();
            cfg.extras.validate(&cfg.net, cfg.ssh_port)?;
        }
        let alloc = |cfg: &mut VmConfig| -> Result<(), String> {
            let a = resources::recommend(&host, ak, &cfg.machine, o.cpus, o.memory_mb, mem_default)?;
            for n in &a.notes {
                info!("resources: {}", n);
            }
            cfg.cpus = a.cpus;
            cfg.memory_mb = a.memory_mb;
            Ok(())
        };
        // power-of-two sized disk for the QEMU SD-card model; plain overlay otherwise
        let raspi_disk = |dir: &Path, imp: &store::Imported| -> Result<(PathBuf, &'static str), String> {
            let sz = next_pow2(ins.virtual_size.max(o.disk_gb.map(|g| g * GIB).unwrap_or(0)));
            make_disk(dir, Some((&imp.path, cont_fmt)), Some(sz))
        };
        let copy_dtb = |src: &Path| -> Result<PathBuf, String> {
            let dp = dir.join("machine.dtb");
            fs::copy(src, &dp).map_err(|e| format!("copying dtb: {}", e))?;
            Ok(dp)
        };
        match mode {
            Mode::IsoFirmware => {
                alloc(&mut cfg)?;
                cfg.cdrom = Some(imp.path.clone());
                let (d, f) = make_disk(&dir, None, o.disk_gb.map(|g| g * GIB))?;
                cfg.disk = Some(d);
                cfg.disk_format = f.into();
            }
            Mode::DiskFirmware { fmt } => {
                alloc(&mut cfg)?;
                let (d, f) = make_disk(&dir, Some((&imp.path, fmt)), o.disk_gb.map(|g| g * GIB))?;
                cfg.disk = Some(d);
                cfg.disk_format = f.into();
            }
            Mode::PiKernel => {
                let pi = pi.unwrap();
                let part = ins.partitions.iter().find(|p| p.index == pi.boot_partition).ok_or("boot partition vanished")?;
                let root = pi.root_partition.unwrap();
                // 1) which machine?
                let base = |n: &str| n.rsplit('/').next().unwrap_or(n).to_ascii_lowercase();
                let have_dtb = |spec: &resources::RaspiSpec| spec.dtbs.iter().find(|w| pi.dtbs.iter().any(|d| base(d) == **w)).map(|w| pi.dtbs.iter().find(|d| base(d) == *w).cloned().unwrap_or_default());
                let kernel_for = |spec_kernels: &[&str]| -> Option<String> {
                    spec_kernels.iter().find_map(|w| pi.kernels.iter().find(|(n, _)| base(n) == *w).map(|(n, _)| n.clone()))
                };
                let mut machine: String;
                let mut kernel_name = pi.kernel.clone();
                if garch == Arch::Aarch64 {
                    // 0.2 behaviour, extended to raspi3ap
                    let dtb_name = pick_raspi3_dtb(&pi.dtbs);
                    machine = match pm {
                        "auto" => "virt".into(),
                        other => other.into(),
                    };
                    if pm == "auto" && dtb_name.is_some() && o.cpus.is_none() && o.memory_mb.is_none() {
                        // decided below once the kernel has been scanned for virtio
                        machine = "auto-aa64".into();
                    }
                } else {
                    let want: &str = match pm {
                        "auto" => if garch == Arch::Armv6 { "raspi0" } else { "raspi2b" },
                        other => other,
                    };
                    if want == "virt" {
                        if garch == Arch::Armv6 {
                            return Err("armv6 guests need a Raspberry Pi machine (raspi0|raspi1ap)".into());
                        }
                        machine = "virt".into();
                        kernel_name = kernel_for(&["kernel7.img", "kernel7l.img"]).unwrap_or(kernel_name);
                    } else {
                        let spec = resources::raspi_spec(want).ok_or("bad machine")?;
                        kernel_name = kernel_for(spec.kernels).ok_or_else(|| format!("machine {} boots {} but the image has none of them (found: {})", want, spec.kernels.join("/"), pi.kernels.iter().map(|k| k.0.clone()).collect::<Vec<_>>().join(", ")))?;
                        if have_dtb(spec).is_none() && o.dtb.is_none() {
                            return Err(format!("machine {} needs one of the device trees {} on the boot partition (or --dtb); none found", want, spec.dtbs.join(", ")));
                        }
                        machine = want.into();
                    }
                }
                let kdata = image::read_fat_file(&imp.path, part.start_lba, &kernel_name, 256 << 20)?;
                let kpath = dir.join("kernel");
                fs::write(&kpath, &kdata).map_err(|e| e.to_string())?;
                info!("extracted {} ({}) from boot partition {}", kernel_name, human(kdata.len() as u64), pi.boot_partition);
                cfg.kernel = Some(kpath);
                if let Some(ir) = &pi.initrd {
                    let d = image::read_fat_file(&imp.path, part.start_lba, ir, 512 << 20)?;
                    info!("initramfs {}: {}", ir, bootcheck::initrd_kind(&d[..d.len().min(16)]));
                    let ip = dir.join("initrd");
                    fs::write(&ip, d).map_err(|e| e.to_string())?;
                    cfg.initrd = Some(ip);
                }
                describe_kernel(&kdata);
                let virtio = bootcheck::kernel_has_builtin_virtio_blk(&kdata);
                cfg.kernel_virtio = virtio.as_str().into();
                info!("kernel has built-in virtio-blk (heuristic string scan): {}", virtio.as_str());
                if machine == "auto-aa64" {
                    machine = if virtio == Tri::No && cfg.initrd.is_none() {
                        info!("kernel appears to lack virtio-blk and the image has a Pi 3 device tree: using the raspi3b machine (software emulation)");
                        "raspi3b".into()
                    } else {
                        "virt".into()
                    };
                } else if machine == "virt" && pm == "auto" && garch == Arch::Aarch64 && virtio == Tri::No && cfg.initrd.is_none() {
                    warn!("kernel appears to lack virtio-blk (needed by the 'virt' machine), but --cpus/--mem were given and raspi3b has fixed hardware: keeping 'virt'. Use --pi-machine raspi3b to override");
                }
                if machine == "virt" && virtio == Tri::No && cfg.initrd.is_none() {
                    warn!("this kernel does not seem to contain virtio-blk and no initramfs is present: the root disk will probably not appear on the 'virt' machine (try a Raspberry Pi machine, e.g. --pi-machine {})", if garch == Arch::Aarch64 { "raspi3b" } else if garch == Arch::Armv6 { "raspi0" } else { "raspi2b" });
                }
                cfg.machine = machine.clone();
                alloc(&mut cfg)?;
                if let Some(spec) = resources::raspi_spec(&machine) {
                    let dn = match have_dtb(spec) {
                        Some(n) if o.dtb.is_none() => {
                            let dd = image::read_fat_file(&imp.path, part.start_lba, &n, 4 << 20)?;
                            let dp = dir.join("machine.dtb");
                            fs::write(&dp, dd).map_err(|e| e.to_string())?;
                            info!("extracted device tree {} for {}", n, machine);
                            dp
                        }
                        _ => copy_dtb(o.dtb.as_ref().ok_or("device tree needed")?)?,
                    };
                    cfg.dtb = Some(dn);
                    cfg.cmdline = o.cmdline.clone().unwrap_or_else(|| pi_cmdline_raspi(pi.cmdline.as_deref().unwrap_or(""), &format!("/dev/mmcblk0p{}", root)));
                    let (d, f) = raspi_disk(&dir, &imp)?;
                    cfg.disk = Some(d);
                    cfg.disk_format = f.into();
                } else {
                    let root_dev = format!("/dev/vda{}", root);
                    cfg.cmdline = o.cmdline.clone().unwrap_or_else(|| pi_cmdline(pi.cmdline.as_deref().unwrap_or(""), &root_dev));
                    let (d, f) = make_disk(&dir, Some((&imp.path, cont_fmt)), o.disk_gb.map(|g| g * GIB))?;
                    cfg.disk = Some(d);
                    cfg.disk_format = f.into();
                }
            }
            Mode::BareKernel => {
                cfg.kernel = Some(imp.path.clone());
                if let Ok(d) = fs::read(&imp.path) {
                    if d.len() < (512 << 20) {
                        describe_kernel(&d);
                        cfg.kernel_virtio = bootcheck::kernel_has_builtin_virtio_blk(&d).as_str().into();
                    }
                }
                // sibling boot files (dtb, initramfs, config.txt / extlinux.conf) describe what this kernel is for
                let hints = crate::bootset::scan(&o.image);
                for n in &hints.notes {
                    info!("boot set: {}", n);
                }
                let auto_pi = pm == "auto" && o.dtb.is_none() && o.cpus.is_none() && o.memory_mb.is_none();
                let board = hints.dtbs.iter().find(|(_, d)| d.qemu_board().map(|b| resources::raspi_spec(b).map(|r| r.arch == ak).unwrap_or(false)).unwrap_or(false));
                let mut dtb_src: Option<PathBuf> = o.dtb.clone();
                cfg.machine = match pm {
                    "auto" if garch == Arch::Armv6 => "raspi0".into(),
                    "auto" => match board {
                        Some((p, d)) if auto_pi => {
                            info!("device tree {} is for {}: using the QEMU {} board model", p.display(), d.model.clone().unwrap_or_default(), d.qemu_board().unwrap_or("?"));
                            dtb_src = Some(p.clone());
                            d.qemu_board().unwrap_or("virt").into()
                        }
                        _ => "virt".into(),
                    },
                    other => other.into(),
                };
                if cfg.machine == "virt" {
                    if let Some((p, d)) = hints.dtbs.first() {
                        if d.qemu_board().is_none() {
                            warn!("unsupported hardware: {} is the device tree of {} ({}). QEMU has no board model for it, so ArmBox uses the generic 'virt' machine, which ignores that device tree. This kernel boots there only if it was built with virtio, PL011 and GICv3 support — vendor kernels for this SoC often are not", p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(), d.model.clone().unwrap_or_else(|| "an unknown board".into()), d.soc().unwrap_or("unknown SoC"));
                        }
                    }
                }
                if resources::is_raspi(&cfg.machine) {
                    if dtb_src.is_none() {
                        dtb_src = hints.dtbs.iter().find(|(_, d)| d.qemu_board() == Some(cfg.machine.as_str())).map(|x| x.0.clone());
                    }
                    let d = dtb_src.as_ref().ok_or_else(|| format!("machine {} needs a device tree: pass --dtb FILE", cfg.machine))?;
                    cfg.dtb = Some(copy_dtb(d)?);
                } else if let Some(d) = &o.dtb {
                    cfg.dtb = Some(copy_dtb(d)?);
                }
                if cfg.initrd.is_none() {
                    if let Some(i) = &hints.initrd {
                        info!("using initramfs {} found next to the kernel", i.display());
                        cfg.initrd = Some(i.clone());
                    }
                }
                alloc(&mut cfg)?;
                if cfg.cmdline.is_empty() {
                    cfg.cmdline = match &hints.cmdline {
                        Some(c) => crate::bootset::map_console(c, &cfg.machine),
                        None => DEFAULT_KERNEL_CMDLINE.into(),
                    };
                }
                if let Some(g) = o.disk_gb {
                    let (d, f) = make_disk(&dir, None, Some(g * GIB))?;
                    cfg.disk = Some(d);
                    cfg.disk_format = f.into();
                }
            }
            Mode::ExternalKernel => {
                let kdata = if let Some(k) = o.kernel.as_ref() {
                    let kdata = fs::read(k).map_err(|e| format!("reading {}: {}", k.display(), e))?;
                    let kins = image::inspect(k)?;
                    if kins.arch.is_arm() && o.arch.is_none() && kins.arch.is_arm32() != garch.is_arm32() {
                        return Err(format!("the kernel looks like {} but the image/--arch says {}", kins.arch.as_str(), ak));
                    }
                    kdata
                } else {
                    let rk = root_kernel.as_ref().ok_or("kernel missing")?;
                    let part = ins.partitions.iter().find(|p| p.index == rk.partition).ok_or("root partition vanished")?;
                    let d = image::read_ext_file(&imp.path, part.start_lba, &rk.path, 128 << 20)?;
                    info!("using kernel {} found inside the root filesystem (partition {})", rk.path, rk.partition);
                    if let Some(ir) = ins.root_boot.iter().filter(|r| r.kind == "initrd" && r.partition == rk.partition).max_by_key(|r| r.path.len()) {
                        let id = image::read_ext_file(&imp.path, part.start_lba, &ir.path, 512 << 20)?;
                        info!("using initramfs {} from the root filesystem", ir.path);
                        let ip = dir.join("initrd");
                        fs::write(&ip, id).map_err(|e| e.to_string())?;
                        cfg.initrd = Some(ip);
                    }
                    d
                };
                describe_kernel(&kdata);
                let kp = dir.join("kernel");
                fs::write(&kp, &kdata).map_err(|e| e.to_string())?;
                cfg.kernel = Some(kp);
                cfg.kernel_virtio = bootcheck::kernel_has_builtin_virtio_blk(&kdata).as_str().into();
                cfg.machine = match pm {
                    "auto" if garch == Arch::Armv6 => "raspi0".into(),
                    "auto" => "virt".into(),
                    other => other.into(),
                };
                let on_raspi = resources::is_raspi(&cfg.machine);
                if on_raspi {
                    let d = o.dtb.as_ref().ok_or_else(|| format!("machine {} needs a device tree: pass --dtb FILE", cfg.machine))?;
                    cfg.dtb = Some(copy_dtb(d)?);
                } else if let Some(d) = &o.dtb {
                    cfg.dtb = Some(copy_dtb(d)?);
                }
                alloc(&mut cfg)?;
                // root device: first partition holding a Linux root filesystem; bare filesystem = whole disk
                let root_fs = ["ext4", "ext3", "ext2", "btrfs", "squashfs", "erofs", "f2fs", "xfs"];
                let rp = ins.partitions.iter().find(|p| p.fs.as_deref().map(|f| root_fs.contains(&f)).unwrap_or(false));
                let (dev, fsk) = match rp {
                    Some(p) if p.start_lba == 0 && ins.scheme.as_deref().map(|x| x.starts_with("none")).unwrap_or(false) => (String::new(), p.fs.clone()),
                    Some(p) => (p.index.to_string(), p.fs.clone()),
                    None => (String::new(), None),
                };
                let prefix = if on_raspi { "/dev/mmcblk0" } else { "/dev/vda" };
                let sep = if on_raspi && !dev.is_empty() { "p" } else { "" };
                let root = format!("{}{}{}", prefix, sep, dev);
                if cfg.cmdline.is_empty() {
                    let mut c = vec![if on_raspi { "console=ttyAMA0,115200 console=ttyS0,115200".to_string() } else { "console=ttyAMA0 earlycon".to_string() }, format!("root={}", root), "rootwait".into()];
                    match fsk.as_deref() {
                        Some(f @ ("squashfs" | "erofs")) => {
                            c.push(format!("rootfstype={}", f));
                            c.push("ro".into());
                        }
                        Some(f @ ("btrfs" | "f2fs" | "xfs")) => c.push(format!("rootfstype={}", f)),
                        _ => {}
                    }
                    cfg.cmdline = c.join(" ");
                    if rp.is_none() {
                        warn!("no Linux root filesystem found in the image: guessed root={} — pass --cmdline", root);
                    }
                }
                if on_raspi {
                    let (d, f) = raspi_disk(&dir, &imp)?;
                    cfg.disk = Some(d);
                    cfg.disk_format = f.into();
                } else {
                    let (d, f) = make_disk(&dir, Some((&imp.path, cont_fmt)), o.disk_gb.map(|g| g * GIB))?;
                    cfg.disk = Some(d);
                    cfg.disk_format = f.into();
                }
            }
        }
        if let Some(i) = cfg.initrd.clone() {
            if !i.starts_with(&dir) {
                let ip = dir.join("initrd");
                fs::copy(&i, &ip).map_err(|e| format!("copying initramfs {}: {}", i.display(), e))?;
                cfg.initrd = Some(ip);
            }
        }
        cfg.gpu = o.gpu.clone().unwrap_or_else(|| "2d".into());
        cfg.io = o.io.clone().unwrap_or_else(|| "auto".into());
        cfg.balloon = o.balloon.unwrap_or(!resources::is_raspi(&cfg.machine));
        cfg.cpu_affinity = o.cpu_affinity.clone().unwrap_or_else(|| "none".into());
        cfg.validate()?;
        if cfg.boot_mode == "kernel" {
            for l in bootcheck::cmdline_lint(&cfg.cmdline, cfg.disk.is_some(), cfg.initrd.is_some()) {
                warn!("cmdline: {}", l);
            }
        }
        fs::write(dir.join("vm.conf"), cfg.to_text()).map_err(|e| e.to_string())?;
        fs::write(dir.join("inspection.txt"), ins.to_string()).map_err(|e| e.to_string())?;
        Ok(cfg)
    })();
    match result {
        Ok(c) => {
            info!("VM '{}' created ({} vCPU, {} MiB, boot_mode={})", c.name, c.cpus, c.memory_mb, c.boot_mode);
            Ok(c)
        }
        Err(e) => {
            error!("create failed: {}; rolling back {}", e, dir.display());
            let _ = fs::remove_dir_all(&dir);
            Err(e)
        }
    }
}

pub fn load(store: &Store, name: &str) -> Result<VmConfig, String> {
    if !valid_name(name) {
        return Err("invalid VM name".into());
    }
    let p = store.vm_dir(name).join("vm.conf");
    VmConfig::parse(&fs::read_to_string(&p).map_err(|e| format!("VM '{}' not found ({}: {})", name, p.display(), e))?)
}

#[derive(Debug, Clone, Default)]
pub struct BootOpts {
    pub dry_run: bool,
    pub timeout: Option<u64>,
    pub until: Option<String>,
    pub backend: Option<String>,
    pub accel: Option<String>,
    /// Query vCPU/RAM from the VMM (QMP) and compare with the configuration. Needs `until` or `timeout`.
    pub verify: bool,
    /// 0.6: restore the guest from a `suspend --disk` state file (QEMU `-incoming`).
    pub resume_from: Option<PathBuf>,
}

#[derive(Debug)]
pub struct BootReport {
    pub plan: LaunchPlan,
    pub launched: bool,
    pub exit_code: Option<i32>,
    pub elapsed: Duration,
    pub matched_at: Option<Duration>,
    pub timed_out: bool,
    pub guest: Option<GuestReport>,
    pub findings: Vec<Finding>,
    pub qmp: Option<QmpFacts>,
    pub qmp_error: Option<String>,
    /// Mismatches between configuration, VMM-reported and guest-reported CPU/RAM. Empty = consistent.
    pub resource_mismatch: Vec<String>,
}

pub fn qmp_socket_path(dir: &Path) -> PathBuf {
    let p = dir.join("qmp.sock");
    if p.as_os_str().len() < 100 {
        p
    } else {
        // too long for a unix socket path: derive a stable name from the VM directory (NOT the pid, so
        // that `armbox tune` / `monitor --auto` in another process finds the same socket)
        let h = crate::sha256::hex_of(dir.to_string_lossy().as_bytes());
        std::env::temp_dir().join(format!("armbox-{}.sock", &h[..16]))
    }
}

pub fn boot(store: &Store, name: &str, o: &BootOpts) -> Result<BootReport, String> {
    let mut cfg = load(store, name)?;
    let dir = store.vm_dir(name);
    log::init(Some(&dir.join("armbox.log")), false);
    if let Some(b) = &o.backend {
        cfg.backend = b.clone();
    }
    if let Some(a) = &o.accel {
        cfg.accel = a.clone();
    }
    cfg.validate()?;
    for (what, p) in [("kernel", &cfg.kernel), ("initrd", &cfg.initrd), ("disk", &cfg.disk), ("cdrom", &cfg.cdrom)] {
        if let Some(p) = p {
            if !p.is_file() {
                return Err(format!("{} file missing: {}", what, p.display()));
            }
        }
    }
    let host = HostInfo::detect();
    info!("boot '{}': host {} cores={} ram_avail={}MiB kvm={}", name, host.cpu.arch, host.cpu.logical_cores, host.mem.available_mb, host.kvm.accessible);
    let (b, st) = backend::select(&cfg.backend, &cfg, &host)?;
    info!("backend: {} {}", b.name(), st.version.as_deref().unwrap_or("(version unknown)"));
    let accel_guess = if cfg.accel == "auto" { if st.usable_accel.iter().any(|a| a == "kvm") { "kvm" } else { "tcg" } } else { cfg.accel.as_str() };
    for i in backend::preflight(&cfg, &host, accel_guess) {
        if i.error {
            return Err(format!("preflight: {}", i.msg));
        }
        warn!("preflight: {}", i.msg);
    }
    let want_qmp = o.verify && !o.dry_run;
    if o.verify && !(o.until.is_some() || o.timeout.is_some()) && !o.dry_run {
        return Err("--verify needs --until <marker> or --timeout <s> (the VM must be stopped after the check)".into());
    }
    if want_qmp && !b.caps().qmp {
        return Err(format!("--verify needs a backend with QMP; {} has none (use --backend qemu)", b.name()));
    }
    // 0.4: a balloon VM keeps its QMP socket open so `armbox tune` / `armbox monitor --auto` can adjust RAM live
    let pin_policy = crate::monitor::AffinityPolicy::parse(&cfg.cpu_affinity).unwrap_or(crate::monitor::AffinityPolicy::None);
    let keep_qmp = (cfg.balloon || cfg.extras.qmp || pin_policy != crate::monitor::AffinityPolicy::None) && b.caps().qmp;
    let qsock = if want_qmp || keep_qmp { Some(qmp_socket_path(&dir)) } else { None };
    if let Some(q) = &qsock {
        let _ = fs::remove_file(q);
    }
    let mut plan = b.plan_with(&cfg, &host, &st, &dir, &PlanOpts { qmp: qsock.clone(), paused: false })?;
    if let Some(state) = &o.resume_from {
        if plan.backend != "qemu" {
            return Err("resuming from a state file needs the qemu backend".into());
        }
        plan.args.push("-incoming".into());
        plan.args.push(format!("exec:cat '{}'", state.display()));
    }
    for w in &plan.warnings {
        warn!("{}", w);
    }
    info!("accelerator: {}", plan.accel);
    info!("command: {}", plan.command_line());
    let empty_report = |plan: LaunchPlan| BootReport { plan, launched: false, exit_code: None, elapsed: Duration::ZERO, matched_at: None, timed_out: false, guest: None, findings: vec![], qmp: None, qmp_error: None, resource_mismatch: vec![] };
    if o.dry_run {
        return Ok(empty_report(plan));
    }
    if plan.backend == "qemu" && cfg.boot_mode == "firmware" && cfg.firmware_mode == "pflash" {
        let fw = cfg.firmware.clone().filter(|p| p.is_file()).or_else(qemu::find_firmware).ok_or("UEFI firmware vanished")?;
        let pf = uefi::prepare(&dir, &fw)?;
        for n in &pf.notes {
            info!("uefi: {}", n);
        }
    }

    let serial = dir.join("serial.log");
    let serial1 = dir.join("serial-uart1.log");
    let _ = fs::remove_file(&serial);
    let _ = fs::remove_file(&serial1);
    let watch = o.until.is_some() || o.timeout.is_some();
    let mut cmd = Command::new(&plan.program);
    cmd.args(&plan.args);
    if watch {
        cmd.stdin(Stdio::null());
        let errf = fs::File::create(dir.join("backend-stderr.log")).map_err(|e| e.to_string())?;
        cmd.stderr(errf);
        if plan.serial_log.is_some() {
            cmd.stdout(Stdio::null());
        } else {
            cmd.stdout(fs::File::create(&serial).map_err(|e| e.to_string())?);
        }
    } else if plan.backend == "qemu" {
        eprintln!("(console attached; press Ctrl-A then X to quit QEMU, Ctrl-A C for the monitor)");
    }
    let start = Instant::now();
    let mut child = cmd.spawn().map_err(|e| format!("failed to start {}: {}", plan.program.display(), e))?;
    info!("started pid {}", child.id());
    let (mut matched_at, mut timed_out) = (None, false);
    let (mut qmp_facts, mut qmp_error) = (None, None);
    let _ = fs::write(crate::monitor::run_pid_path(&dir), child.id().to_string());
    // 0.5: place vCPU threads 1:1 on cores (heterogeneous hosts only), by exact thread id from QMP
    if let (Some(q), true) = (qsock.as_ref(), pin_policy != crate::monitor::AffinityPolicy::None) {
        match crate::tune::apply_affinity(q, &cfg, pin_policy) {
            Ok(Some(m)) => info!("cpu_affinity: {}", m),
            Ok(None) => info!("cpu_affinity={}: not applied (homogeneous host)", cfg.cpu_affinity),
            Err(e) => warn!("cpu_affinity={} not applied: {}", cfg.cpu_affinity, e),
        }
    }
    if let Some(q) = qsock.as_ref().filter(|_| want_qmp) {
        match Qmp::connect(q, Duration::from_secs(15)) {
            Ok(mut c) => {
                let f = c.facts();
                info!("QMP: {} vCPUs, base memory {:?} bytes, kvm enabled {:?}, status {:?}", f.cpus, f.base_memory, f.kvm_enabled, f.status);
                qmp_facts = Some(f);
            }
            Err(e) => {
                warn!("QMP verification failed: {}", e);
                qmp_error = Some(e);
            }
        }
    }
    let status = if !watch {
        child.wait().map_err(|e| e.to_string())?
    } else {
        loop {
            if let Some(s) = child.try_wait().map_err(|e| e.to_string())? {
                break s;
            }
            if let Some(m) = &o.until {
                if fs::read(&serial).map(|d| String::from_utf8_lossy(&d).contains(m.as_str())).unwrap_or(false) {
                    matched_at = Some(start.elapsed());
                    info!("marker '{}' seen in serial output after {:.2}s; stopping VM", m, start.elapsed().as_secs_f64());
                    let _ = child.kill();
                    break child.wait().map_err(|e| e.to_string())?;
                }
            }
            if let Some(t) = o.timeout {
                if start.elapsed() >= Duration::from_secs(t) {
                    timed_out = true;
                    warn!("timeout after {}s; killing VM", t);
                    let _ = child.kill();
                    break child.wait().map_err(|e| e.to_string())?;
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    let elapsed = start.elapsed();
    info!("VM exited: {} after {:.2}s", status, elapsed.as_secs_f64());
    let _ = fs::remove_file(crate::monitor::run_pid_path(&dir));
    if let Some(q) = &qsock {
        let _ = fs::remove_file(q);
    }
    let mut text = fs::read(&serial).map(|d| String::from_utf8_lossy(&d).into_owned()).unwrap_or_default();
    info!("serial output captured: {} bytes in {}", text.len(), serial.display());
    if let Ok(d) = fs::read(&serial1) {
        if !d.is_empty() {
            info!("second UART captured: {} bytes in {}", d.len(), serial1.display());
            text.push('\n');
            text.push_str(&String::from_utf8_lossy(&d));
        }
    }
    let guest = guestlog::analyze(&text, &cfg.cmdline);
    let mut findings = guest.findings.clone();
    if text.is_empty() && !watch {
        findings.clear();
    }
    for f in &findings {
        match f.sev {
            Sev::Error => error!("guest: [{}] {}{}", f.code, f.message, f.hint.as_ref().map(|h| format!(" -> {}", h)).unwrap_or_default()),
            Sev::Warn => warn!("guest: [{}] {}{}", f.code, f.message, f.hint.as_ref().map(|h| format!(" -> {}", h)).unwrap_or_default()),
            Sev::Info => info!("guest: [{}] {}", f.code, f.message),
        }
    }
    let mut mismatch = Vec::new();
    if let Some(f) = &qmp_facts {
        if f.cpus != 0 && f.cpus != cfg.cpus as usize {
            mismatch.push(format!("VMM reports {} vCPUs, configured {}", f.cpus, cfg.cpus));
        }
        if let Some(m) = f.base_memory {
            if m != cfg.memory_mb << 20 {
                mismatch.push(format!("VMM reports {} MiB base memory, configured {} MiB", m >> 20, cfg.memory_mb));
            }
        }
    }
    mismatch.extend(guestlog::compare_resources(&guest, cfg.cpus, cfg.memory_mb));
    for m in &mismatch {
        warn!("resources: {}", m);
    }
    Ok(BootReport { plan, launched: true, exit_code: status.code(), elapsed, matched_at, timed_out, guest: Some(guest), findings, qmp: qmp_facts, qmp_error, resource_mismatch: mismatch })
}

pub fn verify(store: &Store, name: &str) -> Result<bool, String> {
    let cfg = load(store, name)?;
    let now = crate::sha256::hex_of_file(&cfg.image).map_err(|e| format!("{}: {}", cfg.image.display(), e))?;
    Ok(now == cfg.image_sha256)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pi_cmdline_rewrite() {
        let c = pi_cmdline("console=serial0,115200 console=tty1 root=PARTUUID=abcd1234-02 rootfstype=ext4 fsck.repair=yes rootwait", "/dev/vda2");
        assert_eq!(c, "root=/dev/vda2 console=ttyAMA0,115200 console=tty1 rootfstype=ext4 fsck.repair=yes rootwait");
    }
    #[test]
    fn pi_cmdline_empty() {
        assert_eq!(pi_cmdline("", "/dev/vda2"), "root=/dev/vda2 rootwait console=ttyAMA0");
    }
}

#[cfg(test)]
mod raspi_tests {
    use super::*;
    #[test]
    fn raspi_cmdline() {
        let c = pi_cmdline_raspi("console=serial0,115200 console=tty1 root=PARTUUID=ab-02 rootfstype=ext4 fsck.repair=yes rootwait quiet", "/dev/mmcblk0p2");
        assert_eq!(c, "root=/dev/mmcblk0p2 console=tty1 rootfstype=ext4 fsck.repair=yes rootwait quiet console=ttyS0,115200 console=ttyAMA0,115200");
        let e = pi_cmdline_raspi("", "/dev/mmcblk0p2");
        assert!(e.starts_with("root=/dev/mmcblk0p2 rootwait rootfstype=ext4") && e.ends_with("console=ttyAMA0,115200"));
    }
    #[test]
    fn dtb_choice_and_pow2() {
        let l: Vec<String> = ["bcm2711-rpi-4-b.dtb", "BCM2710-RPI-3-B.DTB", "bcm2710-rpi-3-b-plus.dtb"].iter().map(|s| s.to_string()).collect();
        assert_eq!(pick_raspi3_dtb(&l).as_deref(), Some("bcm2710-rpi-3-b-plus.dtb"));
        assert_eq!(pick_raspi3_dtb(&l[..1]), None);
        assert_eq!((next_pow2(1), next_pow2(3), next_pow2(4 << 30), next_pow2((4 << 30) + 1)), (1, 4, 4 << 30, 8 << 30));
    }
}
