//! Automatic image inspection: what is this file, which architecture is it,
//! and how could it be booted? Read-only: images are never modified.
pub mod archive;
pub mod bootloader;
pub mod btrfs;
pub mod disk;
pub mod erofs;
pub mod ext;
pub mod rootfs;
pub mod squashfs;
pub mod fat;
pub mod iso;
pub mod kernel;
pub mod vdisk;

use crate::util::*;
use std::fmt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    Aarch64,
    /// ARMv7-A / armhf-class 32-bit ARM (Pi 2, most 32-bit boards).
    Armv7,
    /// ARMv6 (Pi 1 / Zero, ARM1176).
    Armv6,
    /// 32-bit ARM whose generation could not be determined.
    Arm32,
    X86_64,
    X86,
    Unknown,
}

impl Arch {
    pub fn is_arm32(&self) -> bool {
        matches!(self, Arch::Armv6 | Arch::Armv7 | Arch::Arm32)
    }
    pub fn is_arm(&self) -> bool {
        self.is_arm32() || *self == Arch::Aarch64
    }
    pub fn parse(s: &str) -> Option<Arch> {
        match s.to_ascii_lowercase().as_str() {
            "aarch64" | "arm64" => Some(Arch::Aarch64),
            "armv7" | "armhf" | "armv7l" => Some(Arch::Armv7),
            "armv6" | "armel" | "armv6l" => Some(Arch::Armv6),
            "arm32" | "arm" => Some(Arch::Arm32),
            _ => None,
        }
    }
    /// Architecture implied by an ELF binary.
    pub fn from_elf(e: &crate::arm::ElfInfo) -> Arch {
        match (e.machine, e.class) {
            (183, 2) => Arch::Aarch64,
            (40, _) => match e.arm.as_ref().and_then(|a| a.isa) {
                Some(crate::arm::Isa::V6) => Arch::Armv6,
                Some(_) => Arch::Armv7,
                None => Arch::Arm32,
            },
            (62, _) => Arch::X86_64,
            (3, _) => Arch::X86,
            _ => Arch::Unknown,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Arch::Aarch64 => "aarch64",
            Arch::Armv7 => "armv7",
            Arch::Armv6 => "armv6",
            Arch::Arm32 => "arm32",
            Arch::X86_64 => "x86_64",
            Arch::X86 => "x86",
            Arch::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Iso9660,
    Disk,
    KernelImage,
    Elf,
    EfiApp,
    Qcow2,
    Gzip,
    /// Linux ARM 32-bit zImage.
    ZImage,
    /// U-Boot legacy image.
    UImage,
    /// Archive: tar, cpio initramfs, or .deb package.
    Archive,
    /// Flattened device tree.
    Dtb,
    Unknown,
}

impl Kind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Kind::Iso9660 => "iso9660",
            Kind::Disk => "raw-disk",
            Kind::KernelImage => "arm64-kernel-image",
            Kind::Elf => "elf",
            Kind::EfiApp => "efi-application",
            Kind::Qcow2 => "qcow2",
            Kind::Gzip => "gzip",
            Kind::ZImage => "arm-zimage",
            Kind::UImage => "uboot-uimage",
            Kind::Archive => "archive",
            Kind::Dtb => "device-tree",
            Kind::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Supported,
    Unsupported(String),
    Unknown(String),
}

#[derive(Debug, Clone)]
pub struct Partition {
    pub index: usize,
    pub start_lba: u64,
    pub sectors: u64,
    pub type_desc: String,
    pub fs: Option<String>,
    pub label: Option<String>,
    pub bootable: bool,
    pub detail: Option<String>,
}

/// Raspberry Pi OS style layout: FAT boot partition with firmware files + ext4 root.
#[derive(Debug, Clone)]
pub struct PiBoot {
    pub boot_partition: usize,
    pub kernel: String,
    pub initrd: Option<String>,
    pub cmdline: Option<String>,
    pub root_partition: Option<usize>,
    pub dtbs: Vec<String>,
    /// Architecture of `kernel`.
    pub arch: Arch,
    /// Every Pi kernel file present, with the architecture it targets.
    pub kernels: Vec<(String, Arch)>,
}

#[derive(Debug, Clone)]
pub struct Inspection {
    pub path: PathBuf,
    pub size: u64,
    pub kind: Kind,
    pub arch: Arch,
    pub evidence: Vec<String>,
    pub scheme: Option<String>,
    pub partitions: Vec<Partition>,
    /// Image carries a UEFI AArch64 boot path (EFI/BOOT/BOOTAA64.EFI or an arm64 EFI stub).
    pub uefi_aa64: bool,
    pub pi: Option<PiBoot>,
    pub distro: Option<String>,
    pub label: Option<String>,
    pub notes: Vec<String>,
    pub verdict: Verdict,
    /// Disk container format (raw, qcow2, vhd, vmdk, vhdx).
    pub container: Option<vdisk::Container>,
    /// Size of the virtual disk (== `size` for raw files).
    pub virtual_size: u64,
    /// Why the content could not be read (container detected but not readable).
    pub unreadable: Option<String>,
    pub bootloaders: Vec<bootloader::Bootloader>,
    pub archive: Option<archive::ArchiveInfo>,
    /// Kernels/initramfs/device-tree directories found inside ext root filesystems (partition index, path, kind).
    pub root_boot: Vec<RootBoot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootBoot {
    pub partition: usize,
    pub path: String,
    /// kernel | initrd | dtb-dir | config
    pub kind: &'static str,
}

impl Inspection {
    fn new(path: &Path, size: u64, kind: Kind) -> Self {
        Inspection {
            path: path.to_path_buf(),
            size,
            kind,
            arch: Arch::Unknown,
            evidence: vec![],
            scheme: None,
            partitions: vec![],
            uefi_aa64: false,
            pi: None,
            distro: None,
            label: None,
            notes: vec![],
            verdict: Verdict::Unknown("not inspected".into()),
            container: None,
            virtual_size: size,
            unreadable: None,
            bootloaders: vec![],
            archive: None,
            root_boot: vec![],
        }
    }
}

/// Collects (arch, reason) votes; aarch64 evidence wins (multi-arch media are fine).
#[derive(Default)]
struct Votes(Vec<(Arch, String)>);
impl Votes {
    fn add(&mut self, a: Arch, why: impl Into<String>) {
        self.0.push((a, why.into()));
    }
    fn resolve(self, i: &mut Inspection) {
        let pick = [Arch::Aarch64, Arch::Armv7, Arch::Armv6, Arch::Arm32, Arch::X86_64, Arch::X86]
            .into_iter()
            .find(|a| self.0.iter().any(|(x, _)| x == a))
            .unwrap_or(Arch::Unknown);
        i.arch = pick;
        for (a, w) in &self.0 {
            i.evidence.push(format!("{}: {}", a.as_str(), w));
        }
        if pick.is_arm() && self.0.iter().any(|(a, _)| *a != pick && !(a.is_arm32() && pick.is_arm32())) {
            i.notes.push(format!("image also contains content for other architectures; only the {} path is used", pick.as_str()));
        }
        i.verdict = match pick {
            Arch::Aarch64 => Verdict::Supported,
            Arch::Armv7 | Arch::Armv6 | Arch::Arm32 => Verdict::Supported,
            Arch::X86_64 | Arch::X86 => Verdict::Unsupported(format!("{} guests are not supported by ArmBox (ARM guests only: ARMv6, ARMv7, AArch64)", pick.as_str())),
            Arch::Unknown => Verdict::Unknown("no architecture evidence found".into()),
        };
    }
}

fn distro_from_text(t: &str) -> Option<String> {
    let l = t.to_ascii_lowercase();
    for (k, v) in [
        ("raspberry pi", "Raspberry Pi OS"),
        ("raspios", "Raspberry Pi OS"),
        ("ubuntu", "Ubuntu"),
        ("debian", "Debian"),
        ("fedora", "Fedora"),
        ("alpine", "Alpine Linux"),
        ("arch", "Arch Linux ARM"),
        ("opensuse", "openSUSE"),
        ("rocky", "Rocky Linux"),
        ("almalinux", "AlmaLinux"),
        ("kali", "Kali Linux"),
    ] {
        if l.contains(k) {
            return Some(v.to_string());
        }
    }
    None
}

pub fn inspect(path: &Path) -> Result<Inspection, String> {
    let plain = Src::open(path)?;
    if plain.len == 0 {
        return Err("file is empty".into());
    }
    let fhead = plain.read_at(0, 4096);

    // ---- device tree blob
    if crate::dtb::is_dtb(&fhead) {
        let all = plain.read_at(0, (plain.len as usize).min(4 << 20));
        let mut ins = Inspection::new(path, plain.len, Kind::Dtb);
        match crate::dtb::parse(&all) {
            Some(d) => {
                ins.notes.push(format!("device tree: {}", d.describe()));
                if let Some(s) = d.soc() {
                    ins.notes.push(format!("SoC: {}", s));
                }
                ins.notes.push(match d.qemu_board() {
                    Some(b) => format!("QEMU can emulate this board: machine {} (software emulation)", b),
                    None => "QEMU has no board model for this machine: a kernel built for it cannot be emulated faithfully; only the generic 'virt' machine exists, and it ignores this device tree".into(),
                });
                let mut v = Votes::default();
                if let Some(a) = d.arch() {
                    v.add(a, format!("CPU nodes: {}", d.cpus.join(", ")));
                    v.resolve(&mut ins);
                } else {
                    ins.verdict = Verdict::Unknown("device tree without recognisable ARM CPU nodes".into());
                }
            }
            None => ins.verdict = Verdict::Unknown("device tree header present but the structure is damaged".into()),
        }
        return Ok(ins);
    }

    // ---- archives (tar, tar.gz, tar.xz, ...)
    let comp = archive::compression_of(&fhead);
    let maybe_archive = comp != "none" || archive::is_tar_header(&fhead[..fhead.len().min(512)]) || fhead.starts_with(b"07070") || fhead.starts_with(b"!<arch>\n");
    if maybe_archive && archive::sniff(path).is_some() {
        return inspect_archive(path, plain.len, comp);
    }

    // ---- disk containers: look at the virtual disk, not at the container's own bytes
    let (src, container) = match vdisk::open_any(path) {
        Ok(x) => x,
        Err(e) => {
            let c = vdisk::detect_file(path);
            let mut ins = Inspection::new(path, plain.len, Kind::Disk);
            ins.unreadable = Some(e.clone());
            if let vdisk::Container::Qcow2 { virtual_size, .. } | vdisk::Container::Vhd { virtual_size, .. } = &c {
                ins.virtual_size = *virtual_size;
            }
            ins.notes.push(format!("{} container detected but its contents cannot be read: {}", c.name(), e));
            ins.container = Some(c);
            ins.verdict = Verdict::Unknown(format!("contents not readable: {}", e));
            return Ok(ins);
        }
    };
    let cont = if container == vdisk::Container::Raw { None } else { Some(container) };
    let mut ins;
    let head = src.read_at(0, 4096);

    if let Some(info) = iso::parse(&src) {
        ins = Inspection::new(path, plain.len, Kind::Iso9660);
        inspect_iso(&info, &mut ins);
    } else {
        match kernel::probe(&head) {
            kernel::KProbe::Arm64Image(h) => {
                ins = Inspection::new(path, plain.len, Kind::KernelImage);
                let mut v = Votes::default();
                v.add(Arch::Aarch64, "Linux arm64 Image magic 'ARM\\x64' at offset 56");
                if h.flags & 1 != 0 {
                    ins.notes.push("big-endian kernel header flag set".into());
                }
                if h.efi_stub {
                    ins.uefi_aa64 = true;
                    ins.notes.push("kernel has an EFI stub (PE/COFF header)".into());
                }
                ins.notes.push(format!("text_offset={:#x} image_size={}", h.text_offset, human(h.image_size)));
                v.resolve(&mut ins);
            }
            kernel::KProbe::ArmZImage { start, end } => {
                ins = Inspection::new(path, plain.len, Kind::ZImage);
                let mut v = Votes::default();
                v.add(Arch::Arm32, "Linux ARM zImage magic 0x016f2818 at offset 0x24");
                ins.notes.push(format!("zImage start={:#x} end={:#x}; ARMv6 vs ARMv7 cannot be told from a zImage header", start, end));
                v.resolve(&mut ins);
            }
            kernel::KProbe::UImage(u) => {
                ins = Inspection::new(path, plain.len, Kind::UImage);
                let mut v = Votes::default();
                match u.arch {
                    2 => v.add(Arch::Arm32, format!("U-Boot image header: arch ARM, name '{}'", u.name)),
                    22 => v.add(Arch::Aarch64, format!("U-Boot image header: arch ARM64, name '{}'", u.name)),
                    _ => {}
                }
                ins.notes.push(format!("U-Boot legacy image: os={} type={} compression={} load={:#x} entry={:#x}", u.os, u.kind, u.comp, u.load, u.entry));
                v.resolve(&mut ins);
            }
            kernel::KProbe::Pe(m) => {
                ins = Inspection::new(path, plain.len, Kind::EfiApp);
                let mut v = Votes::default();
                v.add(pe_arch(m), format!("PE/COFF machine {:#06x} ({})", m, kernel::pe_machine_name(m)));
                ins.uefi_aa64 = m == 0xAA64;
                v.resolve(&mut ins);
            }
            kernel::KProbe::Elf { machine, .. } => {
                ins = Inspection::new(path, plain.len, Kind::Elf);
                let whole = src.read_at(0, 8 << 20);
                let mut v = Votes::default();
                if let Some(e) = crate::arm::analyze_elf(&whole) {
                    let a = Arch::from_elf(&e);
                    if a != Arch::Unknown {
                        let detail = e.arm.as_ref().map(|x| format!(", EABI{}, {}, Tag_CPU_arch={}", x.eabi, if x.hard_float { "hard-float (armhf)" } else { "soft/softfp (armel)" }, x.cpu_arch_tag.map(|t| t.to_string()).unwrap_or("none".into()))).unwrap_or_default();
                        v.add(a, format!("ELF e_machine={}{}", machine, detail));
                    }
                }
                v.resolve(&mut ins);
            }
            kernel::KProbe::Gzip => {
                ins = Inspection::new(path, plain.len, Kind::Gzip);
                ins.notes.push("gzip stream that is not a tar archive: architecture cannot be verified without a decompression step (Image.gz?)".into());
                ins.verdict = Verdict::Unknown("compressed payload, architecture not verifiable".into());
            }
            kernel::KProbe::Qcow2 { version, virtual_size } => {
                ins = Inspection::new(path, plain.len, Kind::Qcow2);
                ins.notes.push(format!("qcow2 v{}, virtual size {}", version, human(virtual_size)));
                ins.verdict = Verdict::Unknown("qcow2 contents not inspected".into());
            }
            kernel::KProbe::None => {
                if comp != "none" {
                    ins = Inspection::new(path, plain.len, Kind::Unknown);
                    ins.notes.push(format!("{}-compressed file that is not a tar archive", comp));
                    ins.verdict = Verdict::Unknown(format!("{}-compressed payload, architecture not verifiable", comp));
                } else if let Some(layout) = disk::read_layout(&src) {
                    ins = Inspection::new(path, plain.len, Kind::Disk);
                    inspect_disk(&src, layout, &mut ins);
                } else if let Some(fs) = disk::probe_fs(&src, 0) {
                    ins = Inspection::new(path, plain.len, Kind::Disk);
                    ins.scheme = Some("none (filesystem at offset 0)".into());
                    disk_raw_bootloaders(&src, &mut ins);
                    let note = format!("bare {} filesystem image: it holds a root filesystem only, no kernel/bootloader is visible", fs.kind);
                    ins.partitions.push(Partition { index: 1, start_lba: 0, sectors: src.len / 512, type_desc: "whole disk".into(), fs: Some(fs.kind), label: fs.label, bootable: false, detail: fs.detail });
                    ins.notes.push(note);
                    ins.verdict = Verdict::Unknown("bare filesystem image without architecture evidence".into());
                    {
                        let mut v = Votes::default();
                        let k = ins.partitions[0].fs.clone().unwrap_or_default();
                        scan_fs_partition(&src, 0, &k, 1, &mut ins, &mut v);
                        if !v.0.is_empty() {
                            v.resolve(&mut ins);
                        }
                    }
                } else {
                    ins = Inspection::new(path, plain.len, Kind::Unknown);
                    ins.verdict = Verdict::Unknown("unrecognised file format".into());
                }
            }
        }
    }
    ins.virtual_size = src.len;
    if let Some(c) = &cont {
        ins.notes.push(format!("{} container: the guest sees a {} virtual disk; the original file is never modified", c.name(), human(src.len)));
    }
    ins.container = cont;
    Ok(ins)
}

fn disk_raw_bootloaders(src: &Src, ins: &mut Inspection) {
    bootloader::from_raw(src, &mut ins.bootloaders);
}

fn inspect_archive(path: &Path, len: u64, comp: &'static str) -> Result<Inspection, String> {
    let info = archive::inspect(path)?;
    let mut ins = Inspection::new(path, len, Kind::Archive);
    let mut v = Votes::default();
    if let Some(e) = &info.elf {
        let a = Arch::from_elf(e);
        if a != Arch::Unknown {
            let d = e.arm.as_ref().map(|x| format!(", {}", if x.hard_float { "hard-float" } else { "soft-float" })).unwrap_or_default();
            v.add(a, format!("ELF {} (e_machine={}{})", info.elf_from.as_deref().unwrap_or("?"), e.machine, d));
        }
    }
    for f in &info.boot_files {
        let base = f.rsplit('/').next().unwrap_or(f);
        match crate::arm::pi_kernel_info(base) {
            Some(("aarch64", d)) => v.add(Arch::Aarch64, format!("{} ({})", f, d)),
            Some(("armv7", d)) => v.add(Arch::Armv7, format!("{} ({})", f, d)),
            Some((_, d)) => v.add(Arch::Armv6, format!("{} ({})", f, d)),
            None => {}
        }
    }
    ins.distro = info.os_release.as_deref().and_then(archive::os_pretty_name).or_else(|| info.os_release.as_deref().and_then(distro_from_text));
    let what = match info.format {
        "cpio" => "initramfs (cpio newc)",
        "deb" => "Debian package (.deb)",
        _ => "TAR archive",
    };
    ins.notes.push(format!("{} ({}), {} entries read{}; top level: {}", what, comp, info.entries, if info.truncated { " (partial)" } else { "" }, info.top_level.join(", ")));
    if let Some(p) = &info.package {
        ins.notes.push(format!("package: {}", p));
    }
    for (n, c) in &info.initramfs {
        ins.notes.push(format!("contains initramfs {} ({} entries)", n, c));
    }
    ins.notes.push(match info.format {
        "cpio" => "an initramfs is only the early root filesystem: it holds no kernel. Boot it with a kernel: `armbox create --kernel FILE --initrd <this file> ...`".to_string(),
        "deb" => "a package is an installer payload, not a bootable image: its files are meant to be copied onto a boot partition (here: Raspberry Pi firmware config + initramfs). It carries no kernel unless boot/ lists one".to_string(),
        _ => "a root-filesystem archive is not a bootable disk: it needs a kernel, a bootloader/firmware and a partitioned disk (not built by ArmBox); its binaries can run natively/under qemu-user (`armbox plan`)".to_string(),
    });
    v.resolve(&mut ins);
    for n in &info.notes {
        ins.notes.push(n.clone());
    }
    ins.archive = Some(info);
    Ok(ins)
}

fn pe_arch(m: u16) -> Arch {
    match m {
        0xAA64 => Arch::Aarch64,
        0x8664 => Arch::X86_64,
        0x014c => Arch::X86,
        0x01c0 | 0x01c2 | 0x01c4 => Arch::Arm32,
        _ => Arch::Unknown,
    }
}

fn inspect_iso(info: &iso::IsoInfo, ins: &mut Inspection) {
    let mut v = Votes::default();
    ins.label = Some(info.volume_id.clone());
    ins.distro = info.disk_info.as_deref().and_then(distro_from_text).or_else(|| distro_from_text(&info.volume_id));
    let upper: Vec<String> = info.efi_boot_files.iter().map(|s| s.to_ascii_uppercase()).collect();
    if upper.iter().any(|f| f == "BOOTAA64.EFI") {
        v.add(Arch::Aarch64, "EFI/BOOT/BOOTAA64.EFI present");
        ins.uefi_aa64 = true;
    }
    if upper.iter().any(|f| f == "BOOTX64.EFI") {
        v.add(Arch::X86_64, "EFI/BOOT/BOOTX64.EFI present");
    }
    if upper.iter().any(|f| f == "BOOTIA32.EFI") {
        v.add(Arch::X86, "EFI/BOOT/BOOTIA32.EFI present");
    }
    if upper.iter().any(|f| f == "BOOTARM.EFI") {
        v.add(Arch::Arm32, "EFI/BOOT/BOOTARM.EFI present");
    }
    if let Some(di) = &info.disk_info {
        let l = di.to_ascii_lowercase();
        if l.contains("arm64") || l.contains("aarch64") {
            v.add(Arch::Aarch64, format!(".disk/info: {}", di));
        } else if l.contains("amd64") || l.contains("x86_64") {
            v.add(Arch::X86_64, format!(".disk/info: {}", di));
        } else if l.contains("armhf") {
            v.add(Arch::Arm32, format!(".disk/info: {}", di));
        }
    }
    let vl = info.volume_id.to_ascii_lowercase();
    if v.0.is_empty() {
        // weak, label-based hints only when nothing stronger exists
        if vl.contains("aarch64") || vl.contains("arm64") {
            v.add(Arch::Aarch64, format!("volume label '{}' (weak hint)", info.volume_id));
        } else if vl.contains("x86_64") || vl.contains("amd64") {
            v.add(Arch::X86_64, format!("volume label '{}' (weak hint)", info.volume_id));
        }
    }
    if v.0.is_empty() && info.el_torito_platforms == [0] {
        v.add(Arch::X86, "El Torito: BIOS-only boot catalog (x86 PC)");
    }
    ins.notes.push(format!("El Torito platforms: {:02x?}", info.el_torito_platforms));
    v.resolve(ins);
}

fn inspect_disk(src: &Src, layout: disk::DiskLayout, ins: &mut Inspection) {
    let mut v = Votes::default();
    ins.scheme = Some(layout.scheme.to_string());
    disk_raw_bootloaders(src, ins);
    let mut pi_boot: Option<(usize, Vec<fat::DirEntry>, Option<String>)> = None;

    for rp in &layout.parts {
        let off = rp.start_lba * disk::SECTOR;
        let fs = disk::probe_fs(src, off);
        ins.partitions.push(Partition {
            index: rp.index,
            start_lba: rp.start_lba,
            sectors: rp.sectors,
            type_desc: rp.type_desc.clone(),
            fs: fs.as_ref().map(|f| f.kind.clone()),
            label: fs.as_ref().and_then(|f| f.label.clone()).or_else(|| rp.name.clone().filter(|n| !n.is_empty())),
            bootable: rp.bootable,
            detail: fs.as_ref().and_then(|f| f.detail.clone()),
        });
        match rp.guid.as_deref() {
            Some(disk::GUID_ROOT_AA64) => v.add(Arch::Aarch64, format!("partition {} has GPT type 'Linux root (AArch64)'", rp.index)),
            Some(disk::GUID_ROOT_ARM32) => v.add(Arch::Armv7, format!("partition {} has GPT type 'Linux root (ARM32)'", rp.index)),
            Some(disk::GUID_ROOT_X64) => v.add(Arch::X86_64, format!("partition {} has GPT type 'Linux root (x86-64)'", rp.index)),
            Some(disk::GUID_ROOT_X86) => v.add(Arch::X86, format!("partition {} has GPT type 'Linux root (x86)'", rp.index)),
            _ => {}
        }
        if let Some(f) = &fs {
            scan_fs_partition(src, off, &f.kind, rp.index, ins, &mut v);
        }
        if matches!(fs.as_ref().map(|f| f.kind.as_str()), Some("fat32" | "fat16" | "fat12")) {
            if let Some(fat) = fat::Fat32::open(src, off) {
                bootloader::from_fat(&fat, rp.index, &mut ins.bootloaders);
                let root = fat.root_entries();
                let has = |n: &str| root.iter().any(|e| e.name.eq_ignore_ascii_case(n));
                // EFI System Partition?
                if let Some(boot) = fat.find("EFI/BOOT") {
                    for e in fat.list_dir(boot.cluster) {
                        match e.name.to_ascii_uppercase().as_str() {
                            "BOOTAA64.EFI" => {
                                v.add(Arch::Aarch64, format!("partition {}: EFI/BOOT/BOOTAA64.EFI", rp.index));
                                ins.uefi_aa64 = true;
                            }
                            "BOOTX64.EFI" => v.add(Arch::X86_64, format!("partition {}: EFI/BOOT/BOOTX64.EFI", rp.index)),
                            "BOOTARM.EFI" => v.add(Arch::Armv7, format!("partition {}: EFI/BOOT/BOOTARM.EFI (UEFI 32-bit ARM is ARMv7)", rp.index)),
                            _ => {}
                        }
                    }
                }
                // Raspberry Pi boot partition?
                if has("config.txt") && (has("cmdline.txt") || has("start4.elf") || has("start.elf") || root.iter().any(|e| e.name.to_ascii_lowercase().starts_with("kernel"))) {
                    let cmd = fat.find("cmdline.txt").map(|e| String::from_utf8_lossy(&fat.read_file(&e, 4096)).trim().to_string());
                    pi_boot = Some((rp.index, root.clone(), cmd));
                }
            }
        }
    }

    if let Some((bidx, root, cmdline)) = pi_boot {
        let names: Vec<String> = root.iter().map(|e| e.name.clone()).collect();
        let present = |n: &str| names.iter().find(|x| x.eq_ignore_ascii_case(n)).cloned();
        let mut kernels: Vec<(String, Arch)> = Vec::new();
        for k in ["kernel8.img", "kernel_2712.img", "kernel7.img", "kernel7l.img", "kernel.img"] {
            if let Some(real) = present(k) {
                let a = match crate::arm::pi_kernel_info(k).map(|x| x.0) {
                    Some("aarch64") => Arch::Aarch64,
                    Some("armv7") => Arch::Armv7,
                    _ => Arch::Armv6,
                };
                v.add(a, format!("Raspberry Pi boot partition has {} ({})", real, crate::arm::pi_kernel_info(k).map(|x| x.1).unwrap_or("")));
                kernels.push((real, a));
            }
        }
        if let Some((primary, parch)) = kernels.first().cloned() {
            let initrd_names: &[&str] = if parch == Arch::Aarch64 { &["initramfs8", "initramfs_2712"] } else if parch == Arch::Armv7 { &["initramfs7", "initramfs7l", "initramfs"] } else { &["initramfs"] };
            let initrd = initrd_names.iter().find_map(|n| present(n));
            let dtbs: Vec<String> = names.iter().filter(|n| n.to_ascii_lowercase().ends_with(".dtb")).cloned().collect();
            let root_partition = cmdline.as_deref().and_then(|c| root_from_cmdline(c, layout.mbr_signature)).or_else(|| {
                ins.partitions.iter().find(|p| matches!(p.fs.as_deref(), Some("ext4" | "ext3" | "ext2"))).map(|p| p.index)
            });
            ins.pi = Some(PiBoot { boot_partition: bidx, kernel: primary, initrd, cmdline, root_partition, dtbs, arch: parch, kernels });
            ins.distro = Some(if parch == Arch::Aarch64 { "Raspberry Pi OS (or compatible)" } else { "Raspberry Pi OS 32-bit (or compatible)" }.into());
        }
    }
    if ins.partitions.iter().any(|p| p.label.as_deref() == Some("rootfs") || p.label.as_deref() == Some("bootfs")) {
        ins.notes.push("partition labels 'bootfs'/'rootfs' match Raspberry Pi OS conventions".into());
    }
    v.resolve(ins);
}

/// Opens whichever root-filesystem reader matches the probed filesystem kind.
pub fn open_rootfs<'a>(src: &'a Src, off: u64, kind: &str) -> Option<Box<dyn rootfs::RootFs + 'a>> {
    match kind {
        "ext2" | "ext3" | "ext4" => ext::Ext::open(src, off).map(|x| Box::new(x) as Box<dyn rootfs::RootFs>),
        "btrfs" => btrfs::Btrfs::open(src, off).map(|x| Box::new(x) as Box<dyn rootfs::RootFs>),
        "erofs" => erofs::Erofs::open(src, off).map(|x| Box::new(x) as Box<dyn rootfs::RootFs>),
        "squashfs" => squashfs::Squash::open(src, off).map(|x| Box::new(x) as Box<dyn rootfs::RootFs>),
        _ => None,
    }
}

/// Reads a root filesystem: distro, architecture (from ELF binaries), /boot contents, bootloader config.
fn scan_root(x: &dyn rootfs::RootFs, idx: usize, ins: &mut Inspection, v: &mut Votes) {
    let fsn = x.fs_name();
    if let Some(osr) = x.read_path("/etc/os-release", 8192).or_else(|| x.read_path("/usr/lib/os-release", 8192)) {
        if let Some(n) = archive::os_pretty_name(&String::from_utf8_lossy(&osr)) {
            ins.distro.get_or_insert(n);
        }
    }
    for cand in ["/bin/busybox", "/bin/sh", "/usr/bin/env", "/sbin/init", "/bin/bash", "/usr/bin/bash", "/lib/systemd/systemd", "/usr/bin/busybox"] {
        if let Some(d) = x.read_path(cand, 8 << 20) {
            if let Some(e) = crate::arm::analyze_elf(&d) {
                let a = Arch::from_elf(&e);
                if a != Arch::Unknown {
                    v.add(a, format!("partition {} ({}): {} is an {} ELF", idx, fsn, cand, a.as_str()));
                    break;
                }
            }
        }
    }
    if let Some(mut names) = x.list_names("/boot") {
        names.sort();
        for n in &names {
            let l = n.to_ascii_lowercase();
            let kind = if l.starts_with("vmlinuz") || l.starts_with("vmlinux") || l == "image" || l.starts_with("image-") || l == "zimage" || l == "uimage" || (l.starts_with("kernel") && l.ends_with(".img")) {
                "kernel"
            } else if l.starts_with("initrd") || l.starts_with("initramfs") {
                "initrd"
            } else if l == "dtb" || l == "dtbs" || l.starts_with("dtbs-") || l.starts_with("dtb-") {
                "dtb-dir"
            } else if l == "config.txt" || l == "boot.scr" || l == "boot.cmd" || l == "extlinux" || l == "grub" || l == "grub2" || l == "efi" {
                "config"
            } else {
                continue;
            };
            ins.root_boot.push(RootBoot { partition: idx, path: format!("/boot/{}", n), kind });
        }
        let has = |n: &str| names.iter().any(|x| x == n);
        if has("extlinux") {
            bootloader::add_pub(&mut ins.bootloaders, "extlinux/U-Boot distro boot", format!("partition {}: /boot/extlinux", idx));
        }
        if has("grub") || has("grub2") {
            bootloader::add_pub(&mut ins.bootloaders, "GRUB", format!("partition {}: /boot/grub", idx));
        }
        if has("boot.scr") || has("boot.cmd") {
            bootloader::add_pub(&mut ins.bootloaders, "U-Boot", format!("partition {}: /boot/boot.scr", idx));
        }
    }
    for (p, kind) in [("/vmlinuz", "kernel"), ("/initrd.img", "initrd")] {
        if x.exists(p) && !ins.root_boot.iter().any(|r| r.path == p) {
            ins.root_boot.push(RootBoot { partition: idx, path: p.into(), kind });
        }
    }
}

fn scan_fs_partition(src: &Src, off: u64, kind: &str, idx: usize, ins: &mut Inspection, v: &mut Votes) {
    match open_rootfs(src, off, kind) {
        Some(x) => scan_root(&*x, idx, ins, v),
        None if matches!(kind, "squashfs" | "erofs" | "btrfs") => {
            ins.notes.push(format!("partition {}: {} contents could not be read (unsupported variant or compression)", idx, kind))
        }
        None => {}
    }
}

/// Parses `root=PARTUUID=<sig>-NN` or `root=/dev/mmcblk0pN`-style arguments.
pub fn root_from_cmdline(cmdline: &str, mbr_sig: Option<u32>) -> Option<usize> {
    for tok in cmdline.split_whitespace() {
        if let Some(v) = tok.strip_prefix("root=") {
            if let Some(pu) = v.strip_prefix("PARTUUID=") {
                let (sig, n) = pu.rsplit_once('-')?;
                if let (Some(s), Ok(sv)) = (mbr_sig, u32::from_str_radix(sig, 16)) {
                    if s != sv {
                        return None;
                    }
                }
                return n.trim_start_matches('0').parse().ok();
            }
            if let Some(idx) = v.rfind('p').or_else(|| v.rfind("sda")) {
                return v[idx..].trim_start_matches(|c: char| !c.is_ascii_digit()).parse().ok();
            }
        }
    }
    None
}

/// Reads a file from a FAT32 partition of an image (used to extract kernels).
/// Reads a file from an ext2/3/4 filesystem inside an image (any readable container).
pub fn read_ext_file(image: &Path, partition_start_lba: u64, path: &str, max: usize) -> Result<Vec<u8>, String> {
    read_rootfs_file(image, partition_start_lba, path, max)
}

/// Reads a file from the root filesystem (ext, SquashFS, ...) of a partition, whatever the container.
pub fn read_rootfs_file(image: &Path, partition_start_lba: u64, path: &str, max: usize) -> Result<Vec<u8>, String> {
    let (src, _) = vdisk::open_any(image)?;
    let off = partition_start_lba * disk::SECTOR;
    let kind = disk::probe_fs(&src, off).map(|f| f.kind).ok_or("no filesystem at the partition start")?;
    let x = open_rootfs(&src, off, &kind).ok_or_else(|| format!("cannot read {} filesystems", kind))?;
    x.read_path(path, max).ok_or_else(|| format!("{} not found or unreadable in the {} filesystem", path, kind))
}

pub fn read_fat_file(image: &Path, partition_start_lba: u64, name: &str, max: usize) -> Result<Vec<u8>, String> {
    let (src, _) = vdisk::open_any(image)?;
    let fat = fat::Fat32::open(&src, partition_start_lba * disk::SECTOR).ok_or("not a FAT partition")?;
    let e = fat.find(name).ok_or_else(|| format!("{} not found in partition", name))?;
    let data = fat.read_file(&e, max);
    if data.len() != e.size as usize {
        return Err(format!("{}: short read ({} of {} bytes)", name, data.len(), e.size));
    }
    Ok(data)
}

impl fmt::Display for Inspection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "File        : {}", self.path.display())?;
        writeln!(f, "Size        : {}", human(self.size))?;
        writeln!(f, "Format      : {}", self.kind.as_str())?;
        writeln!(f, "Guest arch  : {}", self.arch.as_str())?;
        if let Some(l) = &self.label {
            writeln!(f, "Label       : {}", l)?;
        }
        if let Some(d) = &self.distro {
            writeln!(f, "Distro      : {}", d)?;
        }
        if let Some(s) = &self.scheme {
            writeln!(f, "Partitioning: {}", s)?;
        }
        for p in &self.partitions {
            writeln!(
                f,
                "  part {:<2} {:<22} {:<8} {:>10} start={} label={}{}{}",
                p.index,
                p.type_desc,
                p.fs.as_deref().unwrap_or("-"),
                human(p.sectors * 512),
                p.start_lba,
                p.label.as_deref().unwrap_or("-"),
                if p.bootable { " [boot]" } else { "" },
                p.detail.as_ref().map(|d| format!(" ({})", d)).unwrap_or_default()
            )?;
        }
        if let Some(c) = &self.container {
            writeln!(f, "Container   : {} (virtual size {})", c.name(), human(self.virtual_size))?;
        }
        if let Some(u) = &self.unreadable {
            writeln!(f, "Unreadable  : {}", u)?;
        }
        for b in &self.bootloaders {
            writeln!(f, "Bootloader  : {} [{}]", b.name, b.evidence)?;
        }
        if let Some(a) = &self.archive {
            writeln!(f, "Archive     : {} compression, {} entries{}", a.compression, a.entries, if a.truncated { " (partial read)" } else { "" })?;
            if !a.boot_files.is_empty() {
                writeln!(f, "  boot files: {}", a.boot_files.join(", "))?;
            }
        }
        writeln!(f, "UEFI AArch64: {}", if self.uefi_aa64 { "yes" } else { "no" })?;
        if let Some(p) = &self.pi {
            writeln!(f, "Raspberry Pi: boot partition {}, kernel {}, root partition {}", p.boot_partition, p.kernel, p.root_partition.map(|n| n.to_string()).unwrap_or("?".into()))?;
            if let Some(c) = &p.cmdline {
                writeln!(f, "  cmdline.txt: {}", c)?;
            }
        }
        for e in &self.evidence {
            writeln!(f, "Evidence    : {}", e)?;
        }
        for n in &self.notes {
            writeln!(f, "Note        : {}", n)?;
        }
        match &self.verdict {
            Verdict::Supported => writeln!(f, "Verdict     : SUPPORTED ({} guest)", self.arch.as_str()),
            Verdict::Unsupported(r) => writeln!(f, "Verdict     : UNSUPPORTED - {}", r),
            Verdict::Unknown(r) => writeln!(f, "Verdict     : UNKNOWN - {}", r),
        }
    }
}
