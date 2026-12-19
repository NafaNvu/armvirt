//! `armbox plan`, `armbox formats`, `armbox run` and the ARM section of `armbox probe` (0.3).
//! `plan` answers: what is this image, what does booting it need, how could this host run it
//! (native > KVM > lightweight > emulation) and what is missing.
use crate::arm;
use crate::backend;
use crate::bootcheck::Tri;
use crate::config::VmConfig;
use crate::exec::{self, Facts, HostKind, Scope};
use crate::image::{self, Arch, Kind, Verdict};
use crate::resources;
use crate::soc::HostInfo;
use crate::util::{find_in_path, human, read_to_string_opt};
use std::fmt::Write as _;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

/// Machine ArmBox would pick for a guest architecture when the image does not say otherwise.
fn default_machine(garch: Arch, ins: &image::Inspection) -> &'static str {
    match (garch, ins.pi.is_some()) {
        (Arch::Armv6, _) => "raspi0",
        (Arch::Armv7 | Arch::Arm32, true) => "raspi2b",
        _ => "virt",
    }
}

/// What booting needs, and which of it is present: (have, missing).
pub fn requirements(ins: &image::Inspection, garch: Arch) -> (Vec<String>, Vec<String>) {
    let (mut have, mut need) = (Vec::new(), Vec::new());
    let ak = resources::arch_key(garch);
    if let Some(u) = &ins.unreadable {
        need.push(format!("image content is unreadable: {}", u));
        need.push(format!("or supply what ArmBox cannot see: --kernel FILE --arch {}", ak));
        return (have, need);
    }
    match ins.kind {
        Kind::Archive if ins.archive.as_ref().map(|a| a.format == "cpio").unwrap_or(false) => {
            have.push("an initramfs (early root filesystem)".into());
            need.push(format!("a kernel for it: `armbox create --kernel FILE --initrd <this file> --arch {}` (Raspberry Pi boards also need --dtb)", ak));
        }
        Kind::Archive if ins.archive.as_ref().map(|a| a.format == "deb").unwrap_or(false) => {
            let a = ins.archive.as_ref().unwrap();
            have.push(format!("a package payload: {} initramfs image(s), boot files: {}", a.initramfs.len(), if a.boot_files.is_empty() { "none".into() } else { a.boot_files.join(", ") }));
            need.push("a package is not a bootable image and carries no kernel: take a kernel (e.g. a Raspberry Pi kernel.img for ARMv6) from the distribution it targets".into());
            if !a.initramfs.is_empty() {
                need.push(format!("then boot: `armbox create --kernel KERNEL --initrd <extracted initramfs> --arch {} --pi-machine {} --dtb <board dtb>` (extract the .gz from the package's data.tar first)", ak, if garch == Arch::Armv6 { "raspi0" } else { "raspi2b" }));
            }
        }
        Kind::Archive => {
            need.push("an archive holds files only: no kernel, no bootloader — it cannot boot".into());
            need.push("to run one program from it: extract it, then `armbox run <elf>`".into());
            need.push(format!("to boot it as a system: unpack onto a disk image and use --kernel FILE --arch {}", ak));
        }
        Kind::Iso9660 if garch != Arch::Aarch64 => need.push("32-bit ARM ISO: no 32-bit UEFI firmware is supported (AArch64 ISOs only)".into()),
        Kind::Iso9660 if ins.uefi_aa64 => {
            have.push("UEFI AArch64 boot path (EFI/BOOT/BOOTAA64.EFI)".into());
            match backend::qemu::find_firmware() {
                Some(p) => have.push(format!("UEFI firmware on this host: {}", p.display())),
                None => need.push("AArch64 UEFI firmware (qemu-efi-aarch64 / AAVMF) — not found on this host".into()),
            }
        }
        Kind::Iso9660 => need.push("no EFI/BOOT/BOOTAA64.EFI: only UEFI ISOs boot".into()),
        Kind::Disk if ins.pi.is_some() => {
            let pi = ins.pi.as_ref().unwrap();
            have.push(format!("Raspberry Pi firmware layout, kernel {} ({})", pi.kernel, pi.arch.as_str()));
            if pi.root_partition.is_some() {
                have.push("root partition identified".into());
            } else {
                need.push("root partition could not be identified".into());
            }
            if pi.dtbs.is_empty() {
                need.push("no device tree (.dtb) on the boot partition: Pi board machines need one (or --dtb)".into());
            } else {
                have.push(format!("{} device tree(s) on the boot partition", pi.dtbs.len()));
            }
            if garch.is_arm32() {
                have.push(format!("{} guest: Pi board model {} (or generic 'virt' if the kernel has virtio)", ak, default_machine(garch, ins)));
            }
        }
        Kind::Disk if ins.uefi_aa64 && garch == Arch::Aarch64 => {
            have.push("EFI System Partition with BOOTAA64.EFI".into());
            if backend::qemu::find_firmware().is_none() {
                need.push("AArch64 UEFI firmware — not found on this host".into());
            }
        }
        Kind::Disk => {
            let bl: Vec<String> = ins.bootloaders.iter().map(|b| format!("{} ({})", b.name, b.evidence)).collect();
            if !bl.is_empty() {
                have.push(format!("bootloader detected (reported only, never executed): {}", bl.join("; ")));
            }
            need.push(format!("a kernel: ArmBox boots the image with its own kernel — `--kernel FILE [--dtb FILE] --arch {}`", ak));
            if !ins.partitions.iter().any(|p| p.fs.as_deref().map(|f| ["ext4", "ext3", "ext2", "btrfs", "squashfs", "erofs", "xfs", "f2fs"].contains(&f)).unwrap_or(false)) {
                need.push("no Linux root filesystem recognised in the image (pass --cmdline root=...)".into());
            }
        }
        Kind::KernelImage | Kind::ZImage | Kind::UImage | Kind::Gzip | Kind::Elf | Kind::Qcow2 => {
            have.push("a kernel image: booted directly (-kernel)".into());
        }
        Kind::EfiApp => need.push("bare EFI applications cannot be booted".into()),
        _ => need.push("unrecognised image".into()),
    }
    if garch == Arch::Armv6 {
        need.push("ARMv6 runs only on the Raspberry Pi Zero/1 board models (raspi0 / raspi1ap): software emulation, needs a Pi device tree (bcm2708-*.dtb)".into());
    }
    if garch.is_arm32() && matches!(ins.kind, Kind::KernelImage | Kind::ZImage | Kind::UImage | Kind::Elf) {
        need.push("a root disk or initramfs (the kernel alone only proves it starts); on Pi boards also --dtb FILE".into());
    }
    (have, need)
}

pub fn plan_cmd(path: &str, arch_override: Option<&str>) -> Result<i32, String> {
    let ins = image::inspect(&PathBuf::from(path))?;
    let host = HostInfo::detect();
    let garch = match arch_override {
        Some(a) => Arch::parse(a).filter(|x| x.is_arm()).ok_or_else(|| format!("--arch must be aarch64|armv7|armv6, got '{}'", a))?,
        None => ins.arch,
    };
    let mut o = String::new();
    let _ = writeln!(o, "== Image ==");
    let _ = writeln!(o, "File        : {}", path);
    let _ = writeln!(o, "Kind        : {}{}", ins.kind.as_str(), ins.container.as_ref().map(|c| format!("   container: {}", c.name())).unwrap_or_default());
    let _ = writeln!(o, "Guest arch  : {}{}", ins.arch.as_str(), if arch_override.is_some() { format!("   (overridden: {})", garch.as_str()) } else { String::new() });
    let _ = writeln!(o, "Size        : {} (virtual {})", human(ins.size), human(ins.virtual_size.max(ins.size)));
    if let Some(d) = &ins.distro {
        let _ = writeln!(o, "Distro      : {}", d);
    }
    for p in &ins.partitions {
        let _ = writeln!(o, "Partition {} : {} {}{}", p.index, p.type_desc, p.fs.as_deref().unwrap_or("?"), p.detail.as_ref().map(|d| format!(" [{}]", d)).unwrap_or_default());
    }
    for b in &ins.bootloaders {
        let _ = writeln!(o, "Bootloader  : {} ({})", b.name, b.evidence);
    }
    for n in &ins.notes {
        let _ = writeln!(o, "Note        : {}", n);
    }
    let supported = match &ins.verdict {
        Verdict::Supported => "supported".to_string(),
        Verdict::Unsupported(r) => format!("UNSUPPORTED: {}", r),
        Verdict::Unknown(r) => format!("undetermined: {}", r),
    };
    let _ = writeln!(o, "Verdict     : {}", supported);

    let _ = writeln!(o, "\n== Boot requirements ==");
    let (have, need) = requirements(&ins, if garch.is_arm() { garch } else { Arch::Aarch64 });
    for h in &have {
        let _ = writeln!(o, "  have    {}", h);
    }
    for n in &need {
        let _ = writeln!(o, "  MISSING {}", n);
    }
    if have.is_empty() && need.is_empty() {
        let _ = writeln!(o, "  (nothing recorded)");
    }

    let g = if garch.is_arm() { garch } else { Arch::Aarch64 };
    let machine = default_machine(g, &ins);
    let facts = Facts::detect(&host);
    let _ = writeln!(o, "\n== How this host ({}) could run a {} guest ==", host.cpu.arch, g.as_str());
    let _ = writeln!(o, "Priority: 1 native > 2 KVM > 3 lightweight > 4 emulation   (machine considered: {})", machine);
    let opts = exec::plan(&facts, g, machine);
    for x in &opts {
        let _ = writeln!(o, "  [{}] {:<8} {:<9} {}", x.tier.label(), if x.scope == Scope::Userland { "userland" } else { "vm" }, x.available.as_str(), x.method);
        let _ = writeln!(o, "        {}", x.reason);
    }
    let bu = exec::best(&opts, Scope::Userland);
    let bv = exec::best(&opts, Scope::Vm);
    let _ = writeln!(o, "Best for a single program : {}", bu.map(|x| format!("{} ({})", x.method, x.tier.label())).unwrap_or("none available on this host".into()));
    let _ = writeln!(o, "Best for a whole system   : {}", bv.map(|x| format!("{} ({})", x.method, x.tier.label())).unwrap_or("none available on this host".into()));

    // backend ranking for the VM this image would create
    let _ = writeln!(o, "\n== Backend ranking (armbox boot, backend=auto) ==");
    let ak = resources::arch_key(g);
    let al = resources::recommend(&host, ak, machine, None, None, 1024);
    let (cpus, mem) = al.as_ref().map(|a| (a.cpus, a.memory_mb)).unwrap_or((1, 512));
    let fw = matches!(ins.kind, Kind::Iso9660) || (ins.kind == Kind::Disk && ins.pi.is_none() && ins.uefi_aa64 && g == Arch::Aarch64);
    let cfg = VmConfig {
        name: "plan".into(), backend: "auto".into(), accel: "auto".into(), cpus, memory_mb: mem, cpu_model: "auto".into(), graphics: false,
        net: "user".into(), ssh_port: None, boot_mode: if fw { "firmware" } else { "kernel" }.into(), image: PathBuf::from(path), image_sha256: String::new(),
        cdrom: None, disk: None, disk_format: "raw".into(), kernel: None, initrd: None, cmdline: String::new(), firmware: None,
        machine: machine.into(), dtb: None, firmware_mode: "pflash".into(), kernel_virtio: "unknown".into(), arch: ak.into(), gpu: "2d".into(), io: "safe".into(), balloon: false, cpu_affinity: "none".into(), extras: Default::default(),
    };
    for (i, c) in backend::rank("auto", &cfg, &host).iter().enumerate() {
        let _ = writeln!(o, "  {}. {:<7} {:<6} {}", i + 1, c.name, if c.usable { c.tier.label().split(' ').nth(1).unwrap_or("") } else { "-" }, if c.usable { c.why.clone() } else { format!("not usable: {}", c.why) });
    }
    let _ = writeln!(o, "  (order within a tier: crosvm before qemu; override with ARMBOX_BACKEND_ORDER=qemu,crosvm)");

    let _ = writeln!(o, "\n== Resources ==");
    match al {
        Ok(a) => {
            let _ = writeln!(o, "  default VM: {} vCPU, {} MiB (host: {} cores, {} MiB available)", a.cpus, a.memory_mb, host.cpu.logical_cores, host.mem.available_mb);
            for n in &a.notes {
                let _ = writeln!(o, "  note: {}", n);
            }
        }
        Err(e) => {
            let _ = writeln!(o, "  {}", e);
        }
    }
    let _ = writeln!(o, "  limits are applied through the VMM (-smp/-m); ArmBox does not use cgroups");
    print!("{}", o);
    Ok(if need.is_empty() && matches!(ins.verdict, Verdict::Supported) { 0 } else { 2 })
}

/// Honest support matrix. The "verified with" column states how each row was tested in ArmBox's own suite.
pub fn formats_text() -> String {
    let rows: &[(&str, &str, &str)] = &[
        ("ISO 9660 (+El Torito/UEFI)", "detect+inspect; boot: AArch64 UEFI only", "synthetic ISOs"),
        ("IMG / RAW disk (MBR, GPT)", "detect+inspect; boot: Pi layout, ESP, kernel in rootfs, or --kernel", "synthetic + built Pi layouts"),
        ("QCOW2 (v2/v3, plain clusters)", "read inside; boot via QEMU overlay", "synthetic qcow2 (no qemu-img here)"),
        ("VHD fixed / dynamic", "read inside", "synthetic VHD"),
        ("VHDX (dynamic/fixed, no parent)", "read inside", "synthetic VHDX"),
        ("VMDK monolithic sparse", "read inside; descriptor/compressed: explained", "synthetic VMDK"),
        ("TAR / TAR.GZ", "inspect (arch from ELF, os-release); not bootable", "REAL tar+gzip"),
        ("TAR.XZ / .BZ2 / .ZST", "inspect via the system xz/bzip2/zstd tool", "REAL xz, bzip2; zstd absent here"),
        ("FAT12 / FAT16 / FAT32", "read files (boot partitions, ESP)", "REAL Pi-style FAT32 layouts built by test code; FAT12/16 synthetic"),
        ("EXT2/3/4", "read files, dirs, symlinks; kernel/distro/arch found inside", "REAL mkfs.ext4 -d (ext2, ext3 block-map, ext4, 1K blocks, 20 MiB file byte-exact)"),
        ("SquashFS 4 (gzip, xz, zstd)", "read files, dirs, symlinks, fragments; lzma/lzo/lz4 not read", "synthetic writer (gzip, xz real tools); no mksquashfs"),
        ("EROFS (uncompressed)", "read files; compressed (LZ4/LZMA) layouts not read", "synthetic writer; offsets from memory of erofs_fs.h"),
        ("Btrfs (single device)", "read files; RAID0/5/6/10, LZO not read; default subvolume only", "synthetic writer; no mkfs.btrfs"),
        ("Kernels: Image, zImage, uImage, ELF", "detect arch (ARMv6/v7/AArch64, hard-float); boot via -kernel", "REAL llvm-mc ARM objects; no real kernel booted"),
    ];
    let mut o = String::from("Format                         | What ArmBox 0.3 does                                     | Verified with\n");
    o.push_str(&"-".repeat(110));
    o.push('\n');
    for (a, b, c) in rows {
        let _ = writeln!(o, "{:<30} | {:<56} | {}", a, b, c);
    }
    o.push_str("\nArchitectures: AArch64, ARMv7/ARMhf, ARMv6 (Pi 0/1 board models), generic 32-bit ARM (detected, treated as ARMv7).\n");
    o.push_str("Nothing here has been run on ARM hardware, and no real QEMU/crosvm/KVM was available when 0.3 was built:\n");
    o.push_str("detection and command-line generation are tested; actual guest boots are NOT verified.\n");
    o
}

/// `armbox run <elf> [args...]`: run a foreign-architecture program by the best available method.
pub fn run_cmd(args: &[String]) -> Result<i32, String> {
    let file = args.first().ok_or("run needs an ELF file")?;
    let path = PathBuf::from(file);
    let mut head = vec![0u8; 8 << 20];
    let n = {
        use std::io::Read;
        std::fs::File::open(&path).map_err(|e| format!("{}: {}", file, e))?.read(&mut head).map_err(|e| e.to_string())?
    };
    head.truncate(n);
    let elf = arm::analyze_elf(&head).ok_or_else(|| format!("{} is not an ELF executable", file))?;
    let garch = Arch::from_elf(&elf);
    if !garch.is_arm() {
        return Err(format!("{} is a {} binary: `armbox run` handles ARM programs only", file, garch.as_str()));
    }
    let host = HostInfo::detect();
    let facts = Facts::detect(&host);
    let opts = exec::plan(&facts, garch, "virt");
    let rest: Vec<String> = args[1..].to_vec();
    eprintln!("armbox: {} program ({})", garch.as_str(), elf.arm.as_ref().map(|a| if a.hard_float { "hard-float" } else { "soft-float" }).unwrap_or("EABI info absent"));
    let abs = std::fs::canonicalize(&path).map_err(|e| e.to_string())?;
    let executable = std::fs::metadata(&abs).map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o111 != 0).unwrap_or(false);
    let native = opts.iter().find(|o| o.tier == exec::Tier::Native && o.scope == Scope::Userland);
    let binfmt = opts.iter().find(|o| o.method.contains("binfmt"));
    let try_direct = |why: &str| -> Result<i32, String> {
        if !executable {
            return Err(format!("{} is not executable; ArmBox does not modify your files (run `chmod +x` on a copy)", file));
        }
        eprintln!("armbox: {}", why);
        let e = Command::new(&abs).args(&rest).exec();
        Err(format!("could not execute {}: {}", file, e))
    };
    if let Some(n) = native {
        if n.available == Tri::Yes {
            return try_direct(&format!("tier 1 native — {}", n.reason));
        }
    }
    if let Some(b) = binfmt {
        if b.available == Tri::Yes {
            return try_direct("tier 3 lightweight — binfmt_misc hands the binary to qemu-user");
        }
    }
    let names: &[&str] = if garch == Arch::Aarch64 { &["qemu-aarch64", "qemu-aarch64-static"] } else { &["qemu-arm", "qemu-arm-static"] };
    if let Some(q) = names.iter().find_map(|n| find_in_path(n)) {
        eprintln!("armbox: tier 3 lightweight — qemu-user ({})", q.display());
        let st = Command::new(&q).arg(&abs).args(&rest).status().map_err(|e| e.to_string())?;
        return Ok(st.code().unwrap_or(1));
    }
    let mut msg = format!("cannot run this {} program on this {} host:\n", garch.as_str(), host.cpu.arch);
    for o in opts.iter().filter(|o| o.scope == Scope::Userland) {
        let _ = writeln!(msg, "  - {}: {}", o.method, o.reason);
    }
    let _ = writeln!(msg, "  - qemu-user binary ({}): not found in PATH", names[0]);
    msg.push_str("install qemu-user (or qemu-user-static) to run it by emulation, or boot a whole system with `armbox create` + `armbox boot`");
    Err(msg)
}

/// ARM-specific host facts for `armbox probe`.
pub fn host_arm_section(host: &HostInfo) -> String {
    let f = Facts::detect(host);
    let arm = exec::parse_arm_cpuinfo(&read_to_string_opt("/proc/cpuinfo").unwrap_or_default());
    let mut o = String::from("\nARM compatibility:\n");
    let kind = match f.host_kind {
        HostKind::Aarch64 => "AArch64",
        HostKind::Armv7 => "32-bit ARMv7",
        HostKind::Armv6 => "32-bit ARMv6",
        HostKind::Other => "not ARM",
    };
    let _ = writeln!(o, "  host kind          : {} ({})", kind, f.host_arch);
    if let Some(n) = arm.cpu_architecture {
        let _ = writeln!(o, "  CPU architecture   : ARMv{}", n);
    }
    if let Some(m) = arm.revision.and_then(exec::pi_revision) {
        let _ = writeln!(o, "  Raspberry Pi       : {} ({}, up to {})", m.name, m.soc, m.max_arch);
    } else if let Some(m) = &arm.model {
        let _ = writeln!(o, "  board model        : {}", m);
    }
    let _ = writeln!(o, "  runs 32-bit code   : {} ({})", f.aarch32_native.as_str(), f.aarch32_detail);
    let _ = writeln!(o, "  32-bit kernel (KVM): {} (cores implement AArch32 at EL1; table-based heuristic)", f.aarch32_el1.as_str());
    let _ = writeln!(o, "  binfmt handlers    : {}", if f.binfmt.is_empty() { "none".into() } else { f.binfmt.join(", ") });
    let _ = writeln!(
        o,
        "  VMMs               : qemu-system-aarch64={} qemu-system-arm={} crosvm={}",
        f.qemu_aarch64.is_some(),
        f.qemu_arm.is_some(),
        f.crosvm.is_some()
    );
    o
}
