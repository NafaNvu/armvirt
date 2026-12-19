mod common;
use armbox::image::{self, Arch, Kind, Verdict};
use common::*;
use std::path::PathBuf;

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("armbox-test-{}-inspect", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d.join(name)
}

#[test]
fn arm64_kernel_image() {
    let p = tmp("Image");
    std::fs::write(&p, arm64_kernel()).unwrap();
    let i = image::inspect(&p).unwrap();
    assert_eq!((i.kind, i.arch, i.verdict), (Kind::KernelImage, Arch::Aarch64, Verdict::Supported));
}

#[test]
fn elf_and_pe_architectures() {
    let p = tmp("a.elf");
    std::fs::write(&p, elf(183)).unwrap();
    assert_eq!(image::inspect(&p).unwrap().arch, Arch::Aarch64);
    std::fs::write(&p, elf(62)).unwrap();
    let i = image::inspect(&p).unwrap();
    assert_eq!(i.arch, Arch::X86_64);
    assert!(matches!(i.verdict, Verdict::Unsupported(_)));
    // 0.3: 32-bit ARM is a supported guest family (0.1/0.2 rejected it)
    std::fs::write(&p, elf(40)).unwrap();
    let i = image::inspect(&p).unwrap();
    assert_eq!((i.arch, i.verdict), (Arch::Arm32, Verdict::Supported));
    let q = tmp("b.efi");
    std::fs::write(&q, pe(0xAA64)).unwrap();
    let i = image::inspect(&q).unwrap();
    assert_eq!((i.kind, i.arch, i.uefi_aa64), (Kind::EfiApp, Arch::Aarch64, true));
}

#[test]
fn raspberry_pi_os_64bit() {
    let p = tmp("pi64.img");
    pi_image(&p, true);
    let i = image::inspect(&p).unwrap();
    assert_eq!(i.kind, Kind::Disk);
    assert_eq!(i.arch, Arch::Aarch64);
    assert_eq!(i.verdict, Verdict::Supported);
    assert_eq!(i.scheme.as_deref(), Some("MBR"));
    assert_eq!(i.partitions.len(), 2);
    assert_eq!(i.partitions[0].fs.as_deref(), Some("fat32"));
    assert_eq!(i.partitions[0].label.as_deref(), Some("bootfs"));
    assert_eq!(i.partitions[1].fs.as_deref(), Some("ext4"));
    assert_eq!(i.partitions[1].label.as_deref(), Some("rootfs"));
    let pi = i.pi.expect("raspberry pi layout");
    assert_eq!(pi.kernel, "kernel8.img", "NT lowercase flags honoured");
    assert_eq!(pi.root_partition, Some(2));
    assert_eq!(pi.boot_partition, 1);
    assert_eq!(pi.cmdline.as_deref(), Some(PI_CMDLINE));
    assert!(pi.dtbs.iter().any(|d| d == PI_DTB), "long file name (LFN) must be decoded: {:?}", pi.dtbs);
    // kernel can be extracted byte-exactly from the FAT partition
    let part = &i.partitions[0];
    let k = image::read_fat_file(&p, part.start_lba, &pi.kernel, 1 << 20).unwrap();
    assert_eq!(k, arm64_kernel());
}

#[test]
fn raspberry_pi_os_32bit_is_armv7() {
    let p = tmp("pi32.img");
    pi_image(&p, false);
    let i = image::inspect(&p).unwrap();
    // 0.3: a 32-bit Pi OS image (kernel7.img) is ARMv7 and a supported guest family; it has a Pi boot description
    assert_eq!((i.arch, &i.verdict), (Arch::Armv7, &Verdict::Supported));
    let pi = i.pi.as_ref().expect("32-bit Pi layout recognised");
    assert_eq!((pi.arch, pi.kernel.as_str()), (Arch::Armv7, "kernel7.img"));
    assert!(i.bootloaders.iter().any(|b| b.name.starts_with("Raspberry Pi firmware")), "{:?}", i.bootloaders);
}

#[test]
fn iso_aarch64_ubuntu() {
    let p = tmp("ubuntu-arm64.iso");
    iso(&p, &IsoSpec { label: "Ubuntu-Server 24.04 arm64", efi_name: Some("BOOTAA64.EFI"), efi_machine: 0xAA64, disk_info: Some("Ubuntu-Server 24.04 LTS \"Noble Numbat\" - Release arm64 (20240101)"), platform: 0xEF });
    let i = image::inspect(&p).unwrap();
    assert_eq!(i.kind, Kind::Iso9660);
    assert_eq!(i.arch, Arch::Aarch64);
    assert!(i.uefi_aa64);
    assert_eq!(i.distro.as_deref(), Some("Ubuntu"));
    assert_eq!(i.label.as_deref(), Some("Ubuntu-Server 24.04 arm64"));
    assert_eq!(i.verdict, Verdict::Supported);
}

#[test]
fn iso_x86_rejected_and_bios_only_rejected() {
    let p = tmp("amd64.iso");
    iso(&p, &IsoSpec { label: "Debian 12 amd64", efi_name: Some("BOOTX64.EFI"), efi_machine: 0x8664, disk_info: Some("Debian GNU/Linux 12 - Official amd64 NETINST"), platform: 0xEF });
    let i = image::inspect(&p).unwrap();
    assert_eq!(i.arch, Arch::X86_64);
    assert!(matches!(i.verdict, Verdict::Unsupported(_)));
    iso(&p, &IsoSpec { label: "OLDPC", efi_name: None, efi_machine: 0, disk_info: None, platform: 0 });
    let i = image::inspect(&p).unwrap();
    assert_eq!(i.arch, Arch::X86);
    assert!(matches!(i.verdict, Verdict::Unsupported(_)));
}

#[test]
fn gpt_disk_with_aarch64_esp() {
    let p = tmp("gpt.img");
    gpt_efi_image(&p, "BOOTAA64.EFI", "b921b045-1df0-41c3-af44-4c6f280d3fae");
    let i = image::inspect(&p).unwrap();
    assert_eq!(i.scheme.as_deref(), Some("GPT"));
    assert_eq!(i.arch, Arch::Aarch64);
    assert!(i.uefi_aa64);
    assert!(i.pi.is_none());
    assert_eq!(i.partitions[0].type_desc, "EFI System");
    assert_eq!(i.partitions[1].type_desc, "Linux root (AArch64)");
    gpt_efi_image(&p, "BOOTX64.EFI", "4f68bce3-e8cd-4db1-96e7-fbcaf984b709");
    let i = image::inspect(&p).unwrap();
    assert_eq!(i.arch, Arch::X86_64);
    assert!(!i.uefi_aa64);
}

#[test]
fn garbage_and_empty() {
    let p = tmp("junk.bin");
    std::fs::write(&p, vec![0x41u8; 10000]).unwrap();
    let i = image::inspect(&p).unwrap();
    assert_eq!(i.kind, Kind::Unknown);
    assert!(matches!(i.verdict, Verdict::Unknown(_)));
    std::fs::write(&p, b"").unwrap();
    assert!(image::inspect(&p).is_err());
    assert!(image::inspect(&tmp("does-not-exist")).is_err());
}

#[test]
fn truncated_images_do_not_panic() {
    let p = tmp("trunc.img");
    pi_image(&p, true);
    let full = std::fs::read(&p).unwrap();
    for n in [1usize, 100, 511, 512, 1024, 4096, 1_000_000, 2048 * 512 + 100] {
        std::fs::write(&p, &full[..n.min(full.len())]).unwrap();
        let _ = image::inspect(&p); // must not panic
    }
}

/// Writes sample images for manual CLI/benchmark use:
/// `ARMBOX_SAMPLE_DIR=/tmp/samples cargo test --test inspect export_samples -- --ignored`
#[test]
#[ignore]
fn export_samples() {
    let d = PathBuf::from(std::env::var("ARMBOX_SAMPLE_DIR").expect("set ARMBOX_SAMPLE_DIR"));
    std::fs::create_dir_all(&d).unwrap();
    pi_image(&d.join("raspios-arm64.img"), true);
    pi_image(&d.join("raspios-armhf.img"), false);
    iso(&d.join("ubuntu-arm64.iso"), &IsoSpec { label: "Ubuntu-Server 24.04 arm64", efi_name: Some("BOOTAA64.EFI"), efi_machine: 0xAA64, disk_info: Some("Ubuntu-Server 24.04 LTS - Release arm64"), platform: 0xEF });
    iso(&d.join("debian-amd64.iso"), &IsoSpec { label: "Debian amd64", efi_name: Some("BOOTX64.EFI"), efi_machine: 0x8664, disk_info: Some("Debian amd64"), platform: 0xEF });
    std::fs::write(d.join("Image"), arm64_kernel()).unwrap();
}
