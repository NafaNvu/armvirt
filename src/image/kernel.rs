//! Header probes for bare kernels / executables / container formats.
use crate::util::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelHeader {
    pub text_offset: u64,
    pub image_size: u64,
    pub flags: u64,
    /// Image also carries a PE/COFF header (EFI stub, "MZ").
    pub efi_stub: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KProbe {
    /// Linux arm64 `Image` (magic "ARM\x64" at offset 56).
    Arm64Image(KernelHeader),
    /// PE/COFF executable with the given machine type.
    Pe(u16),
    Elf { machine: u16, class: u8 },
    /// Linux ARM (32-bit) `zImage`.
    ArmZImage { start: u32, end: u32 },
    /// U-Boot legacy image (`uImage`).
    UImage(crate::arm::UImage),
    Gzip,
    Qcow2 { version: u32, virtual_size: u64 },
    None,
}

pub fn probe(head: &[u8]) -> KProbe {
    if head.len() >= 64 && &head[56..60] == b"ARM\x64" {
        return KProbe::Arm64Image(KernelHeader {
            text_offset: le64(head, 8),
            image_size: le64(head, 16),
            flags: le64(head, 24),
            efi_stub: &head[0..2] == b"MZ",
        });
    }
    if head.len() >= 0x40 && &head[0..2] == b"MZ" {
        let pe = le32(head, 0x3c) as usize;
        if head.get(pe..pe + 4) == Some(b"PE\0\0") {
            return KProbe::Pe(le16(head, pe + 4));
        }
    }
    if head.len() >= 20 && &head[0..4] == b"\x7fELF" {
        return KProbe::Elf { machine: le16(head, 18), class: head[4] };
    }
    if head.len() >= 2 && head[0] == 0x1f && head[1] == 0x8b {
        return KProbe::Gzip;
    }
    if head.len() >= 32 && &head[0..4] == b"QFI\xfb" {
        return KProbe::Qcow2 { version: be32(head, 4), virtual_size: be64(head, 24) };
    }
    if let Some((start, end)) = crate::arm::zimage(head) {
        return KProbe::ArmZImage { start, end };
    }
    if let Some(u) = crate::arm::uimage(head) {
        return KProbe::UImage(u);
    }
    KProbe::None
}

pub fn pe_machine_name(m: u16) -> &'static str {
    match m {
        0xAA64 => "AArch64",
        0x8664 => "x86-64",
        0x014c => "x86",
        0x01c0 | 0x01c2 | 0x01c4 => "ARM32",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn arm64() {
        let mut h = vec![0u8; 64];
        h[56..60].copy_from_slice(b"ARM\x64");
        h[16] = 0x10;
        match probe(&h) {
            KProbe::Arm64Image(k) => assert_eq!(k.image_size, 0x10),
            o => panic!("{:?}", o),
        }
    }
    #[test]
    fn elf_and_gzip() {
        let mut h = vec![0u8; 64];
        h[..4].copy_from_slice(b"\x7fELF");
        h[4] = 2;
        h[18] = 183;
        assert_eq!(probe(&h), KProbe::Elf { machine: 183, class: 2 });
        assert_eq!(probe(&[0x1f, 0x8b, 8]), KProbe::Gzip);
    }
}
