//! ARM-specific binary analysis: which ARM generation does an ELF binary / kernel need?
//! ARMv6 (e.g. Pi 1/Zero), ARMv7 / armhf (Pi 2, most 32-bit boards), ARMv8 AArch64.
use crate::util::*;

/// Instruction-set level a 32-bit ARM binary requires (from `.ARM.attributes` Tag_CPU_arch).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Isa {
    /// ARMv6 or older: runs on ARMv6 and everything newer.
    V6,
    /// ARMv7-A: needs an ARMv7 (or AArch32-capable ARMv8) CPU.
    V7,
    /// ARMv8-A AArch32 instructions.
    V8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArmElf {
    /// EABI version from e_flags (5 = current EABI).
    pub eabi: u8,
    /// Hard-float calling convention (armhf) vs soft/softfp (armel).
    pub hard_float: bool,
    /// Raw Tag_CPU_arch value, when `.ARM.attributes` exists.
    pub cpu_arch_tag: Option<u32>,
    pub isa: Option<Isa>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfInfo {
    pub class: u8,
    pub machine: u16,
    pub etype: u16,
    pub arm: Option<ArmElf>,
}

fn uleb(b: &[u8], i: &mut usize) -> Option<u64> {
    let (mut v, mut sh) = (0u64, 0);
    loop {
        let c = *b.get(*i)?;
        *i += 1;
        v |= ((c & 0x7f) as u64) << sh;
        if c & 0x80 == 0 {
            return Some(v);
        }
        sh += 7;
        if sh > 63 {
            return None;
        }
    }
}

fn ntbs(b: &[u8], i: &mut usize) -> Option<()> {
    let n = b.get(*i..)?.iter().position(|&c| c == 0)?;
    *i += n + 1;
    Some(())
}

/// Parses an `.ARM.attributes` section body: returns (Tag_CPU_arch, Tag_ABI_VFP_args).
pub fn parse_arm_attributes(sec: &[u8]) -> (Option<u32>, Option<u32>) {
    let (mut cpu, mut vfp) = (None, None);
    if sec.first() != Some(&b'A') {
        return (cpu, vfp);
    }
    let mut p = 1usize;
    while p + 4 <= sec.len() {
        let len = le32(sec, p) as usize;
        if len < 5 || p + len > sec.len() {
            break;
        }
        let end = p + len;
        let mut i = p + 4;
        let vendor_ok = sec[i..end].starts_with(b"aeabi\0");
        if vendor_ok {
            i += 6;
            while i + 5 <= end {
                let tag_start = i;
                let tag = match uleb(sec, &mut i) {
                    Some(t) => t,
                    None => break,
                };
                let sz = le32(sec, i) as usize;
                let sub_end = (tag_start + sz).min(end);
                i += 4;
                if tag != 1 {
                    i = sub_end;
                    continue;
                }
                while i < sub_end {
                    let t = match uleb(sec, &mut i) {
                        Some(t) => t,
                        None => break,
                    };
                    let ok = match t {
                        4 | 5 | 65 | 67 => ntbs(sec, &mut i),
                        32 => uleb(sec, &mut i).and_then(|_| ntbs(sec, &mut i)),
                        _ => match uleb(sec, &mut i) {
                            Some(v) => {
                                if t == 6 {
                                    cpu = Some(v as u32);
                                }
                                if t == 28 {
                                    vfp = Some(v as u32);
                                }
                                Some(())
                            }
                            None => None,
                        },
                    };
                    if ok.is_none() {
                        break;
                    }
                }
                i = sub_end;
            }
        }
        p = end;
    }
    (cpu, vfp)
}

pub fn isa_from_tag(t: u32) -> Isa {
    match t {
        0..=9 => Isa::V6,
        10..=13 => Isa::V7,
        _ => Isa::V8,
    }
}

/// Analyses an ELF image held in `data` (needs at least the header; section headers are used when present).
pub fn analyze_elf(data: &[u8]) -> Option<ElfInfo> {
    if data.len() < 20 || &data[0..4] != b"\x7fELF" {
        return None;
    }
    let class = data[4];
    let machine = le16(data, 18);
    let etype = le16(data, 16);
    let mut info = ElfInfo { class, machine, etype, arm: None };
    if machine == 40 && class == 1 && data.len() >= 52 && data[5] == 1 {
        let flags = le32(data, 36);
        let mut a = ArmElf { eabi: (flags >> 24) as u8, hard_float: flags & 0x400 != 0, cpu_arch_tag: None, isa: None };
        let (shoff, shentsize, shnum) = (le32(data, 32) as usize, le16(data, 46) as usize, le16(data, 48) as usize);
        if shoff != 0 && shentsize >= 40 {
            for n in 0..shnum.min(256) {
                let o = shoff + n * shentsize;
                if le32(data, o + 4) == 0x7000_0003 {
                    let (off, size) = (le32(data, o + 16) as usize, le32(data, o + 20) as usize);
                    if let Some(sec) = data.get(off..off.saturating_add(size)) {
                        let (cpu, vfp) = parse_arm_attributes(sec);
                        a.cpu_arch_tag = cpu;
                        a.isa = cpu.map(isa_from_tag);
                        if vfp == Some(1) {
                            a.hard_float = true;
                        }
                    }
                    break;
                }
            }
        }
        info.arm = Some(a);
    }
    Some(info)
}

/// Linux ARM `zImage` magic (0x016f2818 at offset 0x24) -> (start, end) addresses.
pub fn zimage(head: &[u8]) -> Option<(u32, u32)> {
    if head.len() >= 0x30 && le32(head, 0x24) == 0x016f_2818 {
        Some((le32(head, 0x28), le32(head, 0x2c)))
    } else {
        None
    }
}

/// U-Boot legacy image header (`uImage`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UImage {
    pub os: u8,
    pub arch: u8,
    pub kind: u8,
    pub comp: u8,
    pub load: u32,
    pub entry: u32,
    pub name: String,
}
pub fn uimage(head: &[u8]) -> Option<UImage> {
    if head.len() >= 64 && be32(head, 0) == 0x2705_1956 {
        Some(UImage { load: be32(head, 16), entry: be32(head, 20), os: head[28], arch: head[29], kind: head[30], comp: head[31], name: fixed_str(&head[32..64]) })
    } else {
        None
    }
}
impl UImage {
    /// IH_ARCH_ARM = 2, IH_ARCH_ARM64 = 22 (U-Boot image.h).
    pub fn arch_name(&self) -> &'static str {
        match self.arch {
            2 => "ARM (32-bit)",
            22 => "ARM64",
            _ => "other",
        }
    }
}

/// Raspberry Pi kernel file name -> (ISA level it targets, description).
pub fn pi_kernel_info(name: &str) -> Option<(&'static str, &'static str)> {
    match name.to_ascii_lowercase().as_str() {
        "kernel.img" => Some(("armv6", "Pi 1 / Zero / CM1 (BCM2835, ARM1176)")),
        "kernel7.img" => Some(("armv7", "Pi 2 / 3 / Zero 2 W (BCM2836/7)")),
        "kernel7l.img" => Some(("armv7", "Pi 4 / 400 / CM4 (BCM2711, LPAE)")),
        "kernel8.img" => Some(("aarch64", "Pi 3 / 4 / Zero 2 W (64-bit)")),
        "kernel_2712.img" => Some(("aarch64", "Pi 5 (BCM2712, 16 KiB pages)")),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds .ARM.attributes bytes: Tag_File with CPU_arch=`cpu`, optional VFP_args.
    pub fn attrs(cpu: u8, vfp: Option<u8>) -> Vec<u8> {
        let mut body = vec![5u8, b'A', 0, 6, cpu]; // Tag_CPU_name "A\0"(5) , Tag_CPU_arch(6)
        body.extend([8u8, 1]); // Tag_ARM_ISA_use=1
        if let Some(v) = vfp {
            body.extend([28u8, v]);
        }
        let mut file = vec![1u8];
        file.extend(((body.len() + 5) as u32).to_le_bytes());
        file.extend(&body);
        let mut vend = b"aeabi\0".to_vec();
        vend.extend(&file);
        let mut sec = vec![b'A'];
        sec.extend(((vend.len() + 4) as u32).to_le_bytes());
        sec.extend(&vend);
        sec
    }

    #[test]
    fn attributes() {
        assert_eq!(parse_arm_attributes(&attrs(10, Some(1))), (Some(10), Some(1)));
        assert_eq!(parse_arm_attributes(&attrs(6, None)), (Some(6), None));
        assert_eq!(parse_arm_attributes(b"garbage"), (None, None));
        assert_eq!((isa_from_tag(9), isa_from_tag(10), isa_from_tag(14)), (Isa::V6, Isa::V7, Isa::V8));
    }
    /// Real compiler output: LLVM assembles tiny objects for several ARM targets; the parser must classify them.
    #[test]
    fn real_llvm_objects() {
        let llvm = std::process::Command::new("llvm-mc").arg("--version").output();
        if llvm.is_err() {
            eprintln!("SKIPPED: llvm-mc not installed");
            return;
        }
        let dir = std::env::temp_dir().join(format!("armbox-arm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cases: [(&str, &str, Option<Isa>, bool); 4] = [
            ("armv6-linux-gnueabihf", "arm1176jzf-s", Some(Isa::V6), true),
            ("armv7-linux-gnueabihf", "cortex-a7", Some(Isa::V7), true),
            ("armv7-linux-gnueabi", "cortex-a9", Some(Isa::V7), false),
            ("armv6-linux-gnueabi", "arm1176jzf-s", Some(Isa::V6), false),
        ];
        for (triple, cpu, want, hard) in cases {
            let src = dir.join("a.s");
            std::fs::write(&src, format!(".cpu {}\n.arch {}\n{}.text\nnop\n", cpu, if want == Some(Isa::V6) { "armv6" } else { "armv7-a" }, if hard { ".eabi_attribute 28, 1\n" } else { "" })).unwrap();
            let out = dir.join("a.o");
            let st = std::process::Command::new("llvm-mc").args(["-triple", triple, "-mcpu", cpu, "-filetype=obj", "-o"]).arg(&out).arg(&src).status().unwrap();
            assert!(st.success(), "llvm-mc failed for {}", triple);
            let info = analyze_elf(&std::fs::read(&out).unwrap()).unwrap();
            let a = info.arm.expect("arm info");
            assert_eq!(a.isa, want, "{} {}: tag {:?}", triple, cpu, a.cpu_arch_tag);
            assert_eq!(a.eabi, 5);
            // llvm-mc objects only carry the VFP tag when the assembler emitted it; the EABI float flag is the reliable bit
            if hard {
                assert!(a.hard_float, "{} should be hard-float", triple);
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn kernel_formats() {
        let mut z = vec![0u8; 64];
        z[0x24..0x28].copy_from_slice(&0x016f2818u32.to_le_bytes());
        z[0x2c..0x30].copy_from_slice(&0x1000u32.to_le_bytes());
        assert_eq!(zimage(&z), Some((0, 0x1000)));
        assert_eq!(zimage(&[0u8; 64]), None);
        let mut u = vec![0u8; 64];
        u[0..4].copy_from_slice(&0x27051956u32.to_be_bytes());
        u[29] = 2;
        u[32..37].copy_from_slice(b"Linux");
        let i = uimage(&u).unwrap();
        assert_eq!((i.arch_name(), i.name.as_str()), ("ARM (32-bit)", "Linux"));
        assert_eq!(pi_kernel_info("KERNEL7.IMG").unwrap().0, "armv7");
        assert_eq!(pi_kernel_info("kernel.img").unwrap().0, "armv6");
        assert!(pi_kernel_info("initrd.img").is_none());
    }
}
