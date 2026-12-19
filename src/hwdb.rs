//! Hardware compatibility database: what each known board / SoC family can do for ArmBox.
//!
//! HONESTY NOTE: every entry is written from vendor, kernel and QEMU documentation. ArmBox 0.4 has NOT
//! been run on any of these boards (the development host has no Arm hardware), so no entry is "verified".
//! `hw` / `compat` always prefer what the running host reports (KVM capabilities, /proc, /sys) over this table;
//! the table only explains and predicts. Add or correct entries in this file: it is plain data.
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Support {
    Yes,
    No,
    /// Works only under conditions stated in the notes (kernel, boot firmware, core mix, ...).
    Conditional,
    Unknown,
}

impl Support {
    pub fn as_str(&self) -> &'static str {
        match self {
            Support::Yes => "yes",
            Support::No => "no",
            Support::Conditional => "conditional",
            Support::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Entry {
    pub id: &'static str,
    pub name: &'static str,
    pub soc: &'static str,
    pub cores: &'static str,
    /// Newest ISA this hardware executes as a host (userland): "armv6", "armv7" or "aarch64".
    pub max_arch: &'static str,
    /// Can it run 32-bit ARM userland natively?
    pub native_arm32: Support,
    pub native_aarch64: Support,
    /// KVM for an AArch64 guest / for a 32-bit ARM guest *kernel*.
    pub kvm_aarch64: Support,
    pub kvm_arm32: Support,
    pub gpu: &'static str,
    pub notes: &'static str,
    /// Lower-case substrings of the DT `model` string (checked first, in table order).
    pub match_models: &'static [&'static str],
    /// Prefixes of DT `compatible` strings.
    pub match_compat: &'static [&'static str],
}

use Support::*;

pub const DB: &[Entry] = &[
    Entry {
        id: "pi5", name: "Raspberry Pi 5", soc: "Broadcom BCM2712", cores: "4x Cortex-A76", max_arch: "aarch64",
        native_arm32: Yes, native_aarch64: Yes, kvm_aarch64: Yes, kvm_arm32: No,
        gpu: "VideoCore VII (v3d); Mesa V3D OpenGL ES 3.1 / v3dv Vulkan 1.2",
        notes: "Needs a 64-bit kernel booted at EL2. A76 cores run AArch32 at EL0 only, so 32-bit *programs* run natively but a 32-bit guest *kernel* cannot run under KVM.",
        match_models: &["raspberry pi 5"], match_compat: &["brcm,bcm2712"],
    },
    Entry {
        id: "pi4", name: "Raspberry Pi 4 / 400 / CM4", soc: "Broadcom BCM2711", cores: "4x Cortex-A72", max_arch: "aarch64",
        native_arm32: Yes, native_aarch64: Yes, kvm_aarch64: Yes, kvm_arm32: Conditional,
        gpu: "VideoCore VI (v3d); Mesa V3D OpenGL ES 3.1 / v3dv Vulkan 1.2",
        notes: "KVM needs a 64-bit kernel (arm_64bit=1) and a GIC-400 (present). A72 implements AArch32 at EL1, so a 32-bit guest kernel is possible in principle; ArmBox's auto mode confirms it through KVM_CAP_ARM_EL1_32BIT at run time. GICv2 limits a guest to 8 vCPUs.",
        match_models: &["raspberry pi 4", "raspberry pi 400", "compute module 4"], match_compat: &["brcm,bcm2711"],
    },
    Entry {
        id: "pi3", name: "Raspberry Pi 3 / 3+ / Zero 2 W / 2 v1.2", soc: "Broadcom BCM2837 / BCM2710", cores: "4x Cortex-A53", max_arch: "aarch64",
        native_arm32: Yes, native_aarch64: Yes, kvm_aarch64: No, kvm_arm32: No,
        gpu: "VideoCore IV (vc4); OpenGL ES 2.0 / desktop GL 2.1 via Mesa, no Vulkan",
        notes: "The SoC has no ARM GIC (it uses Broadcom's local interrupt controller), so KVM cannot virtualise interrupts: no hardware virtualization. Native 32/64-bit userland works. Use QEMU raspi3b emulation (TCG) to boot Pi kernels.",
        match_models: &["raspberry pi 3", "raspberry pi zero 2"], match_compat: &["brcm,bcm2837", "brcm,bcm2710"],
    },
    Entry {
        id: "pi2", name: "Raspberry Pi 2 (v1.1)", soc: "Broadcom BCM2836", cores: "4x Cortex-A7", max_arch: "armv7",
        native_arm32: Yes, native_aarch64: No, kvm_aarch64: No, kvm_arm32: No,
        gpu: "VideoCore IV (vc4); OpenGL ES 2.0, no Vulkan",
        notes: "ARMv7 only: ARMv7/ARMv6 userland runs natively, AArch64 cannot run at all. Linux removed 32-bit ARM KVM in 5.7 and the SoC has no GIC, so no KVM. QEMU raspi2b emulates it.",
        match_models: &["raspberry pi 2"], match_compat: &["brcm,bcm2836"],
    },
    Entry {
        id: "pi1", name: "Raspberry Pi Zero / Zero W / 1 A,B,A+,B+", soc: "Broadcom BCM2835", cores: "1x ARM1176JZF-S (ARMv6)", max_arch: "armv6",
        native_arm32: Yes, native_aarch64: No, kvm_aarch64: No, kvm_arm32: No,
        gpu: "VideoCore IV; OpenGL ES 2.0 (firmware/vc4), no Vulkan",
        notes: "ARMv6 only: needs ARMv6-compatible binaries (armv6 / armel-hf builds). No virtualization extensions. QEMU raspi0/raspi1ap emulate it (one CPU, 512 MiB).",
        match_models: &["raspberry pi zero", "raspberry pi model", "raspberry pi 1"], match_compat: &["brcm,bcm2835"],
    },
    Entry {
        id: "h618", name: "Orange Pi Zero 2W / other H616-H618 boards", soc: "Allwinner H618 / H616", cores: "4x Cortex-A53", max_arch: "aarch64",
        native_arm32: Yes, native_aarch64: Yes, kvm_aarch64: Unknown, kvm_arm32: Unknown,
        gpu: "Mali-G31 (Panfrost); OpenGL ES 3.1 via Mesa, Vulkan not available",
        notes: "Mainline Linux has a GIC-400 and KVM code for A53, but whether KVM works depends on the boot firmware starting the kernel at EL2 (vendor U-Boot/BSP kernels often do not). ArmBox decides at run time from /dev/kvm; boot-file sets for this board are not supported by QEMU boards (virt is used).",
        match_models: &["orange pi zero2", "orangepi zero2", "orange pi zero 2"], match_compat: &["allwinner,sun50i-h618", "allwinner,sun50i-h616"],
    },
    Entry {
        id: "rk3588", name: "Rockchip RK3588 boards (Orange Pi 5, Rock 5, ...)", soc: "Rockchip RK3588", cores: "4x Cortex-A76 + 4x Cortex-A55", max_arch: "aarch64",
        native_arm32: Yes, native_aarch64: Yes, kvm_aarch64: Conditional, kvm_arm32: No,
        gpu: "Mali-G610 (Panthor / vendor Mali); GLES via Panfrost-family Mesa, Vulkan experimental (PanVK)",
        notes: "GICv3 hardware supports KVM; vendor BSP kernels frequently ship without KVM, mainline-based ones have it. The A76 cluster has no AArch32 at EL1, so 32-bit guest kernels are not possible under KVM. big.LITTLE: ArmBox's governor can pin vCPUs to the A55 cluster when thermal-throttled.",
        match_models: &["rk3588", "rock 5", "orange pi 5"], match_compat: &["rockchip,rk3588"],
    },
    Entry {
        id: "rk3399", name: "Rockchip RK3399 boards (Pinebook Pro, RockPro64, ...)", soc: "Rockchip RK3399", cores: "2x Cortex-A72 + 4x Cortex-A53", max_arch: "aarch64",
        native_arm32: Yes, native_aarch64: Yes, kvm_aarch64: Conditional, kvm_arm32: Conditional,
        gpu: "Mali-T860 (Panfrost); OpenGL ES 3.1 / GL 3.x via Mesa, no Vulkan",
        notes: "GICv3; KVM works on mainline-based kernels (kernel config dependent). Both core types implement AArch32 at EL1, so 32-bit guest kernels are possible in principle.",
        match_models: &["rk3399", "rockpro64", "pinebook pro"], match_compat: &["rockchip,rk3399"],
    },
    Entry {
        id: "apple", name: "Apple Silicon (Asahi Linux)", soc: "Apple M-series", cores: "Firestorm/Icestorm and successors", max_arch: "aarch64",
        native_arm32: No, native_aarch64: Yes, kvm_aarch64: Yes, kvm_arm32: No,
        gpu: "Apple AGX (Asahi DRM); Mesa Asahi OpenGL and Honeykrisp Vulkan",
        notes: "Apple cores implement AArch64 only: no 32-bit ARM code runs natively, and 32-bit guests need emulation (QEMU TCG or qemu-user). KVM works on Asahi Linux.",
        match_models: &["apple"], match_compat: &["apple,"],
    },
    Entry {
        id: "neoverse", name: "Arm server / cloud (Ampere Altra, AWS Graviton, SBSA)", soc: "Neoverse-based", cores: "Neoverse N1 / V1 / V2 ...", max_arch: "aarch64",
        native_arm32: Conditional, native_aarch64: Yes, kvm_aarch64: Conditional, kvm_arm32: No,
        gpu: "none (headless); no host GPU for virtual GPU acceleration",
        notes: "KVM works on bare-metal hosts; cloud VM instances generally do not expose nested virtualization. 32-bit userland: Neoverse N1/V1 run AArch32 at EL0, V2 and later do not. No AArch32 at EL1, so no 32-bit guest kernels under KVM.",
        match_models: &["ampere", "graviton"], match_compat: &["ampere,", "amazon,"],
    },
    Entry {
        id: "armv7-soc", name: "Generic ARMv7 SoCs (i.MX6, Allwinner H3, Exynos 5, ...)", soc: "various", cores: "Cortex-A7 / A9 / A15 / A17", max_arch: "armv7",
        native_arm32: Yes, native_aarch64: No, kvm_aarch64: No, kvm_arm32: No,
        gpu: "varies (Vivante/Mali/PowerVR); use the live `armbox gpu` result",
        notes: "ARMv7 host: ARMv6/ARMv7 userland runs natively; AArch64 cannot. Linux >= 5.7 has no 32-bit ARM KVM, so use qemu-user (userland) or TCG (whole system). A 32-bit host that nevertheless exposes a working /dev/kvm (old kernel) is reported by `armbox hw`, but ArmBox 0.4 does not drive KVM on 32-bit hosts.",
        match_models: &[], match_compat: &["fsl,imx6", "allwinner,sun8i-h3", "samsung,exynos5", "ti,omap"],
    },
    Entry {
        id: "android", name: "Android phones and tablets (Snapdragon, Dimensity, Exynos, Tensor)", soc: "various", cores: "big.LITTLE / DynamIQ mixes", max_arch: "aarch64",
        native_arm32: Conditional, native_aarch64: Yes, kvm_aarch64: No, kvm_arm32: No,
        gpu: "Adreno / Mali / PowerVR via vendor drivers; Vulkan usually present, no render node accessible to apps",
        notes: "Apps cannot open /dev/kvm (SELinux); only platform-signed system components (e.g. Android Virtualization Framework on some devices) may. Recent SoCs have dropped 32-bit userland. ArmBox ships only a thin process-based Java client (java/org/armbox/ArmBoxClient.java, untested on Android) and no Android app or service: native execution and TCG emulation from a shell (Termux-like) are the only paths.",
        match_models: &[], match_compat: &["qcom,", "mediatek,", "samsung,exynos"],
    },
    Entry {
        id: "x86", name: "x86-64 PC / server (cross-architecture host)", soc: "Intel / AMD", cores: "x86-64", max_arch: "x86_64",
        native_arm32: No, native_aarch64: No, kvm_aarch64: No, kvm_arm32: No,
        gpu: "Intel/AMD/NVIDIA; Vulkan and OpenGL available for virtio-gpu acceleration of emulated guests",
        notes: "Cannot execute Arm code: everything is emulation (QEMU TCG, qemu-user). x86 KVM only accelerates x86 guests. Virtual GPU (virgl/venus) can still be used with an emulated Arm guest.",
        match_models: &[], match_compat: &[],
    },
];

pub fn by_id(id: &str) -> Option<&'static Entry> {
    DB.iter().find(|e| e.id == id)
}

/// Finds the entry for a host. `model` is the DT model string, `compat` the DT compatible list, `arch` the CPU architecture.
pub fn lookup(model: Option<&str>, compat: &[String], arch: &str) -> Option<&'static Entry> {
    if let Some(m) = model.map(|m| m.to_ascii_lowercase()) {
        // Pi 2 Model B Rev 1.2 carries a BCM2837 (Cortex-A53): it belongs with the Pi 3
        if m.contains("raspberry pi 2") && compat.iter().any(|c| c.starts_with("brcm,bcm2837")) {
            return by_id("pi3");
        }
        for e in DB {
            if e.match_models.iter().any(|p| m.contains(p)) {
                return Some(e);
            }
        }
    }
    for e in DB {
        if e.match_compat.iter().any(|p| compat.iter().any(|c| c.starts_with(p))) {
            return Some(e);
        }
    }
    match arch {
        "x86_64" | "x86" => by_id("x86"),
        _ => None,
    }
}

/// Free-text search over id, name, SoC, cores and notes.
pub fn search(q: &str) -> Vec<&'static Entry> {
    let q = q.to_ascii_lowercase();
    DB.iter().filter(|e| [e.id, e.name, e.soc, e.cores].iter().any(|f| f.to_ascii_lowercase().contains(&q))).collect()
}

impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{} [{}]", self.name, self.id)?;
        writeln!(f, "  SoC / cores   : {} / {}", self.soc, self.cores)?;
        writeln!(f, "  newest ISA    : {}   native 32-bit: {}   native AArch64: {}", self.max_arch, self.native_arm32.as_str(), self.native_aarch64.as_str())?;
        writeln!(f, "  KVM guest     : AArch64 {}   32-bit kernel {}", self.kvm_aarch64.as_str(), self.kvm_arm32.as_str())?;
        writeln!(f, "  GPU           : {}", self.gpu)?;
        writeln!(f, "  notes         : {}", self.notes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn ids_unique() {
        let mut ids: Vec<&str> = DB.iter().map(|e| e.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), DB.len());
    }

    #[test]
    fn pi_models_disambiguated() {
        let id = |m: &str, comp: &[&str]| lookup(Some(m), &c(comp), "aarch64").map(|e| e.id);
        assert_eq!(id("Raspberry Pi 5 Model B Rev 1.0", &["raspberrypi,5-model-b", "brcm,bcm2712"]), Some("pi5"));
        assert_eq!(id("Raspberry Pi 4 Model B Rev 1.4", &["brcm,bcm2711"]), Some("pi4"));
        assert_eq!(id("Raspberry Pi 400 Rev 1.0", &["brcm,bcm2711"]), Some("pi4"));
        assert_eq!(id("Raspberry Pi 3 Model B Plus Rev 1.3", &["brcm,bcm2837"]), Some("pi3"));
        assert_eq!(id("Raspberry Pi Zero 2 W Rev 1.0", &["brcm,bcm2837"]), Some("pi3"));
        assert_eq!(id("Raspberry Pi 2 Model B Rev 1.1", &["brcm,bcm2836"]), Some("pi2"));
        assert_eq!(id("Raspberry Pi 2 Model B Rev 1.2", &["brcm,bcm2837"]), Some("pi3"));
        assert_eq!(id("Raspberry Pi Zero W Rev 1.1", &["brcm,bcm2835"]), Some("pi1"));
        assert_eq!(id("Raspberry Pi Model B Rev 2", &["brcm,bcm2835"]), Some("pi1"));
    }

    #[test]
    fn compat_and_arch_fallbacks() {
        assert_eq!(lookup(None, &c(&["xunlong,orangepi-zero2w", "allwinner,sun50i-h618"]), "aarch64").map(|e| e.id), Some("h618"));
        assert_eq!(lookup(None, &c(&["rockchip,rk3588"]), "aarch64").map(|e| e.id), Some("rk3588"));
        assert_eq!(lookup(None, &[], "x86_64").map(|e| e.id), Some("x86"));
        assert!(lookup(None, &[], "riscv64").is_none());
    }

    #[test]
    fn table_is_internally_consistent() {
        for e in DB {
            // an ISA the hardware cannot run natively cannot be hardware-virtualised
            if e.native_aarch64 == No {
                assert_eq!(e.kvm_aarch64, No, "{}", e.id);
            }
            if e.max_arch == "armv6" || e.max_arch == "armv7" {
                assert_eq!(e.kvm_arm32, No, "{}: 32-bit hosts: no KVM on Linux >= 5.7", e.id);
            }
            assert!(!e.notes.is_empty() && !e.gpu.is_empty());
        }
    }

    #[test]
    fn search_works() {
        assert!(search("rk3399").iter().any(|e| e.id == "rk3399"));
        assert!(search("cortex-a76").iter().any(|e| e.id == "pi5"));
        assert!(search("zzz").is_empty());
    }
}
