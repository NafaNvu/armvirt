//! Bootloader detection from what is observable without running anything: firmware files on FAT
//! partitions, well-known boot-sector/SPL signatures, EFI paths. Only listed when evidence exists.
//! ext `/boot` contents are read through `image::ext`.
use super::fat::Fat32;
use crate::util::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bootloader {
    pub name: &'static str,
    pub evidence: String,
}

fn add(v: &mut Vec<Bootloader>, name: &'static str, evidence: impl Into<String>) {
    if !v.iter().any(|b| b.name == name) {
        v.push(Bootloader { name, evidence: evidence.into() });
    }
}

pub fn add_pub(v: &mut Vec<Bootloader>, name: &'static str, evidence: impl Into<String>) {
    add(v, name, evidence)
}

/// Classifies a list of file names found in the top directory of a FAT partition.
pub fn from_root_names(names: &[String], part: usize, v: &mut Vec<Bootloader>) {
    let has = |n: &str| names.iter().any(|x| x.eq_ignore_ascii_case(n));
    let any = |f: &dyn Fn(&str) -> bool| names.iter().any(|x| f(&x.to_ascii_lowercase()));
    if has("bootcode.bin") || any(&|n| n.starts_with("start") && n.ends_with(".elf")) || (has("config.txt") && any(&|n| n.starts_with("fixup"))) {
        add(v, "Raspberry Pi firmware (VideoCore)", format!("partition {}: bootcode.bin / start*.elf / fixup*.dat / config.txt", part));
    } else if has("config.txt") && has("cmdline.txt") {
        add(v, "Raspberry Pi firmware (VideoCore)", format!("partition {}: config.txt + cmdline.txt (SoC-ROM or EEPROM boot)", part));
    }
    if has("u-boot.bin") || any(&|n| n.starts_with("u-boot")) {
        add(v, "U-Boot", format!("partition {}: u-boot*", part));
    }
    if has("boot.scr") || has("boot.scr.uimg") || has("boot.cmd") || has("uEnv.txt") {
        add(v, "U-Boot", format!("partition {}: boot script (boot.scr / uEnv.txt)", part));
    }
    if has("syslinux.cfg") {
        add(v, "syslinux", format!("partition {}: syslinux.cfg", part));
    }
    if any(&|n| n == "grub" || n.starts_with("grub") && n.ends_with(".cfg")) {
        add(v, "GRUB", format!("partition {}: grub directory/config", part));
    }
}

/// Looks inside a FAT partition: root names, extlinux, EFI tree.
pub fn from_fat(fat: &Fat32, part: usize, v: &mut Vec<Bootloader>) {
    let root = fat.root_entries();
    let names: Vec<String> = root.iter().map(|e| e.name.clone()).collect();
    from_root_names(&names, part, v);
    if fat.find("extlinux/extlinux.conf").is_some() {
        add(v, "extlinux (U-Boot distro boot / syslinux)", format!("partition {}: extlinux/extlinux.conf", part));
    }
    if fat.find("boot/extlinux/extlinux.conf").is_some() {
        add(v, "extlinux (U-Boot distro boot / syslinux)", format!("partition {}: boot/extlinux/extlinux.conf", part));
    }
    if fat.find("loader/loader.conf").is_some() {
        add(v, "systemd-boot", format!("partition {}: loader/loader.conf", part));
    }
    if let Some(efi) = fat.find("EFI") {
        for d in fat.list_dir(efi.cluster).into_iter().filter(|e| e.is_dir && e.name != "." && e.name != "..") {
            for f in fat.list_dir(d.cluster) {
                let l = f.name.to_ascii_lowercase();
                if l.starts_with("grub") && l.ends_with(".efi") {
                    add(v, "GRUB (EFI)", format!("partition {}: EFI/{}/{}", part, d.name, f.name));
                } else if l.starts_with("systemd-boot") {
                    add(v, "systemd-boot", format!("partition {}: EFI/{}/{}", part, d.name, f.name));
                } else if l == "bootaa64.efi" || l == "bootarm.efi" {
                    add(v, "UEFI removable-media loader", format!("partition {}: EFI/{}/{}", part, d.name, f.name));
                } else if l == "shimaa64.efi" {
                    add(v, "shim (secure boot, EFI)", format!("partition {}: EFI/{}/{}", part, d.name, f.name));
                }
            }
        }
    }
}

/// Raw signatures outside any partition: Allwinner SPL, GRUB boot code in the MBR.
pub fn from_raw(src: &Src, v: &mut Vec<Bootloader>) {
    let mbr = src.read_at(0, 512);
    if mbr.len() >= 440 && mbr[..440].windows(4).any(|w| w == b"GRUB") {
        add(v, "GRUB (MBR boot code)", "string 'GRUB' in the MBR boot code");
    }
    // Allwinner boot0/SPL: header magic "eGON.BT0" at byte 4 of the block at 8 KiB
    let spl = src.read_at(8192, 16);
    if spl.len() >= 12 && &spl[4..12] == b"eGON.BT0" {
        add(v, "U-Boot SPL / Allwinner boot0 (raw, sector 16)", "magic 'eGON.BT0' at offset 8196");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn n(l: &[&str]) -> Vec<String> {
        l.iter().map(|s| s.to_string()).collect()
    }
    #[test]
    fn pi_and_uboot() {
        let mut v = vec![];
        from_root_names(&n(&["config.txt", "cmdline.txt", "start4.elf", "kernel8.img"]), 1, &mut v);
        assert_eq!(v[0].name, "Raspberry Pi firmware (VideoCore)");
        let mut v = vec![];
        from_root_names(&n(&["boot.scr", "zImage", "dtbs"]), 1, &mut v);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].name, "U-Boot");
        let mut v = vec![];
        from_root_names(&n(&["README"]), 1, &mut v);
        assert!(v.is_empty(), "no evidence, no claim");
    }
}
