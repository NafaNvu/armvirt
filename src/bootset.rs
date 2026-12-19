//! Boot-file sets: a kernel next to its device tree, initramfs and boot configuration
//! (Raspberry Pi `config.txt`/`cmdline.txt`, U-Boot `extlinux/extlinux.conf`). Used to configure a VM
//! automatically from `armbox create --image <kernel>` and to explain hardware QEMU cannot emulate.
use crate::dtb::{self, DtbInfo};
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Clone)]
pub struct Hints {
    pub dtbs: Vec<(PathBuf, DtbInfo)>,
    pub initrd: Option<PathBuf>,
    pub cmdline: Option<String>,
    pub notes: Vec<String>,
}

fn rel(dir: &Path, name: &str) -> PathBuf {
    dir.join(name.trim_start_matches('/'))
}

pub fn scan(kernel: &Path) -> Hints {
    let mut h = Hints::default();
    let Some(dir) = kernel.parent().map(|p| if p.as_os_str().is_empty() { Path::new(".") } else { p }) else { return h };
    let kname = kernel.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let mut dirs = vec![dir.to_path_buf()];
    if dir.join("extlinux").is_dir() {
        dirs.push(dir.join("extlinux"));
    }
    for d in &dirs {
        if let Ok(rd) = std::fs::read_dir(d) {
            let mut names: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            names.sort();
            for p in names {
                if p.extension().map(|e| e == "dtb").unwrap_or(false) && std::fs::metadata(&p).map(|m| m.len() <= 2 << 20).unwrap_or(false) {
                    if let Some(info) = std::fs::read(&p).ok().and_then(|b| dtb::parse(&b)) {
                        h.dtbs.push((p, info));
                    }
                }
            }
        }
    }
    // Raspberry Pi: config.txt / cmdline.txt
    if let Ok(cfg) = std::fs::read_to_string(dir.join("config.txt")) {
        h.notes.push("found config.txt next to the kernel (Raspberry Pi firmware boot set)".into());
        for l in cfg.lines().map(str::trim) {
            if let Some(r) = l.strip_prefix("initramfs ") {
                if let Some(n) = r.split_whitespace().next() {
                    let p = rel(dir, n);
                    if p.is_file() {
                        h.initrd = Some(p);
                    }
                }
            }
        }
    }
    if let Ok(c) = std::fs::read_to_string(dir.join("cmdline.txt")) {
        let c = c.trim();
        if !c.is_empty() {
            h.cmdline = Some(c.to_string());
        }
    }
    // U-Boot extlinux
    if let Ok(x) = std::fs::read_to_string(dir.join("extlinux/extlinux.conf")) {
        h.notes.push("found extlinux/extlinux.conf next to the kernel (U-Boot distro boot set; U-Boot itself is not run)".into());
        for l in x.lines().map(str::trim) {
            let (k, v) = l.split_once(char::is_whitespace).unwrap_or((l, ""));
            let v = v.trim();
            match k {
                "initrd" | "initrd-file" if !v.is_empty() => {
                    let p = rel(dir, v);
                    if p.is_file() {
                        h.initrd = Some(p);
                    }
                }
                "append" if !v.is_empty() => h.cmdline = Some(v.to_string()),
                "fdt" if !v.is_empty() => {
                    // put the dtb the config names first
                    let p = rel(dir, v);
                    if let Some(i) = h.dtbs.iter().position(|d| d.0 == p) {
                        let e = h.dtbs.remove(i);
                        h.dtbs.insert(0, e);
                    }
                }
                _ => {}
            }
        }
    }
    if h.initrd.is_none() {
        let c: Vec<PathBuf> = std::fs::read_dir(dir)
            .map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.is_file() && p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).map(|n| (n.starts_with("initramfs") || n.starts_with("initrd")) && n != kname).unwrap_or(false)).collect())
            .unwrap_or_default();
        if c.len() == 1 {
            h.initrd = c.into_iter().next();
        }
    }
    h
}

/// Maps a console list from a real board's command line to what the QEMU machine provides.
pub fn map_console(cmdline: &str, machine: &str) -> String {
    let raspi = crate::resources::is_raspi(machine);
    let mut out: Vec<String> = cmdline
        .split_whitespace()
        .filter(|t| match t.strip_prefix("console=") {
            Some(c) => !(c.starts_with("ttyS") || c.starts_with("serial") || c.starts_with("ttyAMA") || c.starts_with("tty1") || c.starts_with("ttyFIQ")),
            None => true,
        })
        .map(String::from)
        .collect();
    if raspi {
        out.push("console=ttyAMA0,115200".into());
        out.push("console=ttyS0,115200".into());
    } else {
        out.push("console=ttyAMA0".into());
    }
    out.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn consoles() {
        assert_eq!(map_console("console=ttyS0,115200 console=tty1 loglevel=3 quiet", "virt"), "loglevel=3 quiet console=ttyAMA0");
        assert_eq!(map_console("console=tty1 quiet", "raspi3b"), "quiet console=ttyAMA0,115200 console=ttyS0,115200");
    }
}
