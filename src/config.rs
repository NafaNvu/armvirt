//! VM configuration: plain `key = value` text file (vm.conf), no parser dependency.
use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq)]
pub struct VmConfig {
    pub name: String,
    pub backend: String, // auto | qemu | crosvm
    pub accel: String,   // auto | kvm | tcg
    pub cpus: u32,
    pub memory_mb: u64,
    pub cpu_model: String, // "auto" => host (kvm) / cortex-a72 (tcg)
    pub graphics: bool,
    pub net: String, // user | none
    pub ssh_port: Option<u16>,
    pub boot_mode: String, // firmware | kernel
    pub image: PathBuf,
    pub image_sha256: String,
    pub cdrom: Option<PathBuf>,
    pub disk: Option<PathBuf>,
    pub disk_format: String, // raw | qcow2
    pub kernel: Option<PathBuf>,
    pub initrd: Option<PathBuf>,
    pub cmdline: String,
    pub firmware: Option<PathBuf>,
    // ---- added in 0.2 (all optional in vm.conf; 0.1 files keep working)
    /// QEMU machine: `virt` (generic, KVM-capable) or `raspi3b` (Raspberry Pi 3 model, TCG only).
    pub machine: String,
    pub dtb: Option<PathBuf>,
    /// UEFI variable handling: `pflash` (persistent NVRAM, default) or `bios` (0.1 behaviour).
    pub firmware_mode: String,
    /// Heuristic result: does the kernel appear to have built-in virtio-blk? yes|no|unknown
    pub kernel_virtio: String,
    // ---- added in 0.3 (optional in vm.conf; 0.1/0.2 files keep working)
    /// Guest architecture: `aarch64` (default), `armv7` or `armv6`.
    pub arch: String,
    // ---- added in 0.4 (optional in vm.conf; older files keep their exact 0.3 behaviour)
    /// Virtual GPU: `none|auto|2d|virgl|venus`. Absent = `2d` (the 0.3 behaviour).
    pub gpu: String,
    /// Disk I/O profile: `auto|safe|fast`. Absent = `safe` (0.3 command line, byte for byte).
    pub io: String,
    /// Add a virtio-balloon device (and a QMP socket) so RAM can be adjusted while the VM runs.
    pub balloon: bool,
    // ---- added in 0.5
    /// vCPU placement on heterogeneous (big.LITTLE) hosts: `none|auto|performance|efficiency|balanced`. Absent = `none`.
    pub cpu_affinity: String,
    // ---- added in 0.6 (guest integration; every key optional, defaults reproduce 0.5)
    pub extras: crate::integ::Extras,
}

impl VmConfig {
    pub fn to_text(&self) -> String {
        let mut s = String::from("# ArmBox VM configuration (ArmBox 0.6)\n");
        let mut kv = |k: &str, v: String| s.push_str(&format!("{} = {}\n", k, v));
        kv("name", self.name.clone());
        kv("backend", self.backend.clone());
        kv("accel", self.accel.clone());
        kv("cpus", self.cpus.to_string());
        kv("memory_mb", self.memory_mb.to_string());
        kv("cpu_model", self.cpu_model.clone());
        kv("graphics", self.graphics.to_string());
        kv("net", self.net.clone());
        if let Some(p) = self.ssh_port {
            kv("ssh_port", p.to_string());
        }
        kv("boot_mode", self.boot_mode.clone());
        kv("image", self.image.display().to_string());
        kv("image_sha256", self.image_sha256.clone());
        for (k, v) in [("cdrom", &self.cdrom), ("disk", &self.disk), ("kernel", &self.kernel), ("initrd", &self.initrd), ("firmware", &self.firmware)] {
            if let Some(p) = v {
                kv(k, p.display().to_string());
            }
        }
        kv("disk_format", self.disk_format.clone());
        kv("cmdline", self.cmdline.clone());
        kv("machine", self.machine.clone());
        if let Some(p) = &self.dtb {
            kv("dtb", p.display().to_string());
        }
        kv("firmware_mode", self.firmware_mode.clone());
        kv("kernel_virtio", self.kernel_virtio.clone());
        kv("arch", self.arch.clone());
        kv("gpu", self.gpu.clone());
        kv("io", self.io.clone());
        kv("balloon", self.balloon.to_string());
        kv("cpu_affinity", self.cpu_affinity.clone());
        for (k, v) in self.extras.to_lines() {
            kv(&k, v);
        }
        s
    }

    pub fn parse(text: &str) -> Result<VmConfig, String> {
        let mut m: HashMap<String, String> = HashMap::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (k, v) = line.split_once('=').ok_or_else(|| format!("line {}: expected key = value", n + 1))?;
            m.insert(k.trim().to_string(), v.trim().to_string());
        }
        let req = |k: &str| m.get(k).cloned().ok_or_else(|| format!("missing key '{}'", k));
        let opt_path = |k: &str| m.get(k).filter(|v| !v.is_empty()).map(PathBuf::from);
        let num = |k: &str| -> Result<u64, String> { req(k)?.parse().map_err(|_| format!("'{}' must be a number", k)) };
        let cfg = VmConfig {
            name: req("name")?,
            backend: req("backend")?,
            accel: req("accel")?,
            cpus: num("cpus")? as u32,
            memory_mb: num("memory_mb")?,
            cpu_model: req("cpu_model")?,
            graphics: req("graphics")? == "true",
            net: req("net")?,
            ssh_port: m.get("ssh_port").and_then(|v| v.parse().ok()),
            boot_mode: req("boot_mode")?,
            image: PathBuf::from(req("image")?),
            image_sha256: req("image_sha256")?,
            cdrom: opt_path("cdrom"),
            disk: opt_path("disk"),
            disk_format: req("disk_format")?,
            kernel: opt_path("kernel"),
            initrd: opt_path("initrd"),
            cmdline: m.get("cmdline").cloned().unwrap_or_default(),
            firmware: opt_path("firmware"),
            machine: m.get("machine").cloned().unwrap_or_else(|| "virt".into()),
            dtb: opt_path("dtb"),
            firmware_mode: m.get("firmware_mode").cloned().unwrap_or_else(|| "pflash".into()),
            kernel_virtio: m.get("kernel_virtio").cloned().unwrap_or_else(|| "unknown".into()),
            arch: m.get("arch").cloned().unwrap_or_else(|| "aarch64".into()),
            gpu: m.get("gpu").cloned().unwrap_or_else(|| "2d".into()),
            io: m.get("io").cloned().unwrap_or_else(|| "safe".into()),
            balloon: m.get("balloon").map(|v| v == "true").unwrap_or(false),
            cpu_affinity: m.get("cpu_affinity").cloned().unwrap_or_else(|| "none".into()),
            extras: crate::integ::Extras::parse(&m)?,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        if !["auto", "qemu", "crosvm"].contains(&self.backend.as_str()) {
            return Err(format!("backend must be auto|qemu|crosvm, got '{}'", self.backend));
        }
        if !["auto", "kvm", "tcg"].contains(&self.accel.as_str()) {
            return Err(format!("accel must be auto|kvm|tcg, got '{}'", self.accel));
        }
        if !["firmware", "kernel"].contains(&self.boot_mode.as_str()) {
            return Err("boot_mode must be firmware|kernel".into());
        }
        if !["raw", "qcow2"].contains(&self.disk_format.as_str()) {
            return Err("disk_format must be raw|qcow2".into());
        }
        if !crate::integ::valid_net(&self.net) {
            return Err("net must be user|none|bridge=NAME|tap=NAME".into());
        }
        if !["aarch64", "armv7", "armv6"].contains(&self.arch.as_str()) {
            return Err(format!("arch must be aarch64|armv7|armv6, got '{}'", self.arch));
        }
        if self.machine != "virt" && !crate::resources::is_raspi(&self.machine) {
            return Err(format!("machine must be virt|raspi0|raspi1ap|raspi2b|raspi3ap|raspi3b, got '{}'", self.machine));
        }
        if !crate::gfx::GPU_MODES.contains(&self.gpu.as_str()) {
            return Err(format!("gpu must be none|auto|2d|virgl|venus, got '{}'", self.gpu));
        }
        if !crate::storage::IO_MODES.contains(&self.io.as_str()) {
            return Err(format!("io must be auto|safe|fast, got '{}'", self.io));
        }
        self.extras.validate(&self.net, self.ssh_port)?;
        if crate::resources::is_raspi(&self.machine) {
            let bad = self.extras.needs_virt();
            if !bad.is_empty() || !self.extras.usb_host.is_empty() {
                return Err(format!("{} need the 'virt' machine (Raspberry Pi machines have no virtio/PCI bus)", bad.join(", ")));
            }
        }
        if self.backend == "crosvm" && (!self.extras.is_default() || !(self.net == "user" || self.net == "none")) {
            return Err("guest-integration devices and bridge/tap networking are implemented for the qemu backend only".into());
        }
        if !crate::monitor::AFFINITY_MODES.contains(&self.cpu_affinity.as_str()) {
            return Err(format!("cpu_affinity must be none|auto|performance|efficiency|balanced, got '{}'", self.cpu_affinity));
        }
        if self.balloon && crate::resources::is_raspi(&self.machine) {
            return Err(format!("balloon needs the 'virt' machine ({} has no virtio devices)", self.machine));
        }
        if !["pflash", "bios"].contains(&self.firmware_mode.as_str()) {
            return Err("firmware_mode must be pflash|bios".into());
        }
        if self.arch != "aarch64" && self.boot_mode == "firmware" {
            return Err(format!("{} guests cannot boot via UEFI firmware (no 32-bit ArmVirt firmware is supported): use boot_mode=kernel", self.arch));
        }
        if self.arch == "armv6" && self.machine == "virt" {
            return Err("armv6 guests need a Raspberry Pi machine (raspi0|raspi1ap): QEMU 'virt' has no ARM1176 CPU".into());
        }
        if let Some(r) = crate::resources::raspi_spec(&self.machine) {
            let m = &self.machine;
            if r.arch != self.arch {
                return Err(format!("machine {} emulates an {} board but arch is {}", m, r.arch, self.arch));
            }
            if self.boot_mode != "kernel" {
                return Err(format!("machine {} boots a kernel directly (boot_mode=kernel)", m));
            }
            if self.cpus != r.cpus || self.memory_mb != r.mem_mb {
                return Err(format!("machine {} has a fixed {} CPUs / {} MiB (config says {} / {})", m, r.cpus, r.mem_mb, self.cpus, self.memory_mb));
            }
            if self.accel == "kvm" {
                return Err(format!("machine {} is software-emulated only (accel=kvm is impossible)", m));
            }
            if self.backend == "crosvm" {
                return Err(format!("machine {} is only available with the qemu backend", m));
            }
        }
        if self.arch != "aarch64" && self.backend == "crosvm" {
            return Err("crosvm has no 32-bit ARM guest support: use backend qemu or auto".into());
        }
        if self.cpus == 0 || self.cpus > 255 {
            return Err("cpus must be 1..255".into());
        }
        if self.memory_mb < 64 {
            return Err("memory_mb must be >= 64".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    pub fn sample() -> VmConfig {
        VmConfig {
            name: "t".into(), backend: "auto".into(), accel: "auto".into(), cpus: 2, memory_mb: 1024,
            cpu_model: "auto".into(), graphics: false, net: "user".into(), ssh_port: Some(2222),
            boot_mode: "kernel".into(), image: "/x/y.img".into(), image_sha256: "ab".into(), cdrom: None,
            disk: Some("/x/disk.raw".into()), disk_format: "raw".into(), kernel: Some("/x/k".into()),
            initrd: None, cmdline: "console=ttyAMA0 root=/dev/vda2".into(), firmware: None,
            machine: "virt".into(), dtb: None, firmware_mode: "pflash".into(), kernel_virtio: "unknown".into(), arch: "aarch64".into(), gpu: "2d".into(), io: "safe".into(), balloon: false, cpu_affinity: "none".into(), extras: Default::default(),
        }
    }
    #[test]
    fn roundtrip() {
        let c = sample();
        assert_eq!(VmConfig::parse(&c.to_text()).unwrap(), c);
    }
    #[test]
    fn v01_config_without_new_keys_still_parses() {
        let t: String = sample().to_text().lines().filter(|l| !["machine", "dtb", "firmware_mode", "kernel_virtio", "arch", "gpu", "io", "balloon", "cpu_affinity", "agent", "share.0"].iter().any(|k| l.starts_with(k))).map(|l| format!("{}\n", l)).collect();
        let c = VmConfig::parse(&t).unwrap();
        assert_eq!((c.machine.as_str(), c.firmware_mode.as_str(), c.kernel_virtio.as_str(), c.arch.as_str()), ("virt", "pflash", "unknown", "aarch64"));
    }
    #[test]
    fn raspi3b_constraints() {
        let mut c = sample();
        c.machine = "raspi3b".into();
        assert!(c.validate().unwrap_err().contains("fixed 4 CPUs"));
        c.cpus = 4;
        c.memory_mb = 1024;
        assert!(c.validate().is_ok());
        c.accel = "kvm".into();
        assert!(c.validate().unwrap_err().contains("software-emulated"));
    }
    #[test]
    fn arm32_rules() {
        let mut c = sample();
        c.arch = "armv7".into();
        assert!(c.validate().is_ok());
        c.boot_mode = "firmware".into();
        assert!(c.validate().unwrap_err().contains("UEFI"));
        let mut c = sample();
        c.arch = "armv6".into();
        assert!(c.validate().unwrap_err().contains("Raspberry Pi"));
        c.machine = "raspi0".into();
        c.cpus = 1;
        c.memory_mb = 512;
        assert!(c.validate().is_ok());
        c.arch = "armv7".into();
        assert!(c.validate().unwrap_err().contains("emulates"));
        let mut c = sample();
        c.arch = "armv7".into();
        c.backend = "crosvm".into();
        assert!(c.validate().unwrap_err().contains("crosvm"));
        c.arch = "sparc".into();
        assert!(c.validate().unwrap_err().contains("arch must"));
    }
    #[test]
    fn rejects_bad() {
        let t = sample().to_text().replace("accel = auto", "accel = turbo");
        assert!(VmConfig::parse(&t).unwrap_err().contains("accel"));
    }
}
