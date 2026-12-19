//! crosvm backend (opt-in): minimal Rust VMM from ChromiumOS.
//! Real hardware virtualization only (KVM on an AArch64 host); direct kernel boot only; raw disks only.
//!
//! 0.2 does not hard-code crosvm's CLI: the installed binary's own `crosvm run --help` is parsed and the
//! command line adapted (or rejected with the list of missing flags). crosvm's documentation names that
//! help output as the authoritative interface. The adapted command line has NOT been run against a real
//! crosvm in ArmBox's test environment; `armbox diagnose` does that on a machine that has crosvm.
use super::*;

pub struct Crosvm;

/// Extracts every `--long-flag` mentioned in a help text.
pub fn parse_flags(help: &str) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    let b = help.as_bytes();
    let mut i = 0;
    while i + 2 < b.len() {
        if b[i] == b'-' && b[i + 1] == b'-' && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'-')) && b[i + 2].is_ascii_lowercase() {
            let mut j = i + 2;
            while j < b.len() && (b[j].is_ascii_lowercase() || b[j].is_ascii_digit() || b[j] == b'-') {
                j += 1;
            }
            let f = help[i..j].trim_end_matches('-').to_string();
            if !v.contains(&f) {
                v.push(f);
            }
            i = j;
        } else {
            i += 1;
        }
    }
    v
}

impl Backend for Crosvm {
    fn name(&self) -> &'static str {
        "crosvm"
    }
    fn caps(&self) -> Caps {
        Caps { firmware_boot: false, direct_kernel: true, qcow2: false, graphics: false, user_net: false, software_emulation: false, hardware_accel: true, raspi_machine: false, qmp: false, arm32: false }
    }
    fn probe(&self, host: &HostInfo) -> Status {
        let mut st = Status { name: "crosvm", binary: None, version: None, usable_accel: vec![], notes: vec![], flags: vec![], verified_cmdline: false };
        let Some(bin) = env_or_path("ARMBOX_CROSVM", "crosvm") else {
            st.notes.push("crosvm not found in PATH (set ARMBOX_CROSVM to override)".into());
            return st;
        };
        st.version = run_capture(&bin, &["--version"]).and_then(|s| s.lines().next().map(String::from));
        st.flags = run_capture(&bin, &["run", "--help"]).map(|t| parse_flags(&t)).unwrap_or_default();
        if st.flags.is_empty() {
            st.notes.push("could not read `crosvm run --help`: command line is not validated against the binary".into());
        }
        match host.kvm_usable_for_aarch64() {
            Ok(()) => st.usable_accel.push("kvm".into()),
            Err(e) => st.notes.push(format!("crosvm needs KVM and cannot emulate: {}", e)),
        }
        st.binary = Some(bin);
        st
    }
    fn plan_with(&self, c: &VmConfig, host: &HostInfo, st: &Status, vm_dir: &Path, _po: &PlanOpts) -> Result<LaunchPlan, String> {
        if !c.extras.is_default() || !(c.net == "user" || c.net == "none") {
            return Err("the 0.6 guest-integration features (shared folders, agent, clipboard, USB, audio, serial channel, forwards, MAC, display size, bridge/tap) are implemented for the qemu backend only; crosvm is not supported for them".into());
        }
        if c.arch != "aarch64" {
            return Err("crosvm has no 32-bit ARM guest support: use the qemu backend".into());
        }
        let (accel, mut warnings) = resolve_accel(&c.accel, host, st)?;
        if c.boot_mode != "kernel" {
            return Err("crosvm backend supports direct kernel boot only".into());
        }
        if c.machine != "virt" {
            return Err("crosvm backend has no raspi machine".into());
        }
        if c.disk_format != "raw" {
            return Err("crosvm backend supports raw disks only in ArmBox 0.2".into());
        }
        let known = !st.flags.is_empty();
        let has = |f: &str| !known || st.flags.iter().any(|x| x == f);
        let mut need = vec!["--cpus", "--mem", "--serial", "--params"];
        if c.initrd.is_some() {
            need.push("--initrd");
        }
        let missing: Vec<&str> = need.into_iter().filter(|f| !has(f)).collect();
        if !missing.is_empty() {
            return Err(format!("installed crosvm does not advertise {} in `crosvm run --help`; this crosvm version is not supported by ArmBox", missing.join(", ")));
        }
        let k = c.kernel.as_ref().ok_or("no kernel")?;
        let mut a: Vec<String> = vec!["run".into(), "--cpus".into(), c.cpus.to_string(), "--mem".into(), c.memory_mb.to_string()];
        if !has("--block") && !st.flags.iter().any(|x| x == "--disk") && c.disk.is_some() {
            return Err("installed crosvm advertises neither --block nor --disk".into());
        }
        if let Some(d) = &c.disk {
            let flag = if has("--block") { "--block" } else { "--disk" };
            a.extend([flag.into(), format!("path={}", d.display())]);
        }
        if let Some(i) = &c.initrd {
            a.extend(["--initrd".into(), i.display().to_string()]);
        }
        if known && st.flags.iter().any(|x| x == "--disable-sandbox") && !Path::new("/var/empty").is_dir() {
            a.push("--disable-sandbox".into());
            warnings.push("/var/empty missing (crosvm's default sandbox root): running with --disable-sandbox".into());
        }
        a.extend(["--serial".into(), "type=stdout,hardware=serial,console,stdin".into(), "--params".into(), c.cmdline.clone(), k.display().to_string()]);
        if c.net == "user" {
            warnings.push("crosvm backend: no user-mode networking; VM has no network".into());
        }
        if !known {
            warnings.push("crosvm command line could not be validated against `crosvm run --help`".into());
        }
        warnings.push("crosvm command line has not been verified against a real boot by ArmBox: run `armbox diagnose --backend crosvm`".into());
        let _ = vm_dir;
        Ok(LaunchPlan { backend: "crosvm", program: st.binary.clone().ok_or("crosvm binary missing")?, args: a, accel, serial_log: None, warnings, qmp_socket: None })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn flag_parser() {
        let h = "Usage: crosvm run [<KERNEL>] [options]\n  -b, --block <block>   parameters for setting up a block device.\n  --cpus <cpus>  number of CPUs\n  --disable-sandbox\n  -p, --params <params>\nsee --mem<MB> and e-mail--not-a-flag";
        let f = parse_flags(h);
        for x in ["--block", "--cpus", "--disable-sandbox", "--params", "--mem"] {
            assert!(f.contains(&x.to_string()), "{} in {:?}", x, f);
        }
        assert!(!f.iter().any(|x| x.contains("not-a-flag")));
    }
}
