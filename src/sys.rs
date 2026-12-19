//! Thin, dependency-free FFI to Linux: the KVM device (capability probe) and CPU affinity.
//! Two interchangeable implementations of the same low-level calls:
//!
//! * C shim `c/armbox_hw.c` (built by build.rs when a C compiler is present; `armbox_c` cfg),
//! * pure Rust through libc's `ioctl`/`sched_setaffinity` (always compiled; used when there is no C shim).
//!
//! Tests run both against the same device and require identical answers.
use std::os::raw::{c_int, c_ulong, c_void};

#[derive(Debug, Clone, Default)]
pub struct KvmProbe {
    pub present: bool,
    pub accessible: bool,
    pub api_version: Option<i32>,
    pub max_vcpus: Option<i32>,
    pub error: Option<String>,
    // ---- 0.4: capabilities queried from the kernel (None = not queried / not applicable)
    /// `KVM_CREATE_VM` really succeeded (proves hypervisor mode is initialised, not just that the node exists).
    pub create_vm_ok: Option<bool>,
    pub recommended_vcpus: Option<i32>,
    /// `KVM_CAP_ARM_EL1_32BIT`: can KVM run a 32-bit *kernel* (AArch32 at EL1)? AArch64 hosts only.
    pub el1_32bit: Option<bool>,
    /// Max guest physical address bits (`KVM_CAP_ARM_VM_IPA_SIZE`), AArch64 hosts only.
    pub ipa_bits: Option<i32>,
    pub pmu_v3: Option<bool>,
    pub sve: Option<bool>,
    /// Which implementation answered: "c" or "rust".
    pub via: &'static str,
}

/// Raw answers of one probe (layout matches `armbox_kvm_caps` in the C shim).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RawCaps {
    pub open_errno: i32,
    pub api_version: i32,
    pub create_vm_ok: i32,
    pub create_vm_errno: i32,
    pub user_memory: i32,
    pub nr_vcpus: i32,
    pub max_vcpus: i32,
    pub el1_32bit: i32,
    pub ipa_size: i32,
    pub pmu_v3: i32,
    pub sve: i32,
}

extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn open(path: *const std::os::raw::c_char, flags: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn sched_setaffinity(pid: c_int, size: usize, mask: *const c_void) -> c_int;
    fn sched_getaffinity(pid: c_int, size: usize, mask: *mut c_void) -> c_int;
}
#[cfg(armbox_c)]
extern "C" {
    fn armbox_kvm_probe(dev: *const std::os::raw::c_char, out: *mut RawCaps) -> c_int;
    fn armbox_set_affinity(tid: c_int, cpus: *const c_int, n: c_int) -> c_int;
    fn armbox_get_affinity(tid: c_int, cpus: *mut c_int, cap: c_int) -> c_int;
    fn armbox_drop_cache(fd: c_int) -> c_int;
}
#[cfg(all(not(armbox_c), target_pointer_width = "64"))]
extern "C" {
    fn posix_fadvise(fd: c_int, offset: i64, len: i64, advice: c_int) -> c_int;
}

/// Is the C shim compiled in?
pub const fn c_shim() -> bool {
    cfg!(armbox_c)
}

const KVM_GET_API_VERSION: c_ulong = 0xAE00;
const KVM_CREATE_VM: c_ulong = 0xAE01;
const KVM_CHECK_EXTENSION: c_ulong = 0xAE03;
const O_RDWR_CLOEXEC: c_int = 2 | 0o2000000; // O_RDWR | O_CLOEXEC: same value on x86 and ARM Linux

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Pure-Rust probe (same sequence of ioctls as the C shim).
pub fn probe_raw_rust(dev: &str) -> RawCaps {
    let mut o = RawCaps { api_version: -1, user_memory: -1, nr_vcpus: -1, max_vcpus: -1, el1_32bit: -1, ipa_size: -1, pmu_v3: -1, sve: -1, ..Default::default() };
    let Ok(c) = std::ffi::CString::new(dev) else {
        o.open_errno = 22;
        return o;
    };
    // SAFETY: valid NUL-terminated path; the descriptor is closed below; the ioctls take integer arguments only.
    unsafe {
        let fd = open(c.as_ptr(), O_RDWR_CLOEXEC);
        if fd < 0 {
            o.open_errno = errno();
            return o;
        }
        o.api_version = ioctl(fd, KVM_GET_API_VERSION, 0);
        if o.api_version == 12 {
            let cap = |n: c_ulong| ioctl(fd, KVM_CHECK_EXTENSION, n);
            o.user_memory = cap(3);
            o.nr_vcpus = cap(9);
            o.max_vcpus = cap(66);
            o.el1_32bit = cap(93);
            o.ipa_size = cap(165);
            o.pmu_v3 = cap(126);
            o.sve = cap(170);
            let vm = ioctl(fd, KVM_CREATE_VM, 0);
            if vm >= 0 {
                o.create_vm_ok = 1;
                close(vm);
            } else {
                o.create_vm_errno = errno();
            }
        }
        close(fd);
    }
    o
}

/// Probe through the C shim; `None` when the shim is not compiled in.
pub fn probe_raw_c(dev: &str) -> Option<RawCaps> {
    #[cfg(armbox_c)]
    {
        let c = std::ffi::CString::new(dev).ok()?;
        let mut o = RawCaps::default();
        // SAFETY: valid C string and a properly sized, writable RawCaps (repr(C), same layout as the C struct).
        unsafe { armbox_kvm_probe(c.as_ptr(), &mut o) };
        Some(o)
    }
    #[cfg(not(armbox_c))]
    {
        let _ = dev;
        None
    }
}

/// Turns raw answers into a `KvmProbe`. `aarch64_host` gates the Arm-only capabilities.
pub fn interpret(dev_exists: bool, raw: &RawCaps, aarch64_host: bool, via: &'static str) -> KvmProbe {
    let mut p = KvmProbe { present: dev_exists, via, ..Default::default() };
    if !dev_exists {
        p.error = Some("/dev/kvm does not exist".into());
        return p;
    }
    if raw.open_errno != 0 {
        p.error = Some(format!("cannot open /dev/kvm read-write: {}", std::io::Error::from_raw_os_error(raw.open_errno)));
        return p;
    }
    p.accessible = true;
    if raw.api_version >= 0 {
        p.api_version = Some(raw.api_version);
    }
    if raw.api_version == 12 {
        let pos = |v: i32| if v > 0 { Some(v) } else { None };
        p.max_vcpus = pos(raw.max_vcpus);
        p.recommended_vcpus = pos(raw.nr_vcpus);
        p.create_vm_ok = Some(raw.create_vm_ok == 1);
        if raw.create_vm_ok != 1 {
            p.error = Some(format!("KVM_CREATE_VM failed: {}", std::io::Error::from_raw_os_error(raw.create_vm_errno)));
        }
        if aarch64_host {
            p.el1_32bit = Some(raw.el1_32bit > 0);
            p.ipa_bits = pos(raw.ipa_size);
            p.pmu_v3 = Some(raw.pmu_v3 > 0);
            p.sve = Some(raw.sve > 0);
        }
    }
    p
}

pub fn probe_kvm_at(dev: &str) -> KvmProbe {
    let exists = std::path::Path::new(dev).exists();
    if !exists {
        return interpret(false, &RawCaps::default(), false, "none");
    }
    let aarch64 = std::env::consts::ARCH == "aarch64";
    match probe_raw_c(dev) {
        Some(r) => interpret(true, &r, aarch64, "c"),
        None => interpret(true, &probe_raw_rust(dev), aarch64, "rust"),
    }
}

pub fn probe_kvm() -> KvmProbe {
    probe_kvm_at("/dev/kvm")
}

// ------------------------------------------------------------------ CPU affinity (pid/tid 0 = calling thread)
const MASK_BYTES: usize = 128; // 1024 CPUs

pub fn set_affinity_rust(tid: i32, cpus: &[usize]) -> Result<(), String> {
    let mut mask = [0u8; MASK_BYTES];
    for &c in cpus {
        if c < MASK_BYTES * 8 {
            mask[c / 8] |= 1 << (c % 8);
        }
    }
    // SAFETY: mask is a valid readable buffer of the given size.
    let r = unsafe { sched_setaffinity(tid, MASK_BYTES, mask.as_ptr() as *const c_void) };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().to_string())
    }
}

pub fn get_affinity_rust(tid: i32) -> Result<Vec<usize>, String> {
    let mut mask = [0u8; MASK_BYTES];
    // SAFETY: mask is a valid writable buffer of the given size.
    let r = unsafe { sched_getaffinity(tid, MASK_BYTES, mask.as_mut_ptr() as *mut c_void) };
    if r < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok((0..MASK_BYTES * 8).filter(|c| mask[c / 8] & (1 << (c % 8)) != 0).collect())
}

pub fn set_affinity_c(tid: i32, cpus: &[usize]) -> Option<Result<(), String>> {
    #[cfg(armbox_c)]
    {
        let v: Vec<c_int> = cpus.iter().map(|&c| c as c_int).collect();
        // SAFETY: v outlives the call; length passed matches.
        let r = unsafe { armbox_set_affinity(tid, v.as_ptr(), v.len() as c_int) };
        Some(if r == 0 { Ok(()) } else { Err(std::io::Error::from_raw_os_error(-r).to_string()) })
    }
    #[cfg(not(armbox_c))]
    {
        let _ = (tid, cpus);
        None
    }
}

pub fn get_affinity_c(tid: i32) -> Option<Result<Vec<usize>, String>> {
    #[cfg(armbox_c)]
    {
        let mut v = vec![0 as c_int; 1024];
        // SAFETY: v is writable for 1024 ints.
        let r = unsafe { armbox_get_affinity(tid, v.as_mut_ptr(), 1024) };
        Some(if r < 0 { Err(std::io::Error::from_raw_os_error(-r).to_string()) } else { Ok(v[..r as usize].iter().map(|&c| c as usize).collect()) })
    }
    #[cfg(not(armbox_c))]
    {
        let _ = tid;
        None
    }
}

/// Pins a thread (tid; 0 = caller) to CPUs, via the C shim when present.
pub fn set_affinity(tid: i32, cpus: &[usize]) -> Result<(), String> {
    if cpus.is_empty() {
        return Err("empty CPU list".into());
    }
    set_affinity_c(tid, cpus).unwrap_or_else(|| set_affinity_rust(tid, cpus))
}

pub fn get_affinity(tid: i32) -> Result<Vec<usize>, String> {
    get_affinity_c(tid).unwrap_or_else(|| get_affinity_rust(tid))
}

/// Drops the page cache of an open file so the next read hits the device. Returns false when this build
/// cannot do it (32-bit target without the C shim): callers must then flag their read figures as cache-inflated.
pub fn drop_file_cache(f: &std::fs::File) -> bool {
    use std::os::fd::AsRawFd;
    #[cfg(armbox_c)]
    {
        // SAFETY: valid open descriptor.
        unsafe { armbox_drop_cache(f.as_raw_fd()) == 0 }
    }
    #[cfg(all(not(armbox_c), target_pointer_width = "64"))]
    {
        // SAFETY: valid open descriptor; POSIX_FADV_DONTNEED = 4; 64-bit off_t on 64-bit targets.
        unsafe { posix_fadvise(f.as_raw_fd(), 0, 0, 4) == 0 }
    }
    #[cfg(all(not(armbox_c), not(target_pointer_width = "64")))]
    {
        let _ = f;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_device() {
        let p = probe_kvm_at("/nonexistent/kvm");
        assert!(!p.present && !p.accessible);
        assert!(p.error.unwrap().contains("does not exist"));
    }

    #[test]
    fn non_kvm_device_rust_and_c_agree() {
        // /dev/null opens fine but is not KVM: every ioctl fails (ENOTTY). Both implementations must say so.
        let r = probe_raw_rust("/dev/null");
        assert_eq!(r.open_errno, 0);
        assert!(r.api_version < 0);
        if let Some(c) = probe_raw_c("/dev/null") {
            assert_eq!(c, r, "C shim and Rust fallback disagree");
        }
        let p = interpret(true, &r, false, "rust");
        assert!(p.accessible && p.api_version.is_none() && p.create_vm_ok.is_none());
    }

    #[test]
    fn unreadable_device_agree() {
        let r = probe_raw_rust("/proc/1/mem_does_not_exist");
        assert_ne!(r.open_errno, 0);
        if let Some(c) = probe_raw_c("/proc/1/mem_does_not_exist") {
            assert_eq!(c.open_errno, r.open_errno);
        }
    }

    #[test]
    fn interpret_arm_caps() {
        let raw = RawCaps { api_version: 12, create_vm_ok: 1, user_memory: 1, nr_vcpus: 8, max_vcpus: 512, el1_32bit: 1, ipa_size: 40, pmu_v3: 1, sve: 0, ..Default::default() };
        let p = interpret(true, &raw, true, "c");
        assert_eq!((p.create_vm_ok, p.el1_32bit, p.ipa_bits, p.sve, p.max_vcpus), (Some(true), Some(true), Some(40), Some(false), Some(512)));
        let x86 = interpret(true, &raw, false, "c");
        assert_eq!(x86.el1_32bit, None, "ARM-only capabilities must not be reported on other hosts");
        let bad = interpret(true, &RawCaps { api_version: 12, create_vm_ok: 0, create_vm_errno: 22, ..raw }, true, "c");
        assert_eq!(bad.create_vm_ok, Some(false));
        assert!(bad.error.is_some());
    }

    #[test]
    fn affinity_roundtrip_both_impls() {
        let orig = get_affinity(0).unwrap();
        assert!(!orig.is_empty());
        let one = orig[0];
        // run on a scratch thread so the test runner's threads are untouched
        std::thread::spawn(move || {
            set_affinity_rust(0, &[one]).unwrap();
            assert_eq!(get_affinity_rust(0).unwrap(), vec![one]);
            if let Some(g) = get_affinity_c(0) {
                assert_eq!(g.unwrap(), vec![one]);
            }
            if let Some(r) = set_affinity_c(0, &orig) {
                r.unwrap();
                assert_eq!(get_affinity_rust(0).unwrap(), orig);
            }
        })
        .join()
        .unwrap();
        assert!(set_affinity(0, &[]).is_err());
    }
}
