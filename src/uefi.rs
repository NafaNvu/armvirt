//! UEFI firmware handling for QEMU `virt`: validation and persistent variable store (pflash).
//! 0.1 used `-bios` (variables lost on every boot). 0.2 uses two 64 MiB pflash banks:
//! unit 0 = firmware code (read-only), unit 1 = per-VM variable store.
use crate::util::le32;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const PFLASH_SIZE: u64 = 64 << 20;

#[derive(Debug, Clone)]
pub struct FwInfo {
    pub size: u64,
    pub aarch64_plausible: bool,
}

/// edk2 ArmVirt images start with an AArch64 `b <reset>` (top six bits 000101).
pub fn looks_like_aarch64_fw(head: &[u8]) -> bool {
    head.len() >= 4 && (le32(head, 0) >> 26) == 0b000101
}

pub fn inspect_firmware(p: &Path) -> Result<FwInfo, String> {
    let mut f = File::open(p).map_err(|e| format!("{}: {}", p.display(), e))?;
    let size = f.metadata().map_err(|e| e.to_string())?.len();
    let mut head = [0u8; 4];
    f.read_exact(&mut head).map_err(|_| format!("{} is too small to be firmware", p.display()))?;
    if size > PFLASH_SIZE {
        return Err(format!("firmware {} is {} bytes; larger than a 64 MiB pflash bank", p.display(), size));
    }
    Ok(FwInfo { size, aarch64_plausible: looks_like_aarch64_fw(&head) })
}

/// Copy that does not allocate disk for all-zero 1 MiB chunks (varstores are mostly zeros).
pub fn sparse_copy(src: &Path, dst: &Path, final_len: u64) -> Result<(), String> {
    let mut i = File::open(src).map_err(|e| format!("{}: {}", src.display(), e))?;
    let mut o = File::create(dst).map_err(|e| format!("{}: {}", dst.display(), e))?;
    let mut buf = vec![0u8; 1 << 20];
    let mut pos = 0u64;
    loop {
        let n = i.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        if buf[..n].iter().any(|&b| b != 0) {
            o.seek(SeekFrom::Start(pos)).map_err(|e| e.to_string())?;
            o.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        }
        pos += n as u64;
    }
    o.set_len(final_len.max(pos)).map_err(|e| e.to_string())?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct Pflash {
    pub code: PathBuf,
    pub vars: PathBuf,
    pub notes: Vec<String>,
}

/// Where the pflash files of a VM live.
pub fn vm_paths(vm_dir: &Path) -> (PathBuf, PathBuf) {
    (vm_dir.join("efi-code.fd"), vm_dir.join("efi-vars.fd"))
}

/// Prepares (idempotently) the pflash banks for a VM. The firmware file itself is used directly when it
/// is exactly 64 MiB (nothing is copied); smaller images are padded into a sparse per-VM copy.
/// The variable store is seeded from a `*_VARS.fd` template when one exists next to the firmware,
/// otherwise an empty (all-zero) store, which edk2 initialises on first boot.
pub fn prepare(vm_dir: &Path, fw: &Path) -> Result<Pflash, String> {
    let info = inspect_firmware(fw)?;
    let mut notes = Vec::new();
    if !info.aarch64_plausible {
        return Err(format!("{} does not look like AArch64 UEFI firmware (first instruction is not an AArch64 branch); an x86 OVMF file?", fw.display()));
    }
    let (code_copy, vars) = vm_paths(vm_dir);
    let code = if info.size == PFLASH_SIZE {
        fw.to_path_buf()
    } else {
        if !code_copy.is_file() || fs::metadata(&code_copy).map(|m| m.len()).unwrap_or(0) != PFLASH_SIZE {
            sparse_copy(fw, &code_copy, PFLASH_SIZE)?;
            notes.push(format!("firmware is {} bytes: padded sparse copy to 64 MiB at {}", info.size, code_copy.display()));
        }
        code_copy
    };
    if !vars.is_file() {
        let template = ["AAVMF_VARS.fd", "QEMU_VARS.fd", "edk2-arm-vars.fd", "vars-template-pflash.raw"]
            .iter()
            .filter_map(|n| fw.parent().map(|d| d.join(n)))
            .find(|p| p.is_file());
        match template {
            Some(t) => {
                sparse_copy(&t, &vars, PFLASH_SIZE)?;
                notes.push(format!("variable store seeded from {}", t.display()));
            }
            None => {
                File::create(&vars).and_then(|f| f.set_len(PFLASH_SIZE)).map_err(|e| e.to_string())?;
                notes.push("variable store created empty (firmware initialises it on first boot)".into());
            }
        }
    }
    Ok(Pflash { code, vars, notes })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("armbox-uefi-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        d.join(n)
    }
    #[test]
    fn aarch64_branch_detection() {
        assert!(looks_like_aarch64_fw(&0x14000010u32.to_le_bytes()));
        assert!(looks_like_aarch64_fw(&0x17ffff00u32.to_le_bytes()));
        assert!(!looks_like_aarch64_fw(&[0xEA, 0, 0, 0]), "ARM32 branch is not accepted");
        assert!(!looks_like_aarch64_fw(&[0xFF; 8]), "x86 OVMF (0xFF fill) rejected");
        assert!(!looks_like_aarch64_fw(&[1, 2]));
    }
    #[test]
    fn pads_small_firmware_sparsely_and_persists_vars() {
        let fw = tmp("QEMU_EFI.fd");
        let mut d = vec![0u8; 2 << 20];
        d[..4].copy_from_slice(&0x14000040u32.to_le_bytes());
        d[1000] = 7;
        fs::write(&fw, &d).unwrap();
        let vm = tmp("vm1");
        fs::create_dir_all(&vm).unwrap();
        let p = prepare(&vm, &fw).unwrap();
        assert_eq!(fs::metadata(&p.code).unwrap().len(), PFLASH_SIZE);
        assert_eq!(fs::metadata(&p.vars).unwrap().len(), PFLASH_SIZE);
        assert!(fs::metadata(&p.code).unwrap().blocks() * 512 < (4 << 20), "padded copy is sparse");
        assert_eq!(fs::read(&p.code).unwrap()[1000], 7);
        // second call keeps the existing (possibly modified) variable store
        fs::write(&p.vars, b"EFI-VARS").unwrap();
        let p2 = prepare(&vm, &fw).unwrap();
        assert_eq!(&fs::read(&p2.vars).unwrap()[..8], b"EFI-VARS");
    }
    #[test]
    fn exact_size_firmware_is_not_copied_and_vars_seeded() {
        let dir = tmp("sys");
        fs::create_dir_all(&dir).unwrap();
        let fw = dir.join("AAVMF_CODE.fd");
        let f = File::create(&fw).unwrap();
        f.set_len(PFLASH_SIZE).unwrap();
        let mut f = f;
        f.write_all(&0x14000001u32.to_le_bytes()).unwrap();
        let mut t = vec![0u8; 4096];
        t[..4].copy_from_slice(b"VARS");
        fs::write(dir.join("AAVMF_VARS.fd"), &t).unwrap();
        let vm = tmp("vm2");
        fs::create_dir_all(&vm).unwrap();
        let p = prepare(&vm, &fw).unwrap();
        assert_eq!(p.code, fw, "no copy of an exact 64 MiB firmware");
        assert_eq!(&fs::read(&p.vars).unwrap()[..4], b"VARS");
        assert!(p.notes.iter().any(|n| n.contains("seeded")));
    }
    #[test]
    fn rejects_x86_firmware() {
        let fw = tmp("OVMF.fd");
        fs::write(&fw, vec![0xFFu8; 8192]).unwrap();
        let vm = tmp("vm3");
        fs::create_dir_all(&vm).unwrap();
        assert!(prepare(&vm, &fw).unwrap_err().contains("does not look like AArch64"));
    }
}
