//! On-disk layout: $ARMBOX_HOME (default ~/.armbox)/{images,vms/<name>}.
//! Imported images are copied once, hashed in the same pass, and made read-only.
//! VMs never write to an imported image.
use crate::sha256::Sha256;
use crate::{info, warn};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub struct Store {
    pub root: PathBuf,
}

pub struct Imported {
    pub path: PathBuf,
    pub sha256: String,
    pub size: u64,
    pub copied: bool,
}

pub fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

impl Store {
    pub fn open() -> Result<Store, String> {
        Store::at(default_root(&|k| std::env::var_os(k))?)
    }
    pub fn at(root: PathBuf) -> Result<Store, String> {
        for d in ["images", "vms"] {
            fs::create_dir_all(root.join(d)).map_err(|e| format!("cannot create {}: {}", root.join(d).display(), e))?;
        }
        Ok(Store { root })
    }
    pub fn vm_dir(&self, name: &str) -> PathBuf {
        self.root.join("vms").join(name)
    }
    pub fn images_dir(&self) -> PathBuf {
        self.root.join("images")
    }
    pub fn list_vms(&self) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(self.root.join("vms"))
            .map(|d| d.flatten().filter(|e| e.path().join("vm.conf").is_file()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
            .unwrap_or_default();
        v.sort();
        v
    }

    /// Import `src`. With `copy`, stores a read-only copy under images/ named
    /// `<sha256[..12]>-<basename>`; the source file is only ever read.
    pub fn import(&self, src: &Path, copy: bool) -> Result<Imported, String> {
        let src = src.canonicalize().map_err(|e| format!("{}: {}", src.display(), e))?;
        let meta = fs::metadata(&src).map_err(|e| e.to_string())?;
        if !meta.is_file() {
            return Err(format!("{} is not a regular file", src.display()));
        }
        let base: String = src
            .file_name()
            .map(|n| n.to_string_lossy().chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' { c } else { '_' }).collect())
            .unwrap_or_else(|| "image".into());
        let mut inp = File::open(&src).map_err(|e| format!("open {}: {}", src.display(), e))?;
        let tmp = self.root.join("images").join(format!(".import-{}.partial", std::process::id()));
        let mut out = if copy { Some(File::create(&tmp).map_err(|e| format!("create {}: {}", tmp.display(), e))?) } else { None };
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 1 << 20];
        let mut total = 0u64;
        loop {
            let n = inp.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            if let Some(o) = out.as_mut() {
                o.write_all(&buf[..n]).map_err(|e| format!("write failed (disk full?): {}", e))?;
            }
            total += n as u64;
        }
        let sha = h.finish();
        if !copy {
            info!("import (no copy): {} sha256={}", src.display(), sha);
            return Ok(Imported { path: src, sha256: sha, size: total, copied: false });
        }
        out.unwrap().sync_all().map_err(|e| e.to_string())?;
        let dest = self.root.join("images").join(format!("{}-{}", &sha[..12], base));
        if dest.exists() {
            let _ = fs::remove_file(&tmp);
            info!("image already imported: {}", dest.display());
        } else {
            fs::rename(&tmp, &dest).map_err(|e| e.to_string())?;
            fs::set_permissions(&dest, fs::Permissions::from_mode(0o444)).map_err(|e| e.to_string())?;
            info!("imported {} -> {} ({} bytes) sha256={}", src.display(), dest.display(), total, sha);
        }
        Ok(Imported { path: dest, sha256: sha, size: total, copied: true })
    }

    pub fn delete_vm(&self, name: &str) -> Result<(), String> {
        if !valid_name(name) {
            return Err("invalid VM name".into());
        }
        let d = self.vm_dir(name);
        if !d.join("vm.conf").is_file() {
            return Err(format!("no such VM '{}'", name));
        }
        fs::remove_dir_all(&d).map_err(|e| e.to_string())?;
        warn!("deleted VM '{}' (imported images in images/ are kept)", name);
        Ok(())
    }
}

/// Where the store lives. Order: `ARMBOX_HOME`; `$HOME/.armbox`; on Android (Termux-like shells often have no usable
/// HOME) `$PREFIX/../home/.armbox`, then `$TMPDIR/armbox`, then `/data/local/tmp/armbox` (the adb-shell location).
/// `env` is injected so this can be tested without touching the process environment.
pub fn default_root(env: &dyn Fn(&str) -> Option<std::ffi::OsString>) -> Result<PathBuf, String> {
    let nonempty = |k: &str| env(k).filter(|v| !v.is_empty());
    if let Some(h) = nonempty("ARMBOX_HOME") {
        return Ok(PathBuf::from(h));
    }
    if let Some(h) = nonempty("HOME") {
        return Ok(PathBuf::from(h).join(".armbox"));
    }
    if nonempty("ANDROID_ROOT").is_some() || nonempty("ANDROID_DATA").is_some() {
        if let Some(p) = nonempty("PREFIX") {
            return Ok(PathBuf::from(p).join("../home/.armbox"));
        }
        if let Some(t) = nonempty("TMPDIR") {
            return Ok(PathBuf::from(t).join("armbox"));
        }
        return Ok(PathBuf::from("/data/local/tmp/armbox"));
    }
    Err("HOME not set; set ARMBOX_HOME".into())
}

#[cfg(test)]
mod root_tests {
    use super::*;
    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<std::ffi::OsString> + 'a {
        move |k| pairs.iter().find(|p| p.0 == k).map(|p| std::ffi::OsString::from(p.1))
    }
    #[test]
    fn store_root_selection() {
        assert_eq!(default_root(&env(&[("ARMBOX_HOME", "/a"), ("HOME", "/h")])).unwrap(), PathBuf::from("/a"));
        assert_eq!(default_root(&env(&[("HOME", "/h")])).unwrap(), PathBuf::from("/h/.armbox"));
        // empty HOME counts as unset
        assert!(default_root(&env(&[("HOME", "")])).is_err());
        let and = [("ANDROID_ROOT", "/system")];
        assert_eq!(default_root(&env(&and)).unwrap(), PathBuf::from("/data/local/tmp/armbox"));
        assert_eq!(default_root(&env(&[("ANDROID_ROOT", "/system"), ("TMPDIR", "/t")])).unwrap(), PathBuf::from("/t/armbox"));
        assert_eq!(default_root(&env(&[("ANDROID_ROOT", "/system"), ("PREFIX", "/d/usr")])).unwrap(), PathBuf::from("/d/usr/../home/.armbox"));
        assert!(default_root(&env(&[])).is_err());
    }
}
