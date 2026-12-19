//! ISO9660 (primary tree) + El Torito inspection.
use crate::util::*;

const SS: u64 = 2048;

#[derive(Debug, Default, Clone)]
pub struct IsoInfo {
    pub volume_id: String,
    pub system_id: String,
    /// El Torito platform ids (0=x86 BIOS, 0xEF=EFI, ...).
    pub el_torito_platforms: Vec<u8>,
    /// File names found in /EFI/BOOT.
    pub efi_boot_files: Vec<String>,
    /// Contents of /.disk/info (Ubuntu/Debian), if present.
    pub disk_info: Option<String>,
    pub top_level: Vec<String>,
}

#[derive(Debug, Clone)]
struct Rec {
    name: String,
    extent: u32,
    len: u32,
    #[allow(dead_code)]
    dir: bool,
}

fn pvd(src: &Src) -> Option<Vec<u8>> {
    for s in 16..32u64 {
        let d = src.read_at(s * SS, SS as usize);
        if d.len() < 2048 || &d[1..6] != b"CD001" {
            return None;
        }
        match d[0] {
            1 => return Some(d),
            255 => return None,
            _ => {}
        }
    }
    None
}

pub fn is_iso(src: &Src) -> bool {
    pvd(src).is_some()
}

fn parse_records(data: &[u8]) -> Vec<Rec> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while p < data.len() {
        let l = data[p] as usize;
        if l == 0 {
            p = (p / 2048 + 1) * 2048;
            continue;
        }
        if l < 34 || p + l > data.len() {
            break;
        }
        let r = &data[p..p + l];
        p += l;
        let nl = r[32] as usize;
        if 33 + nl > l {
            break;
        }
        let nb = &r[33..33 + nl];
        if nb == [0] || nb == [1] {
            continue;
        }
        let mut name = String::from_utf8_lossy(nb).into_owned();
        if let Some(i) = name.find(';') {
            name.truncate(i);
        }
        if name.ends_with('.') {
            name.pop();
        }
        out.push(Rec { name, extent: le32(r, 2), len: le32(r, 10), dir: r[25] & 2 != 0 });
    }
    out
}

fn list_dir(src: &Src, extent: u32, len: u32) -> Vec<Rec> {
    let len = (len as usize).min(1 << 20);
    parse_records(&src.read_at(extent as u64 * SS, len))
}

/// ISO9660 level-1 names can't start with '.', so tools emit variants
/// (".disk", "_DISK", "DISK"); match them loosely.
fn name_matches(have: &str, want: &str) -> bool {
    have.eq_ignore_ascii_case(want)
        || have.trim_start_matches(['.', '_']).eq_ignore_ascii_case(want.trim_start_matches(['.', '_']))
}

fn find_child(src: &Src, dir: &Rec, name: &str) -> Option<Rec> {
    list_dir(src, dir.extent, dir.len).into_iter().find(|r| name_matches(&r.name, name))
}

fn find_path(src: &Src, root: &Rec, comps: &[&str]) -> Option<Rec> {
    let mut cur = root.clone();
    for c in comps {
        cur = find_child(src, &cur, c)?;
    }
    Some(cur)
}

fn el_torito(src: &Src) -> Vec<u8> {
    let mut plats = Vec::new();
    for s in 17..40u64 {
        let d = src.read_at(s * SS, SS as usize);
        if d.len() < 2048 || &d[1..6] != b"CD001" || d[0] == 255 {
            break;
        }
        if d[0] == 0 && d[7..7 + 23] == *b"EL TORITO SPECIFICATION" {
            let cat = src.read_at(le32(&d, 0x47) as u64 * SS, SS as usize);
            if cat.len() >= 32 && cat[0] == 1 {
                plats.push(cat[1]);
                for e in cat.chunks_exact(32).skip(1) {
                    if e[0] == 0x90 || e[0] == 0x91 {
                        plats.push(e[1]);
                    }
                }
            }
            break;
        }
    }
    plats.sort_unstable();
    plats.dedup();
    plats
}

pub fn parse(src: &Src) -> Option<IsoInfo> {
    let p = pvd(src)?;
    let root = Rec { name: String::new(), extent: le32(&p, 156 + 2), len: le32(&p, 156 + 10), dir: true };
    let mut info = IsoInfo {
        volume_id: fixed_str(&p[40..72]),
        system_id: fixed_str(&p[8..40]),
        el_torito_platforms: el_torito(src),
        ..Default::default()
    };
    info.top_level = list_dir(src, root.extent, root.len).into_iter().map(|r| r.name).collect();
    if let Some(boot) = find_path(src, &root, &["EFI", "BOOT"]) {
        info.efi_boot_files = list_dir(src, boot.extent, boot.len).into_iter().map(|r| r.name).collect();
    }
    if let Some(f) = find_path(src, &root, &[".disk", "info"]) {
        let d = src.read_at(f.extent as u64 * SS, (f.len as usize).min(512));
        info.disk_info = Some(String::from_utf8_lossy(&d).trim().to_string());
    }
    Some(info)
}
