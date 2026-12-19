//! Flattened device tree (.dtb) reader: model, compatible strings, CPU types. Read-only, no dependencies.
use crate::image::Arch;
use crate::util::*;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DtbInfo {
    pub model: Option<String>,
    pub compatible: Vec<String>,
    /// `compatible` strings of /cpus/cpu@* nodes (e.g. "arm,cortex-a53")
    pub cpus: Vec<String>,
}

pub fn is_dtb(head: &[u8]) -> bool {
    head.len() >= 4 && be32(head, 0) == 0xD00D_FEED
}

fn cstr_list(d: &[u8]) -> Vec<String> {
    d.split(|b| *b == 0).filter(|s| !s.is_empty()).map(|s| String::from_utf8_lossy(s).into_owned()).collect()
}

pub fn parse(b: &[u8]) -> Option<DtbInfo> {
    if !is_dtb(b) || b.len() < 40 {
        return None;
    }
    let (so, sto, ssz, stsz) = (be32(b, 8) as usize, be32(b, 12) as usize, be32(b, 32) as usize, be32(b, 36) as usize);
    if so.checked_add(stsz)? > b.len() || sto.checked_add(ssz)? > b.len() {
        return None;
    }
    let st = &b[so..so + stsz];
    let strs = &b[sto..sto + ssz];
    let mut info = DtbInfo::default();
    let mut path: Vec<String> = Vec::new();
    let mut i = 0usize;
    let mut guard = 0u32;
    while i + 4 <= st.len() && guard < 2_000_000 {
        guard += 1;
        let tok = be32(st, i);
        i += 4;
        match tok {
            1 => {
                let e = st[i..].iter().position(|c| *c == 0)?;
                path.push(String::from_utf8_lossy(&st[i..i + e]).into_owned());
                i = (i + e + 1 + 3) & !3;
            }
            2 => {
                path.pop();
            }
            3 => {
                if i + 8 > st.len() {
                    return None;
                }
                let (len, nameoff) = (be32(st, i) as usize, be32(st, i + 4) as usize);
                i += 8;
                if i + len > st.len() || nameoff >= strs.len() {
                    return None;
                }
                let name_end = strs[nameoff..].iter().position(|c| *c == 0)?;
                let name = &strs[nameoff..nameoff + name_end];
                let data = &st[i..i + len];
                i = (i + len + 3) & !3;
                if path.len() == 1 && name == b"model" {
                    info.model = cstr_list(data).into_iter().next();
                } else if path.len() == 1 && name == b"compatible" {
                    info.compatible = cstr_list(data);
                } else if name == b"compatible" && path.len() >= 3 && path[path.len() - 1].starts_with("cpu@") && path[path.len() - 2] == "cpus" {
                    for c in cstr_list(data) {
                        if !info.cpus.contains(&c) {
                            info.cpus.push(c);
                        }
                    }
                }
            }
            4 => {}
            9 => break,
            _ => return None,
        }
    }
    Some(info)
}

impl DtbInfo {
    /// Architecture implied by the CPU nodes, if recognisable.
    pub fn arch(&self) -> Option<Arch> {
        for c in &self.cpus {
            let l = c.to_ascii_lowercase();
            if ["cortex-a34", "cortex-a35", "cortex-a53", "cortex-a55", "cortex-a57", "cortex-a65", "cortex-a72", "cortex-a73", "cortex-a75", "cortex-a76", "cortex-a77", "cortex-a78", "cortex-x", "neoverse", "arm,armv8", "nvidia,denver", "apple,", "qcom,kryo"].iter().any(|p| l.contains(p)) {
                return Some(Arch::Aarch64);
            }
            if l.contains("arm1176") || l.contains("arm1136") || l.contains("arm11") {
                return Some(Arch::Armv6);
            }
            if ["cortex-a5", "cortex-a7", "cortex-a8", "cortex-a9", "cortex-a12", "cortex-a15", "cortex-a17", "arm,armv7"].iter().any(|p| l.ends_with(p) || l.contains(&format!("{}\0", p))) || ["arm,cortex-a5", "arm,cortex-a7", "arm,cortex-a8", "arm,cortex-a9", "arm,cortex-a15", "arm,cortex-a17"].contains(&l.as_str()) {
                return Some(Arch::Armv7);
            }
        }
        None
    }

    /// The QEMU board model that emulates this device tree's machine, if there is one.
    pub fn qemu_board(&self) -> Option<&'static str> {
        let has = |p: &str| self.compatible.iter().any(|c| c.starts_with(p));
        let model = self.model.clone().unwrap_or_default();
        if has("brcm,bcm2837") || has("brcm,bcm2710") {
            Some(if model.contains("3 Model A+") { "raspi3ap" } else { "raspi3b" })
        } else if has("brcm,bcm2836") || has("brcm,bcm2709") {
            Some("raspi2b")
        } else if has("brcm,bcm2835") || has("brcm,bcm2708") {
            Some(if model.contains("Zero") { "raspi0" } else { "raspi1ap" })
        } else {
            None
        }
    }

    pub fn soc(&self) -> Option<&'static str> {
        crate::soc::soc_from_compatible(&self.compatible)
    }

    pub fn describe(&self) -> String {
        format!("{} [{}]", self.model.clone().unwrap_or_else(|| "(no model)".into()), self.compatible.join(", "))
    }
}

// ---- synthetic device trees (used by tests of this crate and its integration tests)
fn tok(v: &mut Vec<u8>, t: u32) {
    v.extend_from_slice(&t.to_be_bytes());
}
fn pad(v: &mut Vec<u8>) {
    while !v.len().is_multiple_of(4) {
        v.push(0);
    }
}
/// Builds a minimal FDT (for tests and fixtures): root{model, compatible; cpus{cpu@0{compatible}}}
pub fn synthetic(model: &str, compat: &[&str], cpu: &str) -> Vec<u8> {
    let mut strs = Vec::new();
    let off = |s: &str, strs: &mut Vec<u8>| {
        let o = strs.len() as u32;
        strs.extend_from_slice(s.as_bytes());
        strs.push(0);
        o
    };
    let (n_model, n_comp) = (off("model", &mut strs), off("compatible", &mut strs));
    let mut st = Vec::new();
    tok(&mut st, 1);
    st.extend_from_slice(b"\0\0\0\0");
    let prop = |st: &mut Vec<u8>, name: u32, data: &[u8]| {
        tok(st, 3);
        tok(st, data.len() as u32);
        tok(st, name);
        st.extend_from_slice(data);
        pad(st);
    };
    prop(&mut st, n_model, format!("{}\0", model).as_bytes());
    let c: Vec<u8> = compat.iter().flat_map(|s| format!("{}\0", s).into_bytes()).collect();
    prop(&mut st, n_comp, &c);
    tok(&mut st, 1);
    st.extend_from_slice(b"cpus\0");
    pad(&mut st);
    tok(&mut st, 1);
    st.extend_from_slice(b"cpu@0\0");
    pad(&mut st);
    prop(&mut st, n_comp, format!("{}\0", cpu).as_bytes());
    tok(&mut st, 2);
    tok(&mut st, 2);
    tok(&mut st, 2);
    tok(&mut st, 9);
    let mut h = vec![0u8; 40];
    h[0..4].copy_from_slice(&0xD00D_FEEDu32.to_be_bytes());
    let so = 40u32;
    let sto = so + st.len() as u32;
    h[8..12].copy_from_slice(&so.to_be_bytes());
    h[12..16].copy_from_slice(&sto.to_be_bytes());
    h[32..36].copy_from_slice(&(strs.len() as u32).to_be_bytes());
    h[36..40].copy_from_slice(&(st.len() as u32).to_be_bytes());
    h.extend_from_slice(&st);
    h.extend_from_slice(&strs);
    h
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_model_compatible_cpus() {
        let d = parse(&synthetic("Raspberry Pi 3 Model B", &["raspberrypi,3-model-b", "brcm,bcm2837"], "arm,cortex-a53")).unwrap();
        assert_eq!(d.model.as_deref(), Some("Raspberry Pi 3 Model B"));
        assert_eq!(d.compatible, vec!["raspberrypi,3-model-b", "brcm,bcm2837"]);
        assert_eq!(d.cpus, vec!["arm,cortex-a53"]);
        assert_eq!((d.arch(), d.qemu_board()), (Some(Arch::Aarch64), Some("raspi3b")));
        let o = parse(&synthetic("OrangePi Zero2W", &["xunlong,orangepi-zero2w", "allwinner,sun50i-h618"], "arm,cortex-a53")).unwrap();
        assert_eq!(o.qemu_board(), None);
        assert!(o.soc().unwrap().contains("Allwinner"));
        let z = parse(&synthetic("Raspberry Pi Zero W", &["raspberrypi,model-zero-w", "brcm,bcm2835"], "arm,arm1176jzf-s")).unwrap();
        assert_eq!((z.arch(), z.qemu_board()), (Some(Arch::Armv6), Some("raspi0")));
        let a7 = parse(&synthetic("Pi 2", &["brcm,bcm2836"], "arm,cortex-a7")).unwrap();
        assert_eq!((a7.arch(), a7.qemu_board()), (Some(Arch::Armv7), Some("raspi2b")));
    }

    #[test]
    fn garbage_is_rejected_not_panicking() {
        assert!(parse(b"nope").is_none());
        let mut d = synthetic("x", &["y"], "arm,cortex-a53");
        for cut in [10, 41, 60, d.len() - 3] {
            let _ = parse(&d[..cut]);
        }
        d[44] = 0xff;
        let _ = parse(&d);
    }
}
