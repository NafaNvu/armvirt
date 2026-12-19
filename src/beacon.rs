//! Boot beacon: a ~300-byte bare-metal AArch64 program in Linux arm64 `Image` format.
//!
//! Purpose: give `armbox diagnose` / `armbox bench` a guest that needs **no OS image** to prove that
//! a backend can (1) start a vCPU, (2) load and enter an arm64 kernel image, (3) reach the machine's
//! UART, (4) read/write RAM at the very end of the configured memory. It prints marker lines on the
//! UART, then parks in `wfi`, so the host can inspect the VM (QMP) before stopping it.
//!
//! The machine code is produced by the tiny assembler below (no external tools at runtime). Every
//! encoding is checked against LLVM's assembler (`llvm-mc`) in the test-suite when it is installed.
//! Assumptions that are *not* verified on real VMMs are listed in `Target` (UART/RAM addresses come
//! from QEMU's and crosvm's documented memory maps).

pub const MARKER_BOOT: &str = "ARMBOX-BEACON: boot ok";
pub const MARKER_RAM: &str = "ARMBOX-BEACON: ram ok";
pub const MARKER_RAM_FAIL: &str = "ARMBOX-BEACON: ram FAILED";
pub const MARKER_OK: &str = "ARMBOX-SELFTEST-OK";

/// Machine-specific constants the beacon needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target {
    /// MMIO address of the console UART data register (PL011 DR / 8250 THR, both at offset 0).
    pub uart: u64,
    /// Guest-physical address where RAM starts.
    pub ram_base: u64,
    pub mem_mb: u64,
}

impl Target {
    /// QEMU `-machine virt`: PL011 @ 0x0900_0000, RAM @ 0x4000_0000 (QEMU docs/system/arm/virt).
    pub fn qemu_virt(mem_mb: u64) -> Target {
        Target { uart: 0x0900_0000, ram_base: 0x4000_0000, mem_mb }
    }
    /// crosvm aarch64: 8250 serial MMIO @ 0x3f8, RAM @ 0x8000_0000 (crosvm book, memory layout).
    pub fn crosvm(mem_mb: u64) -> Target {
        Target { uart: 0x3f8, ram_base: 0x8000_0000, mem_mb }
    }
    pub fn ram_probe_addr(&self) -> u64 {
        self.ram_base + (self.mem_mb << 20) - 8
    }
}

#[derive(Debug, Clone)]
pub enum Ins {
    Label(&'static str),
    Data(&'static str, Vec<u8>),
    Nop,
    Wfi,
    Ret,
    B(&'static str),
    Bl(&'static str),
    BNe(&'static str),
    Cbz32(u32, &'static str),
    Adr(u32, &'static str),
    Movz(u32, u16, u32),
    Movk(u32, u16, u32),
    LdrbPost(u32, u32),
    Strb(u32, u32),
    Ldr(u32, u32),
    Str(u32, u32),
    CmpX(u32, u32),
    // ---- 0.5: instructions for the benchmark kernel (checked against llvm-mc and run by a test interpreter)
    /// mrs xN, cntvct_el0 (virtual counter) or cntfrq_el0
    MrsCntvct(u32),
    MrsCntfrq(u32),
    /// eor xd, xn, xm, lsl #sh / lsr #sh
    EorLsl(u32, u32, u32, u32),
    EorLsr(u32, u32, u32, u32),
    AddX(u32, u32, u32),
    SubX(u32, u32, u32),
    SubsImm(u32, u32, u32),
    BPl(&'static str),
    LsrX(u32, u32, u32),
    /// and xd, xn, #0xf
    AndF(u32, u32),
    /// ldrb wt, [xn, xm]
    LdrbReg(u32, u32, u32),
    MovX(u32, u32),
}

fn imm26(off: i64) -> u32 {
    ((off >> 2) as u32) & 0x03ff_ffff
}
fn imm19(off: i64) -> u32 {
    (((off >> 2) as u32) & 0x7_ffff) << 5
}

impl Ins {
    fn size(&self) -> usize {
        match self {
            Ins::Label(_) => 0,
            Ins::Data(_, d) => d.len().div_ceil(4) * 4,
            _ => 4,
        }
    }

    fn encode(&self, off: i64) -> u32 {
        match *self {
            Ins::Nop => 0xD503201F,
            Ins::Wfi => 0xD503207F,
            Ins::Ret => 0xD65F03C0,
            Ins::B(_) => 0x14000000 | imm26(off),
            Ins::Bl(_) => 0x94000000 | imm26(off),
            Ins::BNe(_) => 0x54000001 | imm19(off),
            Ins::Cbz32(rt, _) => 0x34000000 | imm19(off) | rt,
            Ins::Adr(rd, _) => {
                let imm = (off as u32) & 0x1f_ffff;
                0x10000000 | ((imm & 3) << 29) | ((imm >> 2) << 5) | rd
            }
            Ins::Movz(rd, imm, hw) => 0xD2800000 | (hw << 21) | ((imm as u32) << 5) | rd,
            Ins::Movk(rd, imm, hw) => 0xF2800000 | (hw << 21) | ((imm as u32) << 5) | rd,
            Ins::LdrbPost(rt, rn) => 0x38400400 | (1 << 12) | (rn << 5) | rt,
            Ins::Strb(rt, rn) => 0x39000000 | (rn << 5) | rt,
            Ins::Ldr(rt, rn) => 0xF9400000 | (rn << 5) | rt,
            Ins::Str(rt, rn) => 0xF9000000 | (rn << 5) | rt,
            Ins::CmpX(rn, rm) => 0xEB00001F | (rm << 16) | (rn << 5),
            Ins::MrsCntvct(rt) => 0xD53BE040 | rt,
            Ins::MrsCntfrq(rt) => 0xD53BE000 | rt,
            Ins::EorLsl(rd, rn, rm, sh) => 0xCA000000 | (rm << 16) | (sh << 10) | (rn << 5) | rd,
            Ins::EorLsr(rd, rn, rm, sh) => 0xCA400000 | (rm << 16) | (sh << 10) | (rn << 5) | rd,
            Ins::AddX(rd, rn, rm) => 0x8B000000 | (rm << 16) | (rn << 5) | rd,
            Ins::SubX(rd, rn, rm) => 0xCB000000 | (rm << 16) | (rn << 5) | rd,
            Ins::SubsImm(rd, rn, imm) => 0xF1000000 | (imm << 10) | (rn << 5) | rd,
            Ins::BPl(_) => 0x54000005 | imm19(off),
            Ins::LsrX(rd, rn, rm) => 0x9AC02400 | (rm << 16) | (rn << 5) | rd,
            Ins::AndF(rd, rn) => 0x92400C00 | (rn << 5) | rd,
            Ins::LdrbReg(rt, rn, rm) => 0x38606800 | (rm << 16) | (rn << 5) | rt,
            Ins::MovX(rd, rm) => 0xAA0003E0 | (rm << 16) | rd,
            Ins::Label(_) | Ins::Data(..) => unreachable!(),
        }
    }

    fn target(&self) -> Option<&'static str> {
        match *self {
            Ins::B(l) | Ins::Bl(l) | Ins::BNe(l) | Ins::BPl(l) | Ins::Cbz32(_, l) | Ins::Adr(_, l) => Some(l),
            _ => None,
        }
    }

    /// Assembly text in LLVM syntax (relative branch targets as `#byte-offset`).
    fn asm(&self, off: i64) -> String {
        match *self {
            Ins::Nop => "nop".into(),
            Ins::Wfi => "wfi".into(),
            Ins::Ret => "ret".into(),
            Ins::B(_) => format!("b #{}", off),
            Ins::Bl(_) => format!("bl #{}", off),
            Ins::BNe(_) => format!("b.ne #{}", off),
            Ins::Cbz32(r, _) => format!("cbz w{}, #{}", r, off),
            Ins::Adr(r, _) => format!("adr x{}, #{}", r, off),
            Ins::Movz(r, i, hw) => format!("movz x{}, #{:#x}, lsl #{}", r, i, hw * 16),
            Ins::Movk(r, i, hw) => format!("movk x{}, #{:#x}, lsl #{}", r, i, hw * 16),
            Ins::LdrbPost(t, n) => format!("ldrb w{}, [x{}], #1", t, n),
            Ins::Strb(t, n) => format!("strb w{}, [x{}]", t, n),
            Ins::Ldr(t, n) => format!("ldr x{}, [x{}]", t, n),
            Ins::Str(t, n) => format!("str x{}, [x{}]", t, n),
            Ins::CmpX(n, m) => format!("cmp x{}, x{}", n, m),
            Ins::MrsCntvct(t) => format!("mrs x{}, cntvct_el0", t),
            Ins::MrsCntfrq(t) => format!("mrs x{}, cntfrq_el0", t),
            Ins::EorLsl(d, n, m, sh) => format!("eor x{}, x{}, x{}, lsl #{}", d, n, m, sh),
            Ins::EorLsr(d, n, m, sh) => format!("eor x{}, x{}, x{}, lsr #{}", d, n, m, sh),
            Ins::AddX(d, n, m) => format!("add x{}, x{}, x{}", d, n, m),
            Ins::SubX(d, n, m) => format!("sub x{}, x{}, x{}", d, n, m),
            Ins::SubsImm(d, n, i) => format!("subs x{}, x{}, #{}", d, n, i),
            Ins::BPl(_) => format!("b.pl #{}", off),
            Ins::LsrX(d, n, m) => format!("lsr x{}, x{}, x{}", d, n, m),
            Ins::AndF(d, n) => format!("and x{}, x{}, #0xf", d, n),
            Ins::LdrbReg(t, n, m) => format!("ldrb w{}, [x{}, x{}]", t, n, m),
            Ins::MovX(d, m) => format!("mov x{}, x{}", d, m),
            Ins::Label(_) | Ins::Data(..) => String::new(),
        }
    }
}

/// `mov xN, #value` for any 64-bit value (movz + movk per non-zero half-word).
pub(crate) fn mov64(out: &mut Vec<Ins>, rd: u32, v: u64) {
    let mut first = true;
    for hw in 0..4u32 {
        let h = ((v >> (16 * hw)) & 0xffff) as u16;
        if h != 0 || (hw == 3 && first) {
            out.push(if first { Ins::Movz(rd, h, hw) } else { Ins::Movk(rd, h, hw) });
            first = false;
        }
    }
}

pub fn program(t: &Target) -> Vec<Ins> {
    let msg = |s: &str| {
        let mut v = s.as_bytes().to_vec();
        v.extend_from_slice(b"\r\n\0");
        v
    };
    let mut p: Vec<Ins> = vec![Ins::Label("start")];
    mov64(&mut p, 1, t.uart); // x1 = UART
    p.push(Ins::Adr(2, "s_boot"));
    p.push(Ins::Bl("puts"));
    mov64(&mut p, 4, t.ram_probe_addr()); // x4 = last 8 bytes of RAM
    mov64(&mut p, 5, 0xA55A_C33C_5AA5_3CC3); // x5 = pattern
    p.extend([Ins::Str(5, 4), Ins::Ldr(6, 4), Ins::CmpX(5, 6), Ins::BNe("ramfail")]);
    p.push(Ins::Adr(2, "s_ram"));
    p.push(Ins::Bl("puts"));
    p.push(Ins::Adr(2, "s_ok"));
    p.push(Ins::Bl("puts"));
    p.extend([Ins::Label("halt"), Ins::Wfi, Ins::B("halt")]);
    p.extend([Ins::Label("ramfail"), Ins::Adr(2, "s_fail"), Ins::Bl("puts"), Ins::B("halt")]);
    p.extend([
        Ins::Label("puts"),
        Ins::LdrbPost(3, 2),
        Ins::Cbz32(3, "puts_done"),
        Ins::Strb(3, 1),
        Ins::B("puts"),
        Ins::Label("puts_done"),
        Ins::Ret,
    ]);
    p.push(Ins::Data("s_boot", msg(MARKER_BOOT)));
    p.push(Ins::Data("s_ram", msg(MARKER_RAM)));
    p.push(Ins::Data("s_ok", msg(MARKER_OK)));
    p.push(Ins::Data("s_fail", msg(MARKER_RAM_FAIL)));
    p
}

pub(crate) const HEADER: usize = 64;

/// Assemble: returns (image bytes, per-instruction (word, asm text) list for verification).
pub fn assemble(prog: &[Ins]) -> (Vec<u8>, Vec<(u32, String)>) {
    use std::collections::HashMap;
    let mut addr = HEADER;
    let mut labels: HashMap<&str, usize> = HashMap::new();
    for i in prog {
        match i {
            Ins::Label(l) | Ins::Data(l, _) => {
                labels.insert(l, addr);
            }
            _ => {}
        }
        addr += i.size();
    }
    let mut body: Vec<u8> = Vec::new();
    let mut listing = Vec::new();
    let mut pc = HEADER;
    for i in prog {
        match i {
            Ins::Label(_) => {}
            Ins::Data(_, d) => {
                body.extend_from_slice(d);
                body.resize(body.len().div_ceil(4) * 4, 0);
            }
            _ => {
                let off = i.target().map(|l| labels[l] as i64 - pc as i64).unwrap_or(0);
                let w = i.encode(off);
                body.extend_from_slice(&w.to_le_bytes());
                listing.push((w, i.asm(off)));
            }
        }
        pc += i.size();
    }
    let total = HEADER + body.len();
    let mut img = vec![0u8; HEADER];
    let b = 0x14000000u32 | imm26(HEADER as i64); // code0: b <start>
    img[0..4].copy_from_slice(&b.to_le_bytes());
    img[4..8].copy_from_slice(&0xD503201Fu32.to_le_bytes()); // code1: nop
    img[8..16].copy_from_slice(&0u64.to_le_bytes()); // text_offset
    img[16..24].copy_from_slice(&(total as u64).to_le_bytes()); // image_size
    img[24..32].copy_from_slice(&0u64.to_le_bytes()); // flags: LE, page size unspecified
    img[56..60].copy_from_slice(b"ARM\x64");
    img.extend_from_slice(&body);
    listing.insert(0, (b, format!("b #{}", HEADER)));
    (img, listing)
}

pub fn build(t: &Target) -> Vec<u8> {
    assemble(&program(t)).0
}

/// True if `data` is an image produced by this module (used by diagnostics and test fakes).
pub fn is_beacon(data: &[u8]) -> bool {
    data.len() > HEADER && data.windows(MARKER_OK.len()).any(|w| w == MARKER_OK.as_bytes())
}

/// Assembly listing (LLVM syntax) of the code, for `llvm-mc`/`llvm-objdump` cross-checks.
pub fn listing(t: &Target) -> String {
    assemble(&program(t)).1.into_iter().map(|(_, s)| s + "\n").collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_header_is_valid_arm64() {
        let img = build(&Target::qemu_virt(512));
        assert_eq!(&img[56..60], b"ARM\x64");
        assert_eq!(u64::from_le_bytes(img[16..24].try_into().unwrap()) as usize, img.len());
        assert_eq!(img.len() % 4, 0);
        assert!(is_beacon(&img));
        assert!(img.len() < 512, "beacon stays tiny: {}", img.len());
        match crate::image::kernel::probe(&img) {
            crate::image::kernel::KProbe::Arm64Image(h) => assert_eq!(h.text_offset, 0),
            o => panic!("{:?}", o),
        }
    }

    #[test]
    fn known_encodings() {
        // canonical encodings (also cross-checked against llvm-mc below)
        assert_eq!(Ins::Movz(1, 0x900, 1).encode(0), 0xD2A12001); // mov x1, #0x9000000
        assert_eq!(Ins::Ret.encode(0), 0xD65F03C0);
        assert_eq!(Ins::Wfi.encode(0), 0xD503207F);
        assert_eq!(Ins::B("x").encode(64), 0x14000010);
    }

    #[test]
    fn mov64_values() {
        let mut v = Vec::new();
        mov64(&mut v, 4, 0x4000_0000 + (512 << 20) - 8);
        assert_eq!(v.len(), 2); // movz + movk
        let mut z = Vec::new();
        mov64(&mut z, 4, 0);
        assert_eq!(z.len(), 1);
    }

    /// Cross-check every instruction against LLVM's assembler when `llvm-mc` is available.
    #[test]
    fn matches_llvm_mc_when_available() {
        let Some(mc) = crate::util::find_in_path("llvm-mc").or_else(|| {
            std::fs::read_dir("/usr/bin").ok()?.flatten().map(|e| e.path()).find(|p| {
                p.file_name().map(|n| n.to_string_lossy().starts_with("llvm-mc")).unwrap_or(false)
            })
        }) else {
            eprintln!("llvm-mc not installed: encoding cross-check SKIPPED");
            return;
        };
        for t in [Target::qemu_virt(512), Target::crosvm(1024), Target::qemu_virt(4096)] {
            let (_, list) = assemble(&program(&t));
            let asm: String = list.iter().map(|(_, s)| format!("{}\n", s)).collect();
            let mut child = std::process::Command::new(&mc)
                .args(["-triple=aarch64", "-show-encoding"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            std::io::Write::write_all(child.stdin.as_mut().unwrap(), asm.as_bytes()).unwrap();
            let out = child.wait_with_output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            if !out.status.success() {
                eprintln!("llvm-mc has no aarch64 target: SKIPPED ({})", String::from_utf8_lossy(&out.stderr));
                return;
            }
            let enc: Vec<u32> = text
                .lines()
                .filter_map(|l| l.split("encoding: [").nth(1))
                .map(|e| {
                    let b: Vec<u8> = e.trim_end_matches(']').split(',').map(|x| u8::from_str_radix(x.trim().trim_start_matches("0x"), 16).unwrap()).collect();
                    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
                })
                .collect();
            assert_eq!(enc.len(), list.len(), "llvm-mc produced {} encodings for {} instructions:\n{}", enc.len(), list.len(), asm);
            for (i, ((ours, src), theirs)) in list.iter().zip(&enc).enumerate() {
                assert_eq!(ours, theirs, "instruction #{} `{}`: ours {:#010x} vs llvm-mc {:#010x}", i, src, ours, theirs);
            }
        }
    }
}
