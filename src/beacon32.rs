//! 32-bit ARM boot beacon (ARMv6 and ARMv7, ARM state): the guest-execution probe for `armbox validate`,
//! the 32-bit counterpart of `beacon.rs`. It prints marker lines on a PL011 UART, writes and reads back a
//! word at the end of RAM, then parks in `wfi`.
//!
//! Position independent (PC-relative addressing only, no movw/movt), so it runs wherever the VMM loads a raw
//! binary, and it uses only ARMv6-compatible instructions so one image serves ARM1176 (Pi Zero/1) and
//! Cortex-A7/A15.
//!
//! Verification status: every encoding is cross-checked against `llvm-mc` in the tests, and the program is
//! executed by a small A32 interpreter in the tests (simulated execution: it proves the program logic and
//! the encodings, NOT that QEMU/KVM boots it). The UART/RAM addresses come from QEMU's documented memory maps.
pub use crate::beacon::{MARKER_BOOT, MARKER_OK, MARKER_RAM, MARKER_RAM_FAIL};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target32 {
    pub uart: u32,
    pub ram_base: u32,
    pub mem_mb: u32,
}

impl Target32 {
    /// QEMU `virt`: PL011 @ 0x0900_0000, RAM @ 0x4000_0000.
    pub fn qemu_virt(mem_mb: u32) -> Self {
        Target32 { uart: 0x0900_0000, ram_base: 0x4000_0000, mem_mb }
    }
    /// QEMU raspi0 / raspi1ap (BCM2835): PL011 @ 0x2020_1000, RAM @ 0 (512 MiB).
    pub fn raspi_bcm2835() -> Self {
        Target32 { uart: 0x2020_1000, ram_base: 0, mem_mb: 512 }
    }
    /// QEMU raspi2b (BCM2836): PL011 @ 0x3f20_1000, RAM @ 0 (1 GiB).
    pub fn raspi_bcm2836() -> Self {
        Target32 { uart: 0x3f20_1000, ram_base: 0, mem_mb: 1024 }
    }
    pub fn ram_probe_addr(&self) -> u32 {
        self.ram_base.wrapping_add(self.mem_mb << 20).wrapping_sub(4)
    }
}

#[derive(Debug, Clone)]
enum Ins {
    Label(&'static str),
    Word(&'static str, u32),
    Text(&'static str, Vec<u8>),
    /// ldr rd, [pc, #lit]  (literal pool word)
    LdrLit(u32, &'static str),
    /// add rd, pc, #label  (adr)
    Adr(u32, &'static str),
    LdrbPost(u32, u32),
    Strb(u32, u32),
    Ldr(u32, u32),
    Str(u32, u32),
    CmpReg(u32, u32),
    CmpImm0(u32),
    B(&'static str),
    Bl(&'static str),
    Beq(&'static str),
    Bne(&'static str),
    BxLr,
    Wfi,
}

impl Ins {
    fn size(&self) -> usize {
        match self {
            Ins::Label(_) => 0,
            Ins::Word(..) => 4,
            Ins::Text(_, d) => d.len().div_ceil(4) * 4,
            _ => 4,
        }
    }
    fn target(&self) -> Option<&'static str> {
        match *self {
            Ins::LdrLit(_, l) | Ins::Adr(_, l) | Ins::B(l) | Ins::Bl(l) | Ins::Beq(l) | Ins::Bne(l) => Some(l),
            _ => None,
        }
    }
}

/// Encodes `v` as an ARM modified immediate (8 bits rotated right by an even amount).
pub fn arm_imm(v: u32) -> Option<u32> {
    (0..16).find_map(|r| {
        let x = v.rotate_left(2 * r);
        (x < 256).then_some((r << 8) | x)
    })
}

fn branch(cond_op: u32, off: i64) -> u32 {
    // offset is relative to pc+8
    cond_op | (((off - 8) >> 2) as u32 & 0x00ff_ffff)
}

fn encode(i: &Ins, off: i64) -> Result<u32, String> {
    Ok(match *i {
        Ins::LdrLit(rd, _) => {
            let d = off - 8;
            if !(0..4096).contains(&d) {
                return Err(format!("literal out of ldr range ({})", d));
            }
            0xE59F0000 | (rd << 12) | d as u32
        }
        Ins::Adr(rd, _) => {
            let d = off - 8;
            let imm = arm_imm(d.max(0) as u32).filter(|_| d >= 0).ok_or(format!("adr offset {} not encodable", d))?;
            0xE28F0000 | (rd << 12) | imm
        }
        Ins::LdrbPost(rd, rn) => 0xE4D00001 | (rn << 16) | (rd << 12),
        Ins::Strb(rd, rn) => 0xE5C00000 | (rn << 16) | (rd << 12),
        Ins::Ldr(rd, rn) => 0xE5900000 | (rn << 16) | (rd << 12),
        Ins::Str(rd, rn) => 0xE5800000 | (rn << 16) | (rd << 12),
        Ins::CmpReg(rn, rm) => 0xE1500000 | (rn << 16) | rm,
        Ins::CmpImm0(rn) => 0xE3500000 | (rn << 16),
        Ins::B(_) => branch(0xEA000000, off),
        Ins::Bl(_) => branch(0xEB000000, off),
        Ins::Beq(_) => branch(0x0A000000, off),
        Ins::Bne(_) => branch(0x1A000000, off),
        Ins::BxLr => 0xE12FFF1E,
        Ins::Wfi => 0xE320F003,
        Ins::Label(_) | Ins::Word(..) | Ins::Text(..) => unreachable!(),
    })
}

fn asm_text(i: &Ins, off: i64) -> String {
    match *i {
        Ins::LdrLit(rd, _) => format!("ldr r{}, [pc, #{}]", rd, off - 8),
        Ins::Adr(rd, _) => format!("add r{}, pc, #{}", rd, off - 8),
        Ins::LdrbPost(rd, rn) => format!("ldrb r{}, [r{}], #1", rd, rn),
        Ins::Strb(rd, rn) => format!("strb r{}, [r{}]", rd, rn),
        Ins::Ldr(rd, rn) => format!("ldr r{}, [r{}]", rd, rn),
        Ins::Str(rd, rn) => format!("str r{}, [r{}]", rd, rn),
        Ins::CmpReg(a, b) => format!("cmp r{}, r{}", a, b),
        Ins::CmpImm0(a) => format!("cmp r{}, #0", a),
        Ins::B(_) => format!("b #{}", off - 8), // llvm: offset from pc+8
        Ins::Bl(_) => format!("bl #{}", off - 8), // llvm: offset from pc+8
        Ins::Beq(_) => format!("beq #{}", off - 8), // llvm: offset from pc+8
        Ins::Bne(_) => format!("bne #{}", off - 8), // llvm: offset from pc+8
        Ins::BxLr => "bx lr".into(),
        Ins::Wfi => "wfi".into(),
        _ => String::new(),
    }
}

fn program(t: &Target32) -> Vec<Ins> {
    let msg = |s: &str| {
        let mut v = s.as_bytes().to_vec();
        v.extend_from_slice(b"\r\n\0");
        v
    };
    vec![
        Ins::Label("start"),
        Ins::LdrLit(1, "w_uart"),
        Ins::Adr(2, "s_boot"),
        Ins::Bl("puts"),
        Ins::LdrLit(4, "w_probe"),
        Ins::LdrLit(5, "w_pat"),
        Ins::Str(5, 4),
        Ins::Ldr(6, 4),
        Ins::CmpReg(5, 6),
        Ins::Bne("ramfail"),
        Ins::Adr(2, "s_ram"),
        Ins::Bl("puts"),
        Ins::Adr(2, "s_ok"),
        Ins::Bl("puts"),
        Ins::Label("halt"),
        Ins::Wfi,
        Ins::B("halt"),
        Ins::Label("ramfail"),
        Ins::Adr(2, "s_fail"),
        Ins::Bl("puts"),
        Ins::B("halt"),
        Ins::Label("puts"),
        Ins::LdrbPost(3, 2),
        Ins::CmpImm0(3),
        Ins::Beq("puts_done"),
        Ins::Strb(3, 1),
        Ins::B("puts"),
        Ins::Label("puts_done"),
        Ins::BxLr,
        Ins::Word("w_uart", t.uart),
        Ins::Word("w_probe", t.ram_probe_addr()),
        Ins::Word("w_pat", 0xA55A_C33C),
        Ins::Text("s_boot", msg(MARKER_BOOT)),
        Ins::Text("s_ram", msg(MARKER_RAM)),
        Ins::Text("s_ok", msg(MARKER_OK)),
        Ins::Text("s_fail", msg(MARKER_RAM_FAIL)),
    ]
}

/// Assembles the beacon. Returns (raw binary, [(word, llvm asm text)]) for verification.
type Assembled = (Vec<u8>, Vec<(u32, String)>);

fn assemble(prog: &[Ins]) -> Result<Assembled, String> {
    use std::collections::HashMap;
    let mut labels: HashMap<&str, usize> = HashMap::new();
    let mut a = 0usize;
    for i in prog {
        match i {
            Ins::Label(l) | Ins::Word(l, _) | Ins::Text(l, _) => {
                labels.insert(l, a);
            }
            _ => {}
        }
        a += i.size();
    }
    let (mut out, mut list, mut pc) = (Vec::new(), Vec::new(), 0usize);
    for i in prog {
        match i {
            Ins::Label(_) => {}
            Ins::Word(_, w) => out.extend_from_slice(&w.to_le_bytes()),
            Ins::Text(_, d) => {
                out.extend_from_slice(d);
                out.resize(out.len().div_ceil(4) * 4, 0);
            }
            _ => {
                let off = i.target().map(|l| labels[l] as i64 - pc as i64).unwrap_or(0);
                let w = encode(i, off)?;
                out.extend_from_slice(&w.to_le_bytes());
                list.push((w, asm_text(i, off)));
            }
        }
        pc += i.size();
    }
    Ok((out, list))
}

pub fn build(t: &Target32) -> Vec<u8> {
    assemble(&program(t)).expect("beacon32 program is static and encodable").0
}

pub fn is_beacon32(data: &[u8]) -> bool {
    data.len() > 16 && data.windows(MARKER_OK.len()).any(|w| w == MARKER_OK.as_bytes()) && data.len() < 1024
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn immediates() {
        assert_eq!(arm_imm(255), Some(255));
        assert_eq!(arm_imm(0x100), Some((12 << 8) | 1));
        assert_eq!(arm_imm(0x101), None);
        assert!(arm_imm(0x3fc).is_some());
    }

    /// Minimal A32 interpreter for exactly the instruction forms the beacon uses. Anything else panics, so an
    /// encoding bug that produced a different instruction cannot pass silently.
    pub struct Cpu {
        pub r: [u32; 16],
        pub mem: HashMap<u32, u8>,
        pub uart: u32,
        pub out: Vec<u8>,
        pub z: bool,
        pub halted: bool,
    }
    impl Cpu {
        fn rd32(&self, a: u32) -> u32 {
            u32::from_le_bytes([0, 1, 2, 3].map(|i| *self.mem.get(&(a + i)).unwrap_or(&0)))
        }
        fn wr(&mut self, a: u32, b: u8) {
            if a == self.uart {
                self.out.push(b);
            } else {
                self.mem.insert(a, b);
            }
        }
        pub fn run(&mut self, max: usize) {
            for _ in 0..max {
                let pc = self.r[15];
                let w = self.rd32(pc);
                let mut next = pc + 4;
                let (rn, rd, rm) = (((w >> 16) & 15) as usize, ((w >> 12) & 15) as usize, (w & 15) as usize);
                let cond = w >> 28;
                let pass = match cond {
                    0xE => true,
                    0x0 => self.z,
                    0x1 => !self.z,
                    c => panic!("cond {:#x} at {:#x}", c, pc),
                };
                if pass {
                    let pc8 = pc + 8;
                    let imm24 = ((w & 0x00ff_ffff) << 8) as i32 >> 6; // sign-extended, *4
                    match w & 0x0fff_ffff {
                        x if x & 0x0f00_0000 == 0x0a00_0000 => next = pc8.wrapping_add(imm24 as u32),
                        x if x & 0x0f00_0000 == 0x0b00_0000 => {
                            self.r[14] = pc + 4;
                            next = pc8.wrapping_add(imm24 as u32);
                        }
                        0x012f_ff1e => next = self.r[14],
                        0x0320_f003 => {
                            self.halted = true;
                            return;
                        }
                        x if x & 0x0fff_0000 == 0x059f_0000 => self.r[rd] = self.rd32(pc8 + (w & 0xfff)),
                        x if x & 0x0fff_0000 == 0x028f_0000 => {
                            let (imm8, rot) = (w & 0xff, ((w >> 8) & 15) * 2);
                            self.r[rd] = pc8 + imm8.rotate_right(rot);
                        }
                        x if x & 0x0ff0_0fff == 0x04d0_0001 => {
                            let a = self.r[rn];
                            self.r[rd] = *self.mem.get(&a).unwrap_or(&0) as u32;
                            self.r[rn] = a + 1;
                        }
                        x if x & 0x0ff0_0fff == 0x05c0_0000 => {
                            let (a, b) = (self.r[rn], self.r[rd] as u8);
                            self.wr(a, b)
                        }
                        x if x & 0x0ff0_0fff == 0x0590_0000 => self.r[rd] = self.rd32(self.r[rn]),
                        x if x & 0x0ff0_0fff == 0x0580_0000 => {
                            let (a, v) = (self.r[rn], self.r[rd]);
                            for i in 0..4 {
                                self.wr(a + i, (v >> (8 * i)) as u8);
                            }
                        }
                        x if x & 0x0ff0_fff0 == 0x0150_0000 => self.z = self.r[rn] == self.r[rm],
                        x if x & 0x0ff0_ffff == 0x0350_0000 => self.z = self.r[rn] == 0,
                        other => panic!("unsupported instruction {:#010x} at {:#x} ({:#x})", w, pc, other),
                    }
                }
                self.r[15] = next;
            }
            panic!("did not halt within {} instructions", max);
        }
    }

    pub fn run_beacon(t: &Target32, bin: &[u8], load: u32) -> String {
        let mut cpu = Cpu { r: [0; 16], mem: HashMap::new(), uart: t.uart, out: vec![], z: false, halted: false };
        for (i, b) in bin.iter().enumerate() {
            cpu.mem.insert(load + i as u32, *b);
        }
        cpu.r[15] = load;
        cpu.run(10_000);
        assert!(cpu.halted);
        String::from_utf8_lossy(&cpu.out).into_owned()
    }

    #[test]
    fn executes_and_prints_markers_for_every_target_at_any_load_address() {
        for (t, load) in [(Target32::qemu_virt(256), 0x4001_0000u32), (Target32::raspi_bcm2835(), 0x8000), (Target32::raspi_bcm2836(), 0x8000), (Target32::qemu_virt(512), 0x4000_0000)] {
            let out = run_beacon(&t, &build(&t), load);
            assert_eq!(out, format!("{}\r\n{}\r\n{}\r\n", MARKER_BOOT, MARKER_RAM, MARKER_OK), "{:?}", t);
        }
    }

    #[test]
    fn ram_failure_path_is_reported() {
        // make the probe word unwritable by pointing the "RAM" probe at the UART register
        let mut t = Target32::qemu_virt(256);
        t.ram_base = 0x0900_0004u32.wrapping_sub(t.mem_mb << 20);
        assert_eq!(t.ram_probe_addr(), 0x0900_0000);
        let out = run_beacon(&t, &build(&t), 0x4001_0000);
        assert!(out.contains(MARKER_RAM_FAIL) && !out.contains(MARKER_OK), "{}", out);
    }

    #[test]
    fn size_and_detection() {
        let b = build(&Target32::qemu_virt(256));
        assert!(b.len() < 400 && is_beacon32(&b), "{} bytes", b.len());
        assert!(!is_beacon32(&[0u8; 2000]));
    }

    #[test]
    fn encodings_match_llvm_mc() {
        let Some(mc) = crate::util::find_in_path("llvm-mc").or_else(|| ["/usr/bin/llvm-mc-18", "/usr/bin/llvm-mc"].iter().map(std::path::PathBuf::from).find(|p| p.is_file())) else {
            eprintln!("llvm-mc not installed: encodings not cross-checked");
            return;
        };
        let (_, list) = assemble(&program(&Target32::raspi_bcm2835())).unwrap();
        let asm: String = list.iter().map(|(_, s)| format!("{}\n", s)).collect();
        // ARMv6K is the oldest core the image targets (ARM1176JZF-S)
        let mut child = std::process::Command::new(mc).args(["--triple=armv6k-none-eabi", "--show-encoding"]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap();
        std::io::Write::write_all(child.stdin.as_mut().unwrap(), asm.as_bytes()).unwrap();
        let o = child.wait_with_output().unwrap();
        assert!(o.status.success(), "llvm-mc rejected the program:\n{}\n{}", String::from_utf8_lossy(&o.stderr), asm);
        let text = String::from_utf8_lossy(&o.stdout);
        let enc: Vec<u32> = text
            .lines()
            .filter_map(|l| l.split("encoding: [").nth(1))
            .map(|e| {
                let b: Vec<u32> = e.trim_end_matches(']').split(',').map(|x| u32::from_str_radix(x.trim().trim_start_matches("0x"), 16).unwrap()).collect();
                b[0] | b[1] << 8 | b[2] << 16 | b[3] << 24
            })
            .collect();
        assert_eq!(enc.len(), list.len(), "{}", text);
        for (i, ((w, s), e)) in list.iter().zip(&enc).enumerate() {
            assert_eq!(w, e, "instruction {} `{}`: ours {:#010x}, llvm {:#010x}", i, s, w, e);
        }
    }
}
