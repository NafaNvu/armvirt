//! Reproducible execution benchmark (0.5): the SAME fixed workload run natively on the host and inside a guest
//! (QEMU KVM or TCG), so the three tiers can be compared on real hardware.
//!
//! Workload: `x ^= x<<13; x ^= x>>7; x ^= x<<17; acc += x` repeated N times from a fixed seed (xorshift64 plus a
//! running sum; a dependent integer chain, no memory traffic). It is deterministic: the final `acc` is known in
//! advance, the guest prints it and ArmBox compares it with the native result, so a guest that did not really
//! run the workload cannot produce a time. The guest is a bare-metal AArch64 kernel (`beacon::Ins`) that times
//! the loop with the generic timer (CNTVCT_EL0 / CNTFRQ_EL0).
//!
//! What this measures: raw integer-loop throughput only. It says nothing about I/O, memory bandwidth, GPU or
//! system-call overhead. Status of each piece: native mode = tested here (x86_64); guest kernel = encodings
//! checked against llvm-mc and executed by a test interpreter (simulated); KVM/TCG runs = need QEMU, never run
//! by ArmBox so far.
use crate::beacon::{self, mov64, Ins, Target};
use std::time::Instant;

pub const SEED: u64 = 0x9E37_79B9_7F4A_7C15;
pub const MARKER_BENCH: &str = "ARMBOX-BENCH ";

/// Reference implementation: returns the final accumulator.
pub fn xorshift_acc(seed: u64, iters: u64) -> u64 {
    let (mut x, mut acc) = (seed, 0u64);
    for _ in 0..iters {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        acc = acc.wrapping_add(x);
    }
    acc
}

fn str0(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

pub fn bench_program(t: &Target, iters: u64) -> Vec<Ins> {
    let mut p: Vec<Ins> = vec![Ins::Label("start")];
    mov64(&mut p, 1, t.uart);
    mov64(&mut p, 10, iters);
    mov64(&mut p, 11, SEED);
    p.push(Ins::Movz(12, 0, 0));
    p.push(Ins::MrsCntvct(20));
    p.extend([
        Ins::Label("loop"),
        Ins::EorLsl(11, 11, 11, 13),
        Ins::EorLsr(11, 11, 11, 7),
        Ins::EorLsl(11, 11, 11, 17),
        Ins::AddX(12, 12, 11),
        Ins::SubsImm(10, 10, 1),
        Ins::BNe("loop"),
        Ins::MrsCntvct(21),
        Ins::SubX(21, 21, 20),
        Ins::MrsCntfrq(22),
    ]);
    for (lbl, reg) in [("s_ticks", 21u32), ("s_freq", 22), ("s_acc", 12)] {
        p.extend([Ins::Adr(2, lbl), Ins::Bl("puts"), Ins::MovX(0, reg), Ins::Bl("puthex")]);
    }
    p.extend([Ins::Adr(2, "s_nl"), Ins::Bl("puts"), Ins::Adr(2, "s_ok"), Ins::Bl("puts")]);
    p.extend([Ins::Label("halt"), Ins::Wfi, Ins::B("halt")]);
    p.extend([Ins::Label("puts"), Ins::LdrbPost(3, 2), Ins::Cbz32(3, "puts_done"), Ins::Strb(3, 1), Ins::B("puts"), Ins::Label("puts_done"), Ins::Ret]);
    p.extend([
        Ins::Label("puthex"),
        Ins::Adr(6, "hexd"),
        Ins::Movz(4, 60, 0),
        Ins::Label("h1"),
        Ins::LsrX(5, 0, 4),
        Ins::AndF(5, 5),
        Ins::LdrbReg(5, 6, 5),
        Ins::Strb(5, 1),
        Ins::SubsImm(4, 4, 4),
        Ins::BPl("h1"),
        Ins::Ret,
    ]);
    p.push(Ins::Data("s_ticks", str0("ARMBOX-BENCH ticks=")));
    p.push(Ins::Data("s_freq", str0(" freq=")));
    p.push(Ins::Data("s_acc", str0(" acc=")));
    p.push(Ins::Data("s_nl", str0("\r\n")));
    p.push(Ins::Data("s_ok", str0(&format!("{}\r\n", beacon::MARKER_OK))));
    p.push(Ins::Data("hexd", b"0123456789abcdef\0".to_vec()));
    p
}

pub fn build_kernel(t: &Target, iters: u64) -> Vec<u8> {
    beacon::assemble(&bench_program(t, iters)).0
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestResult {
    pub ticks: u64,
    pub freq: u64,
    pub acc: u64,
}

/// Parses `ARMBOX-BENCH ticks=<hex16> freq=<hex16> acc=<hex16>` from guest serial output.
pub fn parse_guest(serial: &str) -> Option<GuestResult> {
    let l = serial.lines().find(|l| l.starts_with(MARKER_BENCH))?;
    let get = |k: &str| l.split_whitespace().find_map(|w| w.strip_prefix(k)).and_then(|h| u64::from_str_radix(h, 16).ok());
    Some(GuestResult { ticks: get("ticks=")?, freq: get("freq=")?, acc: get("acc=")? })
}

impl GuestResult {
    pub fn seconds(&self) -> f64 {
        self.ticks as f64 / self.freq.max(1) as f64
    }
}

// ------------------------------------------------------------------ statistics
#[derive(Debug, Clone, PartialEq)]
pub struct Stats {
    pub n: usize,
    pub min: f64,
    pub median: f64,
    pub max: f64,
    /// median absolute deviation
    pub mad: f64,
}

pub fn stats(v: &[f64]) -> Option<Stats> {
    if v.is_empty() {
        return None;
    }
    let med = |s: &mut Vec<f64>| {
        s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let n = s.len();
        if n % 2 == 1 {
            s[n / 2]
        } else {
            (s[n / 2 - 1] + s[n / 2]) / 2.0
        }
    };
    let mut a = v.to_vec();
    let m = med(&mut a);
    let mut d: Vec<f64> = v.iter().map(|x| (x - m).abs()).collect();
    let mad = med(&mut d);
    Some(Stats { n: v.len(), min: a[0], median: m, max: a[a.len() - 1], mad })
}

// ------------------------------------------------------------------ results
#[derive(Debug, Clone)]
pub struct ModeResult {
    /// "native" | "kvm" | "tcg"
    pub mode: String,
    pub status: String, // "ok" | "unavailable" | "failed"
    pub detail: String,
    pub iters: u64,
    /// iterations per second, per run
    pub rates: Vec<f64>,
    /// did the checksum match the reference in every run?
    pub checksum_ok: bool,
    /// For guest modes: what QEMU itself reported (QMP query-kvm).
    pub accel_confirmed: Option<bool>,
}

impl ModeResult {
    pub fn unavailable(mode: &str, why: impl Into<String>) -> Self {
        ModeResult { mode: mode.into(), status: "unavailable".into(), detail: why.into(), iters: 0, rates: vec![], checksum_ok: false, accel_confirmed: None }
    }
}

/// Native run: untimed reference computation, then `runs` timed runs of `iters` iterations, each checksum
/// compared with the reference.
pub fn run_native(iters: u64, runs: usize) -> ModeResult {
    let want = reference(iters);
    let mut ok = true;
    let mut rates = vec![];
    for _ in 0..runs {
        let t = Instant::now();
        let got = std::hint::black_box(xorshift_acc(std::hint::black_box(SEED), std::hint::black_box(iters)));
        let el = t.elapsed().as_secs_f64().max(1e-9);
        ok &= got == want;
        rates.push(iters as f64 / el);
    }
    ModeResult { mode: "native".into(), status: "ok".into(), detail: format!("Rust loop on the host CPU ({})", std::env::consts::ARCH), iters, rates, checksum_ok: ok, accel_confirmed: None }
}

/// Reference checksum for `iters` iterations (untimed).
pub fn reference(iters: u64) -> u64 {
    let a = xorshift_acc(SEED, iters);
    debug_assert_eq!(a, xorshift_acc(SEED, iters));
    a
}

/// Guest run under QEMU/crosvm with accelerator `mode` ("kvm" | "tcg"). Never substitutes another accelerator:
/// if the requested one cannot be used the mode is reported `unavailable` with the reason.
pub fn run_guest(mode: &str, iters: u64, runs: usize, backend_req: Option<&str>, qemu_version: &mut String) -> ModeResult {
    use crate::backend::{self, PlanOpts};
    use std::time::Duration;
    let host = crate::soc::HostInfo::detect();
    let o = crate::diag::DiagOpts::default();
    let work = std::env::temp_dir().join(format!("armbox-benchexec-{}-{}", std::process::id(), mode));
    if let Err(e) = std::fs::create_dir_all(&work) {
        return ModeResult::unavailable(mode, e.to_string());
    }
    let cleanup = |r: ModeResult| {
        let _ = std::fs::remove_dir_all(&work);
        r
    };
    let kernel = work.join("bench.Image");
    let mut cfg = crate::diag::test_cfg("auto", &o, &work, &kernel);
    cfg.accel = mode.into();
    let (b, st) = match backend::select(backend_req.unwrap_or("auto"), &cfg, &host) {
        Ok(x) => x,
        Err(e) => return cleanup(ModeResult::unavailable(mode, e)),
    };
    cfg.backend = b.name().into();
    *qemu_version = st.version.clone().unwrap_or_default();
    let target = if b.name() == "crosvm" { Target::crosvm(o.mem_mb) } else { Target::qemu_virt(o.mem_mb) };
    if let Err(e) = std::fs::write(&kernel, build_kernel(&target, iters)) {
        return cleanup(ModeResult::unavailable(mode, e.to_string()));
    }
    let qsock = work.join("q.sock");
    let plan = match b.plan_with(&cfg, &host, &st, &work, &PlanOpts { qmp: b.caps().qmp.then(|| qsock.clone()), paused: false }) {
        Ok(p) => p,
        Err(e) => return cleanup(ModeResult::unavailable(mode, e)),
    };
    if plan.accel != mode {
        return cleanup(ModeResult::unavailable(mode, format!("the backend chose '{}' instead of '{}'; not substituting", plan.accel, mode)));
    }
    let want = reference(iters);
    let (mut rates, mut ok, mut confirmed) = (vec![], true, None);
    let timeout = Duration::from_secs(if mode == "kvm" { 120 } else { 900 });
    for i in 0..runs {
        let _ = std::fs::remove_file(&qsock);
        let run = match crate::diag::run_plan(&plan, &work, Some(beacon::MARKER_OK), timeout, false) {
            Ok(r) => r,
            Err(e) => return cleanup(ModeResult { mode: mode.into(), status: "failed".into(), detail: e, iters, rates, checksum_ok: false, accel_confirmed: confirmed }),
        };
        if let Some(f) = &run.facts {
            confirmed = f.kvm_enabled.map(|k| k == (mode == "kvm")).or(confirmed);
        }
        match parse_guest(&run.serial) {
            Some(g) if run.serial.contains(beacon::MARKER_OK) => {
                ok &= g.acc == want;
                rates.push(iters as f64 / g.seconds().max(1e-9));
            }
            _ => {
                let why = crate::diag::classify_failure(&run.stderr, &run.serial);
                return cleanup(ModeResult { mode: mode.into(), status: "failed".into(), detail: format!("run {}: {}", i + 1, why), iters, rates, checksum_ok: false, accel_confirmed: confirmed });
            }
        }
    }
    cleanup(ModeResult { mode: mode.into(), status: "ok".into(), detail: format!("bare-metal AArch64 guest under {} ({})", b.name(), mode), iters, rates, checksum_ok: ok, accel_confirmed: confirmed })
}

/// Full benchmark: native, then each requested guest mode.
pub fn run_all(modes: &[&str], iters: Option<u64>, runs: usize, pin: Option<usize>, backend_req: Option<&str>) -> Result<Report, String> {
    if let Some(c) = pin {
        crate::sys::set_affinity(0, &[c]).map_err(|e| format!("cannot pin to cpu {}: {}", c, e))?;
    }
    let mut env = capture_env(pin);
    let mut out = vec![];
    for m in modes {
        out.push(match *m {
            "native" => run_native(iters.unwrap_or(300_000_000), runs),
            "kvm" | "tcg" => run_guest(m, iters.unwrap_or(if *m == "kvm" { 300_000_000 } else { 20_000_000 }), runs, backend_req, &mut env.qemu),
            other => return Err(format!("unknown mode '{}' (native|kvm|tcg|all)", other)),
        });
    }
    env.temp_after_c = crate::monitor::snapshot().max_temp();
    Ok(Report { env, modes: out })
}

#[derive(Debug, Clone, Default)]
pub struct Env {
    pub armbox: String,
    pub arch: String,
    pub kernel: String,
    pub cpu_model: String,
    pub logical_cpus: usize,
    pub governor: String,
    pub cur_khz: Option<u64>,
    pub max_khz: Option<u64>,
    pub pinned_cpu: Option<usize>,
    pub temp_before_c: Option<f64>,
    pub temp_after_c: Option<f64>,
    pub qemu: String,
}

pub fn capture_env(pinned: Option<usize>) -> Env {
    let h = crate::soc::HostInfo::detect();
    let topo = crate::hw::read_topology(std::path::Path::new("/"), &std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default());
    let c0 = topo.cores.first();
    Env {
        armbox: crate::VERSION.into(),
        arch: h.cpu.arch.clone(),
        kernel: h.kernel.clone(),
        cpu_model: h.cpu.model_name.clone().or_else(|| h.cpu.core_types.first().cloned()).unwrap_or_default(),
        logical_cpus: topo.cores.len().max(1), // from sysfs: unaffected by the pinning applied to this process
        governor: c0.and_then(|c| c.governor.clone()).unwrap_or_else(|| "unknown".into()),
        cur_khz: c0.and_then(|c| c.cur_khz),
        max_khz: c0.and_then(|c| c.max_khz),
        pinned_cpu: pinned,
        temp_before_c: crate::monitor::snapshot().max_temp(),
        temp_after_c: None,
        qemu: String::new(),
    }
}

#[derive(Debug, Clone)]
pub struct Report {
    pub env: Env,
    pub modes: Vec<ModeResult>,
}

fn jstr(s: &str) -> String {
    crate::diag::json_str(s)
}
fn jopt<T: std::fmt::Display>(v: Option<T>) -> String {
    v.map(|x| x.to_string()).unwrap_or_else(|| "null".into())
}

impl Report {
    pub fn to_json(&self) -> String {
        let e = &self.env;
        let mut s = String::from("{\n  \"schema\": \"armbox-bench-exec/1\",\n");
        s.push_str(&format!("  \"workload\": {{\"name\": \"xorshift64-sum\", \"seed\": \"{:#x}\"}},\n", SEED));
        s.push_str(&format!(
            "  \"env\": {{\"armbox\": {}, \"arch\": {}, \"kernel\": {}, \"cpu\": {}, \"logical_cpus\": {}, \"governor\": {}, \"cur_khz\": {}, \"max_khz\": {}, \"pinned_cpu\": {}, \"temp_before_c\": {}, \"temp_after_c\": {}, \"qemu\": {}}},\n",
            jstr(&e.armbox), jstr(&e.arch), jstr(&e.kernel), jstr(&e.cpu_model), e.logical_cpus, jstr(&e.governor), jopt(e.cur_khz), jopt(e.max_khz), jopt(e.pinned_cpu), jopt(e.temp_before_c), jopt(e.temp_after_c), jstr(&e.qemu)
        ));
        s.push_str("  \"modes\": [\n");
        for (i, m) in self.modes.iter().enumerate() {
            let st = stats(&m.rates);
            s.push_str(&format!(
                "    {{\"mode\": {}, \"status\": {}, \"detail\": {}, \"iters\": {}, \"checksum_ok\": {}, \"accel_confirmed_by_vmm\": {}, \"runs\": {}, \"iters_per_s\": {{\"min\": {}, \"median\": {}, \"max\": {}, \"mad\": {}}}}}{}\n",
                jstr(&m.mode),
                jstr(&m.status),
                jstr(&m.detail),
                m.iters,
                m.checksum_ok,
                jopt(m.accel_confirmed),
                m.rates.len(),
                jopt(st.as_ref().map(|x| format!("{:.0}", x.min))),
                jopt(st.as_ref().map(|x| format!("{:.0}", x.median))),
                jopt(st.as_ref().map(|x| format!("{:.0}", x.max))),
                jopt(st.as_ref().map(|x| format!("{:.0}", x.mad))),
                if i + 1 < self.modes.len() { "," } else { "" }
            ));
        }
        s.push_str("  ]\n}\n");
        s
    }

    pub fn to_text(&self) -> String {
        let e = &self.env;
        let mut s = format!(
            "ArmBox {} exec benchmark (workload: xorshift64 + sum, fixed seed)\nhost: {} {} ({} cpus), kernel {}, governor {}{}{}\n",
            e.armbox,
            e.arch,
            e.cpu_model,
            e.logical_cpus,
            e.kernel,
            e.governor,
            e.pinned_cpu.map(|c| format!(", pinned to cpu {}", c)).unwrap_or_default(),
            match (e.temp_before_c, e.temp_after_c) {
                (Some(a), Some(b)) => format!(", temp {:.0}C -> {:.0}C", a, b),
                _ => String::new(),
            }
        );
        let base = self.modes.iter().find(|m| m.mode == "native").and_then(|m| stats(&m.rates)).map(|x| x.median);
        for m in &self.modes {
            match (m.status.as_str(), stats(&m.rates)) {
                ("ok", Some(st)) => {
                    s.push_str(&format!(
                        "  {:<7} {:>10.1} Miter/s (median of {}, spread {:.1}%) checksum {}{}{}\n",
                        m.mode,
                        st.median / 1e6,
                        st.n,
                        if st.median > 0.0 { st.mad / st.median * 100.0 } else { 0.0 },
                        if m.checksum_ok { "ok" } else { "MISMATCH" },
                        base.filter(|_| m.mode != "native").map(|b| format!(", {:.2}x native", st.median / b)).unwrap_or_default(),
                        match m.accel_confirmed {
                            Some(true) => ", accelerator confirmed by QEMU",
                            Some(false) => ", QEMU did NOT confirm the accelerator",
                            None => "",
                        }
                    ));
                }
                (status, _) => s.push_str(&format!("  {:<7} {}: {}\n", m.mode, status, m.detail)),
            }
        }
        s.push_str("note: integer-loop throughput only; guest figures come from the guest's own CNTVCT timer. A ratio here is not an application speed-up.\n");
        s
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn reference_values_are_stable() {
        // pinned values: if the algorithm or seed ever changes, results from different ArmBox versions stop being comparable
        assert_eq!(xorshift_acc(SEED, 0), 0);
        assert_eq!(xorshift_acc(SEED, 1), {
            let mut x = SEED;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        });
        assert_eq!(xorshift_acc(SEED, 1000), xorshift_acc(SEED, 1000));
        assert_ne!(xorshift_acc(SEED, 1000), xorshift_acc(SEED, 1001));
        assert_eq!(xorshift_acc(SEED, 1000), 0x1ddad57e22766fc0, "independent Python computation");
    }

    #[test]
    fn stats_and_parse() {
        let s = stats(&[3.0, 1.0, 2.0, 100.0, 2.0]).unwrap();
        assert_eq!((s.min, s.median, s.max, s.mad), (1.0, 2.0, 100.0, 1.0));
        assert_eq!(stats(&[1.0, 3.0]).unwrap().median, 2.0);
        assert!(stats(&[]).is_none());
        let g = parse_guest("junk\r\nARMBOX-BENCH ticks=00000000000f4240 freq=0000000003b9aca0 acc=deadbeefdeadbeef\r\nARMBOX-SELFTEST-OK\r\n").unwrap();
        assert_eq!(g, GuestResult { ticks: 1_000_000, freq: 62_500_000, acc: 0xdeadbeefdeadbeef });
        assert!((g.seconds() - 0.016).abs() < 1e-12);
        assert!(parse_guest("ARMBOX-BENCH ticks=zz freq=1 acc=2").is_none());
    }

    #[test]
    fn native_run_is_deterministic_and_reports() {
        let r = run_native(200_000, 3);
        assert_eq!((r.status.as_str(), r.rates.len(), r.checksum_ok), ("ok", 3, true));
        assert!(r.rates.iter().all(|x| *x > 1e6), "{:?}", r.rates);
        let rep = Report { env: Env { armbox: "t".into(), arch: "x".into(), ..Default::default() }, modes: vec![r, ModeResult::unavailable("kvm", "no /dev/kvm")] };
        let j = rep.to_json();
        assert!(j.contains("\"schema\": \"armbox-bench-exec/1\"") && j.contains("\"status\": \"unavailable\"") && j.contains("\"iters_per_s\""), "{}", j);
        let t = rep.to_text();
        assert!(t.contains("native") && t.contains("unavailable: no /dev/kvm"), "{}", t);
    }

    // ---------------------------------------------------------------- AArch64 test interpreter
    /// Interprets exactly the instruction forms of the beacon and bench kernel by decoding their encodings
    /// independently of the assembler. Unknown words panic.
    pub struct A64 {
        pub x: [u64; 32],
        pub pc: u64,
        pub mem: HashMap<u64, u8>,
        pub uart: u64,
        pub out: Vec<u8>,
        pub n: bool,
        pub z: bool,
        pub cnt: u64,
        pub halted: bool,
    }
    impl A64 {
        fn rd(&self, a: u64, n: u32) -> u64 {
            (0..n).fold(0u64, |v, i| v | (*self.mem.get(&(a + i as u64)).unwrap_or(&0) as u64) << (8 * i))
        }
        fn wr(&mut self, a: u64, v: u64, n: u32) {
            for i in 0..n {
                let b = (v >> (8 * i)) as u8;
                if a == self.uart {
                    self.out.push(b);
                } else {
                    self.mem.insert(a + i as u64, b);
                }
            }
        }
        fn flags(&mut self, r: u64) {
            self.n = (r as i64) < 0;
            self.z = r == 0;
        }
        pub fn run(&mut self, max: u64) {
            for _ in 0..max {
                let w = self.rd(self.pc, 4) as u32;
                let (rd, rn, rm) = ((w & 31) as usize, ((w >> 5) & 31) as usize, ((w >> 16) & 31) as usize);
                let mut next = self.pc + 4;
                let imm19 = (((w >> 5) & 0x7ffff) as i64) << 45 >> 43;
                let imm26 = ((w & 0x03ff_ffff) as i64) << 38 >> 36;
                let g = |s: &A64, r: usize| if r == 31 { 0 } else { s.x[r] };
                if w == 0xD503207F {
                    self.halted = true;
                    return;
                } else if w == 0xD65F03C0 {
                    next = self.x[30];
                } else if w & 0xFC00_0000 == 0x1400_0000 {
                    next = self.pc.wrapping_add(imm26 as u64);
                } else if w & 0xFC00_0000 == 0x9400_0000 {
                    self.x[30] = self.pc + 4;
                    next = self.pc.wrapping_add(imm26 as u64);
                } else if w & 0xFF00_0010 == 0x5400_0000 {
                    let take = match w & 15 {
                        1 => !self.z,
                        5 => !self.n,
                        c => panic!("cond {}", c),
                    };
                    if take {
                        next = self.pc.wrapping_add(imm19 as u64);
                    }
                } else if w & 0xFF00_0000 == 0x3400_0000 {
                    if self.x[rd] as u32 == 0 {
                        next = self.pc.wrapping_add(imm19 as u64);
                    }
                } else if w & 0x9F00_0000 == 0x1000_0000 {
                    let imm = (((w >> 5) & 0x7ffff) << 2) | ((w >> 29) & 3);
                    let off = ((imm as i64) << 43) >> 43;
                    self.x[rd] = self.pc.wrapping_add(off as u64);
                } else if w & 0xFF80_0000 == 0xD280_0000 {
                    self.x[rd] = (((w >> 5) & 0xffff) as u64) << (((w >> 21) & 3) * 16);
                } else if w & 0xFF80_0000 == 0xF280_0000 {
                    let sh = ((w >> 21) & 3) * 16;
                    self.x[rd] = (self.x[rd] & !(0xffffu64 << sh)) | ((((w >> 5) & 0xffff) as u64) << sh);
                } else if w & 0xFFE0_0C00 == 0x3840_0400 {
                    let a = self.x[rn];
                    self.x[rd] = self.rd(a, 1);
                    self.x[rn] = a + 1;
                } else if w & 0xFFC0_0000 == 0x3900_0000 {
                    let (a, v) = (self.x[rn], self.x[rd]);
                    self.wr(a, v, 1);
                } else if w & 0xFFC0_0000 == 0xF940_0000 {
                    let a = self.x[rn];
                    self.x[rd] = self.rd(a, 8);
                } else if w & 0xFFC0_0000 == 0xF900_0000 {
                    let (a, v) = (self.x[rn], self.x[rd]);
                    self.wr(a, v, 8);
                } else if w & 0xFFE0_FC1F == 0xEB00_001F {
                    let r = g(self, rn).wrapping_sub(g(self, rm));
                    self.flags(r);
                } else if w & 0xFFFF_FFE0 == 0xD53B_E040 {
                    self.cnt += 100;
                    self.x[rd] = self.cnt;
                } else if w & 0xFFFF_FFE0 == 0xD53B_E000 {
                    self.x[rd] = 62_500_000;
                } else if w & 0xFFA0_0000 == 0xCA00_0000 {
                    let (sh, amt) = ((w >> 22) & 3, (w >> 10) & 63);
                    let m = g(self, rm);
                    let m = if sh == 0 { m << amt } else { m >> amt };
                    self.x[rd] = g(self, rn) ^ m;
                } else if w & 0xFFE0_FC00 == 0x8B00_0000 {
                    self.x[rd] = g(self, rn).wrapping_add(g(self, rm));
                } else if w & 0xFFE0_FC00 == 0xCB00_0000 {
                    self.x[rd] = g(self, rn).wrapping_sub(g(self, rm));
                } else if w & 0xFF80_0000 == 0xF100_0000 {
                    let r = g(self, rn).wrapping_sub(((w >> 10) & 0xfff) as u64);
                    self.flags(r);
                    self.x[rd] = r;
                } else if w & 0xFFE0_FC00 == 0x9AC0_2400 {
                    self.x[rd] = g(self, rn) >> (g(self, rm) & 63);
                } else if w & 0xFFFF_FC00 == 0x9240_0C00 {
                    self.x[rd] = g(self, rn) & 0xf;
                } else if w & 0xFFE0_FC00 == 0x3860_6800 {
                    let a = g(self, rn).wrapping_add(g(self, rm));
                    self.x[rd] = self.rd(a, 1);
                } else if w & 0xFFE0_FFE0 == 0xAA00_03E0 {
                    self.x[rd] = g(self, rm);
                } else {
                    panic!("unsupported instruction {:#010x} at {:#x}", w, self.pc);
                }
                self.pc = next;
            }
            panic!("did not halt in {} instructions", max);
        }
    }

    pub fn run_kernel(img: &[u8], uart: u64, load: u64, max: u64) -> String {
        let mut c = A64 { x: [0; 32], pc: load, mem: HashMap::new(), uart, out: vec![], n: false, z: false, cnt: 1000, halted: false };
        for (i, b) in img.iter().enumerate() {
            c.mem.insert(load + i as u64, *b);
        }
        c.run(max);
        assert!(c.halted);
        String::from_utf8_lossy(&c.out).into_owned()
    }

    #[test]
    fn bench_kernel_computes_the_reference_checksum_in_the_interpreter() {
        let t = Target::qemu_virt(256);
        for iters in [1u64, 7, 1000] {
            let img = build_kernel(&t, iters);
            let out = run_kernel(&img, t.uart, 0x4008_0000, 100_000);
            assert!(out.contains(beacon::MARKER_OK), "{}", out);
            let g = parse_guest(&out).unwrap_or_else(|| panic!("no bench line in {:?}", out));
            assert_eq!(g.acc, xorshift_acc(SEED, iters), "guest checksum differs from the reference for {} iterations", iters);
            assert_eq!(g.freq, 62_500_000);
            assert!(g.ticks > 0);
        }
    }

    #[test]
    fn existing_beacon_still_runs_in_the_interpreter() {
        let t = Target::qemu_virt(256);
        let out = run_kernel(&beacon::build(&t), t.uart, 0x4008_0000, 10_000);
        assert_eq!(out, format!("{}\r\n{}\r\n{}\r\n", beacon::MARKER_BOOT, beacon::MARKER_RAM, beacon::MARKER_OK));
    }

    #[test]
    fn encodings_match_llvm_mc() {
        let Some(mc) = ["/usr/bin/llvm-mc-18", "/usr/bin/llvm-mc"].iter().map(std::path::PathBuf::from).find(|p| p.is_file()) else {
            eprintln!("llvm-mc not installed: bench kernel encodings not cross-checked");
            return;
        };
        let (_, list) = beacon::assemble(&bench_program(&Target::qemu_virt(256), 1_000_000));
        let asm: String = list.iter().map(|(_, s)| format!("{}\n", s)).collect();
        let mut child = std::process::Command::new(mc).args(["--triple=aarch64", "--show-encoding"]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap();
        std::io::Write::write_all(child.stdin.as_mut().unwrap(), asm.as_bytes()).unwrap();
        let o = child.wait_with_output().unwrap();
        assert!(o.status.success(), "{}\n{}", String::from_utf8_lossy(&o.stderr), asm);
        let text = String::from_utf8_lossy(&o.stdout);
        let enc: Vec<u32> = text
            .lines()
            .filter_map(|l| l.split("encoding: [").nth(1))
            .map(|e| {
                let b: Vec<u32> = e.trim_end_matches(']').split(',').map(|x| u32::from_str_radix(x.trim().trim_start_matches("0x"), 16).unwrap()).collect();
                b[0] | b[1] << 8 | b[2] << 16 | b[3] << 24
            })
            .collect();
        assert_eq!(enc.len(), list.len());
        for (i, ((w, s), e)) in list.iter().zip(&enc).enumerate() {
            assert_eq!(w, e, "instruction {} `{}`: ours {:#010x}, llvm {:#010x}", i, s, w, e);
        }
    }
}
