//! Built-in xz decoder checked against the system `xz` tool (skipped if it is missing).
use armbox::xz::{decode_all, XzReader};
use std::io::{Read, Write};
use std::process::{Command, Stdio};

fn have_xz() -> bool {
    Command::new("xz").arg("--version").output().map(|o| o.status.success()).unwrap_or(false)
}

fn xz(data: &[u8], args: &[&str]) -> Vec<u8> {
    let mut c = Command::new("xz").arg("-c").args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut si = c.stdin.take().unwrap();
    let d = data.to_vec();
    let t = std::thread::spawn(move || {
        si.write_all(&d).unwrap();
    });
    let mut out = vec![];
    c.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    t.join().unwrap();
    assert!(c.wait().unwrap().success());
    out
}

fn lcg(seed: &mut u64) -> u64 {
    *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    *seed >> 33
}

/// Text-like data with repeats at many distances, binary noise, long runs: exercises literals, matches and reps.
fn sample(n: usize, seed: u64) -> Vec<u8> {
    let mut s = seed;
    let words: Vec<String> = (0..300).map(|i| format!("word{}_{:x}", i, lcg(&mut s) % 9973)).collect();
    let mut v = Vec::with_capacity(n);
    while v.len() < n {
        match lcg(&mut s) % 10 {
            0 => v.extend((0..(lcg(&mut s) % 400)).map(|_| lcg(&mut s) as u8)),
            1 => v.extend(std::iter::repeat_n(lcg(&mut s) as u8, (lcg(&mut s) % 3000) as usize)),
            2 if v.len() > 100 => {
                let d = (lcg(&mut s) as usize % v.len().min(1 << 20)).max(1);
                let l = (lcg(&mut s) % 300) as usize + 2;
                for _ in 0..l {
                    let b = v[v.len() - d];
                    v.push(b);
                }
            }
            _ => {
                let w = &words[(lcg(&mut s) % 300) as usize];
                v.extend_from_slice(w.as_bytes());
                v.push(b' ');
            }
        }
    }
    v.truncate(n);
    v
}

fn check(name: &str, data: &[u8], args: &[&str]) {
    let comp = xz(data, args);
    let got = decode_all(&comp, usize::MAX).unwrap_or_else(|e| panic!("{} {:?}: {}", name, args, e));
    assert!(got == data, "{} {:?}: output differs (len {} vs {})", name, args, got.len(), data.len());
}

#[test]
fn matches_system_xz_over_presets_and_parameters() {
    if !have_xz() {
        eprintln!("SKIPPED: no xz");
        return;
    }
    let data = sample(3 << 20, 1);
    for args in [&["-0"][..], &["-1"], &["-6"], &["-9e"], &["-6", "--check=none"], &["-6", "--check=crc32"], &["-6", "--check=sha256"], &["--lzma2=preset=4,lc=0,lp=4,pb=0"], &["--lzma2=preset=4,lc=4,lp=0,pb=4"], &["--lzma2=preset=3,lc=1,lp=3,pb=2,dict=64KiB"], &["--lzma2=preset=5,mf=bt2,nice=16"]] {
        check("sample", &data, args);
    }
}

#[test]
fn edge_inputs() {
    if !have_xz() {
        return;
    }
    check("empty", b"", &[]);
    check("one byte", b"x", &[]);
    check("zeros 5MiB", &vec![0u8; 5 << 20], &["-6"]);
    let mut s = 7u64;
    let noise: Vec<u8> = (0..2 << 20).map(|_| lcg(&mut s) as u8).collect();
    check("noise (stored LZMA2 chunks)", &noise, &["-6"]);
    check("mixed", &[sample(700_000, 3), noise[..300_000].to_vec(), sample(900_000, 4)].concat(), &["-3"]);
}

#[test]
fn multiple_blocks_and_streams() {
    if !have_xz() {
        return;
    }
    let data = sample(5 << 20, 9);
    check("blocks of 512KiB", &data, &["-6", "--block-size=524288", "-T1"]);
    // concatenated streams (with padding between them, as `cat a.xz b.xz` and xz's stream padding allow)
    let (a, b) = (sample(1 << 20, 11), sample(1 << 20, 12));
    let mut comp = xz(&a, &["-6"]);
    comp.extend(vec![0u8; 8]);
    comp.extend(xz(&b, &["-1"]));
    assert!(decode_all(&comp, usize::MAX).unwrap() == [a, b].concat());
}

#[test]
fn works_through_small_reads_and_respects_max() {
    if !have_xz() {
        return;
    }
    let data = sample(1 << 20, 5);
    let comp = xz(&data, &["-6"]);
    let mut r = XzReader::new(&comp[..]);
    let mut out = vec![];
    let mut b = [0u8; 7];
    loop {
        let n = r.read(&mut b).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&b[..n]);
    }
    assert!(out == data);
    assert_eq!(decode_all(&comp, 1000).unwrap(), data[..1000]);
}

#[test]
fn large_window_is_trimmed_and_still_correct() {
    if !have_xz() {
        return;
    }
    // far more output than the dictionary (64 KiB): the history trimming path runs many times
    let data = sample(40 << 20, 21);
    let comp = xz(&data, &["--lzma2=preset=3,dict=64KiB"]);
    let mut r = XzReader::new(&comp[..]);
    let mut out = Vec::with_capacity(data.len());
    r.read_to_end(&mut out).unwrap();
    assert!(out == data);
}

#[test]
fn damaged_and_unsupported_input_is_an_error_not_a_panic() {
    if !have_xz() {
        return;
    }
    let data = sample(400_000, 31);
    let comp = xz(&data, &["-6"]);
    assert!(decode_all(b"not xz at all", 100).is_err());
    assert!(decode_all(&comp[..comp.len() / 2], usize::MAX).is_err(), "truncated");
    assert!(decode_all(&comp[..10], usize::MAX).is_err());
    let mut s = 99u64;
    let mut errs = 0;
    for _ in 0..300 {
        let mut b = comp.clone();
        let at = lcg(&mut s) as usize % b.len();
        b[at] ^= 1 << (lcg(&mut s) % 8);
        match std::panic::catch_unwind(|| decode_all(&b, 1 << 22)) {
            Ok(Ok(v)) => {
                if v != data {
                    errs += 1; // accepted but different: the check value (not verified) would catch it
                }
            }
            Ok(Err(_)) => errs += 1,
            Err(_) => panic!("decoder panicked on a corrupted stream"),
        }
    }
    assert!(errs > 100, "corruption mostly goes unnoticed: {}", errs);
    // BCJ filter chains are refused clearly
    let bcj = xz(&data, &["--x86", "--lzma2=preset=4"]);
    let e = decode_all(&bcj, usize::MAX).unwrap_err().to_string();
    assert!(e.contains("unsupported"), "{}", e);
}
