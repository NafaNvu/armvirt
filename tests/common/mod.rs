//! Synthetic image builders. These produce byte-exact structures (ISO9660/El Torito,
//! MBR/GPT, FAT32, ext superblock, arm64 Image header) so inspection logic is tested
//! against real on-disk formats without shipping multi-GB images.
#![allow(dead_code)]
use std::path::Path;

pub fn arm64_kernel() -> Vec<u8> {
    let mut k = vec![0u8; 4096];
    k[8..16].copy_from_slice(&0x80000u64.to_le_bytes());
    k[16..24].copy_from_slice(&4096u64.to_le_bytes());
    k[56..60].copy_from_slice(b"ARM\x64");
    k
}

pub fn pe(machine: u16) -> Vec<u8> {
    let mut b = vec![0u8; 512];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    b[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
    b
}

pub fn elf(machine: u16) -> Vec<u8> {
    let mut b = vec![0u8; 256];
    b[..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[18..20].copy_from_slice(&machine.to_le_bytes());
    b
}

// ---------------------------------------------------------------- FAT32
pub struct Fat {
    pub img: Vec<u8>,
    fat: Vec<u32>,
    next: u32,
}
const FAT_SECTORS: usize = 8192;
const FAT_RESERVED: usize = 32;
const FAT_SZ: usize = 64;
const FAT_DATA: usize = FAT_RESERVED + 2 * FAT_SZ;

pub struct FEnt<'a> {
    pub name: &'a str,
    pub dir: bool,
    pub cluster: u32,
    pub size: u32,
}

impl Fat {
    pub fn new(label: &str) -> Fat {
        let mut img = vec![0u8; FAT_SECTORS * 512];
        img[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        img[11..13].copy_from_slice(&512u16.to_le_bytes());
        img[13] = 1;
        img[14..16].copy_from_slice(&(FAT_RESERVED as u16).to_le_bytes());
        img[16] = 2;
        img[32..36].copy_from_slice(&(FAT_SECTORS as u32).to_le_bytes());
        img[36..40].copy_from_slice(&(FAT_SZ as u32).to_le_bytes());
        img[44..48].copy_from_slice(&2u32.to_le_bytes());
        let mut l = label.as_bytes().to_vec();
        l.resize(11, b' ');
        img[71..82].copy_from_slice(&l);
        img[82..90].copy_from_slice(b"FAT32   ");
        img[510] = 0x55;
        img[511] = 0xAA;
        let mut fat = vec![0u32; FAT_SZ * 128];
        fat[0] = 0x0FFF_FFF8;
        fat[1] = 0x0FFF_FFFF;
        fat[2] = 0x0FFF_FFFF; // root dir, one cluster
        Fat { img, fat, next: 3 }
    }
    pub fn alloc(&mut self, data: &[u8]) -> u32 {
        let n = data.len().div_ceil(512).max(1);
        let first = self.next;
        for i in 0..n {
            let c = first + i as u32;
            self.fat[c as usize] = if i + 1 == n { 0x0FFF_FFFF } else { c + 1 };
            let off = (FAT_DATA + (c as usize - 2)) * 512;
            let chunk = &data[i * 512..data.len().min((i + 1) * 512)];
            self.img[off..off + chunk.len()].copy_from_slice(chunk);
        }
        self.next += n as u32;
        first
    }
    fn dir_bytes(ents: &[FEnt]) -> Vec<u8> {
        let mut out = Vec::new();
        for e in ents {
            let up = e.name.to_ascii_uppercase();
            let (b, x) = up.split_once('.').unwrap_or((&up, ""));
            let short_ok = b.len() <= 8 && x.len() <= 3 && !e.name.contains(' ');
            let mut short = [b' '; 11];
            if short_ok {
                short[..b.len()].copy_from_slice(b.as_bytes());
                short[8..8 + x.len()].copy_from_slice(x.as_bytes());
            } else {
                short[..8].copy_from_slice(b"LONGNA~1");
                short[8..].copy_from_slice(b"DAT");
                let u: Vec<u16> = e.name.encode_utf16().collect();
                let n = u.len().div_ceil(13);
                for i in (1..=n).rev() {
                    let mut ent = [0u8; 32];
                    ent[0] = i as u8 | if i == n { 0x40 } else { 0 };
                    ent[11] = 0x0F;
                    let mut chars: Vec<u16> = Vec::new();
                    for k in 0..13 {
                        let idx = (i - 1) * 13 + k;
                        chars.push(if idx < u.len() { u[idx] } else if idx == u.len() { 0 } else { 0xFFFF });
                    }
                    let slots = [1usize, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
                    for (c, s) in chars.iter().zip(slots) {
                        ent[s..s + 2].copy_from_slice(&c.to_le_bytes());
                    }
                    out.extend_from_slice(&ent);
                }
            }
            let mut ent = [0u8; 32];
            ent[..11].copy_from_slice(&short);
            ent[11] = if e.dir { 0x10 } else { 0x20 };
            if short_ok && e.name == e.name.to_ascii_lowercase() {
                ent[12] = 0x18; // NT lowercase base + extension, as written by real tools
            }
            ent[20..22].copy_from_slice(&((e.cluster >> 16) as u16).to_le_bytes());
            ent[26..28].copy_from_slice(&(e.cluster as u16).to_le_bytes());
            ent[28..32].copy_from_slice(&e.size.to_le_bytes());
            out.extend_from_slice(&ent);
        }
        out
    }
    pub fn dir(&mut self, ents: &[FEnt]) -> u32 {
        let b = Self::dir_bytes(ents);
        self.alloc(&b)
    }
    pub fn finish(mut self, root: &[FEnt]) -> Vec<u8> {
        let b = Self::dir_bytes(root);
        assert!(b.len() <= 512, "root dir too big for test builder");
        let off = FAT_DATA * 512;
        self.img[off..off + b.len()].copy_from_slice(&b);
        for copy in 0..2 {
            let base = (FAT_RESERVED + copy * FAT_SZ) * 512;
            for (i, v) in self.fat.iter().enumerate() {
                self.img[base + i * 4..base + i * 4 + 4].copy_from_slice(&v.to_le_bytes());
            }
        }
        self.img
    }
}

fn file(f: &mut Fat, name: &'static str, data: &[u8]) -> (&'static str, u32, u32) {
    (name, f.alloc(data), data.len() as u32)
}

// ---------------------------------------------------------------- disks
fn mbr_entry(img: &mut [u8], slot: usize, boot: bool, typ: u8, start: u32, count: u32) {
    let o = 446 + slot * 16;
    img[o] = if boot { 0x80 } else { 0 };
    img[o + 4] = typ;
    img[o + 8..o + 12].copy_from_slice(&start.to_le_bytes());
    img[o + 12..o + 16].copy_from_slice(&count.to_le_bytes());
}

fn ext_part(img: &mut [u8], start_lba: usize, label: &str) {
    let sb = start_lba * 512 + 1024;
    img[sb + 56..sb + 58].copy_from_slice(&0xEF53u16.to_le_bytes());
    img[sb + 96..sb + 100].copy_from_slice(&0x242u32.to_le_bytes()); // extents|flex_bg|filetype
    img[sb + 120..sb + 120 + label.len()].copy_from_slice(label.as_bytes());
}

pub const PI_SIG: u32 = 0x1234abcd;
pub const PI_CMDLINE: &str = "console=serial0,115200 console=tty1 root=PARTUUID=1234abcd-02 rootfstype=ext4 fsck.repair=yes rootwait";
pub const PI_DTB: &str = "bcm2711-rpi-4-b.dtb";

/// Raspberry Pi OS style image: MBR, p1 FAT32 "bootfs", p2 ext4 "rootfs".
pub fn pi_image(path: &Path, bits64: bool) {
    let mut f = Fat::new("bootfs");
    let k = arm64_kernel();
    let mut ents: Vec<(&'static str, u32, u32)> = vec![];
    ents.push(file(&mut f, "config.txt", b"arm_64bit=1\n"));
    ents.push(file(&mut f, "cmdline.txt", PI_CMDLINE.as_bytes()));
    if bits64 {
        ents.push(file(&mut f, "kernel8.img", &k));
    } else {
        ents.push(file(&mut f, "kernel7.img", &[0u8; 1024]));
        ents.push(file(&mut f, "kernel.img", &[0u8; 1024]));
    }
    ents.push(file(&mut f, PI_DTB, b"dtb"));
    let fents: Vec<FEnt> = ents.iter().map(|(n, c, s)| FEnt { name: n, dir: false, cluster: *c, size: *s }).collect();
    let boot = f.finish(&fents);
    let mut img = vec![0u8; 12288 * 512];
    img[440..444].copy_from_slice(&PI_SIG.to_le_bytes());
    img[510] = 0x55;
    img[511] = 0xAA;
    mbr_entry(&mut img, 0, false, 0x0c, 2048, 8192);
    mbr_entry(&mut img, 1, false, 0x83, 10240, 2048);
    img[2048 * 512..2048 * 512 + boot.len()].copy_from_slice(&boot);
    ext_part(&mut img, 10240, "rootfs");
    std::fs::write(path, img).unwrap();
}

pub fn guid_bytes(s: &str) -> [u8; 16] {
    let h: String = s.chars().filter(|c| *c != '-').collect();
    let b: Vec<u8> = (0..16).map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap()).collect();
    let mut o = [0u8; 16];
    o[0..4].copy_from_slice(&[b[3], b[2], b[1], b[0]]);
    o[4..6].copy_from_slice(&[b[5], b[4]]);
    o[6..8].copy_from_slice(&[b[7], b[6]]);
    o[8..16].copy_from_slice(&b[8..16]);
    o
}

/// GPT disk: p1 ESP (FAT32 with EFI/BOOT/<efi_name>), p2 Linux root with `root_guid`.
pub fn gpt_efi_image(path: &Path, efi_name: &str, root_guid: &str) {
    let mut f = Fat::new("EFI");
    let pe_data = pe(0xAA64);
    let bf = f.alloc(&pe_data);
    let boot = f.dir(&[FEnt { name: efi_name, dir: false, cluster: bf, size: pe_data.len() as u32 }]);
    let efi = f.dir(&[FEnt { name: "BOOT", dir: true, cluster: boot, size: 0 }]);
    let esp = f.finish(&[FEnt { name: "EFI", dir: true, cluster: efi, size: 0 }]);
    let mut img = vec![0u8; 12288 * 512];
    mbr_entry(&mut img, 0, false, 0xee, 1, 12287);
    img[510] = 0x55;
    img[511] = 0xAA;
    img[512..520].copy_from_slice(b"EFI PART");
    img[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes());
    img[512 + 80..512 + 84].copy_from_slice(&4u32.to_le_bytes());
    img[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());
    let mut ent = |slot: usize, guid: &str, first: u64, last: u64, name: &str| {
        let o = 1024 + slot * 128;
        img[o..o + 16].copy_from_slice(&guid_bytes(guid));
        img[o + 16] = 1 + slot as u8; // unique guid, nonzero
        img[o + 32..o + 40].copy_from_slice(&first.to_le_bytes());
        img[o + 40..o + 48].copy_from_slice(&last.to_le_bytes());
        for (i, c) in name.encode_utf16().enumerate() {
            img[o + 56 + i * 2..o + 58 + i * 2].copy_from_slice(&c.to_le_bytes());
        }
    };
    ent(0, "c12a7328-f81f-11d2-ba4b-00a0c93ec93b", 2048, 2048 + 8191, "ESP");
    ent(1, root_guid, 10240, 12287, "root");
    img[2048 * 512..2048 * 512 + esp.len()].copy_from_slice(&esp);
    ext_part(&mut img, 10240, "root");
    std::fs::write(path, img).unwrap();
}

// ---------------------------------------------------------------- ISO9660
fn dir_record(name: &[u8], extent: u32, len: u32, is_dir: bool) -> Vec<u8> {
    let mut l = 33 + name.len();
    if l % 2 == 1 {
        l += 1;
    }
    let mut r = vec![0u8; l];
    r[0] = l as u8;
    r[2..6].copy_from_slice(&extent.to_le_bytes());
    r[6..10].copy_from_slice(&extent.to_be_bytes());
    r[10..14].copy_from_slice(&len.to_le_bytes());
    r[14..18].copy_from_slice(&len.to_be_bytes());
    r[25] = if is_dir { 2 } else { 0 };
    r[28..30].copy_from_slice(&1u16.to_le_bytes());
    r[30..32].copy_from_slice(&1u16.to_be_bytes());
    r[32] = name.len() as u8;
    r[33..33 + name.len()].copy_from_slice(name);
    r
}

pub struct IsoSpec<'a> {
    pub label: &'a str,
    /// File in /EFI/BOOT, e.g. "BOOTAA64.EFI"
    pub efi_name: Option<&'a str>,
    pub efi_machine: u16,
    pub disk_info: Option<&'a str>,
    /// El Torito platform id: 0xEF = EFI, 0 = x86 BIOS
    pub platform: u8,
}

pub fn iso(path: &Path, s: &IsoSpec) {
    const SS: usize = 2048;
    let mut img = vec![0u8; 26 * SS];
    let sec = |img: &mut Vec<u8>, n: usize, data: &[u8]| img[n * SS..n * SS + data.len()].copy_from_slice(data);
    // Primary volume descriptor (sector 16)
    let mut p = vec![0u8; SS];
    p[0] = 1;
    p[1..6].copy_from_slice(b"CD001");
    p[6] = 1;
    p[8..40].copy_from_slice(&[b' '; 32]);
    let mut vid = s.label.as_bytes().to_vec();
    vid.resize(32, b' ');
    p[40..72].copy_from_slice(&vid);
    p[156..190].copy_from_slice(&dir_record(&[0], 20, SS as u32, true)[..34]);
    sec(&mut img, 16, &p);
    // El Torito boot record (17)
    let mut b = vec![0u8; SS];
    b[1..6].copy_from_slice(b"CD001");
    b[6] = 1;
    b[7..30].copy_from_slice(b"EL TORITO SPECIFICATION");
    b[0x47..0x4b].copy_from_slice(&19u32.to_le_bytes());
    sec(&mut img, 17, &b);
    // terminator (18)
    let mut t = vec![0u8; SS];
    t[0] = 255;
    t[1..6].copy_from_slice(b"CD001");
    t[6] = 1;
    sec(&mut img, 18, &t);
    // boot catalog (19)
    let mut c = vec![0u8; SS];
    c[0] = 1;
    c[1] = s.platform;
    c[30] = 0x55;
    c[31] = 0xAA;
    c[32] = 0x88;
    sec(&mut img, 19, &c);
    // directories: root=20 EFI=21 BOOT=22 .disk=23 ; files: efi=24 info=25
    let dots = |this: u32, parent: u32| [dir_record(&[0], this, SS as u32, true), dir_record(&[1], parent, SS as u32, true)].concat();
    let mut root = dots(20, 20);
    if s.efi_name.is_some() {
        root.extend(dir_record(b"EFI", 21, SS as u32, true));
    }
    if s.disk_info.is_some() {
        root.extend(dir_record(b".disk", 23, SS as u32, true));
    }
    sec(&mut img, 20, &root);
    sec(&mut img, 21, &[dots(21, 20), dir_record(b"BOOT", 22, SS as u32, true)].concat());
    let pe_data = pe(s.efi_machine);
    if let Some(n) = s.efi_name {
        sec(&mut img, 22, &[dots(22, 21), dir_record(format!("{};1", n).as_bytes(), 24, pe_data.len() as u32, false)].concat());
        sec(&mut img, 24, &pe_data);
    }
    if let Some(i) = s.disk_info {
        sec(&mut img, 23, &[dots(23, 20), dir_record(b"INFO;1", 25, i.len() as u32, false)].concat());
        sec(&mut img, 25, i.as_bytes());
    }
    std::fs::write(path, img).unwrap();
}

pub mod fixtures;
