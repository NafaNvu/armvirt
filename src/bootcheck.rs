//! Static checks on boot inputs: does a kernel *look like* it has built-in virtio storage drivers,
//! what compression does an initrd use, is the arm64 Image header sane, is the command line sensible.
//! All of these are heuristics and are reported as such (never as certainties).
use crate::image::kernel::KernelHeader;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tri {
    Yes,
    No,
    Unknown,
}

impl Tri {
    pub fn as_str(&self) -> &'static str {
        match self {
            Tri::Yes => "yes",
            Tri::No => "no",
            Tri::Unknown => "unknown",
        }
    }
    pub fn parse(s: &str) -> Tri {
        match s {
            "yes" => Tri::Yes,
            "no" => Tri::No,
            _ => Tri::Unknown,
        }
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    let first = needle[0];
    let last = hay.len() - needle.len();
    let mut i = 0;
    while i <= last {
        match hay[i..=last].iter().position(|&b| b == first) {
            None => return false,
            Some(p) => {
                i += p;
                if &hay[i..i + needle.len()] == needle {
                    return true;
                }
                i += 1;
            }
        }
    }
    false
}

/// Heuristic: built-in drivers leave their driver-name strings inside the (uncompressed) kernel Image;
/// modules do not. Looks for the virtio-blk driver plus a virtio transport (PCI or MMIO).
/// `Unknown` for compressed images (cannot be scanned without an inflater).
pub fn kernel_has_builtin_virtio_blk(image: &[u8]) -> Tri {
    if image.len() >= 2 && image[0] == 0x1f && image[1] == 0x8b {
        return Tri::Unknown;
    }
    let blk = contains(image, b"virtio_blk");
    let pci = contains(image, b"virtio-pci");
    let mmio = contains(image, b"virtio-mmio");
    if blk && (pci || mmio) {
        Tri::Yes
    } else {
        Tri::No
    }
}

pub fn initrd_kind(head: &[u8]) -> &'static str {
    match head {
        [0x1f, 0x8b, ..] => "gzip",
        [0xfd, b'7', b'z', b'X', b'Z', 0, ..] => "xz",
        [0x28, 0xb5, 0x2f, 0xfd, ..] => "zstd",
        [0x04, 0x22, 0x4d, 0x18, ..] => "lz4",
        [b'B', b'Z', b'h', ..] => "bzip2",
        [b'0', b'7', b'0', b'7', b'0', b'1', ..] | [b'0', b'7', b'0', b'7', b'0', b'2', ..] => "cpio (uncompressed)",
        _ => "unknown",
    }
}

/// Sanity notes for an arm64 Image header (empty = nothing suspicious).
pub fn kernel_notes(h: &KernelHeader, file_len: u64) -> Vec<String> {
    let mut n = Vec::new();
    if h.flags & 1 != 0 {
        n.push("kernel is big-endian: not supported".into());
    }
    match (h.flags >> 1) & 3 {
        1 => n.push("kernel page size: 4 KiB".into()),
        2 => n.push("kernel page size: 16 KiB (host/hypervisor must support it)".into()),
        3 => n.push("kernel page size: 64 KiB (host/hypervisor must support it)".into()),
        _ => {}
    }
    if h.image_size == 0 {
        n.push("header image_size is 0 (very old kernel; loaders assume text_offset 0x80000)".into());
    } else if h.image_size < file_len / 2 {
        n.push(format!("header image_size {} is much smaller than the file ({}): file may contain a payload/DTB appended", h.image_size, file_len));
    }
    if !h.text_offset.is_multiple_of(0x1000) {
        n.push(format!("text_offset {:#x} is not page aligned", h.text_offset));
    }
    n
}

/// Lints a kernel command line for a VM that boots `kernel_mode` with the given root device expectation.
pub fn cmdline_lint(cmdline: &str, has_disk: bool, has_initrd: bool) -> Vec<String> {
    let mut w = Vec::new();
    let has = |p: &str| cmdline.split_whitespace().any(|t| t.starts_with(p));
    if !has("console=") {
        w.push("no console= argument: the serial console may stay silent (add console=ttyAMA0)".into());
    }
    if has_disk && !has_initrd && !has("root=") {
        w.push("a disk is attached but there is no root= argument".into());
    }
    if has("root=") && !has("rootwait") && !has_initrd {
        w.push("root= without rootwait: the kernel may try to mount before the disk is probed".into());
    }
    w
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn virtio_scan() {
        let mut k = vec![0u8; 100_000];
        assert_eq!(kernel_has_builtin_virtio_blk(&k), Tri::No);
        k[1000..1010].copy_from_slice(b"virtio_blk");
        assert_eq!(kernel_has_builtin_virtio_blk(&k), Tri::No, "blk alone (no transport) is not enough");
        k[5000..5010].copy_from_slice(b"virtio-pci");
        assert_eq!(kernel_has_builtin_virtio_blk(&k), Tri::Yes);
        assert_eq!(kernel_has_builtin_virtio_blk(&[0x1f, 0x8b, 8, 0]), Tri::Unknown);
        let mut m = vec![0u8; 64];
        m.extend_from_slice(b"..virtio-mmio..virtio_blk");
        assert_eq!(kernel_has_builtin_virtio_blk(&m), Tri::Yes);
    }
    #[test]
    fn contains_edges() {
        assert!(contains(b"abc", b"abc"));
        assert!(contains(b"xabc", b"abc"));
        assert!(!contains(b"ab", b"abc"));
        assert!(!contains(b"aab", b"abc"));
        assert!(contains(b"aaabc", b"abc"));
    }
    #[test]
    fn initrd_types() {
        assert_eq!(initrd_kind(&[0x1f, 0x8b, 8]), "gzip");
        assert_eq!(initrd_kind(&[0x28, 0xb5, 0x2f, 0xfd, 0]), "zstd");
        assert_eq!(initrd_kind(b"070701abc"), "cpio (uncompressed)");
        assert_eq!(initrd_kind(b"zzz"), "unknown");
    }
    #[test]
    fn lint() {
        assert_eq!(cmdline_lint("root=/dev/vda2", true, false).len(), 2);
        assert!(cmdline_lint("console=ttyAMA0 root=/dev/vda2 rootwait", true, false).is_empty());
        assert_eq!(cmdline_lint("", true, false).len(), 2);
    }
    #[test]
    fn header_notes() {
        let h = KernelHeader { text_offset: 0, image_size: 0, flags: 0x4, efi_stub: false };
        let n = kernel_notes(&h, 1000);
        assert!(n.iter().any(|s| s.contains("image_size is 0")));
        assert!(n.iter().any(|s| s.contains("16 KiB")));
    }
}
