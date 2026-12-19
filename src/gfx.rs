//! GPU detection (DRM nodes, Vulkan ICDs, OpenGL/EGL libraries, optional vulkaninfo/eglinfo/glxinfo) and
//! planning of *virtual* graphics for QEMU guests: virtio-gpu 2D, virgl (OpenGL) and venus (Vulkan).
//!
//! Rules: ArmBox never passes a physical GPU through to a guest and never labels software rendering as
//! acceleration. virgl/venus render on the HOST GPU through its render node; if a prerequisite is missing the
//! plan fails with the reason (explicit request) or falls back to plain 2D (`auto`). The virgl/venus command
//! lines follow QEMU's documentation and have NOT been run by ArmBox (no QEMU / GPU on the development host).
use crate::qmp::json_str;
use crate::util::run_timeout;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct DrmNode {
    pub card: String,
    pub driver: Option<String>,
    pub name: String,
    /// `/dev/dri/renderDN` belonging to this card, if any.
    pub render_node: Option<PathBuf>,
    /// Render node can be opened read-write by this user.
    pub render_accessible: bool,
}

#[derive(Debug, Clone, Default)]
pub struct VulkanIcd {
    pub json: PathBuf,
    pub library: String,
    pub api_version: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct GlLibs {
    pub egl: bool,
    pub gles2: bool,
    pub gl: bool,
    pub vulkan_loader: bool,
    pub gbm: bool,
    pub virglrenderer: bool,
    pub mesa_dri: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct VkDevice {
    pub name: String,
    pub kind: String,
    pub api: String,
    pub driver: String,
}

#[derive(Debug, Clone, Default)]
pub struct GlRenderer {
    pub renderer: String,
    pub version: String,
    /// llvmpipe / softpipe / swrast: CPU rendering, NOT GPU acceleration.
    pub software: bool,
}

#[derive(Debug, Clone, Default)]
pub struct GfxInfo {
    pub drm: Vec<DrmNode>,
    pub vulkan_icds: Vec<VulkanIcd>,
    pub libs: GlLibs,
    pub tools: Vec<String>,
    pub vulkan_devices: Vec<VkDevice>,
    pub gl: Option<GlRenderer>,
    pub notes: Vec<String>,
}

impl GfxInfo {
    pub fn usable_render_node(&self) -> Option<&DrmNode> {
        self.drm.iter().find(|d| d.render_node.is_some() && d.render_accessible)
    }
    pub fn has_vulkan(&self) -> bool {
        self.libs.vulkan_loader && !self.vulkan_icds.is_empty()
    }
}

fn lib_dirs(root: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    for d in ["usr/lib", "usr/lib64", "lib", "lib64", "usr/local/lib", "system/lib64", "vendor/lib64", "system/lib", "vendor/lib"] {
        let p = root.join(d);
        if p.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&p) {
                for e in rd.flatten() {
                    // multiarch directories: /usr/lib/aarch64-linux-gnu, /usr/lib/arm-linux-gnueabihf, ...
                    let n = e.file_name().to_string_lossy().into_owned();
                    if n.contains("-linux-gnu") && e.path().is_dir() {
                        v.push(e.path());
                    }
                }
            }
            v.push(p);
        }
    }
    v
}

fn has_lib(dirs: &[PathBuf], prefix: &str) -> bool {
    dirs.iter().any(|d| std::fs::read_dir(d).map(|rd| rd.flatten().any(|e| e.file_name().to_string_lossy().starts_with(prefix))).unwrap_or(false))
}

fn dri_drivers(dirs: &[PathBuf]) -> Vec<String> {
    let mut v = Vec::new();
    for d in dirs {
        if let Ok(rd) = std::fs::read_dir(d.join("dri")) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if let Some(x) = n.strip_suffix("_dri.so") {
                    if !v.contains(&x.to_string()) {
                        v.push(x.to_string());
                    }
                }
            }
        }
    }
    v.sort();
    v
}

pub fn parse_icd(path: &Path, text: &str) -> Option<VulkanIcd> {
    let library = json_str(text, "library_path")?;
    Some(VulkanIcd { json: path.to_path_buf(), library, api_version: json_str(text, "api_version") })
}

/// `vulkaninfo --summary` device blocks.
pub fn parse_vulkaninfo(text: &str) -> Vec<VkDevice> {
    let mut v: Vec<VkDevice> = Vec::new();
    for l in text.lines() {
        let t = l.trim();
        // a "GPU0:" header starts a block; fields inside may come in any order
        if t.starts_with("GPU") && t.ends_with(':') && t[3..t.len() - 1].chars().all(|c| c.is_ascii_digit()) {
            v.push(VkDevice::default());
            continue;
        }
        let Some((k, val)) = t.split_once('=') else { continue };
        let (k, val) = (k.trim(), val.trim().to_string());
        if !matches!(k, "deviceName" | "deviceType" | "apiVersion" | "driverName") {
            continue;
        }
        if v.is_empty() || (k == "deviceName" && !v.last().unwrap().name.is_empty()) {
            v.push(VkDevice::default());
        }
        let d = v.last_mut().unwrap();
        match k {
            "deviceName" => d.name = val,
            "deviceType" => d.kind = val.trim_start_matches("PHYSICAL_DEVICE_TYPE_").to_ascii_lowercase(),
            "apiVersion" => d.api = val.split_whitespace().next().unwrap_or("").to_string(),
            _ => d.driver = val,
        }
    }
    v.retain(|d| !d.name.is_empty());
    v
}

/// `glxinfo -B` / `eglinfo -B` renderer lines.
pub fn parse_gl_info(text: &str) -> Option<GlRenderer> {
    let find = |keys: &[&str]| text.lines().find_map(|l| keys.iter().find_map(|k| l.trim().strip_prefix(k).map(|r| r.trim().to_string())));
    let renderer = find(&["OpenGL renderer string:", "OpenGL ES profile renderer string:"])?;
    let version = find(&["OpenGL core profile version string:", "OpenGL version string:", "OpenGL ES profile version string:"]).unwrap_or_default();
    let l = renderer.to_ascii_lowercase();
    let software = l.contains("llvmpipe") || l.contains("softpipe") || l.contains("swrast") || l.contains("software");
    Some(GlRenderer { renderer, version, software })
}

pub fn detect_at(root: &Path, run_tools: bool) -> GfxInfo {
    let mut g = GfxInfo::default();
    // ---- DRM
    let dri = root.join("dev/dri");
    let renders: Vec<PathBuf> = std::fs::read_dir(&dri).map(|rd| rd.flatten().filter(|e| e.file_name().to_string_lossy().starts_with("renderD")).map(|e| e.path()).collect()).unwrap_or_default();
    let mut renders = renders;
    renders.sort();
    if let Ok(rd) = std::fs::read_dir(root.join("sys/class/drm")) {
        let mut cards: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("card") && n[4..].chars().all(|c| c.is_ascii_digit())).collect();
        cards.sort();
        for (i, c) in cards.iter().enumerate() {
            let ue = std::fs::read_to_string(root.join("sys/class/drm").join(c).join("device/uevent")).unwrap_or_default();
            let info = crate::soc::gpu_from_uevent(c, &ue, !renders.is_empty());
            // pair card N with the render node whose sysfs parent is the same device; fall back to order
            let rn = renders.iter().find(|r| {
                let rname = r.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                let same = |a: &str, b: &str| match (std::fs::canonicalize(root.join("sys/class/drm").join(a).join("device")), std::fs::canonicalize(root.join("sys/class/drm").join(b).join("device"))) {
                    (Ok(x), Ok(y)) => x == y,
                    _ => false,
                };
                same(c, &rname)
            });
            let rn = rn.or_else(|| renders.get(i)).cloned();
            let accessible = rn.as_ref().map(|p| std::fs::OpenOptions::new().read(true).write(true).open(p).is_ok()).unwrap_or(false);
            g.drm.push(DrmNode { card: c.clone(), driver: info.driver, name: info.name, render_node: rn, render_accessible: accessible });
        }
    }
    if g.drm.is_empty() && !renders.is_empty() {
        let accessible = std::fs::OpenOptions::new().read(true).write(true).open(&renders[0]).is_ok();
        g.drm.push(DrmNode { card: "(render node only)".into(), name: "unidentified GPU".into(), render_node: Some(renders[0].clone()), render_accessible: accessible, ..Default::default() });
    }
    // ---- Vulkan ICDs
    for d in ["usr/share/vulkan/icd.d", "etc/vulkan/icd.d", "usr/local/share/vulkan/icd.d", "system/etc/vulkan", "vendor/etc/vulkan"] {
        if let Ok(rd) = std::fs::read_dir(root.join(d)) {
            let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.extension().map(|x| x == "json").unwrap_or(false)).collect();
            files.sort();
            for f in files {
                if let Some(i) = std::fs::read_to_string(&f).ok().and_then(|t| parse_icd(&f, &t)) {
                    g.vulkan_icds.push(i);
                }
            }
        }
    }
    // ---- libraries
    let dirs = lib_dirs(root);
    g.libs = GlLibs {
        egl: has_lib(&dirs, "libEGL.so"),
        gles2: has_lib(&dirs, "libGLESv2.so"),
        gl: has_lib(&dirs, "libGL.so"),
        vulkan_loader: has_lib(&dirs, "libvulkan.so"),
        gbm: has_lib(&dirs, "libgbm.so"),
        virglrenderer: has_lib(&dirs, "libvirglrenderer.so"),
        mesa_dri: dri_drivers(&dirs),
    };
    // ---- Android vendor graphics HAL (files only: whether an app/shell may load them is decided by SELinux)
    let mut hal = android_gpu_libs(root);
    if !hal.is_empty() {
        hal.sort();
        g.notes.push(format!("Android vendor GPU libraries present: {} (virgl/venus need a host render node, which Android normally does not expose to apps: expect `gpu 2d`)", hal.join(", ")));
    }
    // ---- optional inspection tools (only when asked, bounded by a timeout)
    if run_tools && root == Path::new("/") {
        if let Some(p) = crate::util::find_in_path("vulkaninfo") {
            g.tools.push("vulkaninfo".into());
            if let Some(t) = run_timeout(&p, &["--summary"], 10) {
                g.vulkan_devices = parse_vulkaninfo(&t);
            }
        }
        for (tool, args) in [("glxinfo", &["-B"][..]), ("eglinfo", &["-B"][..])] {
            if g.gl.is_some() {
                break;
            }
            if let Some(p) = crate::util::find_in_path(tool) {
                g.tools.push(tool.into());
                if let Some(t) = run_timeout(&p, args, 10) {
                    g.gl = parse_gl_info(&t);
                }
            }
        }
    }
    if g.drm.is_empty() {
        g.notes.push("no DRM/KMS GPU device: no host GPU is available for virtual-GPU acceleration".into());
    } else if g.usable_render_node().is_none() {
        g.notes.push("a GPU exists but no render node (/dev/dri/renderD*) is readable and writable by this user: add the user to the 'render' group".into());
    }
    if g.tools.is_empty() && root == Path::new("/") && run_tools {
        g.notes.push("vulkaninfo/glxinfo/eglinfo not installed: Vulkan devices and the OpenGL renderer could not be queried (only files and libraries were inspected)".into());
    }
    g
}

/// Vendor Vulkan/EGL/GLES libraries on an Android host (`vendor/lib64/hw/vulkan.*.so`, `vendor/lib64/egl/*`).
pub fn android_gpu_libs(root: &Path) -> Vec<String> {
    let mut v = Vec::new();
    for d in ["vendor/lib64/hw", "vendor/lib/hw", "vendor/lib64/egl", "vendor/lib/egl", "system/lib64/egl"] {
        if let Ok(rd) = std::fs::read_dir(root.join(d)) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if n.ends_with(".so") && (n.starts_with("vulkan.") || n.starts_with("libGLES_") || n.starts_with("libEGL_") || n.starts_with("libGLESv2_")) {
                    v.push(format!("{}/{}", d, n));
                }
            }
        }
    }
    v
}

pub fn detect() -> GfxInfo {
    detect_at(Path::new("/"), true)
}

impl GfxInfo {
    pub fn to_text(&self) -> String {
        use std::fmt::Write as _;
        let mut s = String::new();
        if self.drm.is_empty() {
            let _ = writeln!(s, "GPU         : none found (no /sys/class/drm card)");
        }
        for d in &self.drm {
            let _ = writeln!(
                s,
                "GPU         : {} - {}{}",
                d.card,
                d.name,
                match &d.render_node {
                    Some(p) => format!("  render node {} ({})", p.display(), if d.render_accessible { "accessible" } else { "NOT accessible" }),
                    None => "  no render node".into(),
                }
            );
        }
        let l = &self.libs;
        let yn = |b: bool| if b { "yes" } else { "no" };
        let _ = writeln!(s, "Libraries   : EGL {}  GLESv2 {}  GL {}  Vulkan loader {}  gbm {}  virglrenderer {}", yn(l.egl), yn(l.gles2), yn(l.gl), yn(l.vulkan_loader), yn(l.gbm), yn(l.virglrenderer));
        if !l.mesa_dri.is_empty() {
            let _ = writeln!(s, "Mesa drivers: {}", l.mesa_dri.join(" "));
        }
        if self.vulkan_icds.is_empty() {
            let _ = writeln!(s, "Vulkan ICDs : none installed");
        }
        for i in &self.vulkan_icds {
            let _ = writeln!(s, "Vulkan ICD  : {} -> {} (API {})", i.json.display(), i.library, i.api_version.as_deref().unwrap_or("?"));
        }
        for d in &self.vulkan_devices {
            let _ = writeln!(s, "Vulkan dev  : {} [{}] API {} driver {}", d.name, d.kind, d.api, d.driver);
        }
        match &self.gl {
            Some(g) => {
                let _ = writeln!(s, "OpenGL      : {} ({}){}", g.renderer, g.version, if g.software { "  SOFTWARE renderer: not GPU acceleration" } else { "" });
            }
            None => {
                let _ = writeln!(s, "OpenGL      : renderer not queried");
            }
        }
        for n in &self.notes {
            let _ = writeln!(s, "note        : {}", n);
        }
        s
    }
}

// ------------------------------------------------------------------ virtual graphics planning
/// What the installed QEMU offers (from `-device help`, `-display help`, `--version`).
#[derive(Debug, Clone, Default)]
pub struct QemuGfxCaps {
    pub devices: Vec<String>,
    pub displays: Vec<String>,
    pub version: Option<(u32, u32, u32)>,
}

pub fn parse_display_help(t: &str) -> Vec<String> {
    t.lines().map(str::trim).filter(|l| !l.is_empty() && !l.ends_with(':') && !l.to_ascii_lowercase().starts_with("available")).filter_map(|l| l.split_whitespace().next()).map(String::from).collect()
}

pub fn probe_qemu_gfx(bin: &Path, version: Option<(u32, u32, u32)>) -> QemuGfxCaps {
    QemuGfxCaps {
        devices: crate::backend::run_capture(bin, &["-device", "help"]).map(|t| crate::backend::qemu::parse_device_help(&t)).unwrap_or_default(),
        displays: crate::backend::run_capture(bin, &["-display", "help"]).map(|t| parse_display_help(&t)).unwrap_or_default(),
        version,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GpuPlan {
    /// "none" | "2d" | "virgl" | "venus"
    pub mode: &'static str,
    /// Appended to the `-machine` option (venus needs `,memory-backend=...`).
    pub machine_opts: String,
    /// Device/object arguments.
    pub args: Vec<String>,
    /// `-display` arguments; `None` = leave QEMU's default (a window), as in 0.3.
    pub display: Option<Vec<String>>,
    pub warnings: Vec<String>,
}

pub const GPU_MODES: [&str; 5] = ["none", "auto", "2d", "virgl", "venus"];

/// Plans the virtual GPU for a QEMU `virt` guest. `requested` is the `gpu=` config value.
pub fn plan_gpu(requested: &str, graphics: bool, memory_mb: u64, g: &GfxInfo, q: &QemuGfxCaps, has_display_env: bool) -> Result<GpuPlan, String> {
    let has_dev = |d: &str| q.devices.iter().any(|x| x == d);
    let has_disp = |d: &str| q.displays.iter().any(|x| x == d);
    let input = ["-device", "qemu-xhci", "-device", "usb-kbd", "-device", "usb-tablet"];
    let two_d = |why: Option<String>| -> GpuPlan {
        let mut p = GpuPlan { mode: "2d", ..Default::default() };
        if graphics {
            p.args = ["-device", "virtio-gpu-pci"].iter().chain(input.iter()).map(|s| s.to_string()).collect();
            p.warnings.push("graphics: software virtio-gpu only (no host GPU acceleration)".into());
        } else {
            p.display = Some(vec!["-display".into(), "none".into()]);
            p.mode = "none";
        }
        if let Some(w) = why {
            p.warnings.push(w);
        }
        p
    };
    match requested {
        "none" => {
            let mut p = GpuPlan { mode: "none", display: Some(vec!["-display".into(), "none".into()]), ..Default::default() };
            if graphics {
                p.warnings.push("gpu=none: graphics=true ignored (no display device)".into());
            }
            Ok(p)
        }
        "2d" => Ok(two_d(None)),
        "virgl" | "venus" | "auto" => {
            let want = if requested == "auto" { "virgl" } else { requested };
            let mut missing: Vec<String> = Vec::new();
            if !has_dev("virtio-gpu-gl-pci") {
                missing.push("this QEMU has no virtio-gpu-gl-pci device (built without virglrenderer/OpenGL)".into());
            }
            match g.usable_render_node() {
                None => missing.push(g.notes.iter().find(|n| n.contains("render node")).cloned().unwrap_or_else(|| "no accessible host render node (/dev/dri/renderD*): no host GPU to render on".into())),
                Some(d) if d.driver.as_deref().map(|x| x.starts_with("virtio")).unwrap_or(false) => missing.push("the only render node belongs to a virtual GPU (virtio-gpu): nested acceleration is not supported".into()),
                _ => {}
            }
            if !(g.libs.egl || g.libs.gles2 || g.libs.gl) {
                missing.push("no OpenGL/EGL library found on the host".into());
            }
            if want == "venus" {
                if !g.has_vulkan() {
                    missing.push("venus needs a host Vulkan driver (no libvulkan + ICD found)".into());
                }
                match q.version {
                    Some(v) if v >= (9, 2, 0) => {}
                    Some(v) => missing.push(format!("venus needs QEMU >= 9.2 (found {}.{}.{})", v.0, v.1, v.2)),
                    None => missing.push("venus needs QEMU >= 9.2 (version unknown)".into()),
                }
            }
            // display: a gl-capable display, or headless EGL
            let have_win = has_display_env;
            let display = if graphics && have_win && has_disp("gtk") {
                Some("gtk,gl=on".to_string())
            } else if graphics && have_win && has_disp("sdl") {
                Some("sdl,gl=on".to_string())
            } else if has_disp("egl-headless") {
                Some("egl-headless".to_string())
            } else {
                missing.push("no OpenGL-capable QEMU display (gtk, sdl or egl-headless)".into());
                None
            };
            if !missing.is_empty() {
                let why = missing.join("; ");
                return if requested == "auto" { Ok(two_d(Some(format!("gpu=auto: no host GPU acceleration possible ({}); using plain virtio-gpu 2D", why)))) } else { Err(format!("gpu={} unavailable: {}", requested, why)) };
            }
            let display = display.unwrap_or_default();
            let mut p = GpuPlan { mode: if want == "venus" { "venus" } else { "virgl" }, ..Default::default() };
            if display == "egl-headless" && graphics {
                p.warnings.push("no window system available for gtk/sdl: using egl-headless (the guest has a GPU but there is no window; use the serial console or network)".into());
            }
            p.display = Some(vec!["-display".into(), display.clone()]);
            if want == "venus" {
                let host = (memory_mb / 2).clamp(256, 4096);
                p.machine_opts = ",memory-backend=armbox-mem".into();
                p.args.extend(["-object".into(), format!("memory-backend-memfd,id=armbox-mem,size={}M,share=on", memory_mb)]);
                p.args.extend(["-device".into(), format!("virtio-gpu-gl-pci,hostmem={}M,blob=true,venus=true", host)]);
                p.warnings.push("venus: Vulkan in the guest is forwarded to the HOST Vulkan driver; requires a guest Mesa with the Venus driver. Command line follows QEMU docs and is not verified by ArmBox".into());
            } else {
                p.args.extend(["-device".into(), "virtio-gpu-gl-pci".into()]);
                p.warnings.push("virgl: guest OpenGL is forwarded to the HOST GPU (Mesa virgl driver needed in the guest). Command line follows QEMU docs and is not verified by ArmBox".into());
            }
            if graphics && display != "egl-headless" {
                p.args.extend(input.iter().map(|s| s.to_string()));
            }
            if let Some(gl) = &g.gl {
                if gl.software {
                    p.warnings.push(format!("host OpenGL renderer is '{}': a SOFTWARE renderer, so guest 3D runs on the CPU, not on a GPU", gl.renderer));
                }
            }
            Ok(p)
        }
        other => Err(format!("gpu must be none|auto|2d|virgl|venus, got '{}'", other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn put(root: &Path, rel: &str, content: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    }

    fn capable() -> (GfxInfo, QemuGfxCaps) {
        let g = GfxInfo {
            drm: vec![DrmNode { card: "card0".into(), driver: Some("panfrost".into()), name: "ARM Mali".into(), render_node: Some("/dev/dri/renderD128".into()), render_accessible: true }],
            libs: GlLibs { egl: true, gles2: true, vulkan_loader: true, ..Default::default() },
            vulkan_icds: vec![VulkanIcd::default()],
            ..Default::default()
        };
        let q = QemuGfxCaps { devices: vec!["virtio-gpu-pci".into(), "virtio-gpu-gl-pci".into()], displays: vec!["none".into(), "gtk".into(), "egl-headless".into()], version: Some((9, 2, 0)) };
        (g, q)
    }

    #[test]
    fn detects_drm_icd_libs_from_fixture() {
        let d = std::env::temp_dir().join(format!("armbox-gfx-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        put(&d, "sys/class/drm/card0/device/uevent", "DRIVER=v3d\nOF_COMPATIBLE_0=brcm,2712-v3d\n");
        put(&d, "dev/dri/renderD128", "");
        put(&d, "usr/share/vulkan/icd.d/broadcom_icd.json", "{\"file_format_version\":\"1.0.0\",\"ICD\":{\"library_path\":\"libvulkan_broadcom.so\",\"api_version\":\"1.3.0\"}}");
        put(&d, "usr/lib/aarch64-linux-gnu/libEGL.so.1", "");
        put(&d, "usr/lib/aarch64-linux-gnu/libvulkan.so.1", "");
        put(&d, "usr/lib/aarch64-linux-gnu/dri/v3d_dri.so", "");
        let g = detect_at(&d, false);
        assert_eq!(g.drm.len(), 1);
        assert_eq!(g.drm[0].driver.as_deref(), Some("v3d"));
        assert!(g.drm[0].name.contains("VideoCore"));
        assert!(g.drm[0].render_node.is_some());
        assert_eq!(g.vulkan_icds.len(), 1);
        assert_eq!(g.vulkan_icds[0].library, "libvulkan_broadcom.so");
        assert_eq!(g.vulkan_icds[0].api_version.as_deref(), Some("1.3.0"));
        assert!(g.libs.egl && g.libs.vulkan_loader && !g.libs.gl);
        assert_eq!(g.libs.mesa_dri, vec!["v3d"]);
        assert!(g.has_vulkan());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn empty_system_reports_no_gpu() {
        let d = std::env::temp_dir().join(format!("armbox-gfx-empty-{}", std::process::id()));
        let _ = fs::create_dir_all(&d);
        let g = detect_at(&d, false);
        assert!(g.drm.is_empty() && g.vulkan_icds.is_empty() && !g.libs.egl);
        assert!(g.notes[0].contains("no DRM"));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn tool_output_parsers() {
        let v = parse_vulkaninfo("Devices:\n========\nGPU0:\n\tapiVersion         = 1.3.255 (4206847)\n\tdriverVersion      = 24.2.0\n\tvendorID           = 0x14e4\n\tdeviceType         = PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU\n\tdeviceName         = V3D 7.1.7\n\tdriverName         = V3DV Mesa\n");
        assert_eq!(v.len(), 1);
        assert_eq!((v[0].name.as_str(), v[0].kind.as_str(), v[0].api.as_str(), v[0].driver.as_str()), ("V3D 7.1.7", "integrated_gpu", "1.3.255", "V3DV Mesa"));
        let g = parse_gl_info("OpenGL vendor string: Mesa\nOpenGL renderer string: llvmpipe (LLVM 15.0.7, 128 bits)\nOpenGL version string: 4.5 (Compatibility Profile) Mesa 22.3\n").unwrap();
        assert!(g.software);
        let hw = parse_gl_info("OpenGL renderer string: V3D 7.1.7\nOpenGL core profile version string: 3.1 Mesa 24.2\n").unwrap();
        assert!(!hw.software && hw.version.starts_with("3.1"));
        assert!(parse_gl_info("nothing here").is_none());
        assert_eq!(parse_display_help("Available display backend types:\nnone\ngtk\negl-headless\n"), vec!["none", "gtk", "egl-headless"]);
    }

    #[test]
    fn virgl_planned_only_when_every_prerequisite_exists() {
        let (g, q) = capable();
        let p = plan_gpu("virgl", true, 2048, &g, &q, true).unwrap();
        assert_eq!(p.mode, "virgl");
        assert!(p.args.contains(&"virtio-gpu-gl-pci".to_string()));
        assert_eq!(p.display.as_ref().unwrap()[1], "gtk,gl=on");
        assert!(p.args.contains(&"qemu-xhci".to_string()));
        // each prerequisite removed in turn must refuse an explicit request, with a reason
        let mut g1 = g.clone();
        g1.drm[0].render_accessible = false;
        assert!(plan_gpu("virgl", true, 2048, &g1, &q, true).unwrap_err().contains("render"));
        let mut q1 = q.clone();
        q1.devices.retain(|d| d != "virtio-gpu-gl-pci");
        assert!(plan_gpu("virgl", true, 2048, &g, &q1, true).unwrap_err().contains("virtio-gpu-gl-pci"));
        let mut g2 = g.clone();
        g2.drm.clear();
        assert!(plan_gpu("virgl", false, 2048, &g2, &q, false).is_err());
        let mut g3 = g.clone();
        g3.libs = GlLibs::default();
        assert!(plan_gpu("virgl", true, 2048, &g3, &q, true).unwrap_err().contains("OpenGL"));
    }

    #[test]
    fn auto_never_fakes_acceleration() {
        let (g, q) = capable();
        assert_eq!(plan_gpu("auto", true, 2048, &g, &q, true).unwrap().mode, "virgl");
        let none = GfxInfo::default();
        let p = plan_gpu("auto", true, 2048, &none, &q, true).unwrap();
        assert_eq!(p.mode, "2d");
        assert!(p.warnings.iter().any(|w| w.contains("no host GPU acceleration possible")));
        assert!(!p.args.contains(&"virtio-gpu-gl-pci".to_string()));
        // a virtual-only host GPU (we are inside a VM) is not acceleration either
        let mut nested = g.clone();
        nested.drm[0].driver = Some("virtio_gpu".into());
        assert_eq!(plan_gpu("auto", true, 2048, &nested, &q, true).unwrap().mode, "2d");
    }

    #[test]
    fn venus_needs_vulkan_and_new_qemu() {
        let (g, mut q) = capable();
        let p = plan_gpu("venus", true, 4096, &g, &q, true).unwrap();
        assert_eq!(p.mode, "venus");
        assert_eq!(p.machine_opts, ",memory-backend=armbox-mem");
        assert!(p.args.iter().any(|a| a.contains("venus=true") && a.contains("hostmem=2048M") && a.contains("blob=true")));
        assert!(p.args.iter().any(|a| a.starts_with("memory-backend-memfd") && a.contains("size=4096M")));
        q.version = Some((9, 0, 2));
        assert!(plan_gpu("venus", true, 4096, &g, &q, true).unwrap_err().contains("9.2"));
        let mut g2 = g.clone();
        g2.libs.vulkan_loader = false;
        let (_, q2) = capable();
        assert!(plan_gpu("venus", true, 4096, &g2, &q2, true).unwrap_err().contains("Vulkan"));
    }

    #[test]
    fn headless_uses_egl_headless_and_software_gl_is_flagged() {
        let (mut g, q) = capable();
        g.gl = Some(GlRenderer { renderer: "llvmpipe".into(), version: "4.5".into(), software: true });
        let p = plan_gpu("virgl", false, 1024, &g, &q, false).unwrap();
        assert_eq!(p.display.as_ref().unwrap()[1], "egl-headless");
        assert!(!p.args.contains(&"usb-tablet".to_string()));
        assert!(p.warnings.iter().any(|w| w.contains("SOFTWARE")));
    }

    #[test]
    fn simple_modes() {
        let (g, q) = capable();
        let p = plan_gpu("2d", true, 1024, &g, &q, true).unwrap();
        assert_eq!((p.mode, p.display.is_none()), ("2d", true));
        assert!(plan_gpu("2d", false, 1024, &g, &q, true).unwrap().display.is_some());
        assert_eq!(plan_gpu("none", true, 1024, &g, &q, true).unwrap().mode, "none");
        assert!(plan_gpu("passthrough", true, 1024, &g, &q, true).unwrap_err().contains("none|auto|2d|virgl|venus"));
    }
}

#[cfg(test)]
mod android_tests {
    use super::*;
    #[test]
    fn android_vendor_libs() {
        let d = std::env::temp_dir().join(format!("armbox-agl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("vendor/lib64/hw")).unwrap();
        std::fs::create_dir_all(d.join("vendor/lib64/egl")).unwrap();
        std::fs::write(d.join("vendor/lib64/hw/vulkan.adreno.so"), b"").unwrap();
        std::fs::write(d.join("vendor/lib64/hw/gralloc.x.so"), b"").unwrap();
        std::fs::write(d.join("vendor/lib64/egl/libGLESv2_adreno.so"), b"").unwrap();
        let mut v = android_gpu_libs(&d);
        v.sort();
        assert_eq!(v, vec!["vendor/lib64/egl/libGLESv2_adreno.so", "vendor/lib64/hw/vulkan.adreno.so"]);
        let g = detect_at(&d, false);
        assert!(g.notes.iter().any(|n| n.contains("Android vendor GPU libraries")));
        let _ = std::fs::remove_dir_all(&d);
    }
}
