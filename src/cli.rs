//! Command-line interface (no argument-parsing dependency).
use crate::backend;
use crate::image::{self, Verdict};
use crate::soc::HostInfo;
use crate::store::Store;
use crate::util::human;
use crate::vm::{self, BootOpts, CreateOpts};
use std::path::PathBuf;

const USAGE: &str = "ArmBox 0.8 - lightweight ARM Linux (AArch64, ARMv7/armhf, ARMv6, Raspberry Pi) guest manager

USAGE: armbox <command> [options]

  probe                     detect host SoC/CPU/RAM/GPU/KVM and backends
  doctor                    probe + diagnose what can boot on this machine
  inspect <file>            identify an image (ISO/IMG/RAW/QCOW2/VHD/VMDK/TAR*/ext/squashfs/erofs/btrfs/kernel):
                            architecture, filesystems, bootloader, container
  plan <file> [--arch A]    boot requirements + how this host could run it (native > KVM > lightweight >
                            emulation), backend ranking, CPU/RAM defaults, what is missing
  formats                   what is supported, and how each format was verified
  run <elf> [args...]       run a 32/64-bit ARM program: natively, via binfmt/qemu-user, or explain why not
  import <file> [--no-copy] store a read-only copy (or reference) + sha256
  create <name> --image <file> [options]
        --cpus N  --mem MB  --disk-gb N  --backend auto|qemu|crosvm
        --accel auto|kvm|tcg  --graphics  --cmdline STR  --initrd FILE
        --ssh-port P  --cpu-model M  --no-copy  --force
        --pi-machine auto|virt|raspi0|raspi1ap|raspi2b|raspi3ap|raspi3b
                                         (Raspberry Pi boards: TCG only, fixed CPU/RAM)
        --arch aarch64|armv7|armv6       override the detected guest architecture
        --kernel FILE [--dtb FILE]       boot a root-filesystem/disk image with an external kernel
        --vnc PORT                       show the guest screen on 127.0.0.1:PORT (VNC, PORT >= 5900) + virtio-gpu, keyboard, tablet
        --firmware-mode pflash|bios      (UEFI NVRAM persistence; default pflash)
  boot <name> [--dry-run] [--timeout SECS] [--until TEXT] [--backend B] [--accel A] [--verify]
        --verify  query vCPU/RAM from the VMM (QMP) and compare with the guest's own report
  diagnose [--backend B] [--json] [--no-boot] [--cpus N] [--mem MB] [--timeout S]
                            test the installed backends: capabilities, command-line validation,
                            beacon boot, CPU/RAM check, alternatives (cloud-hypervisor, firecracker, lkvm)
  bench exec [--mode native|kvm|tcg|all] [--iters N] [--runs N] [--pin CPU] [--json] [--backend B]
                            reproducible integer-workload benchmark: native vs KVM vs TCG (checksum-verified)
  bench [-n N] [--backend B] time-to-beacon and VMM memory over N runs (needs a working backend)
  beacon <out-file> [--crosvm]  write the tiny AArch64 self-test kernel (see docs/BACKENDS.md)
  hw                        SoC, board, CPU topology (big.LITTLE), KVM capabilities, execution priority per guest
  hwdb [id|text]            hardware compatibility database (documentation-based, not hardware-verified)
  compat                    this host vs the database: do prediction and live detection agree?
  gpu                       GPU / Vulkan / OpenGL inspection + what virtual GPU modes (virgl, venus) would do here
  storage [path]            filesystem and block-device class under a path; `bench io [--path DIR] [--mb N]` measures it
  monitor [--once] [--interval S] [--count N] [--vm NAME [--auto]]
                            temperature, throttling, memory pressure; --auto lets the governor balloon RAM / pin vCPUs
  bench integ [--mb N] [--json]   host-side throughput of sha256/base64/sparse copy/snapshot/export/import (verified)
  validate [--only ID[,ID]] [--json] [--backend B] [--timeout S]
                            staged hardware checks (KVM, ARMv6/v7/A64 beacons, virgl/venus cmdline, I/O profiles, balloon, big.LITTLE);
                            PASS/FAIL/SKIP with what is NOT proven; exit 1 on FAIL
  devices <vm> [--add-share PATH[:TAG][:ro] | --remove-share TAG] [--add-forward PROTO:HOST:GUEST | --remove-forward HOSTPORT]
                            [--agent on|off] [--clipboard on|off] [--usb on|off] [--add-usb-host VID:PID] [--audio MODE|off]
                            [--serial2 unix|tcp:PORT|off] [--display WxH|off] [--net user|none|bridge=BR|tap=IF] [--mac MAC|auto|off]
                            show/change guest-integration devices of a stopped VM (qemu backend, 'virt' machine for most)
  proot import|list|info|rm|run|check|which   run an ARM rootfs's userland without root through proot (not bundled; see docs)
  modes                     which of native / proot / qemu / pi can work on this machine
  net [--dns IP] [--timeout S]  test DNS + internet from this process (explains Android's missing INTERNET permission)
  pi info|plan FILE|up FILE [--vm]   Raspberry Pi mode: identify the board (KVM, power, temperature), plan the best
                            route for an OS file, run it (userland via proot, or a VM with --vm)
  guest <vm> ping|info|exec -- CMD|push HOST GUEST [--verify]|pull GUEST HOST   guest-agent client (needs agent on + qemu-guest-agent in the guest)
  snapshot <vm> create|list|restore|delete [NAME]   file-level snapshots of a STOPPED VM (sparse-aware)
  clone <vm> <new> [--ssh-port N]                   independent copy of a stopped VM
  export <vm> FILE [--no-image] [--config-only] [--gzip] / import-vm FILE [--name N] [--keep-devices]   portable archive, SHA-256 verified (--gzip needs the system gzip)
  backup <vm> [create|list|restore STAMP]           vm.conf backups
  suspend <vm> [--disk] / resume <vm> [--discard]   pause (QMP) or save RAM to disk (QEMU migration); needs a QMP socket
  tune <vm> [--mem MB] [--pin CPULIST | --unpin | --affinity auto|performance|efficiency|balanced] [--cpu-quota PCT]
                            adjust a RUNNING VM (balloon RAM, vCPU affinity, cgroup-v2 CPU quota); no option = status
        create also takes: --gpu none|auto|2d|virgl|venus  --io auto|safe|fast  --balloon | --no-balloon
                            --cpu-affinity none|auto|performance|efficiency|balanced (big.LITTLE hosts)
  list | show <name> | verify <name> | delete <name>
  version

Environment: ARMBOX_HOME, ARMBOX_QEMU, ARMBOX_QEMU_ARM, ARMBOX_QEMU_IMG, ARMBOX_CROSVM, ARMBOX_FIRMWARE,
             ARMBOX_BACKEND_ORDER (e.g. qemu,crosvm)
32-bit ARM guests (0.3) are generated but not verified against a real QEMU: see `armbox formats`.";

pub(crate) fn take(args: &mut Vec<String>, flag: &str) -> Result<Option<String>, String> {
    if let Some(i) = args.iter().position(|a| a == flag) {
        if i + 1 >= args.len() {
            return Err(format!("{} needs a value", flag));
        }
        let v = args.remove(i + 1);
        args.remove(i);
        return Ok(Some(v));
    }
    Ok(None)
}
pub(crate) fn flag(args: &mut Vec<String>, f: &str) -> bool {
    args.iter().position(|a| a == f).map(|i| args.remove(i)).is_some()
}
pub(crate) fn num<T: std::str::FromStr>(v: Option<String>, what: &str) -> Result<Option<T>, String> {
    v.map(|s| s.parse::<T>().map_err(|_| format!("{} must be a number", what))).transpose()
}

pub fn run(mut args: Vec<String>) -> i32 {
    if !args.is_empty() {
        args.remove(0);
    }
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
        println!("{}", USAGE);
        return 0;
    }
    let cmd = args.remove(0);
    let verbose = flag(&mut args, "--verbose");
    crate::log::init(None, verbose);
    match dispatch(&cmd, args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {}", e);
            1
        }
    }
}

fn dispatch(cmd: &str, mut a: Vec<String>) -> Result<i32, String> {
    match cmd {
        "version" | "--version" => {
            println!("armbox {}", crate::VERSION);
            Ok(0)
        }
        "probe" => {
            let host = HostInfo::detect();
            print!("{}", host);
            print!("{}", crate::plan::host_arm_section(&host));
            print_backends(&host);
            Ok(0)
        }
        "plan" => {
            let arch = take(&mut a, "--arch")?;
            let f = a.first().ok_or("plan needs a file")?;
            crate::plan::plan_cmd(f, arch.as_deref())
        }
        "formats" => {
            print!("{}", crate::plan::formats_text());
            Ok(0)
        }
        "run" => crate::plan::run_cmd(&a),
        "doctor" => doctor(),
        "hw" => crate::tune::hw_cmd(),
        "hwdb" => crate::tune::hwdb_cmd(&a),
        "compat" => crate::tune::compat_cmd(),
        "gpu" => crate::tune::gpu_cmd(),
        "storage" => crate::tune::storage_cmd(&a),
        "monitor" => crate::tune::monitor_cmd(&mut a),
        "tune" => crate::tune::tune_cmd(&mut a),
        "inspect" => {
            let f = a.first().ok_or("inspect needs a file")?;
            let ins = image::inspect(&PathBuf::from(f))?;
            print!("{}", ins);
            Ok(if ins.verdict == Verdict::Supported { 0 } else { 2 })
        }
        "import" => {
            let nocopy = flag(&mut a, "--no-copy");
            let f = a.first().ok_or("import needs a file")?;
            let r = Store::open()?.import(&PathBuf::from(f), !nocopy)?;
            println!("{}  {}  ({}, {})", r.sha256, r.path.display(), human(r.size), if r.copied { "copied, read-only" } else { "referenced, not copied" });
            Ok(0)
        }
        "create" => {
            let img = take(&mut a, "--image")?.ok_or("create needs --image <file>")?;
            let o = CreateOpts {
                image: PathBuf::from(img),
                cpus: num(take(&mut a, "--cpus")?, "--cpus")?,
                memory_mb: num(take(&mut a, "--mem")?, "--mem")?,
                disk_gb: num(take(&mut a, "--disk-gb")?, "--disk-gb")?,
                backend: take(&mut a, "--backend")?.unwrap_or_else(|| "auto".into()),
                accel: take(&mut a, "--accel")?.unwrap_or_else(|| "auto".into()),
                cmdline: take(&mut a, "--cmdline")?,
                initrd: take(&mut a, "--initrd")?.map(PathBuf::from),
                ssh_port: num(take(&mut a, "--ssh-port")?, "--ssh-port")?,
                cpu_model: take(&mut a, "--cpu-model")?,
                graphics: flag(&mut a, "--graphics"),
                force: flag(&mut a, "--force"),
                no_copy: flag(&mut a, "--no-copy"),
                pi_machine: take(&mut a, "--pi-machine")?.unwrap_or_else(|| "auto".into()),
                vnc: num(take(&mut a, "--vnc")?, "--vnc")?,
                firmware_mode: take(&mut a, "--firmware-mode")?,
                arch: take(&mut a, "--arch")?,
                kernel: take(&mut a, "--kernel")?.map(PathBuf::from),
                dtb: take(&mut a, "--dtb")?.map(PathBuf::from),
                gpu: take(&mut a, "--gpu")?,
                io: take(&mut a, "--io")?,
                cpu_affinity: take(&mut a, "--cpu-affinity")?,
                balloon: if flag(&mut a, "--no-balloon") { Some(false) } else if flag(&mut a, "--balloon") { Some(true) } else { None },
                name: a.first().cloned().ok_or("create needs a VM name")?,
            };
            let c = vm::create(&Store::open()?, &o)?;
            println!("created VM '{}': {} vCPU, {} MiB, boot={}, disk={}", c.name, c.cpus, c.memory_mb, c.boot_mode, c.disk.as_ref().map(|d| d.display().to_string()).unwrap_or("none".into()));
            println!("start it with: armbox boot {}", c.name);
            Ok(0)
        }
        "boot" => {
            let o = BootOpts {
                dry_run: flag(&mut a, "--dry-run"),
                timeout: num(take(&mut a, "--timeout")?, "--timeout")?,
                until: take(&mut a, "--until")?,
                backend: take(&mut a, "--backend")?,
                accel: take(&mut a, "--accel")?,
                verify: flag(&mut a, "--verify"),
                resume_from: None,
            };
            let name = a.first().ok_or("boot needs a VM name")?;
            let r = vm::boot(&Store::open()?, name, &o)?;
            if r.plan.accel == "tcg" {
                eprintln!("note: software emulation (TCG) in use - no hardware acceleration");
            }
            if o.dry_run {
                println!("{}", r.plan.command_line());
                return Ok(0);
            }
            print_boot_findings(&r);
            if let Some(m) = r.matched_at {
                println!("marker found after {:.2}s", m.as_secs_f64());
                return Ok(0);
            }
            if r.timed_out {
                println!("timed out after {:.2}s (marker not seen)", r.elapsed.as_secs_f64());
                return Ok(3);
            }
            Ok(r.exit_code.unwrap_or(1))
        }
        "diagnose" => {
            let o = crate::diag::DiagOpts {
                backend: take(&mut a, "--backend")?,
                no_boot: flag(&mut a, "--no-boot"),
                cpus: num(take(&mut a, "--cpus")?, "--cpus")?.unwrap_or(2),
                mem_mb: num(take(&mut a, "--mem")?, "--mem")?.unwrap_or(256),
                timeout_s: num(take(&mut a, "--timeout")?, "--timeout")?,
            };
            let json = flag(&mut a, "--json");
            let r = crate::diag::diagnose(&o)?;
            if json {
                println!("{}", r.to_json());
            } else {
                print!("{}", r.to_text());
            }
            Ok(if r.any_ready() { 0 } else { 1 })
        }
        "validate" => crate::validate::validate_cmd(&mut a),
        "snapshot" => crate::vmops::snapshot_cmd(&a),
        "clone" => crate::vmops::clone_cmd(&mut a),
        "export" => crate::vmops::export_cmd(&mut a),
        "import-vm" => crate::vmops::import_vm_cmd(&mut a),
        "backup" => crate::vmops::backup_cmd(&a),
        "suspend" => crate::vmops::suspend_cmd(&mut a),
        "resume" => crate::vmops::resume_cmd(&mut a),
        "devices" => crate::integ::devices_cmd(&mut a),
        "guest" => crate::qga::guest_cmd(&mut a),
        "proot" => crate::proot::proot_cmd(&mut a),
        "modes" => crate::proot::modes_cmd(),
        "pi" => crate::pi::pi_cmd(&mut a),
        "net" => crate::net::net_cmd(&mut a),
        "bench" if a.first().map(|x| x == "exec").unwrap_or(false) => {
            a.remove(0);
            crate::tune::bench_exec_cmd(&mut a)
        }
        "bench" if a.first().map(|x| x == "integ").unwrap_or(false) => {
            a.remove(0);
            crate::vmops::bench_integ_cmd(&mut a)
        }
        "bench" if a.first().map(|x| x == "io").unwrap_or(false) => {
            a.remove(0);
            crate::tune::bench_io_cmd(&mut a)
        }
        "bench" => {
            let n: usize = num(take(&mut a, "-n")?, "-n")?.unwrap_or(5);
            let r = crate::diag::bench(n.max(1), take(&mut a, "--backend")?.as_deref())?;
            print!("{}", r.to_text());
            Ok(0)
        }
        "beacon" => {
            let cv = flag(&mut a, "--crosvm");
            let out = a.first().ok_or("beacon needs an output file")?;
            let target = if cv { crate::beacon::Target::crosvm(256) } else { crate::beacon::Target::qemu_virt(256) };
            std::fs::write(out, crate::beacon::build(&target)).map_err(|e| e.to_string())?;
            println!("wrote {} ({} bytes, target {}; RAM probe assumes 256 MiB)", out, std::fs::metadata(out).map(|m| m.len()).unwrap_or(0), if cv { "crosvm" } else { "qemu virt" });
            Ok(0)
        }
        "list" => {
            let s = Store::open()?;
            for n in s.list_vms() {
                match vm::load(&s, &n) {
                    Ok(c) => println!("{:<20} {} vCPU {:>6} MiB  {}  backend={}", n, c.cpus, c.memory_mb, c.boot_mode, c.backend),
                    Err(e) => println!("{:<20} (broken: {})", n, e),
                }
            }
            Ok(0)
        }
        "show" => {
            let s = Store::open()?;
            let n = a.first().ok_or("show needs a VM name")?;
            print!("{}", vm::load(&s, n)?.to_text());
            Ok(0)
        }
        "verify" => {
            let s = Store::open()?;
            let n = a.first().ok_or("verify needs a VM name")?;
            if vm::verify(&s, n)? {
                println!("OK: imported image matches recorded sha256");
                Ok(0)
            } else {
                println!("MISMATCH: image differs from the recorded sha256");
                Ok(1)
            }
        }
        "delete" => {
            let n = a.first().ok_or("delete needs a VM name")?;
            Store::open()?.delete_vm(n)?;
            Ok(0)
        }
        other => Err(format!("unknown command '{}' (try `armbox help`)", other)),
    }
}

fn print_boot_findings(r: &vm::BootReport) {
    use crate::guestlog::Sev;
    if let Some(g) = &r.guest {
        if g.kernel_version.is_some() || g.cpus.is_some() || g.mem_total_kb.is_some() {
            println!(
                "guest saw: kernel {} | {} CPUs | {} MiB RAM{}",
                g.kernel_version.as_deref().unwrap_or("?"),
                g.cpus.map(|c| c.to_string()).unwrap_or("?".into()),
                g.mem_total_kb.map(|k| (k / 1024).to_string()).unwrap_or("?".into()),
                g.cpu_model.as_ref().map(|m| format!(" | {}", m)).unwrap_or_default()
            );
        }
    }
    if let Some(q) = &r.qmp {
        println!("VMM (QMP) says: {} vCPUs | {} MiB base memory | kvm={}", q.cpus, q.base_memory.map(|m| (m >> 20).to_string()).unwrap_or("?".into()), q.kvm_enabled.map(|k| k.to_string()).unwrap_or("?".into()));
    }
    if let Some(e) = &r.qmp_error {
        println!("QMP check failed: {}", e);
    }
    if r.qmp.is_some() || r.guest.as_ref().map(|g| g.cpus.is_some() || g.mem_total_kb.is_some()).unwrap_or(false) {
        if r.resource_mismatch.is_empty() {
            println!("CPU/RAM check: consistent with the configuration");
        } else {
            for m in &r.resource_mismatch {
                println!("CPU/RAM MISMATCH: {}", m);
            }
        }
    }
    for f in &r.findings {
        let tag = match f.sev {
            Sev::Error => "ERROR",
            Sev::Warn => "warn ",
            Sev::Info => "info ",
        };
        println!("[{}] {}: {}", tag, f.code, f.message);
        if let Some(h) = &f.hint {
            println!("        hint: {}", h);
        }
    }
}

fn print_backends(host: &HostInfo) {
    println!("\nBackends:");
    for b in backend::all() {
        let st = b.probe(host);
        println!(
            "  {:<7} {}{}{}",
            st.name,
            if st.available() { "AVAILABLE" } else { "unavailable" },
            st.version.as_ref().map(|v| format!("  {}", v)).unwrap_or_default(),
            if st.binary.is_some() { format!("  [accel: {}]", st.usable_accel.join(",")) } else { String::new() }
        );
        for n in &st.notes {
            println!("          - {}", n);
        }
    }
}

fn doctor() -> Result<i32, String> {
    let host = HostInfo::detect();
    print!("{}", host);
    print_backends(&host);
    println!("\nFirmware    : {}", backend::qemu::find_firmware().map(|p| p.display().to_string()).unwrap_or("not found (UEFI/ISO boots unavailable)".into()));
    let store = Store::open()?;
    println!("Storage     : {}", store.root.display());
    println!("\nDiagnosis:");
    let mut any = false;
    for b in backend::all() {
        let st = b.probe(&host);
        if st.available() {
            any = true;
            println!("  OK   {} can launch AArch64 guests ({})", st.name, st.usable_accel.join("/"));
        }
    }
    if !any {
        println!("  FAIL no virtualization backend is usable. Install qemu-system-arm (qemu-system-aarch64).");
        return Ok(1);
    }
    Ok(0)
}
