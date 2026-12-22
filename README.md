# ArmBox 0.4 - SoC integration & hardware acceleration

(Sections below for 0.2 / 0.3 are kept; 0.4 is documented at the end: [ArmBox 0.4](#armbox-04--soc-integration--hardware-acceleration).)

# ArmBox 0.2 - Backend & Boot Reliability

Lightweight, standalone **ARM64 (AArch64) Linux guest** manager written in Rust with **zero external crates**
(std only; ~690 KiB release binary). It inspects Linux ISO/IMG images, detects host SoC/CPU/RAM/GPU/KVM,
chooses a real boot path, creates VMs and launches them through a pluggable virtualization backend.
ARM32 is rejected by design.

## What 0.2 adds (and what is verified)

0.2 makes backends and boot paths **diagnosable and checkable**, because the dev sandbox has **no ARM64 hardware,
no QEMU, no crosvm, no `/dev/kvm` and no network**. Everything below was compiled and tested; "verified" says how.

| 0.2 item | State | Verified how |
|---|---|---|
| Beacon: 276-byte bare-metal AArch64 kernel that prints on the UART and probes the last 8 bytes of guest RAM | Implemented | Machine code disassembled with `llvm-mc` (`scripts/verify-beacon.sh`, unit test cross-checks every instruction). **Never executed on a CPU/emulator** |
| `armbox diagnose [--json]`: binary, capabilities (`-machine/-cpu/-device help`), UEFI firmware, command line validated by starting QEMU paused (`-S`), vCPU/RAM read back over QMP, real beacon boot, alternatives probe | Implemented | Logic tested against a **protocol fake** of QEMU (`tests/fake/fake_qemu.py`, not QEMU). Real QEMU/crosvm: **NOT run** |
| `boot --verify`: VMM (QMP) vCPU/RAM vs config vs what the guest kernel prints; mismatches flagged | Implemented | Fake only |
| Guest-log analyzer: root-disk-missing, panic, UEFI shell, no init... with hints; kernel/CPU/RAM extraction | Implemented | Unit tests on log text written from known kernel message formats |
| UEFI: persistent NVRAM via pflash (code RO + per-VM vars), firmware sanity check (rejects x86 OVMF), `firmware_mode=bios` keeps the 0.1 behaviour | Implemented | File handling unit-tested; QEMU acceptance of the pflash flags **not run** |
| Pi OS: `--pi-machine auto\|virt\|raspi3b`: virtio-blk heuristic on the kernel, device-tree extraction, QEMU `raspi3b` profile (TCG, fixed 4 CPU / 1 GiB, SD image padded to a power of 2, both UARTs captured, `usb-net`) | Implemented | Plan/cmdline logic tested. **No Pi OS image has been booted** |
| Kernel handling: arm64 Image header notes (page size, text_offset, image_size), initramfs type, cmdline lint | Implemented | Unit tests |
| crosvm: command line adapted to the installed binary's `crosvm run --help` (`--block`/`--disk`, required flags, sandbox) | Implemented | Unit-tested on help text; **real crosvm never run** |
| Preflight CPU/RAM checks (host RAM, KVM max vCPUs, GICv2 8-CPU note); KVM API version must be 12 | Implemented | Unit tests |
| `armbox bench`: time-to-beacon and VMM VmRSS/VmHWM | Implemented | Machinery runs against the fake; **no real numbers exist yet** |
| Lighter KVM alternatives (Cloud Hypervisor, Firecracker, kvmtool) | Evaluated from documentation only | [docs/BACKENDS.md](docs/BACKENDS.md); none installed or run |
| Actual ARM64 Linux guest boot, KVM, GPU | **NOT verified** (GPU/GUI are out of scope for 0.2) | Run `scripts/diagnose-on-arm64.sh` on an ARM64 machine |

All 0.1 functionality is retained (old `vm.conf` files still parse; `plan()` unchanged). One deliberate behaviour change:
UEFI guests now use pflash instead of `-bios` by default (`--firmware-mode bios` restores 0.1).

## Build

```sh
cargo build --release          # Rust >= 1.75; no network needed (no dependencies)
cargo test                     # 54 tests (+1 ignored sample exporter)
./target/release/armbox help
```
Runtime requirements: `qemu-system-aarch64` (QEMU >= 7.0 recommended). For ISO / UEFI guests also AArch64 UEFI
firmware (Debian/Ubuntu: `qemu-efi-aarch64`; Fedora: `edk2-aarch64`; override with `ARMBOX_FIRMWARE`).
Optional: `qemu-img` (storage-saving qcow2 overlays), `crosvm` (opt-in backend).

## Use

```sh
armbox doctor                                    # what can run here?
armbox probe                                     # SoC/CPU/RAM/GPU/KVM + backends
armbox inspect 2024-raspios-arm64.img            # exit 0 = supported AArch64, 2 = rejected/unknown
armbox create pi --image 2024-raspios-arm64.img --mem 2048 --cpus 4 --ssh-port 2222
armbox boot pi                                   # console on stdio; Ctrl-A X quits QEMU
armbox create ubu --image ubuntu-24.04-arm64.iso --disk-gb 32   # install flow: ISO + blank sparse disk
armbox boot pi --dry-run                         # print the exact backend command
armbox boot pi --until "login:" --timeout 300    # automation / boot-time measurement
armbox diagnose                                  # test the backends (run it on your ARM64 machine)
armbox diagnose --json --no-boot                 # machine-readable, no guest launch
armbox boot pi --until "login:" --timeout 300 --verify   # + check vCPU/RAM over QMP
armbox create pi3 --image raspios.img --pi-machine raspi3b   # force the Pi 3 emulation profile
armbox bench -n 5                                # time-to-beacon + VMM memory
armbox list | show NAME | verify NAME | delete NAME
```
Files live in `$ARMBOX_HOME` (default `~/.armbox`): `images/` (read-only imports named `<sha12>-<file>`),
`vms/<name>/{vm.conf,armbox.log,serial.log,disk.*,kernel,inspection.txt}`.
Env overrides: `ARMBOX_QEMU`, `ARMBOX_QEMU_IMG`, `ARMBOX_CROSVM`, `ARMBOX_FIRMWARE`.

### Behaviour guarantees
* **Originals preserved**: sources are only read; a read-only copy (or `--no-copy` reference) is stored with SHA-256;
  VMs write to their own overlay/copy; `armbox verify` re-hashes. (Tested: sha256 and mtime unchanged.)
* **No faked acceleration**: KVM is used only if the host is AArch64 *and* `/dev/kvm` is usable *and* the backend
  supports it. Otherwise `auto` falls back to QEMU TCG with a warning; `--accel kvm` is an error. An x86 host with
  `/dev/kvm` is correctly *not* treated as able to accelerate an AArch64 guest.
* **No unsupported guests**: x86 / ARM32 images are rejected at `create` with the evidence shown by `inspect`.
* Unknown/unverifiable images (qcow2, gzip kernels, bare filesystems) require `--force`.

## Test results (this environment: x86_64, 2 cores, no /dev/kvm, no qemu, no crosvm, no ARM64 hardware, no network)

`cargo test`: **54 passed, 0 failed, 1 ignored** (39 unit, 4 backend command-line, 1 diagnostics-vs-fake, 9 image
inspection, 1 end-to-end lifecycle). `cargo clippy --all-targets`: 0 warnings. 0.1's 24 tests are all still present; the
only edit to them is the deliberate `-bios` -> pflash assertion and a plausible firmware stub (0.2 validates firmware).

`armbox diagnose` run here, honestly: both backends **FAIL** at "binary not found", everything after is SKIP, exit 1.
With the protocol fake it correctly reports PASS / FAIL for: healthy, RAM mismatch, KVM failure, rejected option,
missing machine type, silent guest (timeout), absent binary, `--no-boot`.

**Not tested (cannot be, here):** a real guest booting (any OS, any backend); real QEMU accepting the generated command
lines (incl. pflash, raspi3b, QMP `-S`); crosvm; KVM; the beacon executing; the UART addresses assumed for QEMU virt
(0x09000000) and crosvm (0x3f8); the Pi virtio heuristic against real Pi kernels; GPU detection on SoC hardware.

## Benchmarks (x86_64 sandbox, release build, process-spawn included)

| Operation | Result |
|---|---|
| `armbox version` startup | 1.35 ms (0.1 measured 0.92 ms with a different loop; same order of magnitude) |
| `armbox probe` | 1.18 ms |
| `armbox diagnose` (no backends installed) | 1.3 ms, peak RSS 13.3 MiB |
| Binary size | 708 KB (0.1: 579 KB) - still no crates |

0.1 figures (inspect ~1 ms independent of image size, import+SHA-256 ~255 MiB/s) were not re-measured. **No guest boot-time,
emulation-speed or VMM-overhead benchmark exists**: `armbox bench` and `scripts/diagnose-on-arm64.sh` produce them on a machine
that has a backend.

## Backend selection
QEMU (`-machine virt -nodefaults`, virtio only; `raspi3b` for Pi kernels without virtio) is the default; crosvm is opt-in. Rationale and the evaluation of
Firecracker, Cloud Hypervisor, kvmtool and a native KVM VMM: [docs/BACKENDS.md](docs/BACKENDS.md). Architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Known limitations
1. **Real boot unverified** (see above). On your ARM64 machine: `scripts/diagnose-on-arm64.sh`, then `scripts/boot-smoke.sh <image>`.
2. **Stock Raspberry Pi kernels may not boot on QEMU `virt`**: they must contain virtio-blk/PCI drivers built in
   (not modules). Whether current Pi OS kernels do could not be confirmed, so 0.2 only *guesses* from strings in the
   kernel (`kernel_virtio` in vm.conf) and falls back to the `raspi3b` machine (TCG only, 4 CPU / 1 GiB, Pi 3 hardware
   model; reports exist of QEMU `raspi4b` lacking input/MSI so it is not offered). Which UART a Pi OS kernel uses on
   raspi3b is unverified, so both are enabled and captured. Pi-specific hardware (VideoCore, GPIO, Pi DTB) is not emulated; ArmBox boots the
   Pi *userland* on a generic `virt` machine. Pi first-boot resize scripts / `userconf` flows are untested.
3. No host GPU acceleration or passthrough (`--graphics` = software virtio-gpu). Detection of host GPUs is informational.
4. UEFI variables persist in `efi-vars.fd` (pflash). Firmware images that are not 64 MiB are padded into a sparse per-VM copy; untested with real edk2.
5. Inspection limits: qcow2/vmdk/vhd contents, compressed images (.xz/.gz/.zip - decompress first), FAT12/16 file
   listing, ext4 file reads (distro/version inside root fs not read), Joliet/Rock-Ridge-only ISO names. Distro detection is
   heuristic (`.disk/info`, volume label).
6. crosvm backend: adapted to `--help` but never run; raw disks + direct kernel only; no networking; may need `--disable-sandbox` (added automatically only if `/var/empty` is missing).
7. No Java/Android interface in 0.1: the brief prioritises boot functionality over UI and there is nothing for a UI
   to drive until a real boot is verified. The `cli` layer is a thin front-end over the library (`armbox::vm`, `armbox::image`)
   so a JNI/Java shell can be added in a later version. No C code was necessary: the only low-level call (KVM `ioctl`)
   goes through libc FFI in `src/sys.rs`.
8. Linux/Android hosts only (uses `/proc`, `/sys`, Unix file APIs). No snapshots, no live resize, no USB/PCI passthrough.
9. CPU model defaults: `host` under KVM, `cortex-a72` under TCG (override `--cpu-model`; `max` is slower under TCG).

## ArmBox 0.3 — universal ARM compatibility

New: ARMv6/ARMv7/AArch64 guests, Raspberry Pi boards (raspi0/1ap/2b/3ap/3b), image formats qcow2/VHD/VMDK/tar(.gz/.xz/.bz2)/ext/squashfs/erofs/btrfs, bootloader detection, `plan`, `formats`, `run`, `--arch/--kernel/--dtb`, CPU/RAM policy, backend ranking.
Run `armbox formats` for the honest support matrix (what was verified with real tools vs synthetic data).
Limits: no guest was booted on real QEMU/KVM/ARM hardware; VHDX contents unreadable; xz/bzip2/zstd need the system tool; ext/squashfs/erofs/btrfs contents are not read; no cgroup enforcement; no Java/C code was needed or written.

### 0.3.1 — content readers
ext2/3/4, FAT12/16/32, SquashFS (gzip/xz/zstd), EROFS (uncompressed), Btrfs (single device) and VHDX are now read inside, not only detected: distro, architecture (from ELF), /boot kernels/initramfs and bootloader files are found, and `create` boots a disk with the kernel it finds in /boot. Verified with real tools only for ext*; the rest use synthetic writers (see `armbox formats`).


## ArmBox 0.4 — SoC integration & hardware acceleration

New commands: `hw`, `hwdb [id|text]`, `compat`, `gpu`, `storage [path]`, `bench io`, `monitor`, `tune`.
New `create` options: `--gpu none|auto|2d|virgl|venus`, `--io auto|safe|fast`, `--balloon | --no-balloon`.
New optional `vm.conf` keys: `gpu`, `io`, `balloon`. **A 0.1-0.3 `vm.conf` without them behaves exactly as before**
(`gpu=2d`, `io=safe`, `balloon=false`; the QEMU command line is unchanged, checked by a test).
New VMs default to `io=auto`, `balloon=true` (on `virt`), `gpu=2d`.

| # | Feature | Where | What is verified here (x86_64 host, no KVM/QEMU/Arm hardware) |
|---|---|---|---|
| 1 | SoC / board detection | `hw.rs`, `hwdb.rs` | DT model/compatible, Pi revision codes, Android build.prop parsing — against synthetic `/proc` & `/sys` trees. No real Arm board. |
| 2 | CPU topology + virtualization capability | `hw.rs`, `sys.rs`, `c/armbox_hw.c` | Clusters/big.LITTLE/SMT/offline cores from synthetic sysfs. KVM probe: both the C shim and the Rust fallback run and are checked to agree on `/dev/null` and a missing device. **`/dev/kvm` itself was never exercised** (absent). |
| 3 | GPU detection + Vulkan/OpenGL inspection | `gfx.rs` | DRM nodes, Vulkan ICD JSON, EGL/GL/Vulkan libraries, `vulkaninfo`/`glxinfo` output parsers — fixtures only. The real host has no GPU. |
| 4 | Native execution first | `exec.rs`, `hw::ladder` | Unchanged 0.3 ranking native > KVM > lightweight > emulation, now printed per guest arch by `armbox hw`. |
| 5 | KVM where supported | `backend::kvm_for_guest` | 32-bit guest decision now uses the kernel's `KVM_CAP_ARM_EL1_32BIT` instead of the core-name table when KVM answers (interpretation unit-tested; never queried from a real KVM). |
| 6 | Dynamic CPU/RAM management | `monitor.rs`, `tune.rs` | Governor decisions (pure, unit-tested); balloon exchange against a **fake QMP server**; vCPU pinning on a **real process** whose threads are named like QEMU's (kernel-confirmed). cgroup-v2 CPU quota: code only, host is cgroup v1 — **unverified**. Effect on a real guest: unverified. |
| 7 | GPU acceleration via virtual graphics | `gfx.rs`, `qemu.rs` | Planning logic + refusal reasons tested. virgl/venus command lines follow QEMU docs and have **never run**. `auto` falls back to plain 2D when any prerequisite is missing. |
| 8 | Storage I/O optimisation | `storage.rs` | Mount/device classification from fixtures; safe-policy rules tested (never `cache=none` on tmpfs/vfat/NFS); `io=safe` is byte-identical to 0.3. `bench io` is real and measured on this host (see below). QEMU options generated, not run. |
| 9 | Thermal & memory-pressure monitoring | `monitor.rs` | Parsers (thermal zones, cpufreq caps, PSI, meminfo, Pi `get_throttled`) on fixtures; live `monitor --once` reads this host (no thermal zone here). |
| 10 | Hardware compatibility DB | `hwdb.rs` | 14 entries from vendor/kernel docs, **none verified on hardware**; `armbox compat` compares the prediction with the live kernel answer and trusts the kernel. |

### Honest limits
* No physical GPU passthrough exists or is planned; acceleration is only virtio-gpu (virgl/venus) on the host render node.
* ARMv6/ARMv7 hosts: native userland yes; KVM no (Linux ≥ 5.7 has no 32-bit ARM KVM). A 32-bit host that still exposes `/dev/kvm` is reported by `armbox hw` but ArmBox does not drive it.
* crosvm has no graphics/balloon support in ArmBox (nothing untested is emitted for it).
* The C shim is optional: `build.rs` compiles it only with a native C compiler + `ar`; otherwise the pure-Rust fallback is used (`ARMBOX_NO_C=1` forces that). Both paths pass the same tests. It was not cross-compiled for 32-bit Arm here (no target installed). 32-bit builds without the shim cannot evict the page cache in `bench io` and say so.
* **No Java / Android code was written**; Android is only recognised (build.prop) and described in the database.
* Not run on any Arm hardware: no benchmark of KVM/native speed exists. Only this x86 host was benchmarked.

### Benchmarks (x86_64 sandbox, release build — NOT Arm hardware)
`armbox hw`: ~1 ms. `armbox bench io --mb 256` on the sandbox's virtio disk: sequential write 2035 MiB/s (fsync), read 3309 MiB/s,
4K random read ~41k IOPS (p50 24 µs, p99 39 µs). Release binary 1.2 MB.

### Test totals
143 tests pass (also with `ARMBOX_NO_C=1`), `cargo clippy --all-targets` 0 warnings.

## ArmBox 0.5 — hardware validation & optimization

0.5 adds no new feature families. It adds the tooling to *prove* 0.4's claims on real hardware, fixes 0.4 bugs, and
improves balloon, big.LITTLE and Android handling. **None of the hardware behaviour could be validated in the
development sandbox** (x86_64, no /dev/kvm, no QEMU, no ARM hardware, no Android). What was run, and where:

| Area | Status in 0.5 | Evidence |
|---|---|---|
| `armbox validate` (KVM, ARMv6/v7/A64 beacons, virgl/venus, I/O profiles, balloon, big.LITTLE) | **Tooling tested, hardware results NOT obtained.** Plumbing tested against a protocol fake that executes no guest code; on the dev host every hardware check is SKIP with a reason | `tests/hw05.rs` |
| KVM acceleration | **Unvalidated.** `validate` confirms the accelerator through QMP `query-kvm`; never substitutes TCG | run `armbox validate` on your device |
| ARMv6 / ARMv7 / ARM64 guests | **Simulated.** Bare-metal beacons (A32/A64) verified by llvm-mc encodings and instruction interpreters; never run on a real VMM | `beacon32`, `bench` unit tests |
| virgl / venus | **Command-line only.** `validate` proves QEMU accepts the options; guest rendering is not tested | `validate gpu.*` limits text |
| Storage profiles | `bench io` runs for real on the host (tested here); profile effect inside a guest is unmeasured | `bench io`, `validate storage.profiles` |
| Balloon manager | Decision logic unit-tested; QMP exchange tested against a fake; effect on a real guest untested | `monitor::tests`, `qmp::tests` |
| big.LITTLE pinning | Placement planning unit-tested; real thread pinning tested on this host (homogeneous); benefit unmeasured | `monitor::tests` |
| Android | Fixture-tested only (store location, getprop parsing path, vendor GPU libs). **No Java/Android app exists**; /dev/kvm is normally closed to apps by SELinux | `store`, `gfx` tests |
| Unsupported | GPU passthrough, crosvm graphics/balloon, KVM on 32-bit hosts, 32-bit ARM cross-compile of the C shim | — |

### New commands and options
- `armbox validate [--only ID[,ID]] [--json] [--backend B] [--timeout S]` — PASS / FAIL / SKIP per check; every PASS
  prints what it does *not* prove; exit 1 on FAIL. Ids: `kvm.host`, `guest.{aarch64.virt,armv7.virt,armv7.raspi2b,armv6.raspi0}.{tcg,kvm}`, `gpu.virgl`, `gpu.venus`, `storage.profiles`, `balloon.qmp`, `affinity.biglittle`, `env.android`.
- `armbox bench exec [--mode native|kvm|tcg|all] [--iters N] [--runs N] [--pin CPU] [--backend B] [--json]` —
  reproducible xorshift64 workload with a fixed seed and a checksum verified against an independent reference
  (native: in-process; guests: a bare-metal AArch64 kernel timed with CNTVCT, run under QEMU). Reports median and
  spread over repeated runs plus host/governor/temperature, never falls back from KVM to TCG.
- `create --cpu-affinity none|auto|performance|efficiency|balanced` (config key `cpu_affinity`, default `none`);
  `tune <vm> --affinity POLICY` pins vCPU i to one core using exact thread ids from QMP `query-cpus-fast`.
  No effect on homogeneous CPUs.

### Improvements and fixes
- Balloon manager: follows guest memory statistics (virtio-balloon stats, device id `armbox-balloon`; VMs created
  by 0.4 lack the id and keep host-pressure-only behaviour). Rate-limited, steps ≤ 20% of configured RAM, floor
  at 25%, never shrinks a guest that has < 10% available, waits for the previous request to be honoured.
- 0.4 bugs fixed: QMP socket fallback path depended on the pid (`tune` in another process could not find it);
  stale `run.pid` could match an unrelated process (VM name now must appear in its command line); thermal
  hysteresis was 15% (now 5 °C absolute); `tune --unpin` used the caller's mask instead of all online CPUs;
  `bench io` left its directory behind.
- Android: store location without HOME (`$PREFIX/../home`, `$TMPDIR`, `/data/local/tmp/armbox`), `getprop`
  fallback when build.prop is unreadable, vendor Vulkan/GLES library detection, SELinux hint for /dev/kvm.

### Running the validation on your hardware
```
armbox validate            # human-readable
armbox validate --json     # machine-readable, share this with results
armbox bench exec --mode all --json --pin 2
```
Backward compatibility: every 0.1–0.4 command, `vm.conf` file and default is unchanged; new keys are optional.

## ArmBox 0.6 — guest integration & advanced virtualization

**Status key:** *tested* = executed here with real code on this x86 host; *simulated* = exercised against a protocol
fake / stub (`tests/fake/fake_qemu.py`, `fake_qga.py`, stub QEMU scripts) that executes no guest code;
*unvalidated* = command line / protocol implemented from documentation, never run against a real QEMU or guest;
*unsupported* = refused with an error. The development host has no QEMU, KVM, ARM hardware, guest or Android, so
**no 0.6 device has been seen working inside a real guest.** `armbox validate` (new check `integ.devices`) is how you
confirm QEMU at least accepts the device set on your hardware.

| Feature | Command | Status |
|---|---|---|
| Shared folders (9p, both directions) | `devices --add-share PATH[:TAG][:ro]` | command line planned+gated, *unvalidated*; guest mounts with `mount -t 9p -o trans=virtio,version=9p2000.L TAG /mnt`. virtiofs: *unsupported* |
| Guest agent channel + info | `devices --agent on`, `guest <vm> info` | client *simulated* (fake QGA, 15 integration tests); real `qemu-guest-agent` *unvalidated* |
| File transfer host↔guest | `guest <vm> push/pull [--verify]` | via agent; chunked base64, bit-exact round trip *simulated*; `--verify` runs `sha256sum` in the guest |
| Command execution in guest | `guest <vm> exec -- /path ARGS` | *simulated* |
| Clipboard | `devices --clipboard on` | SPICE vdagent command line only, *unvalidated*; needs spice-vdagent in the guest **and** a SPICE client (ArmBox ships none). Refused without graphics or SPICE-less QEMU |
| USB | `devices --usb on`, `--add-usb-host VID:PID` | xHCI + kbd/tablet + usb-host args, *unvalidated*; host passthrough needs libusb-enabled QEMU and device permissions |
| Audio | `devices --audio null\|alsa\|pa\|pipewire\|sdl\|wav` | Intel-HDA + hda-duplex, *unvalidated* |
| Extra serial channel | `devices --serial2 unix\|tcp:PORT` | virtio-console (`/dev/hvc0`), loopback-only TCP, *unvalidated* |
| NAT + port forwarding | `devices --add-forward tcp:8080:80` (bind 127.0.0.1 by default) | command line tested; real traffic *unvalidated* |
| Bridged / tap networking | `devices --net bridge=BR` / `tap=IF` | command line only; needs qemu-bridge-helper permissions or a prepared tap, *unvalidated* |
| Display size | `devices --display WxH` | initial virtio-gpu `xres/yres`. **Runtime (dynamic) resolution change: not implemented / unsupported** |
| VirGL / Venus | `create`/config `gpu = virgl\|venus` (0.4) | unchanged from 0.4; command-line acceptance checkable with `validate`; guest rendering *unvalidated* |
| Snapshot | `snapshot <vm> create\|list\|restore\|delete` | *tested*: file-level, sparse-aware, bit-exact restore, stopped VMs only. **No live snapshots** |
| Clone | `clone <vm> <new> [--ssh-port N]` | *tested*: independent disk, paths rewritten, colliding ports/MAC dropped |
| Export / import | `export <vm> FILE`, `import-vm FILE [--name N]` | *tested*: ustar archive, SHA-256 verified, corruption/traversal/truncation rejected, readable by GNU tar. Uncompressed; qcow2 overlay rebase needs qemu-img (*unvalidated*) |
| Config backup | `backup <vm> create\|list\|restore STAMP` | *tested* |
| Suspend / resume | `suspend <vm> [--disk]`, `resume <vm> [--discard]` | pause/continue and migrate-to-file QMP exchange *simulated*; real RAM save/restore *unvalidated*. Needs a QMP socket (`devices --qmp on` or balloon) |
| Benchmarks | `bench integ [--mb N] [--json]` | *tested*: host-side sha256/base64/sparse copy/snapshot/export/import throughput, each verified. Guest-side 9p/virtio/agent speed is **not** measured |
| Java | `java/org/armbox/ArmBoxClient.java` | thin process client (java.base only), *tested* on a desktop JVM against the real binary; **not tested on Android**, no Android app/service |
| C | — | no new C was needed; the 0.4 shim is unchanged |

**Machines and backends.** All device features need the QEMU backend and the `virt` machine (AArch64 and ARMv7
guests). Raspberry Pi machines (ARMv6 `raspi0/1ap`, ARMv7 `raspi2b`, `raspi3*`) have no virtio/PCI bus: shares, agent,
clipboard, USB, audio, serial2 and display size are refused there; only NAT forwards, MAC and bridge/tap apply (via
usb-net). The crosvm backend refuses every 0.6 feature. ARMv6 guests therefore get no guest-integration devices.

**Compatibility.** Every key is optional; a VM without 0.6 keys produces the same QEMU command line as 0.5 and its
`vm.conf` is written back unchanged (tested). Existing commands are unchanged.

**Known limitations.** Snapshots/clone/export need a stopped VM. Export is uncompressed and not sparse in the
archive. A guest cloned from another keeps its hostname, machine-id and SSH host keys. `suspend --disk` is only valid
for the same QEMU version, `vm.conf` and untouched disk (guarded by a config hash and disk size/mtime; the state file
is single-use). Port forwards need `net = user`. Listening on `0.0.0.0` must be requested explicitly.

## ArmBox 0.6.1 — Android front end (installed on a phone; runs `version`)
`android/` contains a Gradle project (Java) for a debug APK that bundles the native binary and shows `hw`, `validate`,
`bench integ` etc. It was **never built** (no Android SDK/NDK/Rust Android targets here): see `android/README.md`.

## ArmBox 0.6.2 — fixes and Android report

Changed:
- **Import safety (tested):** `import-vm` refuses an archive whose `vm.conf` points disk/cdrom/kernel/initrd/dtb/firmware at a host path outside the archive. Shared folders and USB passthrough from an archive are dropped by default (`--keep-devices` keeps them).
- **gzip (tested, needs system `gzip`):** `export VM out.armbox.gz --gzip`; `import-vm` auto-detects gzip; truncated/corrupt streams are rejected and leave no staging directory.
- **Robustness (tested):** 150 randomly corrupted archives: import returns errors, never panics.
- **resume:** the saved state file is only consumed after QEMU actually launched (before, a failed launch lost it). Simulated (fake QEMU), not tested with a real guest.
- **clone:** the SSH-port note is only printed when the source had an SSH port.
- **Android app:** diagnostics, "Full report", Share/Copy (see `android/README.md`).

Still unsupported: dynamic runtime resolution change, virtiofs, live snapshots, GPU passthrough, KVM in Android apps, bundled QEMU. Still unvalidated: every real-guest behavior listed under 0.6.

## ArmBox 0.6.3 — Android temp-dir fix (from a real-device report)

The 0.6.2 "Full report" from a Sony H8416 (Android 10, SDM845) showed `version`, `hw`, `compat` working natively, but `validate` (13 checks) and `bench integ` failed with "Permission denied": Rust's temp dir on Android is `/data/local/tmp`, which apps cannot write. Fix: the app sets `TMPDIR` to its cache dir, and the binary falls back to `$ARMBOX_HOME/tmp` when on Android with no `TMPDIR`. Verified here only by simulating the environment on x86 (`ANDROID_ROOT` set, no `TMPDIR`); not yet re-run on the phone.
Real-device facts from that report: no `/dev/kvm`, `/sys/fs/selinux/enforce` unreadable by apps (normal), no QEMU, so no guest can run there.

## ArmBox 0.7 — proot backend (userland of an ARM rootfs, no root)

`armbox proot import NAME rootfs.tar[.gz|.xz|.zst|.bz2]`, `proot list|info|rm`, `proot run NAME [--bind H:G] [--cwd D] [--qemu P] [--timeout S] [-- CMD...]`, `proot check NAME` (self test), `proot which`, and `armbox modes` (which of native / proot / qemu / pi can work here).

- Runs the **userland** of a rootfs (Buildroot, Debian, Alpine...) on the host kernel through the external `proot`. No guest kernel, no systemd as PID 1, no devices. For a full OS use the qemu mode.
- Foreign architecture (e.g. AArch64 rootfs on x86): uses qemu-user (`-q`) if installed, otherwise refuses with a clear message.
- **Tested here (x86, fake proot):** safe tar extraction (symlinks, hard links, long GNU/pax names, no `..`, never writes through symlinks, strips setuid, skips device nodes, gz/xz, corrupt/truncated/fuzzed archives), architecture detection from ELF, command-line construction, exit codes/timeouts/clean environment, CLI.
- **Tested in CI with real proot (see `.github/workflows/proot.yml`, `ci/proot-e2e.sh`):** a Buildroot 2025.08.4 AArch64 (musl) rootfs, on an x86 runner through qemu-user and on a native ARM64 runner. **Result: all three CI jobs green** (Buildroot build; x86 runner + qemu-user-static: `proot check`, `uname -m`=aarch64, fake root, exit codes, bind mounts, timeout, re-import/rm; native ARM64 runner with proot 5.4.0 built from source: same script). Findings from real proot: Ubuntu's proot 5.1.x lacks `--kill-on-exit` (now probed, not assumed); the distro proot crashed (signal 11) on the ARM64 runner's kernel while 5.4.0 built from source worked; proot needs a *static* qemu-user (`qemu-user-static`); guests can leave read-only dirs (removal now fixes permissions first).
- **Not tested / not done:** proot is **not bundled** in the Android APK (apps need it as a native library plus its loader; Android 10+ also blocks executing files from app data), so on a phone you need a proot binary yourself. Termux/Android behavior, seccomp quirks (`--no-seccomp`), `--link2symlink` on Android: unvalidated. The `pi` mode is only reported by `armbox modes`; there is no dedicated Pi backend yet, and `native` has no dedicated run command beyond `armbox run <elf>`.

## ArmBox 0.7.1 — proot shell, boot from a file, config

- `armbox proot boot FILE [--name N] [-- CMD]`: imports a rootfs file (tar, tar.gz/xz/zst/bz2) or directory once, then opens a shell in it, like a Termux proot-distro login. A second call with the same, unchanged file reuses the import.
- `armbox proot shell NAME [--size CxR]`: like `run`, but when stdin is not a terminal (pipes, the Android app) the shell runs on a pseudo-terminal made by ArmBox (prompt, line editing, Ctrl-C). Tested here against a fake proot (`tty` reports /dev/pts, window size applied, exit codes).
- `armbox proot config NAME key=value...`: saved defaults per rootfs: `bind=H:G`, `env=K=V`, `shell=`, `cwd=`, `dns=`, `no-seccomp=`, `link2symlink=`. `proot check` saves `no-seccomp=1` by itself when the first attempt crashes and the retry works.
- `armbox proot export NAME out.tar[.gz]`: backup a rootfs (long names, symlinks; hard links become copies).
- Imports: a tar with one wrapping directory is unwrapped automatically; a plain directory can be imported; default shell is bash, else ash/sh; on Android DNS and `--link2symlink` default on; if proot crashes (exit 255 / signal 11) a hint is printed.
- Android app: "Import rootfs file" (system file picker) and "Terminal (proot shell)" (simple line terminal; escape sequences are stripped, no cursor addressing, so vi/top do not render).
- **Not done / blocked:** bundling proot inside the APK (and the targetSdk 28 change it needs on Android 10+) was not applied: an automatic safety check blocked that step in the development session and it was not retried. Until then the app terminal only works if a proot binary is found next to `libarmbox.so` (`libproot.so`, plus `libproot-loader.so`), which the APK does not contain yet. Not tested on a device.

## ArmBox 0.7.2 — proot bundled in the Android APK (user-approved)

The APK build now fetches the Termux build of proot (+ libtalloc) from packages.termux.dev (`android/fetch-proot.sh`, best effort) and ships it as `libproot.so`, `libproot-loader.so`, `libtalloc.so`; `armbox` finds them next to `libarmbox.so` and sets `PROOT_LOADER`. The app's `targetSdk` is **28** (like Termux) because from targetSdk 29 Android 10+ forbids executing files from the app's data directory, which proot must do inside the rootfs. Android shows an "built for an older version" notice at install. Third-party binary, not built by ArmBox, GPL-2.0 (proot). **Unvalidated on a device until the user runs it.**

## ArmBox 0.7.3 / 0.7.4 — report and UI

0.7.3: the Android "Full report" also runs `proot check` on every imported rootfs. 0.7.4: dark card UI and vector app icon (not yet seen on a device by the author; the user reports).

## ArmBox 0.7.5 — `proot import` reads every common rootfs/OS format

`armbox proot import NAME SOURCE` (and `proot boot`, and the Android file picker) now recognise the source **by content, not by file name**:

| Source | Status |
|---|---|
| tar (ustar/GNU/pax/v7), `.tar.gz/.tgz`, `.tar.xz` (gzip and xz decoded **by ArmBox itself**, no external tool) | tested (real tools) |
| `.tar.bz2`, `.tar.zst` | tested, needs `bzip2` / `zstd` on PATH (not built in) |
| zip (stored/deflate, Unix modes and symlinks; a zip wrapping one archive/image imports that) | tested with real `zip`; zip64 only partly (local-header zip64, not >4 GiB offsets) |
| cpio newc/crc/odc (+ `.gz`/`.xz`), initramfs hard links | tested (synthetic writer) and in CI (real `cpio`) |
| ext2/3/4 images, SquashFS (none/gzip/xz) images | tested (real `mke2fs -d`; synthetic squashfs, real `mksquashfs` in CI) |
| raw disks with MBR or GPT (root partition picked), qcow2, VHD (fixed/dynamic), VHDX, VMDK sparse | tested (synthetic writers; real `qemu-img` in CI) |
| Docker `save` tar and OCI image layouts (layers in order, whiteouts, multi-platform index prefers arm64) | tested (synthetic) |
| plain directory | tested |
| Compressed disk images (`.img.xz`, `.img.gz`) | tested; decompressed to a temporary file first (needs free space) |

**Not supported** (clear error): 7z, rar, ISO9660, btrfs/erofs/xfs/ntfs/FAT images, encrypted zip, BCJ/delta-filtered xz and legacy `.lzma`, ext4 inline-data files, squashfs lzma/lzo/lz4. The xz integrity check (CRC/SHA) is not verified. Safety: no `..`, never writes through a symlink, strips setuid, skips device nodes, refuses loops in corrupt images. `cargo test --test unpack` also truncates/bit-flips every format to prove corrupt input is an error, not a panic.

## ArmBox 0.8 — Pi mode (`armbox pi`)

For ArmBox running **on a Raspberry Pi** (or any ARM board):

- `armbox pi info` — decodes the board revision (model, SoC, max ISA), CPU cores, RAM, whether KVM is really usable (live `KVM_CREATE_VM` probe), whether KVM can run 32-bit guest kernels (Pi 5's Cortex-A76 cannot), power and thermal state from `vcgencmd` (under-voltage / throttling, now and since boot), tools present (proot, qemu-system), and plain-language advice. Exit code 2 when the machine is not a Pi.
- `armbox pi plan FILE` — for a rootfs/archive/disk image/directory: which routes exist on this board (userland via proot, whole OS via VM with KVM or TCG) and why not when one does not.
- `armbox pi up FILE [--name N] [--vm] [--dry-run] [options]` — default: import FILE as a rootfs and open a shell in it (proot, no root). `--vm`: create and boot a VM from a bootable disk image (Raspberry Pi OS `.img`, distro disk images); remaining options go to `armbox create` (`--mem`, `--cpus`, `--kernel`, `--dtb`...).

**Tested:** board decoding and routing with fixture boards (Pi 3/4/5/Zero, throttle bits, missing tools); CLI behaviour on a non-ARM host; `pi up --vm` create + dry-run boot against a stub qemu; `pi up` userland with real proot on a native ARM64 CI runner (not a Raspberry Pi). **Not tested on a real Raspberry Pi** (no hardware in the author's environment): the board-specific notes (Pi 3 and older lack GIC virtualisation so KVM is usually impossible; Pi 4/5 need a 64-bit kernel booted in EL2) follow Arm/Raspberry Pi documentation, and the live KVM probe always overrides them. Raspberry Pi *boot-media* tarballs (e.g. `alpine-rpi-*`) are not root filesystems; use a minirootfs or a full disk image.

## ArmBox 0.8.1 — network fix (from a real-device report)

Report: Alpine under proot on the phone, `apk add` -> "DNS: non-recoverable failure". **Cause (very likely): the APK declared no `INTERNET` permission**, so Android denied every socket of the app and its proot children. Fix: `INTERNET` + `ACCESS_NETWORK_STATE` in the manifest. New `armbox net` (also in the app's "Network test" card and the Full report) sends real DNS queries over UDP and TCP connects from the same process proot uses, and explains the failure (permission denied / no route / timeout / DNS-only / TCP-only). proot's `/etc/resolv.conf` handling: a missing, empty or loopback-only file (Docker's 127.0.0.11, systemd's 127.0.0.53) is replaced by 1.1.1.1 + 8.8.8.8; a usable file or a symlink is left alone. **Unvalidated on the device until the user reinstalls and runs `apk update`.** Note: installing over the old APK may ask to uninstall first only if the signing key differs (debug key from CI can change between runs).
