# Backend evaluation (ArmBox 0.2)

Goal: AArch64 guest, minimal RAM/CPU/storage overhead, real boot of Linux ISO/IMG, Raspberry Pi OS ARM64,
no CPU emulator rewritten, no needless dependencies.

> **Honesty note.** The 0.2 dev environment is x86_64 with no `/dev/kvm`, no QEMU/crosvm/Cloud Hypervisor/Firecracker/kvmtool,
> no ARM64 hardware and no network for installs. Everything below comes from the projects' public documentation (read via web
> search) and **was not run**. `armbox diagnose` is how each claim gets verified on a real machine.

| Candidate | AArch64 guest | KVM / host | UEFI + ISO | Direct kernel | TCG on x86 | Verdict (unverified) |
|---|---|---|---|---|---|---|
| **QEMU `virt`** | yes | optional | yes (edk2, pflash) | yes | **yes** | **Default** |
| QEMU `raspi3b` | yes (Cortex-A53 model) | no, TCG only | no | yes, with Pi DTB | yes | Used only for Pi kernels lacking virtio; fixed 4 CPU/1 GiB |
| QEMU `raspi4b` | partial | no | no | yes | yes | Not offered: docs/issues report no PCIe MSI and a missing-keyboard bug |
| crosvm | yes | **required** | no ISO/UEFI path in ArmBox | yes | no | Integrated, opt-in; CLI adapted to `--help`; never run |
| Cloud Hypervisor | yes | required | yes (edk2) | yes (no ACPI) | no | Best lighter candidate for later; needs GICv3 ITS - docs say untested on Raspberry Pi |
| kvmtool (`lkvm`) | yes | required | no | yes | no | Tiny, kernel-only; candidate for kernel-mode VMs |
| Firecracker | yes (developer preview) | required | **no** | yes, virtio-mmio kernel, 8250 serial | no | Rejected: cannot boot ISOs or stock Pi images |
| Own `/dev/kvm` VMM | yes | required | needs own firmware | yes | no | Rejected: a new VMM (GIC, virtio, PSCI); `rust-vmm` would add dependencies |

Why no "lighter KVM backend" was integrated in 0.2: none could be installed or executed here, and the brief forbids
reporting untested features as working. `armbox diagnose` already detects `cloud-hypervisor`, `firecracker` and `lkvm`
(`ARMBOX_CLOUDHV`, `ARMBOX_FIRECRACKER`, `ARMBOX_LKVM` override the path) and prints this verdict beside them.

## Facts ArmBox relies on (from docs; confirmed by `diagnose` only on a real machine)
* QEMU virt: PL011 UART at 0x0900_0000, RAM from 0x4000_0000; docs say guests should read the DTB, the beacon does not.
* crosvm aarch64: serial MMIO at 0x3f8, RAM from 0x8000_0000 (crosvm memory-layout doc); `crosvm run --help` is the authority on flags.
* GICv2 hosts (Raspberry Pi 4/5) limit a guest to 8 vCPUs: preflight warns above 8.
* QEMU's SD card model needs a power-of-two image: ArmBox pads Pi disks for `raspi3b`.
* Default QEMU `-cpu` for virt is a 32-bit one: ArmBox always passes `host` (KVM) or `cortex-a72` (TCG).

## What `armbox diagnose` does per backend
1. binary + version, accelerator (KVM only if AArch64 host and `/dev/kvm` works)
2. QEMU: `-machine/-cpu/-device help` vs what the command line needs; UEFI firmware plausibility; `raspi3b` availability.
   crosvm: flags parsed from `run --help`
3. command line: QEMU is started **paused** (`-S`) with `-qmp`; accepted = real validation, with no guest code run
4. cpu/ram: QMP `query-cpus-fast` / `query-memory-size-summary` vs request
5. beacon boot: the bundled AArch64 kernel is launched; PASS only if its text arrives over the guest UART and its RAM probe at the end of guest memory succeeds. Failures are classified (KVM, machine, device, memory, bad option, silent UART)
6. alternatives presence

## Adding a backend
Implement `backend::Backend` (`name`, `caps`, `probe`, `plan_with`) and register it in `backend::all()`. `plan_with` must return an
error for anything the backend cannot do - never a degraded fake.

## 0.3: lightweight-backend evaluation and 32-bit ARM

Execution priority implemented by `armbox plan` / `backend::rank`: 1 native, 2 KVM, 3 lightweight, 4 emulation.

| Candidate | Result | Why |
|---|---|---|
| Native userland (same arch, or AArch64 host running 32-bit code) | implemented (`armbox run`) | real probe binary executed to test AArch32 support |
| qemu-user / binfmt_misc | used if present | far lighter than a VM; userland only |
| crosvm | kept, ranked before QEMU inside a tier | small Rust VMM; AArch64 + KVM + direct kernel only; command line unverified here |
| QEMU | kept (not forced) | only backend with TCG, Pi boards, UEFI, user networking, 32-bit guests |
| cloud-hypervisor / firecracker / lkvm | not integrated | KVM-only; no TCG and (to our knowledge) no 32-bit guests; not installed here to evaluate |

Auto mode skips crosvm when `net=user` (it has no user-mode networking). Override: `ARMBOX_BACKEND_ORDER=qemu,crosvm`.

32-bit facts used: 32-bit Arm hosts cannot host KVM guests (Linux 5.7+); a 32-bit guest on an AArch64 host under KVM needs cores with AArch32 at EL1 (`-cpu host,aarch64=off`, `virt` only). The core table is a heuristic; unknown cores fall back to TCG in auto mode. ARMv6 exists only as QEMU `raspi0`/`raspi1ap` (TCG). 32-bit UEFI is not supported.

NOT verified in 0.3: no real QEMU/crosvm/KVM/ARM hardware was available. Command lines are unit-tested only.


## 0.4: graphics, I/O and balloon per backend
| | qemu | crosvm |
|---|---|---|
| virtio-gpu 2D | yes (as 0.3) | no |
| virgl / venus | planned only if QEMU has `virtio-gpu-gl-pci`, a host render node, GL/Vulkan libraries (venus: QEMU >= 9.2); never run by ArmBox | not supported |
| I/O profile (`io=`) | `cache=`, `aio=`, `discard=`, iothread, `num-queues` from detected storage | not applied |
| balloon + live tuning | `virtio-balloon-pci,deflate-on-oom=on` + QMP | not supported |
