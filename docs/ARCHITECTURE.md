# ArmBox 0.2 architecture

```
src/
  main.rs / cli.rs     argument parsing, commands (no clap)
  image/               automatic inspection (read-only, bounded reads)
    iso.rs             ISO9660 primary tree + El Torito + /.disk/info
    disk.rs            MBR / GPT, filesystem probes (fat/ext/btrfs/xfs/squashfs/ntfs/exfat)
    fat.rs             FAT32 reader (LFN, NT case flags, cluster chains)
    kernel.rs          arm64 Image header, PE/COFF, ELF, gzip, qcow2 probes
  soc.rs               host CPU/SoC/RAM/GPU/KVM detection from /proc, /sys, device tree
  sys.rs               the only `unsafe`: KVM ioctls through libc FFI (no C source needed yet)
  backend/             Backend trait, accelerator resolution, qemu.rs, crosvm.rs
  vm.rs                create (inspect -> import -> boot plan -> disk/kernel) and boot (supervise)
  store.rs / sha256.rs import with hashing, read-only copies; ~/.armbox layout
  config.rs            vm.conf (key = value)
  log.rs               leveled logger -> stderr + <vm>/armbox.log
  -- added in 0.2 --
  beacon.rs            tiny AArch64 assembler + the self-test kernel (verified with llvm-mc)
  diag.rs              `diagnose` / `bench`: supervised VMM runs, failure classification, JSON report
  qmp.rs               minimal QMP client (vCPU/RAM read-back from QEMU)
  guestlog.rs          parses serial logs: kernel/CPU/RAM facts, boot-failure findings with hints
  bootcheck.rs         kernel header notes, built-in virtio heuristic, initramfs type, cmdline lint
  uefi.rs              firmware sanity check, pflash code/vars preparation
```

Data flow: `create` inspects the *original*, rejects non-AArch64 content, imports a read-only copy (SHA-256 in the
same pass), decides the boot path, creates the VM's private writable storage (qcow2 overlay or copy / sparse blank
disk) and writes `vm.conf`. `boot` re-detects the host, selects a backend, builds a `LaunchPlan`, logs the exact
command, supervises the process and captures serial output to `serial.log`.

Boot paths
* **firmware**: ISO (as read-only virtio-scsi CD) or EFI disk, via AArch64 UEFI firmware. Needs edk2/AAVMF.
* **kernel**: Raspberry Pi OS (kernel8.img + cmdline extracted from the FAT boot partition, root redirected to
  `/dev/vdaN`) or a bare arm64 `Image`/ELF.

Invariants: originals and imported images are never opened for writing; VMs write only to their own disk;
KVM is only claimed when `/dev/kvm` works **and** the host is AArch64.
0.2: `Backend::plan_with(.., PlanOpts{qmp, paused})` (`plan` kept); `boot` runs preflight, prepares pflash, optionally
verifies resources over QMP, and always analyses the serial logs after exit. Machines: `virt` (KVM/TCG) and `raspi3b` (TCG).

Language split: Rust only. C is not needed in 0.1 (the single libc `ioctl` is called through Rust FFI);
Java/Android UI is not part of 0.1 (see README).


## 0.4 additions
* `sys.rs` + `c/armbox_hw.c` (built by `build.rs`): KVM capability probe (open, API version, `KVM_CREATE_VM`, caps incl. `KVM_CAP_ARM_EL1_32BIT`), CPU affinity, page-cache drop. C shim and Rust fallback expose one API and are cross-checked in tests.
* `hw.rs`: topology/board/virtualization/ladder; all readers take a root path (synthetic trees in tests). `hwdb.rs`: static data table.
* `gfx.rs`: host GPU detection and `plan_gpu` (pure: needs GfxInfo + QEMU capabilities). `qemu.rs` only applies the plan.
* `storage.rs`: `detect` -> `recommend` (pure policy) -> `drive_opts`/`device_opts`.
* `monitor.rs`: `read_snapshot` -> `assess` (hysteresis) -> `decide` (pure governor) -> apply (QMP balloon, thread pinning). `tune.rs` holds the CLI glue.
* VM runtime handle: `<vm dir>/run.pid` and `qmp.sock` (kept open when `balloon=true`).
