#!/usr/bin/env python3
"""PROTOCOL FAKE - NOT QEMU, executes no AArch64 code.

Used only by tests/diagnose.rs to exercise ArmBox's own diagnostics logic (argument handling,
QMP client, serial-log supervision, failure classification) on machines that have no QEMU.
When it is given a kernel that is ArmBox's beacon it *pretends* the guest printed the beacon's
markers. A passing test therefore proves ArmBox's plumbing, never that a real guest boots.

Behaviour is selected with FAKE_QEMU_MODE: ok | kvm-fail | bad-arg | mem-lie | silent | no-virt
"""
import json, os, re, socket, sys, time

mode = os.environ.get("FAKE_QEMU_MODE", "ok")
a = sys.argv[1:]
if a[:1] == ["--version"]:
    print("QEMU emulator version 9.0.0 (armbox-protocol-fake)"); sys.exit(0)
if a[:2] == ["-accel", "help"]:
    print("Accelerators supported in QEMU binary:\ntcg"); sys.exit(0)
if a[:2] == ["-machine", "help"]:
    print("Supported machines are:\nraspi3b              Raspberry Pi 3B\n" + ("" if mode == "no-virt" else "virt                 QEMU 9.0 ARM Virtual Machine\n")); sys.exit(0)
if a[:2] == ["-cpu", "help"]:
    print("Available CPUs:\n  cortex-a72           ARM Cortex-A72\n  max                  QEMU 'max' CPU"); sys.exit(0)
if a[:1] == ["-help"]:
    print("-name\n-spice [port=port]"); sys.exit(0)
if a[:2] == ["-device", "help"]:
    for d in ["virtio-blk-pci", "virtio-net-pci", "virtio-rng-pci", "virtio-scsi-pci", "scsi-cd", "usb-net", "virtio-9p-pci", "virtio-serial-pci", "virtserialport", "virtconsole", "qemu-xhci", "usb-kbd", "usb-tablet", "usb-host", "ich9-intel-hda", "hda-duplex", "virtio-balloon-pci"]:
        print('name "%s", bus PCI' % d)
    sys.exit(0)

def opt(name):
    return a[a.index(name) + 1] if name in a else None

if mode == "kvm-fail":
    sys.stderr.write("qemu-system-aarch64: failed to initialize kvm: Permission denied\n"); sys.exit(1)
if mode == "bad-arg":
    sys.stderr.write("qemu-system-aarch64: -nodefaults: invalid option\n"); sys.exit(1)

smp = int(re.match(r"\d+", opt("-smp") or "1").group())
mem = int(re.match(r"\d+", opt("-m") or "128").group())
if mode == "mem-lie":
    mem //= 2
paused = "-S" in a
stopped = False

logfile = None
for x in a:
    m = re.search(r"logfile=([^,]+)", x)
    if m: logfile = m.group(1)
kernel = opt("-kernel")
if logfile is not None:
    open(logfile, "w").close()

def say(text):
    if logfile and mode != "silent":
        with open(logfile, "a") as f:
            f.write(text)

if kernel and not paused:
    data = open(kernel, "rb").read()
    if b"ARMBOX-BENCH " in data:
        # bench kernel: the test supplies what a correct guest would print (plumbing test, not execution)
        say("ARMBOX-BENCH ticks=%016x freq=%016x acc=%016x\r\nARMBOX-SELFTEST-OK\r\n" % (
            int(os.environ.get("FAKE_BENCH_TICKS", "62500000")), 62500000, int(os.environ.get("FAKE_BENCH_ACC", "0"))))
    elif data[56:60] == b"ARM\x64" and b"ARMBOX-BEACON" in data:
        say("ARMBOX-BEACON: boot ok\r\nARMBOX-BEACON: ram ok\r\nARMBOX-SELFTEST-OK\r\n")
    elif b"ARMBOX-BEACON" in data:
        say("ARMBOX-BEACON: boot ok\r\nARMBOX-BEACON: ram ok\r\nARMBOX-SELFTEST-OK\r\n")
    else:
        say("[    0.000000] Booting Linux on physical CPU 0x0000000000 [0x410fd083]\r\n"
            "[    0.000000] Linux version 6.6.0-fake\r\n"
            "[    0.000000] Memory: %dK/%dK available\r\n"
            "[    0.100000] smp: Brought up 1 node, %d CPUs\r\nfake login: " % (mem * 1000, mem * 1024, smp))

balloon = [mem << 20]
q = opt("-qmp")
if q:
    path = q.split(",")[0].replace("unix:", "")
    srv = socket.socket(socket.AF_UNIX); srv.bind(path); srv.listen(1)
    while True:
        conn, _ = srv.accept()
        f = conn.makefile("rw")
        f.write(json.dumps({"QMP": {"version": {"qemu": {"major": 9}}, "capabilities": []}}) + "\n"); f.flush()
        for line in f:
            try: cmd = json.loads(line)["execute"]
            except Exception: continue
            if cmd == "qmp_capabilities": r = {}
            elif cmd == "query-cpus-fast": r = [{"cpu-index": i, "thread-id": 100 + i, "target": "aarch64"} for i in range(smp)]
            elif cmd == "query-memory-size-summary": r = {"base-memory": mem << 20, "plugged-memory": 0}
            elif cmd == "query-kvm": r = {"enabled": False, "present": True}
            elif cmd == "query-balloon": r = {"actual": balloon[0]}
            elif cmd == "balloon":
                balloon[0] = json.loads(line)["arguments"]["value"]; r = {}
            elif cmd == "stop": paused = True; stopped = True; r = {}
            elif cmd == "cont": paused = False; stopped = False; r = {}
            elif cmd == "migrate":
                uri = json.loads(line)["arguments"]["uri"]
                m = re.search(r"'([^']+)'", uri)
                open(m.group(1), "wb").write(b"FAKE-RAM-STATE" * 100)
                r = {}
            elif cmd == "query-migrate": r = {"status": "completed"}
            elif cmd == "query-status": r = {"status": "paused" if stopped else ("prelaunch" if paused else "running"), "running": not paused}
            elif cmd == "quit":
                f.write(json.dumps({"return": {}}) + "\n"); f.flush(); (os.path.exists(path) and os.unlink(path)); sys.exit(0)
            else: r = {}
            f.write(json.dumps({"return": r}) + "\n"); f.flush()
        conn.close()
else:
    time.sleep(30)
