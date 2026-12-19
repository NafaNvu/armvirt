#!/usr/bin/env python3
"""PROTOCOL FAKE of qemu-guest-agent - NOT a guest. Serves the documented QGA JSON commands on a unix socket,
file operations are confined to a sandbox directory. Used only to test ArmBox's client plumbing.
usage: fake_qga.py SOCKET SANDBOX_DIR"""
import base64, hashlib, json, os, socket, sys, threading

sock_path, root = sys.argv[1], sys.argv[2]
files = {}
nexth = [10]
execs = {}

def sandbox(p):
    return os.path.join(root, p.lstrip("/"))

def handle(cmd, a):
    if cmd == "guest-sync": return a["id"]
    if cmd == "guest-ping": return {}
    if cmd == "guest-info": return {"version": "9.0.0", "supported_commands": [{"name": "guest-ping", "enabled": True}, {"name": "guest-exec", "enabled": True}]}
    if cmd == "guest-get-osinfo": return {"name": "FakeLinux", "pretty-name": "Fake Linux 1.0", "version": "1.0", "kernel-release": "6.6.0-fake", "machine": "armv7l"}
    if cmd == "guest-get-host-name": return {"host-name": "fakehost"}
    if cmd == "guest-get-time": return 1700000000123456789
    if cmd == "guest-network-get-interfaces":
        return [{"name": "lo", "ip-addresses": [{"ip-address-type": "ipv4", "ip-address": "127.0.0.1", "prefix": 8}]},
                {"name": "eth0", "ip-addresses": [{"ip-address-type": "ipv4", "ip-address": "10.0.2.15", "prefix": 24}], "hardware-address": "52:54:00:12:34:56"}]
    if cmd == "guest-file-open":
        h = nexth[0]; nexth[0] += 1
        path = sandbox(a["path"])
        if "w" in a.get("mode", "r"):
            os.makedirs(os.path.dirname(path), exist_ok=True)
        files[h] = open(path, a.get("mode", "r").replace("b", "") + "b")
        return h
    if cmd == "guest-file-write":
        data = base64.b64decode(a["buf-b64"]); files[a["handle"]].write(data)
        return {"count": len(data), "eof": False}
    if cmd == "guest-file-read":
        data = files[a["handle"]].read(a["count"])
        return {"count": len(data), "buf-b64": base64.b64encode(data).decode(), "eof": len(data) < a["count"]}
    if cmd == "guest-file-close":
        files.pop(a["handle"]).close(); return {}
    if cmd == "guest-exec":
        pid = 1000 + len(execs)
        p, args = a["path"], a.get("arg", [])
        if p == "/bin/echo": out, code = (" ".join(args) + "\n").encode(), 0
        elif p == "/usr/bin/sha256sum":
            try: out, code = (hashlib.sha256(open(sandbox(args[0]), "rb").read()).hexdigest() + "  " + args[0] + "\n").encode(), 0
            except OSError: out, code = b"", 1
        else: out, code = b"", 127
        execs[pid] = (out, code); return {"pid": pid}
    if cmd == "guest-exec-status":
        out, code = execs[a["pid"]]
        return {"exited": True, "exitcode": code, "out-data": base64.b64encode(out).decode(), "err-data": ""}
    raise KeyError(cmd)

def serve(conn):
    f = conn.makefile("rw")
    for line in f:
        try:
            req = json.loads(line); cmd = req["execute"]
            r = {"return": handle(cmd, req.get("arguments", {}))}
        except KeyError as e:
            r = {"error": {"class": "CommandNotFound", "desc": "command %s has not been found" % e}}
        except Exception as e:
            r = {"error": {"class": "GenericError", "desc": str(e)}}
        f.write(json.dumps(r) + "\n"); f.flush()

srv = socket.socket(socket.AF_UNIX); srv.bind(sock_path); srv.listen(4)
print("ready", flush=True)
while True:
    c, _ = srv.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
