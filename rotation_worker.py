"""Одноразовый помощник VPS. Запрос и секреты поступают только через stdin SSH."""
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path("/run/vpn-dash-rotate")
AWG = Path("/etc/amnezia/amneziawg")
SDK = Path("/etc/sudoku")
MIHOMO = Path("/etc/mihomo/config.yaml")


class Invalid(Exception):
    pass


def require(condition, reason="config"):
    if not condition:
        raise Invalid(reason)


def run(*args, data="", timeout=20):
    proc = subprocess.run(args, input=data, capture_output=True, text=True, timeout=timeout)
    require(proc.returncode == 0, "command")
    return proc.stdout.strip()


def hash_key(value):
    return hashlib.sha256(value.encode()).hexdigest()


def read(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 4_000_000)
    return path.read_text()


def save(state, path, old, new):
    require(old != new and read(path) == old, "changed")
    state["files"].append([str(path), old, new])


def install(path, value):
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w") as out:
            st = path.stat()
            os.fchown(fd, st.st_uid, st.st_gid)
            os.fchmod(fd, st.st_mode & 0o666)
            out.write(value)
            out.flush()
            os.fsync(fd)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def field(block, key):
    values = re.findall(r"(?m)^[ \t]*" + key + r"[ \t]*=[ \t]*([^#\n]+)", block)
    require(len(values) == 1)
    return values[0].strip()


def replace_field(block, key, new):
    old = field(block, key)
    return re.sub(r"(?m)^([ \t]*" + key + r"[ \t]*=[ \t]*)" + re.escape(old) + r"(?=[ \t]*(?:#|$))",
                  lambda m: m[1] + new, block)


def wgkey(value):
    require(re.fullmatch(r"[a-zA-Z0-9+/]{43}=", value))
    return value


def public(private):
    return wgkey(run("awg", "pubkey", data=wgkey(private) + "\n"))


def check_awg(state, index):
    iface = state["iface"]
    current = run("awg", "show", iface, "public-key")
    peers = dict(line.split() for line in run("awg", "show", iface, "preshared-keys").splitlines())
    client, psk = state["clients"][index], state["psks"][index]
    if state["role"] == "entry":
        require(current == client and peers == {state["server"]: psk}, "live")
    else:
        require(current == state["server"] and peers.get(client) == psk and
                state["clients"][1-index] not in peers, "live")
        allowed = dict(line.split(None, 1) for line in run("awg", "show", iface, "allowed-ips").splitlines())
        require(allowed.get(client) == state["address"], "live")


def prepare_awg(state, req):
    entry = state["role"] == "entry"
    iface = req["iface"] if entry else "awg0"
    require(re.fullmatch(r"wg[0-9]{1,4}", iface) if entry else iface == "awg0")
    path = AWG / (iface + ".conf")
    text = read(path)
    require(not re.search(r"(?im)^\s*SaveConfig\s*=\s*true", text))
    blocks = re.split(r"(?m)(?=^\[Peer\][ \t]*$)", text)
    header = blocks[0]
    state["iface"] = iface
    if entry:
        require(len(blocks) == 2)
        peer = blocks[1]
        endpoint, port = field(peer, "Endpoint").rsplit(":", 1)
        require(endpoint.strip("[]") == req["host"], "peer")
        address = str(ipaddress.IPv4Interface(field(header, "Address")).ip) + "/32"
        private = field(header, "PrivateKey")
        old, psk = public(private), wgkey(field(peer, "PresharedKey"))
        fresh, shared = wgkey(run("awg", "genkey")), wgkey(run("awg", "genpsk"))
        new = public(fresh)
        state.update(private=[private, fresh], clients=[old, new], psks=[psk, shared],
                     server=wgkey(field(peer, "PublicKey")), address=address)
        blocks[0] = replace_field(header, "PrivateKey", fresh)
        blocks[1] = replace_field(peer, "PresharedKey", shared)
        result = dict(old=old, new=new, shared=shared, previous=hash_key(psk), address=address,
                      server=state["server"], port=int(port))
    else:
        handoff = req["handoff"]
        old, new = wgkey(handoff["old"]), wgkey(handoff["new"])
        shared = wgkey(handoff["shared"])
        matches = [i for i in range(1, len(blocks)) if field(blocks[i], "PublicKey") == old]
        require(len(matches) == 1 and new not in text, "peer")
        i = matches[0]
        peer = blocks[i]
        psk = wgkey(field(peer, "PresharedKey"))
        address = str(ipaddress.IPv4Interface(handoff["address"]))
        server = public(field(header, "PrivateKey"))
        require(server == handoff["server"] and int(field(header, "ListenPort")) == handoff["port"] and
                hash_key(psk) == handoff["previous"] and address.endswith("/32") and
                field(peer, "AllowedIPs") == address, "peer")
        require(set(re.findall(r"(?m)^\s*(\w+)\s*=", peer)) == {"PublicKey", "PresharedKey", "AllowedIPs"})
        state.update(clients=[old, new], psks=[psk, shared], server=server, address=address)
        blocks[i] = replace_field(replace_field(peer, "PublicKey", new), "PresharedKey", shared)
        result = {}
    require(old != new and shared != psk)
    check_awg(state, 0)
    save(state, path, text, "".join(blocks))
    return result


def hexkey(value):
    require(isinstance(value, str) and re.fullmatch(r"[a-fA-F0-9]{8,128}", value))
    return value


def prepare_server(state):
    run("systemctl", "is-active", "--quiet", "sudoku")
    path, env = SDK / "config.json", SDK / "export-state.env"
    text, export = read(path), read(env)
    cfg = json.loads(text)
    require(cfg.get("mode") == "server" and not cfg.get("users"))
    old_pub = hexkey(cfg["key"])
    values = {}
    for line in export.splitlines():
        key, _, val = line.partition("=")
        if key in ("AVAILABLE_PRIVATE_KEY", "MASTER_PUBLIC_KEY", "EXPORTED_SUBSCRIPTION_OUTPUT_FILE"):
            require(key not in values)
            values[key] = (shlex.split(val) or [""])[0]
    old = hexkey(values["AVAILABLE_PRIVATE_KEY"])
    require(values.get("MASTER_PUBLIC_KEY", old_pub) == old_pub, "peer")
    output = run("sudoku", "-keygen")
    def generated(label):
        matches = re.findall(label + r":\s*([\da-fA-F]+)", output)
        require(len(matches) == 1, "keygen")
        return hexkey(matches[0])
    new, pub = generated("Available Private Key"), generated("Master Public Key")
    require(old != new and pub != old_pub, "keygen")
    cfg["key"] = pub
    new_text = json.dumps(cfg, indent=2, ensure_ascii=False) + "\n"
    check = ROOT / "test.json"
    check.write_text(new_text)
    run("sudoku", "-c", str(check), "-test")
    save(state, path, text, new_text)
    updates = {"AVAILABLE_PRIVATE_KEY": new, "MASTER_PUBLIC_KEY": pub, "SHORT_LINK": ""}
    lines = [line for line in export.splitlines() if line.partition("=")[0] not in updates]
    save(state, env, export, "\n".join(lines + [k + "=" + v for k,v in updates.items()]) + "\n")
    sub = SDK / "subscription.yaml"
    require(values.get("EXPORTED_SUBSCRIPTION_OUTPUT_FILE") in (None, "", str(sub)))
    if sub.exists():
        original = read(sub)
        require(original.count(old) == 1, "peer")
        save(state, sub, original, original.replace(old, new))
    state["unit"] = "sudoku"
    return dict(previous=hash_key(old), new=new, port=int(cfg["local_port"]))


def prepare_mihomo(state, req):
    import yaml
    handoff = req["handoff"]
    text = read(MIHOMO)
    cfg = yaml.safe_load(text)
    matches = [p for p in cfg["proxies"] if p.get("type") == "sudoku" and
               str(p.get("server")) == req["host"] and int(p["port"]) == handoff["port"]]
    require(len(matches) == 1, "peer")
    proxy = matches[0]
    old = hexkey(proxy["key"])
    require(hash_key(old) == handoff["previous"] and text.count(old) == 1, "peer")
    names = {l["name"] for l in cfg["listeners"] if l.get("type") == "socks" and int(l["port"]) == req["port"]}
    require(len(names) == 1 and any([x.strip() for x in str(r).split(",")] == ["IN-NAME", next(iter(names)), proxy["name"]]
                                    for r in cfg["rules"]), "peer")
    new = hexkey(handoff["new"])
    proxy["key"] = new
    changed = text.replace(old, new)
    require(yaml.safe_load(changed) == cfg)
    check = ROOT / "test.yaml"
    check.write_text(changed)
    run("systemctl", "is-active", "--quiet", "mihomo")
    run("mihomo", "-t", "-d", str(MIHOMO.parent), "-f", str(check))
    save(state, MIHOMO, text, changed)
    state["unit"] = "mihomo"
    return {}


def verify(state, index):
    for path, old, new in state["files"]:
        require(read(Path(path)) == (old, new)[index], "changed")
    if "unit" in state:
        run("systemctl", "is-active", "--quiet", state["unit"])
    else:
        check_awg(state, index)


def switch(state, index):
    for path, old, new in state["files"]:
        path = Path(path)
        require(read(path) in (old, new), "changed")
        install(path, (old, new)[index])
    if "unit" in state:
        run("systemctl", "restart", state["unit"], timeout=45)
    else:
        psk = ROOT / "psk"
        psk.write_text(state["psks"][index] + "\n")
        if state["role"] == "entry":
            private = ROOT / "private"
            private.write_text(state["private"][index] + "\n")
            run("awg", "set", state["iface"], "private-key", str(private),
                "peer", state["server"], "preshared-key", str(psk))
        else:
            run("awg", "set", state["iface"], "peer", state["clients"][1-index], "remove",
                "peer", state["clients"][index], "preshared-key", str(psk), "allowed-ips", state["address"])
    verify(state, index)


def dispatch(req, source=""):
    os.umask(0o077)
    op, token = req["op"], req["token"]
    require(re.fullmatch("[0-9a-f]{24}", token))
    if op == "inspect":
        # Даже если снимок панели устарел, не пропускаем ещё один прокси на том же выходе.
        if not MIHOMO.exists():
            return {"count": 0}
        import yaml
        cfg = yaml.safe_load(read(MIHOMO))
        return {"count": sum(1 for p in cfg.get("proxies", []) if p.get("type") == "sudoku"
                             and str(p.get("server")) == req["host"])}
    with open(ROOT.with_suffix(".lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        saved, changed, committed = ROOT / "state", ROOT / "changed", ROOT / "commit"
        if op == "prepare":
            require(not ROOT.exists(), "busy")
            ROOT.mkdir(mode=0o700)
            try:
                state = dict(token=token, role=req["role"], files=[], deadline=time.monotonic()+540)
                if req["kind"] == "AWG":
                    result = prepare_awg(state, req)
                elif state["role"] == "exit":
                    result = prepare_server(state)
                else:
                    result = prepare_mihomo(state, req)
                saved.write_text(json.dumps(state))
                timer = ROOT / (token + ".py")
                timer.write_text(source + "\ndispatch(" + repr(dict(op="expire", token=token)) + ")\n")
                run("systemd-run", "--quiet", "--on-active=12min", "--timer-property=AccuracySec=1s",
                    "/bin/sh", "-c", "if test -f %s; then exec /usr/bin/python3 %s; fi" %
                    (shlex.quote(str(timer)), shlex.quote(str(timer))))
                return result
            except Exception:
                shutil.rmtree(ROOT)
                raise
        if not saved.exists() and op in ("expire", "cancel", "clean"):
            # После перезагрузки /run может быть пустым, хотя новый файл уже записан в /etc.
            require(not req.get("must_restore"), "expired")
            return {}
        state = json.loads(saved.read_text())
        require(token == state["token"], "busy")
        if op in ("cancel", "expire", "clean"):
            require(op != "clean" or committed.exists())
            if changed.exists() and (op == "cancel" or not committed.exists()):
                switch(state, 0)
            shutil.rmtree(ROOT)
        elif op == "apply":
            require(time.monotonic() < state["deadline"] and not changed.exists(), "expired")
            verify(state, 0)
            changed.touch()
            switch(state, 1)
        elif op == "commit":
            require(time.monotonic() < state["deadline"] and changed.exists(), "expired")
            verify(state, 1)
            committed.touch()
        else:
            raise Invalid("config")
        return {}


def handle(req, source):
    try:
        print(json.dumps({"result": dispatch(req, source)}))
    except Invalid as exc:
        print(json.dumps({"error": str(exc)}))
    except Exception:
        print(json.dumps({"error": "config"}))
