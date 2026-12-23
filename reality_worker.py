"""Локальная операция 3X-UI на входе. Приватные ключи и полные конфиги остаются на VPS."""
import hashlib
import ipaddress
import json
import shutil
import socket
import sqlite3
import ssl
import subprocess
import time
from contextlib import closing
from pathlib import Path

DB = "file:/etc/x-ui/x-ui.db"
CONFIG = Path("/usr/local/x-ui/bin/config.json")


class Failure(Exception):
    pass


def options(db):
    result = {}
    for row in db.execute("SELECT id,port,remark,tag,stream_settings FROM inbounds "
                          "WHERE enable=1 AND protocol='vless' AND coalesce(node_id,0)=0 ORDER BY port,id"):
        iid, port, remark, tag, raw = row
        stream = json.loads(raw or "{}")
        if stream.get("security") != "reality":
            continue
        r = stream.get("realitySettings") or {}
        dest = r.get("target") or r.get("dest")
        if not isinstance(dest, str) or not dest or dest.startswith(("/", "@")):
            continue
        clients = [x[0] for x in db.execute("SELECT client_id FROM client_inbounds WHERE inbound_id=? ORDER BY client_id", (iid,))]
        revision = hashlib.sha256(json.dumps([row, clients]).encode()).hexdigest()
        result[iid] = (dict(id=iid, port=port, remark=remark, dest=dest, names=r.get("serverNames") or [],
                            clients=clients, rev=revision), raw, tag)
    return result


def changed(raw, name):
    stream = json.loads(raw)
    r = stream["realitySettings"]
    for field in ("target", "dest"):
        if field in r:
            r[field] = name + ":443"
    # 3X-UI выбирает случайный элемент serverNames для ссылки VLESS.
    r["serverNames"] = [name]
    if (r.get("settings") or {}).get("serverName"):
        r["settings"]["serverName"] = name
    return json.dumps(stream, ensure_ascii=False)


def verify_site(name, ip):
    try:
        # Не следуем за устаревшей записью DNS на другой адрес.
        addresses = [ipaddress.ip_address(a[4][0]) for a in socket.getaddrinfo(name, 443, type=socket.SOCK_STREAM)]
        if not addresses or str(addresses[0]) != ip or not all(a.is_global and not a.is_multicast for a in addresses):
            raise Failure("dns")
        ctx = ssl.create_default_context()
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        with socket.create_connection((ip, 443), timeout=5) as conn:
            with ctx.wrap_socket(conn, server_hostname=name) as t:
                if t.version() != "TLSv1.3" or t.selected_alpn_protocol() != "h2":
                    raise Failure("tls")
    except socket.gaierror:
        raise Failure("dns") from None
    except OSError:
        raise Failure("tls") from None


def restart(tag, port, raw):
    expected = json.loads(raw)["realitySettings"]
    subprocess.run(["systemctl", "restart", "x-ui"], timeout=35, check=True, capture_output=True)
    until = time.monotonic() + 22
    while time.monotonic() < until:
        time.sleep(1)
        try:
            cfg = json.loads(CONFIG.read_text())
            inbound = next(i for i in cfg["inbounds"] if i.get("tag") == tag and int(i["port"]) == port)
            current = inbound["streamSettings"]["realitySettings"]
            if ((current.get("target") or current.get("dest")) != (expected.get("target") or expected.get("dest"))
                    or current.get("serverNames") != expected.get("serverNames")):
                continue
            sockets = subprocess.run(["ss", "-Htlnp", "sport = :%d" % port], capture_output=True, timeout=4, check=True)
            if b'"xray' in sockets.stdout:
                return
        except (OSError, KeyError, ValueError, StopIteration, subprocess.SubprocessError):
            continue
    raise Failure("restart")


def replace(db, iid, before, after):
    with db:
        cursor = db.execute("UPDATE inbounds SET stream_settings=? WHERE id=? AND stream_settings=?",
                            (after, iid, before))
        if cursor.rowcount != 1:
            raise Failure("changed")


def check_service():
    if (not CONFIG.is_file() or not shutil.which("ss") or
            subprocess.run(["systemctl", "is-active", "--quiet", "x-ui"], timeout=5, capture_output=True).returncode):
        raise Failure("service")


def apply(db, req):
    check_service()
    verify_site(req["name"], req["ip"])
    iid = req["id"]
    db.execute("BEGIN IMMEDIATE")
    item = options(db).get(iid)
    if not item or item[0]["rev"] != req["rev"]:
        raise Failure("changed")
    info, raw, tag = item
    new = changed(raw, req["name"])
    replace(db, iid, raw, new)
    try:
        restart(tag, info["port"], new)
        if options(db)[iid][1] != new:
            raise Failure("changed")
    except Exception:
        try:
            replace(db, iid, new, raw)
            restart(tag, info["port"], raw)
        except Exception:
            raise Failure("rollback") from None
        raise Failure("restored") from None
    return {"ok": True}


def handle(req):
    write = req["op"] == "apply"
    try:
        with closing(sqlite3.connect(DB + ("?mode=rw" if write else "?mode=ro"), uri=True, timeout=5)) as db:
            if write:
                return apply(db, req)
            db.execute("BEGIN")
            return dict(options=[row[0] for row in options(db).values()])
    except Failure as exc:
        return {"error": str(exc)}
    except Exception:
        return {"error": "db"}
