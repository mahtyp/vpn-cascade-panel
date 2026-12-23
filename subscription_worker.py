"""Проверка 3X-UI на самом входе. По SSH приходит через stdin вместе с одним запросом."""
import hashlib
import ipaddress
import json
import re
import sqlite3
import ssl
import subprocess
import time
import urllib.request
from pathlib import Path
from urllib.parse import quote, urlsplit

DB = "/etc/x-ui/x-ui.db"
HOME = Path("/usr/local/x-ui")
LIMIT = 5000


class Problem(Exception):
    pass


def require(ok, code="changed"):
    if not ok:
        raise Problem(code)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def endpoint(value):
    """Совпасть должны протокол, узел, порт, путь и идентификатор подписки."""
    try:
        u = urlsplit(value)
        if u.scheme in ("https", "http") and u.hostname and not u.username and not u.password:
            return digest([u.scheme, u.hostname, u.port or (443 if u.scheme=="https" else 80), u.path])
    except ValueError:
        pass
    return ""


def base_url(settings, host):
    if settings.get("subEnable", "true") != "true":
        return ""
    if settings.get("subURI"):
        base = settings["subURI"]
    else:
        domain = settings.get("subDomain") or host
        if ":" in domain and not domain.startswith("["):
            domain = "[" + domain + "]"
        tls = settings.get("subCertFile") and settings.get("subKeyFile")
        base = "%s://%s:%s%s" % ("https" if tls else "http", domain,
                                 settings.get("subPort") or 2096, settings.get("subPath") or "/sub/")
    if not endpoint(base) or "?" in base or "#" in base or not base.endswith("/"):
        return ""
    return base


def ip_seen(raw):
    """3X-UI хранит пары ip/timestamp, старые версии — просто строки."""
    try:
        values = json.loads(raw)
    except (ValueError, TypeError):
        return None
    if not isinstance(values, list):
        return None
    seen = {}
    for value in values:
        item = value if isinstance(value, dict) else {"ip": value}
        host = item.get("ip")
        if not isinstance(host, str) or "%" in host:
            continue
        try:
            ip = ipaddress.ip_address(host.strip())
        except ValueError:
            continue
        addr = str(getattr(ip, "ipv4_mapped", None) or ip)
        stamp = item.get("timestamp")
        if type(stamp) is not int or not 0 < stamp < 100000000000000:
            stamp = 0
        if stamp >= 100000000000:
            stamp //= 1000
        seen[addr] = max(stamp, seen.get(addr, 0))
    if values and not seen:
        return None
    return seen


def ip_entries(raw):
    seen = ip_seen(raw)
    if seen is None:
        return None
    return [dict(ip=addr, last=ts or None) for addr, ts in
            sorted(seen.items(), key=lambda pair: (-pair[1], pair[0]))]


def ip_count(raw):
    seen = ip_seen(raw)
    return len(seen) if seen is not None else None


def load(host, *, counts=False, ip_client=None):
    db = sqlite3.connect("file:" + DB + "?mode=ro", uri=True, timeout=5)
    db.row_factory = sqlite3.Row
    try:
        db.execute("begin")
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        require({"clients","client_external_links","client_inbounds","inbounds"} <= tables, "schema")
        st = dict(db.execute("SELECT key,value FROM settings"))
        base = base_url(st, host)
        clients = {}
        for row in db.execute("SELECT * FROM clients LIMIT 5001"):
            c = dict(row)
            clients[c["id"]] = dict(client=c, links=[], inbound=[], base=base)
        require(len(clients) <= LIMIT, "size")
        for r in db.execute("SELECT * FROM client_external_links ORDER BY sort_index,id"):
            clients[r["client_id"]]["links"].append(dict(r))
        for r in db.execute("SELECT ci.client_id,i.protocol,i.enable,i.tag,i.node_id,i.id FROM client_inbounds ci "
                            "JOIN inbounds i ON i.id=ci.inbound_id ORDER BY i.id"):
            clients[r[0]]["inbound"].append(dict(r))
        traffic = {r["email"]:dict(r) for r in db.execute("SELECT * FROM client_traffics")} if "client_traffics" in tables else {}
        ips = {}
        if counts and "inbound_client_ips" in tables:
            ips = {r[0]:ip_count(r[1]) for r in db.execute("SELECT client_email,ips FROM inbound_client_ips")}
        for row in clients.values():
            email = row["client"]["email"]
            row.update(traffic=traffic.get(email, {}), ips=ips.get(email))
        if ip_client is not None and "inbound_client_ips" in tables:
            row = clients[ip_client]
            data = db.execute("SELECT ips FROM inbound_client_ips WHERE client_email=?",
                              (row["client"]["email"],)).fetchone()
            entries = ip_entries(data[0]) if data else None
            if entries is not None:
                row.update(ips=len(entries), addresses=entries[:500])
        return st, clients
    finally:
        db.close()


def url(row):
    sub = row["client"]["sub_id"]
    return row["base"] + sub if row["base"] and re.fullmatch(r"[a-zA-Z0-9._~-]+", sub or "") else ""


def link_fields(link):
    return dict(kind=link["kind"], value=link["value"], enable=bool(link["enable"]),
                remark=link["remark"] or "", namePrefix=link["name_prefix"] or "", expiryTime=link["expiry_time"] or 0)


def summary(row):
    c, traffic, ins = row["client"], row["traffic"], row["inbound"]
    protocols = sorted({i["protocol"] for i in ins})
    active = bool(c["enable"] and traffic.get("enable", True) and any(i["enable"] for i in ins))
    links = []
    for link in row["links"]:
        remote = link["kind"] == "subscription"
        raw = link["value"]
        try:
            token = urlsplit(raw).path.rsplit("/", 1)[-1] if remote else ""
        except ValueError:
            token = ""
        links.append(dict(match=endpoint(raw) if remote else "", sub=digest(token) if token else "",
                          enabled=bool(link["enable"]), remote=remote, fetched=link["last_fetch_at"],
                          failed=bool(link["last_fetch_error"])))
    editable = (active and url(row) and c["uuid"] and set(protocols) <= {"vless","vmess"}
                and not any(i["node_id"] for i in ins) and not c["email"].startswith("vpn-dash-")
                and not c.get("wg_allowed_ips") and not c.get("reverse")
                and not c.get("limit_hwid") and not c.get("sync_orphaned_at"))
    metadata = {k:v for k,v in c.items() if k not in ("uuid","sub_id","updated_at","snapshot_revision")}
    # При записи 3X-UI может округлить created_at до секунды.
    metadata["created_at"] = (c.get("created_at") or 0) // 1000
    return dict(birth=metadata["created_at"], http=row["base"].startswith("http://"), id=c["id"], name=c["email"], active=active, protocols=protocols,
                ips=row["ips"], up=traffic.get("up"), down=traffic.get("down"), last=traffic.get("last_online"),
                match=endpoint(url(row)), sub=digest(c["sub_id"]), uid=digest(c["uuid"]) if c["uuid"] else "",
                editable=bool(editable), links=links, meta=digest([metadata, ins, row["base"]]),
                refs=digest([link_fields(l) for l in row["links"]]))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def api(st, path, body=None):
    command = [str(HOME / "x-ui"), "setting", "-getApiToken", "-tokenName", "vpn-dash-subscriptions"]
    def token():
        proc = subprocess.run(command, cwd=HOME, capture_output=True, timeout=25)
        found = re.findall(rb"apiToken:\s*(\S+)", proc.stdout)
        require(proc.returncode == 0 and found, "token")
        return found[-1].decode("ascii")
    base = "%s://127.0.0.1:%d/%s" % ("https" if st.get("webCertFile") else "http",
                                      int(st.get("webPort") or 2053), (st.get("webBasePath") or "").strip("/"))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                         urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    secret = token()
    try:
        req = urllib.request.Request(base.rstrip("/") + "/panel/api/clients/" + path,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Authorization":"Bearer "+secret, "Content-Type":"application/json"})
        with opener.open(req, timeout=20) as res:
            data = json.load(res)
        require(data.get("success") is True and not (data.get("obj") or {}).get("pendingNode"), "api")
        return data.get("obj")
    finally:
        # Только собственное именованное место. Не отзываем ключи других интеграций.
        require(token() != secret, "token")


def live(row, expected):
    cfg = json.loads((HOME / "bin/config.json").read_text())
    tag = cfg["api"]["tag"]
    port = next(int(i["port"]) for i in cfg["inbounds"] if i["tag"] == tag)
    binary = next(p for p in (HOME / "bin").glob("xray-linux-*") if re.fullmatch(r"xray-linux-[\w-]+",p.name))
    for inbound in row["inbound"]:
        if not inbound["enable"]:
            continue
        email = row["client"]["email"]
        args = [str(binary), "api", "inbounduser", "-server=127.0.0.1:%d" % port,
                "-tag="+inbound["tag"], "-email="+email]
        for attempt in range(5):
            out = subprocess.run(args, timeout=6, capture_output=True)
            try:
                users = json.loads(out.stdout)["users"]
                if not out.returncode and len(users)==1 and users[0]["email"]==email and users[0]["account"]["id"]==expected:
                    break
            except (ValueError, TypeError, KeyError):
                pass
            time.sleep(1)
        else:
            raise Problem("live")


def apply(st, row, req):
    before, after = req["before"], req["after"]
    current = summary(row)
    require(current["meta"] == req["meta"])
    name = quote(row["client"]["email"], safe="")
    require(name not in ("", ".", ".."))
    if req["kind"] == "client":
        require(current["editable"], "unsupported")
        old, new = (dict(sub=digest(s), uid=digest(u)) for s,u in (before,after))
        def matches(view, target):
            return all(view[k]==v for k,v in target.items())
        if not (req["undo"] and matches(current, new)):
            require(matches(current, old))
            client = api(st, "get/" + name)["client"]
            latest = summary(load(req["host"])[1][row["client"]["id"]])
            require(latest["meta"] == current["meta"] and matches(latest, old))
            require(client["id"] == row["client"]["id"] and [client["subId"],client["uuid"]] == before)
            require(not client.pop("allowedIPs", None), "unsupported")
            client.update(subId=after[0], id=after[1], created_at=row["client"]["created_at"])
            client.pop("uuid")
            api(st, "update/" + name, client)
    else:
        links = [link_fields(v) for v in row["links"]]
        for index, old, new in zip(req["indices"], before, after):
            link = links[index]
            raw = link["value"]
            require(link["kind"] == "subscription" and endpoint(raw))
            path = urlsplit(raw).path
            tail = path.rsplit("/",1)[-1]
            if req["undo"] and tail == new:
                continue
            require(tail == old)
            end = len(raw.split("#", 1)[0].split("?", 1)[0])
            require(raw[end-len(old):end] == old)
            link["value"] = raw[:end-len(old)] + new + raw[end:]
        if digest(links) != current["refs"]:
            if not req["undo"]:
                require(current["refs"] == req["refs"])
            else:
                require(digest(links) == req["refs"])
            api(st, name+"/externalLinks", {"externalLinks": links})
    _, clients = load(req["host"])
    fresh = clients[row["client"]["id"]]
    result = summary(fresh)
    require(result["meta"] == req["meta"], "verify")
    if req["kind"] == "client":
        require(matches(result, new), "verify")
        live(fresh, after[1])
    else:
        require(result["refs"] == digest(links), "verify")
    return {}


def export_vless(st, row):
    """Только локальный сервис на самом VPS. Прокси, редиректы и внешние URL запрещены."""
    require(summary(row)["editable"] and all(i["protocol"] == "vless" for i in row["inbound"]), "unsupported")
    try:
        path = (st.get("subPath") or "/sub/").rstrip("/") + "/" + row["client"]["sub_id"]
        port = int(st.get("subPort") or 2096)
        require(0 < port <= 65535 and path.startswith("/") and not path.startswith("//"))
        scheme = "https" if st.get("subCertFile") and st.get("subKeyFile") else "http"
        # Сертификат 3X-UI может быть самоподписан. Не выходим за пределы 127.0.0.1.
        local = "%s://127.0.0.1:%d%s" % (scheme, port, path)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect,
                                             urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
        req = urllib.request.Request(local, headers={"Host": urlsplit(row["base"]).netloc,
                                                     "User-Agent": "vpn-dash", "Accept": "text/plain"})
        with opener.open(req, timeout=12) as res:
            data = res.read(524289)
            require(res.status == 200 and 0 < len(data) <= 524288)
        import base64
        return dict(body=base64.b64encode(data).decode(), host=urlsplit(row["base"]).hostname)
    except Exception:
        raise Problem("export") from None



def dispatch(req):
    op = req["op"]
    st, clients = load(req["host"], counts=op == "list", ip_client=req["id"] if op == "ips" else None)
    if op == "list":
        return dict(clients=[summary(row) for row in clients.values()])
    row = clients[req["id"]]
    if op == "apply":
        return apply(st, row, req)
    data = summary(row)
    if op == "ips":
        return dict(client=data, addresses=row.get("addresses", []))
    require(data["meta"] == req["meta"] and data["sub"] == req["sub"] and data["uid"] == req["uid"])
    if op == "export":
        return export_vless(st, row)
    if op == "url":
        require(url(row), "unsupported")
        return dict(url=url(row))
    if op == "prepare":
        require(data["editable"], "unsupported")
        live(row, row["client"]["uuid"])
        return dict(keys=[row["client"]["sub_id"],row["client"]["uuid"]])
    raise Problem("unsupported")


def handle(req):
    import fcntl
    try:
        if req["op"] == "apply":
            with open("/run/vpn-dash-subscriptions.lock", "a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                result = dispatch(req)
        else:
            result = dispatch(req)
        print(json.dumps({"result":result}))
    except Problem as e:
        print(json.dumps({"error":str(e)}))
    except Exception:
        print(json.dumps({"error":"api" if req["op"]=="apply" else "read"}))
