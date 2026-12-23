"""Запускается по SSH после probe.py в режиме lib. Только чтение, без установки агента."""
import glob
import hashlib
import json
import os
import re
import shutil
import socket
import sqlite3
import ssl
import shlex
import time
from pathlib import Path


def output(*args, timeout=6, diag=None):
    """Пустой успешный ответ отличается от ошибки команды."""
    # run из probe.py ограничивает время жизни всей группы дочерних процессов.
    cmd = "LC_ALL=C SYSTEMD_COLORS=0 " + " ".join(shlex.quote(arg) for arg in args)
    code, stdout, err = run(cmd + " </dev/null", timeout)
    # journalctl --grep возвращает 1 без диагностики при отсутствии совпадений.
    # Не путать с ошибкой, таймаутом или обрывом посередине вывода.
    if args[0] == "journalctl" and "--grep" in args and code == 1 and not stdout and not err:
        return ""
    if code and diag is not None:
        diag["reason"] = {-9:"timeout", 127:"missing"}.get(code, "failed")
    return stdout.strip() if code == 0 else None


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def ssh_access():
    config = output("sshd", "-T")
    if not config:
        return None
    keys = {"permitrootlogin", "passwordauthentication", "pubkeyauthentication",
            "kbdinteractiveauthentication", "authenticationmethods"}
    return {k: v for k, _, v in (line.partition(" ") for line in config.splitlines()) if k in keys}


def authorized_keys():
    """На ПК попадают только отпечатки, владельцы и признаки изменений."""
    import base64
    result = {}
    seen = set()
    for line in Path("/etc/passwd").read_text().splitlines():
        account, _, _, _, _, home, _ = line.split(":", 6)
        if not home.startswith("/") or home in seen or home == "/":
            continue
        seen.add(home)
        path = Path(home) / ".ssh/authorized_keys"
        try:
            st = path.lstat()
        except FileNotFoundError:
            continue
        if path.is_symlink() or not path.is_file() or st.st_size > 524288:
            return None
        raw = path.read_bytes()
        keys = []
        for record in raw.decode("utf-8", "replace").splitlines():
            if not record.strip() or record.lstrip().startswith("#"):
                continue
            # Перед типом ключа могут стоять опции с пробелами и кавычками.
            parser = shlex.shlex(record, posix=True)
            parser.whitespace_split = True
            kind = next(parser, "")
            if not kind.startswith(("ssh-", "ecdsa-", "sk-")):
                kind = next(parser, "")
            blob = base64.b64decode(next(parser, ""), validate=True)
            size = int.from_bytes(blob[:4], "big")
            if not size or blob[4:4+size] != kind.encode() or len(blob) <= 4+size:
                return None
            keys.append("SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("="))
        result[account] = dict(keys=sorted(keys), stamp=st.st_mtime_ns, hash=hashlib.sha256(raw).hexdigest())
    return result


def ssh_event(at, msg):
    import ipaddress
    match = re.match(r"^Accepted ([\w/.-]+) for ([^\s]{1,128}) from (\S+) port \d+", msg)
    if not match:
        raise ValueError()
    method, user, host = match.groups()
    fp = re.search(r"SHA256:[a-zA-Z0-9/+]{43}", msg)
    return dict(at=at, ip=str(ipaddress.ip_address(host)), user=user, method=method,
                fp=fp[0] if fp else "")


SSH_LIMIT = 5000
AUTH_BLOCK = 1024*1024
AUTH_BYTES = 2*1024**3
AUTH_SECONDS = 12


def auth_time(stamp, now):
    """rsyslog в Ubuntu пишет ISO со смещением или местное время без года."""
    from datetime import datetime
    if stamp[0].isdigit():
        t = datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp()
        if t > now + 300:
            raise ValueError()
        return int(t)
    year = datetime.fromtimestamp(now).year
    for y in (year, year-1):
        try:
            t = datetime.strptime(str(y) + " " + stamp, "%Y %b %d %H:%M:%S").timestamp()
            if t <= now + 300:
                return int(t)
        except ValueError:
            pass
    raise ValueError()


def auth_candidates(block):
    # На загруженном VPS миллионы строк с отказами. В Python разбираем только
    # успешные входы и крайние записи SSH для оценки периода и свежести.
    first = block.find(b" sshd")
    if first < 0:
        return
    last = block.rfind(b" sshd")
    start = block.rfind(b"\n", 0, first) + 1
    while True:
        end = block.find(b"\n", start)
        if end < 0:
            end = len(block)
        yield block[start:end]
        if end >= last:
            return
        pos = block.find(b": Accepted ", end+1)
        if pos < 0 or pos > last:
            pos = last
        start = block.rfind(b"\n", end, pos) + 1


def auth_blocks(stream, compressed):
    """Блоки из целых строк и число прочитанных байтов без повторного учёта стыков."""
    if compressed:
        # Произвольный доступ к gzip заставил бы распаковывать архив заново.
        while True:
            block = stream.read(AUTH_BLOCK)
            if not block:
                return
            if not block.endswith(b"\n"):
                tail = stream.readline(65537)
                if len(tail) > 65536:
                    raise ValueError()
                block += tail
            yield block, len(block)

    # Читаем с конца файла на момент открытия, чтобы не догонять новые записи.
    end = stream.seek(0, os.SEEK_END)
    carry = b""
    while end:
        size = min(end, AUTH_BLOCK)
        end -= size
        stream.seek(end)
        data = stream.read(size)
        if len(data) != size:
            raise OSError("auth.log truncated")
        # Начало блока может быть серединой строки. Дочитаем её в следующем блоке.
        split = data.find(b"\n") + 1 if end else 0
        if end and not split:
            carry = data + carry
            block = b""
        else:
            block, carry = data[split:] + carry, data[:split]
        if len(carry) > 65536:
            raise ValueError()
        yield block, size


def auth_log(directory, now):
    """Журнал авторизации и ротации за неделю. Ограничиваем и время, и объём распаковки."""
    import gzip
    import zlib
    from collections import deque
    cutoff, deadline = now - 7*86400, time.monotonic() + AUTH_SECONDS
    line_re = re.compile(rb"^(\d\S+|[A-Za-z]{3} +\d+ \d\d:\d\d:\d\d) \S+ sshd(?:-session|-auth)?(?:\[\d+\])?: (.*)")
    events, skipped, size = [], 0, 0
    oldest, newest, problem = None, None, ""
    for i in range(8):
        name = "auth.log" + (".%d" % i if i else "")
        path = directory / name
        if i and not path.exists():
            path = directory / (name + ".gz")
        if not path.exists():
            break
        if path.is_symlink() or not path.is_file():
            problem = "unreadable"
            break
        recent = deque(maxlen=SSH_LIMIT+1)
        compressed = path.suffix == ".gz"
        try:
            with (gzip.open if compressed else open)(path, "rb") as f:
                for block, count in auth_blocks(f, compressed):
                    size += count
                    if size > AUTH_BYTES:
                        problem = "size"
                        break
                    if time.monotonic() > deadline:
                        problem = "timeout"
                        break
                    for line in auth_candidates(block):
                        m = line_re.match(line)
                        if not m:
                            if b": Accepted " in line and b" sshd" in line:
                                skipped += 1
                            continue
                        try:
                            at = auth_time(m[1].decode("ascii"), now)
                            oldest = at if oldest is None else min(oldest, at)
                            newest = at if newest is None else max(newest, at)
                            if cutoff <= at and m[2].startswith(b"Accepted "):
                                recent.append(ssh_event(at, m[2].decode("utf-8", "replace")))
                        except (ValueError, OverflowError):
                            skipped += 1
                    if not compressed:
                        # Блоки идут от новых к старым, строки внутри — по времени.
                        events.extend(reversed(recent))
                        recent.clear()
                        if len(events) > SSH_LIMIT or (oldest is not None and oldest < cutoff):
                            break
        except ValueError:
            problem = "format"
        except (OSError, EOFError, zlib.error):
            problem = "unreadable"
        events.extend(reversed(recent))
        if problem or len(events) > SSH_LIMIT or (oldest is not None and oldest < cutoff):
            break
    if newest is None or newest < cutoff:
        return dict(error=problem or ("format" if skipped else "empty"))
    if newest < now-86400 and not problem:
        problem = "stale"
    return dict(events=events[:SSH_LIMIT], partial=bool(problem or skipped or len(events) > SSH_LIMIT),
                limited=SSH_LIMIT if len(events) > SSH_LIMIT else 0, skipped=skipped, problem=problem,
                since=oldest if oldest > cutoff else None,
                peer=(os.environ.get("SSH_CONNECTION", "").split() or [""])[0])


def ssh_logins():
    try:
        files = auth_log(Path("/var/log"), time.time())
    except (OSError, ValueError):
        files = dict(error="unreadable")
    files["source"] = "auth"
    if files.get("events") and not files["partial"] and not files["since"]:
        return files
    # Если файл не охватывает неделю, пытаемся дополнить его системным журналом.
    diag = {}
    journal = login_events(diag=diag)
    if journal is None:
        files["journal_error"] = diag.get("reason", "empty")
        return files
    if files.get("events"):
        # Один вход часто записан в оба источника. Не теряем записи, которые
        # сохранились только в файле, например после перезапуска journald.
        events = journal["events"]
        seen = {tuple(e.values()) for e in events}
        events.extend(e for e in files["events"] if tuple(e.values()) not in seen)
        if len(events) > SSH_LIMIT or files.get("limited"):
            events.sort(key=lambda e: e["at"], reverse=True)
            del events[SSH_LIMIT:]
            journal.update(partial=True, limited=SSH_LIMIT)
        journal["source"] = "both"
    return journal


def login_events(qemu=False, diag=None):
    """Фильтр работает на VPS. Аргументы guest-exec и сами ключи не пересылаются."""
    args = ("journalctl", "--no-pager", "-q", "-o", "json", "--output-fields=MESSAGE")
    tags = ("-t", "qemu-ga") if qemu else ("-t", "sshd", "-t", "sshd-session", "-t", "sshd-auth")
    pattern = "guest-exec called|guest-ssh-.*(add|remove)" if qemu else "^Accepted "
    limit = 1000 if qemu else SSH_LIMIT
    raw = output(*args, *tags, "--since=-7days", "-r", "-n", str(limit+1), "--grep", pattern, timeout=12, diag=diag)
    if raw is None:
        return None
    if not raw:
        # При пустой выборке проверяем доступность источника. Нефильтрованные
        # сообщения агента и неудачные попытки входа не влияют на лимит.
        if not output(*args, "-n", "1", diag=diag):
            return None
        last = output(*args, *tags, "-n", "1", diag=diag)
        if last is None or (not qemu and not last):
            return None
        if qemu and not last and not shutil.which("qemu-ga"):
            return {"absent": True, "events": []}
    events, skipped = [], 0
    lines = raw.splitlines()
    for line in lines[:limit]:
        try:
            item = json.loads(line)
            msg = item["MESSAGE"]
            at = int(item["__REALTIME_TIMESTAMP"]) // 1000000
            if not isinstance(msg, str):
                raise ValueError()
        except (ValueError, KeyError, TypeError):
            skipped += 1
            continue
        if not re.search(pattern, msg):
            continue
        if qemu:
            keys = bool(re.search(r"authorized_keys|guest-ssh-|\.ssh/|ssh-(ed25519|rsa)", msg, re.I))
            events.append({"at": at, "keys": keys})
            continue
        try:
            events.append(ssh_event(at, msg))
        except ValueError:
            skipped += 1
    peer = os.environ.get("SSH_CONNECTION", "").split()
    return dict(events=events, partial=bool(skipped or len(lines) > limit), skipped=skipped,
                limited=limit if len(lines) > limit else 0, peer=peer[0] if peer else "")


def admins():
    # Только локальные UID 0 и члены стандартных административных групп.
    accounts = [r.split(":") for r in Path("/etc/passwd").read_text().splitlines()]
    names = {a[0] for a in accounts if a[2] == "0"}
    for line in Path("/etc/group").read_text().splitlines():
        group, _, gid, members = line.split(":")
        if group in ("sudo", "wheel"):
            names.update(m for m in members.split(",") if m)
            names.update(a[0] for a in accounts if a[3] == gid)
    return sorted(names)


def fail2ban():
    state = output("systemctl", "show", "fail2ban.service", "-p", "LoadState", "-p", "ActiveState")
    if not state:
        return None
    if "LoadState=not-found" in state:
        return "missing"
    if "ActiveState=active" not in state:
        return "inactive" if re.search(r"ActiveState=(inactive|failed)", state) else None
    if output("fail2ban-client", "status", "sshd"):
        return "protected"
    status = output("fail2ban-client", "status")
    if status and "Jail list:" in status and not re.search(r"\bsshd\b", status):
        return "no_jail"
    return "active"


def cron_files(root=Path("/")):
    """Отпечатки файлов cron. Команды, переменные и адреса на ПК не отправляются."""
    import stat
    files = {}

    def check(path):
        st = path.lstat()
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode)):
            raise ValueError("cron file type")
        if len(files) >= 512 or st.st_size > 524288:
            raise ValueError("cron limit")
        label = "/" + str(path.relative_to(root))
        meta = (st.st_mode, st.st_uid, st.st_gid)
        if stat.S_ISLNK(st.st_mode):
            # Не читаем произвольные цели ссылок с правами root.
            files[label] = digest(repr((meta, os.readlink(path))))
            return
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_NOATIME", 0)
        with os.fdopen(os.open(path, flags), "rb") as f:
            raw = f.read(524289)
            if len(raw) > 524288 or os.fstat(f.fileno()).st_mtime_ns != st.st_mtime_ns:
                raise ValueError("cron changed")
        files[label] = hashlib.sha256(repr(meta).encode() + raw).hexdigest()

    for name in ("etc/crontab", "etc/anacrontab"):
        path = root / name
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        check(path)
    for name in ("etc/cron.d", "etc/cron.hourly", "etc/cron.daily", "etc/cron.weekly",
                 "etc/cron.monthly", "etc/cron.yearly", "var/spool/cron/crontabs"):
        folder = root / name
        if folder.is_symlink():
            return None
        try:
            paths = list(folder.iterdir())
        except FileNotFoundError:
            continue
        for path in paths:
            if not path.name.startswith(".") and not path.name.endswith("~"):
                check(path)
    return files


def integrity(root=Path("/")):
    """Проверяем только системные программы. Локальные настройки и документацию не учитываем."""
    selected = {"bash", "dash", "coreutils", "dpkg", "apt", "login", "passwd", "sudo",
                "openssh-server", "openssh-client", "openssh-sftp-server", "systemd", "cron",
                "procps", "iproute2", "util-linux", "findutils", "grep", "tar"}
    packages = output("dpkg-query", "-W", "-f=${Package} ${db:Status-Status}\\n")
    if not packages:
        return None
    names = sorted(selected & {line.split()[0] for line in packages.splitlines() if line.endswith(" installed")})
    if not {"dpkg", "bash", "coreutils"} <= set(names):
        return None
    # dpkg -V может молча пропустить пакет без списка контрольных сумм.
    manifests = root / "var/lib/dpkg/info"
    if any(not (manifests / (name + ".md5sums")).stat().st_size for name in names):
        return None
    rc, listing, err = run("LC_ALL=C dpkg --verify --verify-format=rpm " + " ".join(names) + " </dev/null", 18)
    if rc or err.strip():
        return None
    problems = {}
    for line in listing.splitlines():
        # Вывод rpm содержит статус, необязательный признак конфигурации и путь.
        match = re.fullmatch(r"(missing|[?A-Za-z0-9.]{9})\s+(?:c\s+)?(/.+)", line)
        if not match:
            return None
        code, path = match.groups()
        if path.startswith(("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/openssh/",
                            "/usr/lib/systemd/", "/lib/systemd/")):
            if code == "missing":
                problems[path] = "missing"
            else:
                # После просмотра повторная замена того же файла должна снова вызвать замечание.
                st = (root / path.lstrip("/")).lstat()
                problems[path] = "changed:" + digest(repr((st.st_ino, st.st_ctime_ns, st.st_size)))
    return dict(packages=names, problems=problems)


def units():
    text = output("systemctl", "list-unit-files", "--type=service,socket,timer", "--no-legend", "--no-pager")
    if not text:
        return None
    return {x[0]: x[1] for x in map(str.split, text.splitlines()) if len(x) >= 2 and
            x[0].endswith((".service", ".socket", ".timer"))}


def nft_missing():
    # Отсутствие права на запуск или короткий PATH у SSH не означают, что nft не установлен.
    path = os.environ.get("PATH", os.defpath) + ":/usr/sbin:/sbin:/usr/bin:/bin"
    return shutil.which("nft", mode=os.F_OK, path=path) is None


def nft_rules():
    # Счётчики, временные адреса в наборах и идентификаторы правил не являются конфигурацией.
    raw = output("nft", "-s", "-j", "list", "ruleset", timeout=10)
    if not raw:
        return None
    rules = []
    for item in json.loads(raw)["nftables"]:
        for kind in ("chain", "rule"):
            if kind in item:
                rule = dict(item[kind])
                rule.pop("handle", None)
                rules.append((kind, rule))
    return digest(json.dumps(rules, sort_keys=True))


def firewall():
    raw = fw_audit(ports_only=True)  # из probe.py, та же классификация портов, что на вкладке «Фаервол»
    # В панель не пересылаются полные правила, пути и сведения о клиентах.
    if raw.get("xui"):
        for inbound in raw["xui"].get("inbounds", []):
            inbound.pop("remark", None)
            inbound.pop("listen", None)
    return {k: raw.get(k) for k in ("listen", "awg", "awg_server", "docker", "ssh_ports",
                                   "xui", "sudoku_port", "acme_standalone", "listen_ok")}


def ufw_info():
    if not shutil.which("ufw"):
        return {"state": "missing"}
    status = output("ufw", "status", "verbose")
    if not status or not re.search(r"^Status: (active|inactive)$", status, re.M):
        return None
    rules = output("ufw", "show", "added")
    return {"state": "on" if "Status: active" in status else "off",
            "rules": digest(status + "\n" + rules) if rules is not None else None}


def ipv6_info(skip_nft=False):
    text = output("ip", "-6", "-o", "addr", "show", "scope", "global")
    if text is None:
        return None
    if not text:
        return "none"
    policies = output("ip6tables", "-S", "INPUT")
    if policies and re.search(r"^-P INPUT DROP$", policies, re.M):
        return "drop"
    if skip_nft:
        return "unconfirmed"
    rules = output("nft", "-j", "list", "chains")
    if rules:
        for entry in json.loads(rules)["nftables"]:
            chain = entry.get("chain", {})
            if chain.get("family") in ("inet", "ip6") and chain.get("hook") == "input" and chain.get("policy") == "drop":
                return "drop"
    return "unconfirmed"


def packages():
    # Учитываем индексы безопасности отдельно от остальных репозиториев и PPA.
    meta = apt_metadata()  # из probe.py
    if not meta["lists_at"]:
        return None
    result = output("apt", "-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=",
                    "list", "--upgradable", timeout=25)
    return apt_security_info(meta, result) if result else None


def awg_modules():
    if not shutil.which("modinfo"):
        return None
    current = os.uname().release
    kernels = {current}
    # Как в проверке перед обновлением: сравниваем версию и номер сборки без суффикса generic/azure.
    def version(kernel):
        return shlex.quote(re.split(r"-[a-zA-Z]", kernel, 1)[0])

    for path in glob.glob("/boot/vmlinuz-*") + glob.glob("/boot/vmlinux-*"):
        kernel = os.path.basename(path).split("-", 1)[1]
        if kernel == current or not os.path.isfile(path):
            continue
        rc, _, _ = run("dpkg --compare-versions %s gt %s" % (version(kernel), version(current)), 5)
        if rc == 0:
            kernels.add(kernel)
        elif rc != 1:
            return None
    missing = []
    for kernel in sorted(kernels):
        rc, filename, err = run("LC_ALL=C modinfo -k %s -F filename amneziawg" % shlex.quote(kernel), 6)
        if rc == 0 and filename.strip():
            continue
        if rc == 1 and "Module amneziawg not found" in err:
            missing.append(kernel)
        else:
            return None
    return missing


def xui_settings():
    if not os.path.isfile("/etc/x-ui/x-ui.db"):
        return {}
    db = sqlite3.connect("file:/etc/x-ui/x-ui.db?mode=ro", uri=True, timeout=3)
    try:
        return dict(db.execute("select key,value from settings where key in "
                               "('webPort','webDomain','webCertFile','subCertFile','subEnable','subPort','subDomain')"))
    finally:
        db.close()


def cert_info(path):
    if not path:
        return {"configured": False}
    if not os.path.isfile(path):
        return {"configured": True, "missing": True}
    out = output("openssl", "x509", "-in", path, "-noout", "-startdate", "-enddate", "-fingerprint", "-sha256")
    if not out:
        return None
    start, end = [ssl.cert_time_to_seconds(s.split("=", 1)[1]) for s in out.splitlines()[:2]]
    return {"configured": True, "end": end, "start": start, "fp": digest(out.splitlines()[-1]),
            "acme": acme_info(path)}


def tls_local(port, domain, host):
    # Проверяем реальное рукопожатие сервиса, не отправляем HTTP-запрос или секреты.
    # Адрес SSH — только предположение, если в 3X-UI нет имени сервиса.
    domain = (domain or "").strip()
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection(("127.0.0.1", port), timeout=4) as conn:
            with ctx.wrap_socket(conn, server_hostname=domain or host) as tls:
                return {"version": tls.version(), "configured": bool(domain)}
    except ssl.SSLCertVerificationError as exc:
        # Полный текст исключения может содержать адрес, возвращаем только код OpenSSL.
        return {"code": exc.verify_code, "configured": bool(domain)}
    except (ValueError, OSError):
        return None


def security_collect(host):
    data = {"kernel": os.uname().release, "reboot": os.path.exists("/var/run/reboot-required"),
            "hostname": socket.gethostname().split(".")[0]}

    def collect(key, fn, *args):
        try:
            data[key] = fn(*args)
        except Exception:
            data[key] = None  # сбой одной утилиты не обнуляет весь аудит
        return data[key]

    for key, fn in (("ssh", ssh_access), ("admins", admins), ("fail2ban", fail2ban), ("units", units),
                    ("firewall", firewall), ("ufw", ufw_info), ("packages", packages)):
        collect(key, fn)
    collect("authorized", authorized_keys)
    collect("cron", cron_files)
    collect("integrity", integrity)
    collect("logins", ssh_logins)
    collect("guest", login_events, True)
    missing = collect("nft_missing", nft_missing)
    collect("ipv6", ipv6_info, missing)
    if not missing:
        collect("rules", nft_rules)
        tables = collect("tables", output, "nft", "list", "tables")
        if tables is not None:
            lines = tables.splitlines()
            data["tables"] = sorted(line[6:] for line in lines) if all(line.startswith("table ") for line in lines) else None
    web = collect("web", web_info)
    if web is not None:
        data["web"] = {k: web[k] for k in ("port", "up", "exposed", "https") if k in web}
    try:
        settings = xui_settings()
    except (sqlite3.Error, OSError):
        settings = None
    if settings is None:
        data["web_cert"] = None
    if settings:
        for prefix, default in (("web", 2053), ("sub", 2096)):
            if prefix == "sub" and settings.get("subEnable") == "false":
                continue
            cert = settings.get(prefix + "CertFile")
            collect(prefix + "_cert", cert_info, cert)
            if cert:
                collect(prefix + "_tls", lambda: tls_local(int(settings.get(prefix + "Port") or default),
                                                          settings.get(prefix + "Domain"), host))
    arch = {"x86_64": "amd64", "aarch64": "arm64", "i686": "386", "armv7l": "arm32-v7a"}.get(os.uname().machine)
    xray = "/usr/local/x-ui/bin/xray-linux-" + arch if arch else None
    for key, cmd in (("xui", ["/usr/local/x-ui/x-ui", "-v"]), ("mihomo", [shutil.which("mihomo"), "-v"]),
                     ("xray", [xray, "version"])):
        if cmd[0] and os.path.isfile(cmd[0]):
            version = collect(key, output, *cmd) or ""
            m = re.search(r"\b[vV]?(\d+\.\d+\.\d+(?:[.-]\d+)?)", version)
            if not m and key == "mihomo":
                m = re.search(r"\b(alpha-[0-9a-f]{6,40})\b", version, re.I)
            data[key] = m[1] if m else None
    if os.path.isfile("/etc/sudoku/config.json"):
        m = re.search(r"^SUDOKU_VERSION=['\"]?([\w.+-]+)", read("/etc/sudoku/versions.env"), re.M)
        data["sudoku"] = m[1] if m else None
    if (os.path.isdir("/sys/module/amneziawg") or glob.glob(AWG_DIR + "/*.conf") or
            os.path.isdir("/var/lib/dkms/amneziawg")):
        collect("awg", awg_modules)
        data["awg_version"] = read("/sys/module/amneziawg/version").strip() or output("modinfo", "-F", "version", "amneziawg")
    return data
