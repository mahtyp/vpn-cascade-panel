"""Доставка готовой подписки по SFTP. Только закреплённый SSH-ключ и HTTPS без редиректов."""
import base64
import hashlib
import http.client
import io
import ipaddress
import re
import secrets
import socket
import ssl
import stat
from contextlib import contextmanager
from urllib.parse import quote

import paramiko
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class Error(Exception):
    """Только подготовленные сообщения, без ответов транспорта и секретных путей."""


def keypair():
    private = Ed25519PrivateKey.generate()
    pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                serialization.NoEncryption())
    public = private.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    return dict(private=pem.decode(), public=public.decode() + " vpn-dash-subscriptions")


def settings(raw):
    if not isinstance(raw, dict):
        raise Error("Заполните настройки хостинга.")
    c = {k: str(raw.get(k, "")).strip() for k in ("domain", "host", "login", "port", "path")}
    for k in ("domain", "host"):
        c[k] = c[k].lower()
        if len(c[k]) > 253 or "." not in c[k] or not all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in c[k].split(".")):
            raise Error("Укажите домен сайта и сервер SFTP без протокола, порта и пути.")
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.@-]{0,95}", c["login"]):
        raise Error("Проверьте логин SFTP.")
    if not re.fullmatch("[0-9]{1,5}", c["port"]) or not 1 <= int(c["port"]) <= 65535:
        raise Error("Проверьте порт SFTP.")
    c["port"] = int(c["port"])
    c["path"] = c["path"].rstrip("/")
    if not re.fullmatch(r"/[a-zA-Z0-9_./-]{1,350}/s", c["path"]) or any(
            x in ("", ".", "..") for x in c["path"][1:].split("/")):
        raise Error("Укажите полный путь к отдельной папке s в каталоге сайта, например /home/user/site/www/s.")
    c["auto"] = raw.get("auto") is True
    return c


def connect(host, port):
    # Один и тот же уже проверенный IP для проверки и подключения, включая повторные запросы.
    for family, kind, proto, _, addr in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        ip = ipaddress.ip_address(addr[0])
        if not ip.is_global or ip.is_multicast or ip.is_loopback or ip.is_reserved:
            continue
        sock = socket.socket(family, kind, proto)
        try:
            sock.settimeout(12)
            sock.connect(addr)
            return sock
        except OSError:
            sock.close()
    raise OSError("address")


@contextmanager
def session(c, pair=None):
    try:
        with connect(c["host"], c["port"]) as sock, paramiko.Transport(sock) as transport:
            transport.start_client(timeout=12)
            key = transport.get_remote_server_key()
            fp = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
            if pair is None:
                yield fp
                return
            if fp != c.get("fingerprint"):
                raise Error("Отпечаток SSH не совпадает. Сверьте его с хостером. Загрузка остановлена.")
            transport.auth_timeout = 12
            transport.auth_publickey(c["login"], paramiko.Ed25519Key.from_private_key(io.StringIO(pair["private"])))
            with transport.open_session(timeout=12) as channel:
                channel.settimeout(15)
                channel.invoke_subsystem("sftp")
                with paramiko.SFTPClient(channel) as sftp:
                    yield sftp
    except Error:
        raise
    except paramiko.AuthenticationException:
        raise Error("Хостинг не принял SSH-ключ. Проверьте логин и добавьте публичный ключ в панели хостинга.") from None
    except Exception:
        raise Error("Ошибка SFTP. Проверьте сервер, порт, путь, права записи и поддержку атомарной замены файлов.") from None


INTERVALS = (0, 1, 2, 3, 6, 12, 24, 48)
PROFILE_HEADERS = ("Profile-Title", "Content-Disposition", "Profile-Update-Interval")


def web(c, name, *, profile=False):
    host = c["domain"]
    conn = http.client.HTTPSConnection(host, timeout=12, context=ssl.create_default_context())
    conn._create_connection = lambda *a, **kw: connect(host, 443)
    try:
        conn.request("GET", "/s/" + name, headers={"Cache-Control": "no-cache", "Connection": "close"})
        r = conn.getresponse()
        if profile:
            return r.status, r.read(524289), {k: r.getheader(k) for k in PROFILE_HEADERS if k in r.headers}
        return r.status, r.read(524289)
    except Exception:
        raise Error("Не удалось проверить сайт по HTTPS. Проверьте домен и сертификат.") from None
    finally:
        conn.close()


def write_new(fs, name, data):
    with fs.open(name, "wx") as f:
        f.write(data)
    fs.chmod(name, 0o644)


def remove(fs, name):
    try:
        fs.remove(name)
    except FileNotFoundError:
        pass


def enter(fs, c, create=False):
    path = c["path"]
    try:
        attrs = fs.lstat(path)
    except FileNotFoundError:
        if not create:
            raise Error("Папка подписок не найдена. Повторите проверку хостинга.") from None
        fs.mkdir(path, mode=0o711)
        attrs = fs.lstat(path)
    if not stat.S_ISDIR(attrs.st_mode):
        raise Error("Для подписок нужна отдельная папка s без символических ссылок.")
    fs.chdir(path)


def check(fs, c):
    name, data = secrets.token_urlsafe(24), secrets.token_bytes(32)
    try:
        write_new(fs, name, data)
        if web(c, name) != (200, data):
            raise Error("Сайт не вернул пробный файл без изменений. Проверьте путь к папке s и домен.")
        code, _ = web(c, "")
        if code not in (403, 404):
            raise Error("Закройте просмотр каталога /s/ на сайте. Проверка ожидает ответ 403 или 404.")
    finally:
        remove(fs, name)
    if web(c, name)[0] not in (404, 410):
        raise Error("После удаления сайт должен вернуть 404 или 410. Отключите кэш и перенаправления для /s/.")


def checksum(data):
    return hashlib.sha256(data).hexdigest()


def read(fs, name):
    try:
        with fs.open(name, "rb") as f:
            return f.read(524289)
    except FileNotFoundError:
        return None


def staging(name):
    # После обрыва следующий запуск сможет удалить незавершённую запись.
    return checksum(("stage/" + name).encode())


def profile_headers(title, hours):
    headers = {}
    if title:
        headers["Profile-Title"] = "base64:" + base64.b64encode(title.encode("utf-8")).decode("ascii")
        filename = re.sub(r'[\\/:*?"<>|]', "_", title).strip(". ") or "Subscription"
        headers["Content-Disposition"] = "attachment; filename*=UTF-8''" + quote(filename, safe="")
    if type(hours) is not int or hours not in INTERVALS:
        raise Error("Выберите интервал автообновления из списка.")
    if hours:
        headers["Profile-Update-Interval"] = str(hours)
    return headers


def profile_rules(profiles):
    """В .htaccess попадают только отпечатки путей, а не адреса подписок."""
    # Сохраняем прежний формат и порядок строк для сайтов, где настроены только имена.
    lines = ["# vpn-dash subscription titles v1"]
    for path, settings in sorted(profiles.items()):
        # Apache 2.4 ap_expr поддерживает sha1 для сравнения строк.
        route = hashlib.sha1(("/s/" + path).encode("ascii"), usedforsecurity=False).hexdigest()
        condition = f'''"expr=sha1(%{{REQUEST_URI}}) == '{route}'"'''
        for key, value in profile_headers(*settings).items():
            # В mod_headers литеральный знак процента удваивается.
            lines.append(f'Header set {key} "{value.replace("%", "%%")}" {condition}')
        lines.append(f'Header set Cache-Control "private, no-store" {condition}')
    return ("\n".join(lines) + "\n").encode("ascii") if profiles else None


def probe_profile(fs, c, *, with_interval):
    """Проверяем mod_headers в отдельной временной папке без данных клиентов."""
    folder = secrets.token_hex(16)
    sample = folder + "/" + secrets.token_urlsafe(32)
    config = folder + "/.htaccess"
    raw = secrets.token_bytes(32)
    settings = ("Тест #1", 12 if with_interval else 0)
    fs.mkdir(folder, mode=0o711)
    try:
        write_new(fs, sample, raw)
        write_new(fs, config, profile_rules({sample: settings}))
        if web(c, sample, profile=True) != (200, raw, profile_headers(*settings)):
            raise Error("Хостинг не передал заголовки тестового файла. Проверьте поддержку .htaccess и mod_headers для статики. Рабочие ссылки не изменены.")
        if web(c, config)[0] not in (403, 404):
            raise Error("Хостинг разрешает читать .htaccess. Для безопасности изменение отменено.")
    finally:
        remove(fs, config)
        remove(fs, sample)
        fs.rmdir(folder)


def apply_profiles(fs, c, known, profiles, verify):
    """Меняем только собственный файл. При ошибке HTTPS возвращаем прежние правила."""
    path = ".htaccess"
    desired = profile_rules(profiles)
    previous = read(fs, path)
    if previous is not None and checksum(previous) != known and previous != desired:
        raise Error("В папке s уже есть другой .htaccess. Панель не будет его менять.")
    if desired:
        probe_profile(fs, c, with_interval=any(hours for _, hours in profiles.values()))
    if read(fs, path) != previous:
        raise Error("Файл .htaccess изменился во время проверки. Повторите операцию.")
    try:
        if previous != desired:
            if desired is None:
                remove(fs, path)
            else:
                replace(fs, path, desired)
        if desired and web(c, path)[0] not in (403, 404):
            raise Error("Проверьте запрет чтения .htaccess на хостинге.")
        if verify:
            token, expected = verify
            code, data, headers = web(c, token, profile=True)
            if code != 200 or checksum(data) != expected:
                raise Error("Сайт не подтвердил содержимое опубликованной подписки.")
            wanted = profile_headers(*profiles.get(token, ("", 0)))
            if headers.get("Profile-Update-Interval") != wanted.get("Profile-Update-Interval"):
                raise Error("Сайт не подтвердил интервал автообновления. Проверьте кэш сайта.")
            if "Profile-Title" in wanted and any(headers.get(k) != v for k, v in wanted.items()):
                raise Error("Сайт не вернул нужное имя для этой подписки. Проверьте кэш сайта.")
            if "Profile-Title" not in wanted and headers.get("Profile-Title"):
                raise Error("Сайт продолжает передавать имя подписки.")
    except Exception as exc:
        try:
            if previous != desired and read(fs, path) == desired:
                if previous is None:
                    remove(fs, path)
                else:
                    replace(fs, path, previous)
            if read(fs, path) != previous:
                raise Error()
        except Exception:
            raise Error("Не удалось подтвердить восстановление /s/.htaccess. Проверьте доступность подписок.") from None
        if isinstance(exc, Error):
            raise
        raise Error("Не удалось записать правила подписок. Проверьте права на папку s.") from None
    return checksum(desired) if desired else None


def replace(fs, name, data):
    # Для общедоступного имени файла правил временный путь не должен быть предсказуем.
    tmp = secrets.token_hex(32) if name == ".htaccess" else staging(name)
    try:
        write_new(fs, tmp, data)
        fs.posix_rename(tmp, name)
    finally:
        remove(fs, tmp)


def erase(fs, c, name):
    remove(fs, staging(name))
    remove(fs, name)
    if web(c, name)[0] not in (404, 410):
        raise Error("Удаление по HTTPS не подтверждено. Проверьте кэш хостинга и повторите операцию.")


def install(fs, c, name, data, previous):
    """Новая версия видна только после полной записи. При ошибке проверяем откат."""
    before = read(fs, name)
    if (checksum(before) if before is not None else None) != previous:
        raise Error("Файл на хостинге изменился или исчез. Проверьте его либо перевыпустите ссылку.")
    try:
        replace(fs, name, data)
        if web(c, name) != (200, data):
            raise Error("По HTTPS получена другая версия файла.")
    except Exception:
        try:
            now = read(fs, name)
            if now == data and now != before:
                if before is None:
                    erase(fs, c, name)
                else:
                    replace(fs, name, before)
            if before is not None and web(c, name) != (200, before):
                raise Error()
            if read(fs, name) != before:
                raise Error()
        except Exception:
            raise Error("Публикация прервана. Состояние файла не подтверждено. Повторите проверку.") from None
        raise Error("Запись или проверка файла не прошла. Изменения не применены.") from None
