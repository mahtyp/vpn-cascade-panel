"""Персональные подписки. Храним только настройки, идентификаторы источников и адреса выдачи.
Ключ шифрования вне файлов панели. Конфигурации VLESS собираются заново в памяти.
"""
import base64
import json
import os
import re
import secrets
import threading
import time
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote, urlsplit, unquote, parse_qs

from cryptography.fernet import Fernet

import publisher as pub
import subscriptions as subs
from publisher import Error
from subscription_worker import digest
from subscription_coverage import source_binding

FILE = Path(__file__).with_name("hosted.bin")
LOCK = threading.Lock()
APPS = ("Streisand", "v2rayN", "v2rayNG", "Happ", "Другое")


def cipher(create=False):
    try:
        import keyring
        service, user = "vpn-dash-hosted", "master"
        key = keyring.get_password(service, user)
        if not key and create and not FILE.exists():
            key = Fernet.generate_key().decode()
            keyring.set_password(service, user, key)
            if keyring.get_password(service, user) != key:
                raise Error()
        return Fernet(key.encode())
    except Exception:
        raise Error("Недоступен ключ подписок. Проверьте хранилище паролей домашнего ПК.") from None


def load():
    if not FILE.exists():
        return dict(version=0, devices=[], config={}, pair={})
    try:
        return json.loads(cipher().decrypt(FILE.read_bytes()))
    except Error:
        raise
    except Exception:
        raise Error("Не удалось открыть хранилище подписок. Проверьте учётную запись Windows и hosted.bin.") from None


def save(state):
    state["version"] += 1
    raw = cipher(True).encrypt(json.dumps(state, ensure_ascii=False).encode())
    tmp = FILE.with_suffix(".bin.tmp")
    with tmp.open("wb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(FILE)


def profile_title(x):
    # Имена старых устройств обещали показывать только в панели. Не включаем их в ссылку.
    return x.get("title", "Каскад" if x.get("app") == "Streisand" else "")


def view(state, home):
    config = state["config"]
    devices = []
    for x in state["devices"]:
        row = {k: x.get(k) for k in ("id", "name", "app", "live", "labels", "time", "history",
                                      "revoked", "error", "stale", "want")}
        row.update(title=profile_title(x), siteTitle=x.get("site_title", ""), titleError=x.get("title_error", ""),
                   intervalHours=x.get("site_interval", 0),
                   active=bool(x.get("token")), pending=bool(x.get("pending")))
        devices.append(row)
    return dict(version=state["version"], devices=devices, domain=config.get("domain"), intervals=pub.INTERVALS,
                config=config if home else {}, home=home, checked=state.get("checked"),
                auto=config.get("auto", False), replacing=bool(state.get("next_pair")),
                public=state.get("next_pair", state["pair"]).get("public") if home else None)


def source_id(r):
    return source_binding(r["key"], r["srv"]["host"], r["name"], r.get("birth"))


@lru_cache(maxsize=1)
def _published_groups(file, inode, modified, size):
    # В кэше обзора только отпечатки клиентов, без ключей, адресов и имён устройств.
    groups = []
    for x in load()["devices"]:
        if not x.get("token") or any(x.get(k) for k in ("revoked", "pending", "stale", "error")):
            continue
        bindings = x.get("bindings", {})
        group = frozenset(bindings[k] for k in x["live"] if bindings.get(k))
        if len(group) > 1:
            groups.append(group)
    return tuple(groups)


def published_groups():
    # save заменяет файл атомарно. Не берём LOCK при опросе обзора под блокировкой панели.
    try:
        stat = FILE.stat()
        return _published_groups(FILE, stat.st_ino, stat.st_mtime_ns, stat.st_size)
    except (OSError, Error, KeyError, TypeError, AttributeError):
        return ()  # Без подтверждённого состава действует обычная проверка 3X-UI.


def parse_links(body, r):
    try:
        raw = base64.b64decode(body, validate=True)
        if len(raw) > 524288:
            raise ValueError()
        if b"://" not in raw:
            raw = base64.b64decode(b"".join(raw.split()), altchars=b"-_", validate=True)
        hosts = {r["srv"]["host"].lower(), r["export_host"]}
        found = []
        for line in raw.decode("utf-8-sig").splitlines():
            line = line.strip()
            if not line.startswith("vless://") or len(line) > 8192 or re.search(r"[\x00-\x20\x7f]", line):
                continue
            u = urlsplit(line)
            if (u.hostname in hosts and u.port and u.password is None and u.username
                    and digest(unquote(u.username)) == r["uid"] and line not in found):
                found.append(line)
        if found:
            return found
    except (ValueError, KeyError, TypeError):
        pass
    raise Error(r["label"] + ". Нет подходящей ссылки VLESS с адресом этого входа и UUID клиента.")


def assemble(d, keys, bindings, revisions, expected=None):
    if (not isinstance(keys, list) or not 1 <= len(keys) <= 64
            or not all(isinstance(k, str) for k in keys) or len(set(keys)) != len(keys)):
        raise Error("Выберите от одного до 64 клиентов.")
    _, rows, _ = subs.scan(d)
    lines, labels, identities = [], {}, {}
    for k in keys:
        r = rows.get(k)
        if not r or not r["active"] or not r["editable"] or r["protocols"] != ["vless"]:
            raise Error("Один из выбранных клиентов VLESS недоступен. Проверьте состав и обновите список.")
        identities[k] = source_id(r)
        if k in bindings and identities[k] != bindings[k]:
            raise Error("Клиент изменился. Уберите его из подписки и опубликуйте состав заново.")
        if revisions is not None and r["rev"] != revisions.get(k):
            raise Error("Данные клиента изменились. Обновите список перед публикацией.")
        labels[k] = r["label"]
        try:
            result = subs.request(d, r, "export")
        except subs.Error as exc:
            raise Error(str(exc)) from None
        # Доверяем только адресу из конфигурации сервера и собственному домену подписки 3X-UI.
        r["export_host"] = result.get("host")
        links = parse_links(result["body"], r)
        if expected and k in expected["keys"]:
            urls = [urlsplit(link) for link in links]
            selected = [parse_qs(u.query) for u in urls if u.port == expected["port"]]
            if not selected or any(q.get("sni") != [expected["name"]] for q in selected):
                raise Error("3X-UI не подтвердила новый SNI в подписке. Проверьте настройки входа.")
        lines.extend(links)
    data = base64.b64encode(("\n".join(dict.fromkeys(lines)) + "\n").encode())
    if len(data) > 524288:
        raise Error("Слишком большая подписка. Уменьшите число входов.")
    return data, labels, identities


def record(x, text):
    x["history"] = [[time.time(), text]] + x["history"][:29]


def commit(x, plan):
    x.update(plan)
    x.pop("pending", None)
    x.update(time=time.time(), error="", stale=False, revoked=False, want=x["live"])
    record(x, "Опубликовано. " + ", ".join(x["labels"].values()))


def recover(fs, c, x):
    # На случай обрыва SSH, ответа панели или выключения ПК между двумя операциями.
    plan = x["pending"]
    name = plan["token"]
    pub.remove(fs, pub.staging(name))
    data = pub.read(fs, name)
    if name != x.get("token") and data is None:
        x.pop("pending")
        x["error"] = ""
        return
    if data is not None and pub.checksum(data) == plan["checksum"] and pub.web(c, name) == (200, data):
        if x.get("token") and x["token"] != name:
            pub.erase(fs, c, x["token"])
        commit(x, plan)
    elif name == x.get("token") and data and pub.checksum(data) == x["checksum"] and pub.web(c, name) == (200, data):
        x.pop("pending")
    elif name != x.get("token") and (not x.get("token") or pub.read(fs, x["token"]) is not None):
        pub.erase(fs, c, name)
        x.pop("pending")
    else:
        raise Error("Не удалось подтвердить версию на хостинге. Проверьте сайт или отзовите ссылку.")
    x["error"] = ""


def set_site_profile(fs, state, x, title, hours):
    # У других устройств переносим только подтверждённые параметры, без локальных правок.
    profiles = {v["token"]: (v.get("site_title", ""), v.get("site_interval", 0))
                for v in state["devices"] if v is not x and v.get("token")
                and (v.get("site_title") or v.get("site_interval"))}
    if title or hours:
        profiles[x["token"]] = (title, hours)
    verify = (x["token"], x["checksum"]) if x.get("token") else None
    state["title_file"] = pub.apply_profiles(fs, state["config"], state.get("title_file"), profiles, verify)
    x.update(site_title=title, site_interval=hours, title_error="")


def move_site_profile(fs, state, x):
    # Смена адреса и отзыв уже подтверждены. Ошибка заголовков не должна отменять их.
    if x.get("site_title") or x.get("site_interval"):
        try:
            settings = (x.get("site_title", ""), x.get("site_interval", 0)) if x.get("token") else ("", 0)
            set_site_profile(fs, state, x, *settings)
        except Exception:
            x.update(site_title="", site_interval=0, title_error="Не удалось обновить заголовки подписки. Проверьте /s/.htaccess.")
            record(x, x["title_error"])


def publish(d, state, x, action, keys, revisions, expected=None):
    c = state["config"]
    if not c:
        raise Error("Сначала настройте и проверьте хостинг.")
    if x.get("pending") and action not in ("recover", "revoke"):
        raise Error("Сначала проверьте результат предыдущей публикации.")
    if action in ("reissue", "revoke") and not x.get("token") and not x.get("pending"):
        raise Error("Ссылка ещё не выпущена.")
    if action in ("publish", "reissue"):
        data, labels, identities = assemble(d, keys, x.get("bindings", {}), revisions, expected)
    with pub.session(c, state["pair"]) as fs:
        pub.enter(fs, c)
        if action == "recover":
            if x.get("pending"):
                old = x.get("token")
                recover(fs, c, x)
                if old != x.get("token"):
                    move_site_profile(fs, state, x)
            return
        if action == "revoke":
            for name in {x.get("token"), x.get("pending", {}).get("token")} - {None}:
                pub.erase(fs, c, name)
            x.pop("pending", None)
            x.update(token=None, live=[], bindings={}, revoked=True, error="", stale=False)
            move_site_profile(fs, state, x)
            record(x, "Ссылка отозвана")
            return
        pub.check(fs, c)
        old = x.get("token")
        name = old if old and action == "publish" else secrets.token_urlsafe(32)
        plan = dict(token=name, checksum=pub.checksum(data), live=keys, labels=labels, bindings=identities)
        x["pending"] = plan
        save(state)
        pub.install(fs, c, name, data, x["checksum"] if old == name else None)
        if old and old != name:
            pub.erase(fs, c, old)
        commit(x, plan)
        if old != name:
            move_site_profile(fs, state, x)


def configure(state, body):
    c = pub.settings(body.get("config"))
    original = state["config"]
    if not state["pair"]:
        raise Error("Сначала создайте SSH-ключ и добавьте его на хостинг.")
    if original and any(x.get("token") or x.get("pending") for x in state["devices"]):
        if any(c[k] != original[k] for k in c if k != "auto"):
            raise Error("Сначала отзовите действующие ссылки. Иначе на старом хостинге останутся файлы с доступом.")
    if original and (original["host"], original["port"]) == (c["host"], c["port"]):
        c["fingerprint"] = original["fingerprint"]
    elif body.get("fingerprint"):
        c["fingerprint"] = body["fingerprint"]
    else:
        with pub.session(c) as fingerprint:
            return dict(fingerprint=fingerprint)
    pair = state.get("next_pair", state["pair"])
    with pub.session(c, pair) as fs:
        pub.enter(fs, c, create=True)
        pub.check(fs, c)
    if body["action"] == "configure":
        state.update(config=c, checked=time.time(), pair=pair)
        state.pop("next_pair", None)
        save(state)
    return dict(verified=True)


def change(d, state, body, home):
    a = body.get("action")
    if a == "list":
        return {}
    if body.get("version") != state["version"]:
        raise Error("Список изменился. Нажмите «Обновить».")
    if a == "key":
        if not home or state["pair"]:
            raise Error("Ключ создаётся один раз на домашнем компьютере.")
        state["pair"] = pub.keypair()
        save(state)
        return {}
    if a in ("replace_key", "cancel_key"):
        if not home or not state["pair"]:
            raise Error("Для управления ключами откройте панель на домашнем ПК.")
        if a == "replace_key" and not state.get("next_pair"):
            state["next_pair"] = pub.keypair()
        elif a == "cancel_key":
            state.pop("next_pair", None)
        save(state)
        return {}
    if a in ("configure", "test"):
        if not home:
            raise Error("Подключите хостинг на домашнем компьютере.")
        return configure(state, body)
    devices = state["devices"]
    x = next((v for v in devices if v["id"] == body.get("id")), None)
    if a == "add":
        x = dict(id=secrets.token_hex(12), live=[], want=[], history=[], labels={})
        devices.append(x)
    if not x:
        raise Error("Выберите устройство.")
    if a == "url":
        if not x.get("token") or x.get("pending"):
            raise Error("Нет подтверждённой ссылки.")
        url = "https://" + state["config"]["domain"] + "/s/" + x["token"]
        title = profile_title(x)
        if title and x.get("site_title") != title and body.get("named") is True:
            url += "#" + quote(title, safe="")
        return dict(url=url)
    if a in ("edit", "add"):
        name = body.get("name")
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 60 or body.get("app") not in APPS:
            raise Error("Укажите название устройства и приложение.")
        if any(v is not x and v["name"].casefold() == name.strip().casefold() for v in devices):
            raise Error("Такое название уже есть.")
        title = body.get("title", profile_title(x) if a == "edit" else "Каскад")
        if (not isinstance(title, str) or len(title) > 60
                or re.search(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff\u2028\u2029]", title)):
            raise Error("Для названия подписки укажите одну строку до 60 символов.")
        x.update(name=name.strip(), app=body["app"], title=title.strip())
    elif a in ("site_title", "clear_title", "site_interval"):
        if not x.get("token") or x.get("pending"):
            raise Error("Для этой настройки нужна действующая подписка.")
        title, hours = x.get("site_title", ""), x.get("site_interval", 0)
        if a == "site_interval":
            hours = body.get("hours")
            if type(hours) is not int or hours not in pub.INTERVALS:
                raise Error("Выберите интервал автообновления из списка.")
            if not hours and not x.get("site_interval"):
                return {}
            event = f"Сайт передаёт интервал обновления — {hours} ч" if hours else "Передача интервала отключена"
        else:
            title = profile_title(x) if a == "site_title" else ""
            if not title and (a == "site_title" or not x.get("site_title")):
                raise Error("Сначала укажите название в приложении.")
            event = "Название подтверждено по HTTPS" if title else "Название убрано с сайта"
        c = state["config"]
        with pub.session(c, state["pair"]) as fs:
            pub.enter(fs, c)
            set_site_profile(fs, state, x, title, hours)
        record(x, event)
    elif a == "delete" and not x.get("token") and not x.get("pending"):
        devices.remove(x)
    elif a in ("publish", "reissue", "revoke", "recover"):
        if not isinstance(body.get("revisions", {}), dict):
            raise Error("Обновите список клиентов.")
        keys = body.get("keys") if a == "publish" else x["live"]
        try:
            publish(d, state, x, a, keys, body.get("revisions", {}))
        except Error as exc:
            x["error"] = str(exc)
            record(x, str(exc))
            save(state)
            return dict(failure=str(exc))
    else:
        raise Error("Неизвестное действие.")
    save(state)
    return dict(selected=x["id"])


def handle(d, body, home):
    if not isinstance(body, dict):
        raise Error("Проверьте параметры.")
    write = body.get("action") not in ("list", "url")
    if write and body.get("confirm") is not True:
        raise Error("Подтвердите действие.")
    if not LOCK.acquire(False):
        raise Error("Уже идёт работа с подписками. Дождитесь окончания и обновите список.")
    reserved = False
    try:
        if write:
            with d.lock:
                if d.running.intersection({"rotate", "backup"}) or any(j.status == "run" for j in d.prov.jobs.values()):
                    raise Error("Дождитесь завершения текущей задачи.")
                d.running.add("rotate")
                reserved = True
        state = load()
        result = change(d, state, body, home)
        return dict(data=view(state, home), **result)
    finally:
        if reserved:
            with d.lock:
                d.running.discard("rotate")
        LOCK.release()


def rotated(d, targets, job, *, publish_now=None, expected=None):
    """После смены UUID действует настройка хостинга, после SNI — выбор в подтверждении."""
    updated = 0
    with LOCK:
        state = load()
        if publish_now is None:
            publish_now = state["config"].get("auto")
        affected = [x for x in state["devices"] if set(x["live"]).intersection(targets)]
        for x in affected:
            x["stale"] = True
        if affected:
            save(state)
        for x in affected:
            if not publish_now:
                job.log("Обновите связанную подписку устройства вручную.")
                continue
            try:
                publish(d, state, x, "publish", x["live"], None, expected)
                updated += 1
                job.log("Связанная подписка опубликована. Обновите её на устройстве.")
            except Error as exc:
                x["error"] = str(exc)
                record(x, str(exc))
                job.log("Не удалось обновить связанную подписку. Проверьте «Мои подписки».")
            save(state)
    return updated
