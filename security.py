"""Локальный аудит VPS. Сохраняются только отобранные результаты и изменения."""
import concurrent.futures
import hashlib
import ipaddress
import json
import re
import socket
import time
from collections import Counter
from pathlib import Path

import fw


ACCESS = "Доступ к серверу"
NETWORK = "Сеть и фаервол"
WEB = "3X-UI и сертификаты"
SYSTEM = "Система"
PACKAGES_TITLE = "Обновления безопасности"
SOFTWARE = "Версии программ"
RANK = {"bad": 3, "warn": 2, "unknown": 1, "ok": 0, "info": 0}
PROBE = Path(__file__).with_name("security_probe.py").read_text(encoding="utf-8")


def identity(srv):
    # Замена VPS с сохранением id не должна создавать ложные события.
    return hashlib.sha256(json.dumps([srv["id"], srv["host"], srv.get("port", 22), srv.get("user", "root"), srv["role"]]).encode()).hexdigest()


def web_reach(srv, web):
    if not web or not web.get("exposed") or not web.get("up"):
        return None
    port = web.get("port")
    if type(port) is not int or not 1 <= port <= 65535:
        return None
    try:
        # Только настроенный сервер и порт его собственной веб-панели.
        with socket.create_connection((srv["host"], port), timeout=4):
            return True
    except ConnectionRefusedError:
        return False
    except OSError:
        return None


def tls_status(tls, *, local_panel=False):
    if not tls:
        return "unknown", "Нет данных", "Не удалось выполнить TLS-рукопожатие через локальный адрес VPS."
    if tls == "invalid":
        return "bad", "Ошибка сертификата", "Повторите аудит для уточнения причины."
    if tls.get("version"):
        source = "домену из настроек 3X-UI" if tls["configured"] else "адресу SSH (домен сервиса не задан)"
        return ("ok", tls["version"], "Срок и цепочка доверия проверены на VPS. Сертификат подходит к " + source + ".")
    code = tls.get("code")
    # 18 — самоподписанный сертификат самого сервиса. 19 — проблема в цепочке.
    if local_panel and code == 18:
        return ("info", "Самоподписанный сертификат",
                "3X-UI слушает только локальный адрес VPS. Панель подключается через SSH, "
                "поэтому здесь допустим самоподписанный сертификат. Срок проверяется отдельно.")
    if code in (62, 64):
        if not tls["configured"]:
            return ("unknown", "Адрес SSH не совпал",
                    "Домен сервиса в 3X-UI не задан. Сертификат не подходит для адреса SSH, "
                    "который панель подставила для проверки. Для входа по другому имени результат неизвестен. "
                    "Сверьте с адресом, по которому открываете сам сервис.")
        return ("bad", "Имя не совпадает",
                "Сертификат, который отдаёт сервис, не подходит для имени из настроек 3X-UI. "
                "Проверьте домен сервиса и имена в сертификате.")
    if code in (9, 10):
        title = "Срок ещё не начался" if code == 9 else "Срок истёк"
        note = "Проверьте время на VPS и сроки сертификатов в цепочке, которую сейчас отдаёт сервис."
    elif code in (18, 19):
        title = "Самоподписанный сертификат"
        note = "В цепочке есть самоподписанный сертификат, которому не доверяет система на VPS."
    elif code in (2, 20, 21):
        title = "Нет доверенной цепочки"
        note = ("На VPS не удалось построить цепочку до доверенного центра. Проверьте, отдаёт ли сервис "
                "промежуточные сертификаты (fullchain), и актуальны ли корневые сертификаты на VPS.")
    else:
        title = "Ошибка сертификата"
        note = "Система на VPS отклонила сертификат при TLS-рукопожатии."
    return "bad", title, note + " Код OpenSSL — %s." % code


def package_status(pkgs):
    if not pkgs:
        return "unknown", "Нет данных", "Не удалось прочитать локальные списки APT."
    count, age, checked = pkgs["count"], pkgs["age"], pkgs.get("checked")
    recent = checked is not None and 0 <= checked <= 48
    note = "По локальным спискам APT найдено обновлений безопасности — %d. " % count
    if pkgs.get("total"):
        note = ("Всего обновлений по спискам APT — %d, из них по безопасности — %d. "
                "В общее число входят и отложенные пакеты. " % (pkgs["total"], count))
    if count:
        level, value = "warn", "Доступно обновлений — %d" % count
    elif age is None or (age > 48 and not recent):
        level, value = "unknown", "0 по спискам · свежесть неизвестна"
    elif recent:
        level, value = "ok", "0 по спискам · APT проверен"
    else:
        level, value = "ok", "0 по спискам"
    if age is None:
        note += "Не удалось подтвердить наличие индекса безопасности. "
    if recent:
        note += "Списки APT проверены менее часа назад." if not checked else "Списки APT проверены %d ч назад." % checked
        if age is None:
            note += " Проверьте, подключён ли репозиторий обновлений безопасности на сервере."
    elif level == "unknown" or count:
        note += ("Чтобы свериться с репозиториями, откройте «Обновления» и нажмите «Проверить заново». "
                 "Это обновит списки без установки пакетов.")
    return level, value, note.strip()


def package_row(pkgs):
    level, value, note = package_status(pkgs)
    # Журнал и отметка просмотра зависят только от исправлений безопасности.
    row = dict(id="packages", title=PACKAGES_TITLE, group=SYSTEM, level=level,
               value=value, note=note, token=pkgs["count"] if pkgs else None)
    if pkgs and "total" in pkgs:
        row.update(total=pkgs["total"], securityCount=pkgs["count"])
    return row


def awg_channel_status(result, expected):
    """Проверка должна подтвердить выход через нужный адрес. Сбой SSH или сайта этого не решает."""
    if result.get("bind_failed"):
        return "bind"
    try:
        actual = ipaddress.ip_address(result.get("ip"))
        target = ipaddress.ip_address(expected)
    except ValueError:
        return "unknown"
    if actual != target:
        return "wrong"
    return "passed" if result.get("status") in ("ok", "warn") else "unknown"


def awg_status(f):
    checks = f.get("awg_channels", [])
    missing = f.get("awg")
    passed = checks.count("passed")
    failed = checks.count("wrong") + checks.count("bind")
    notes = []
    if checks:
        notes.append("Трафик прошёл через ожидаемый выход по %d из %d каналов AWG." % (passed, len(checks)))
    else:
        notes.append("Нет проверок каналов AWG для этого сервера. Запустите «Проверить всё» на обзоре и повторите аудит.")
    if "wrong" in checks:
        notes.append("Обнаружен выход через другой адрес.")
    if "bind" in checks:
        notes.append("Не удалось отправить запрос через интерфейс AWG.")
    if "unknown" in checks:
        notes.append("Часть результатов не удалось подтвердить. Подробности есть в разделе «Каналы».")
    if missing:
        notes.append("На диске нет модуля для %s. После загрузки такого ядра туннели могут не подняться."
                     % ", ".join(missing))
    elif "awg" in f and missing is None:
        notes.append("Не удалось проверить наличие модуля после перезагрузки.")
    note = " ".join(notes)
    if failed:
        label = "Не работает" if failed == len(checks) else "Не работает %d из %d" % (failed, len(checks))
        return "bad", label, note
    if missing:
        return "warn", "Риск после перезагрузки", note
    if checks and passed == len(checks):
        return "ok", "Работает", note
    return "unknown", "Нет данных", note


JOURNAL_ERRORS = {
    "timeout": "Поиск в системном журнале занял больше 12 секунд.",
    "missing": "На сервере нет journalctl.",
    "failed": "Команда journalctl завершилась с ошибкой.",
    "empty": "В системном журнале нет записей службы SSH.",
}
AUTH_ERRORS = {
    "empty": "В auth.log и его архивах нет доступных записей SSH за 7 дней.",
    "unreadable": "Не удалось прочитать auth.log или его архив.",
    "format": "Не удалось распознать формат записей SSH в auth.log.",
    "size": "Не удалось проверить весь период. Объём записей auth.log с архивами превысил 2 ГиБ.",
    "timeout": "За 12 секунд не удалось дочитать auth.log и его архивы.",
    "stale": "Последняя запись SSH в auth.log старше суток. Новые входы могли не попасть в файл.",
}


def access_events(add, facts, settings):
    def when(at):
        return time.strftime("%d.%m %H:%M:%S", time.localtime(at))

    for key, title in (("logins", "Успешные входы по SSH"), ("guest", "Команды QEMU Guest Agent")):
        if key not in facts:
            continue
        info = facts[key]
        if info is None:
            add(key, title, note="Не удалось прочитать журнал на сервере.")
            continue
        if info.get("absent"):
            add(key, title, "info", "Агент не обнаружен", "Записей qemu-ga в журнале нет.", [])
            continue
        fallback = JOURNAL_ERRORS.get(info.get("journal_error"), "")
        if fallback and info.get("error"):
            add(key, title, note=fallback + " " + AUTH_ERRORS.get(info["error"], AUTH_ERRORS["unreadable"]))
            continue
        events = sorted(info["events"], key=lambda e: e["at"], reverse=True)
        if key == "logins":
            nets = [ipaddress.ip_network(v, strict=False) for v in settings.get("security_trusted", "").split()]
            def trusted(addr):
                return any(ipaddress.ip_address(addr) in net for net in nets) if nets else addr == info.get("peer")
            messages = ["%s · %s · %s · %s %s" % (when(e["at"]), e["user"], e["ip"], e["method"], e["fp"])
                        for e in events if not trusted(e["ip"])]
            note = ("Доверенные адреса заданы в настройках безопасности." if nets else
                    "Доверенным считается только адрес текущего SSH-подключения панели. Другие адреса можно указать в настройках безопасности.")
            alert = "Вне списка — %d"
        else:
            messages = [when(e["at"]) + (" · SSH-ключи" if e["keys"] else " · запуск команды") for e in events]
            note = "Команду мог запустить провайдер. Аргументы команд не сохраняются."
            alert = "Событий — %d"
        level, value = ("warn", alert % len(messages)) if messages else ("ok", "За 7 дней без замечаний")
        if info.get("source") == "both":
            note = "Проверены системный журнал и auth.log с архивами. " + note
        if info.get("source") == "auth":
            note = (fallback + " " if fallback else "") + "Проверены записи SSH в auth.log и доступных архивах. " + note
            if info.get("since"):
                start = when(info["since"])
                note += " Самая ранняя запись SSH — %s по времени ПК." % start
                if not messages:
                    level, value = "info", "Данные с " + start
        if info.get("partial"):
            if info.get("problem"):
                note += " " + AUTH_ERRORS[info["problem"]]
            if info.get("limited"):
                note += " За 7 дней найдено больше %d событий. Проверены только последние %d." % (
                    info["limited"], info["limited"])
            if info.get("skipped"):
                note += " Не удалось разобрать записей — %d." % info["skipped"]
            if not any(info.get(k) for k in ("problem", "limited", "skipped")):
                note += " Журнал прочитан частично."
            if not messages:
                level, value = "unknown", "Неполный журнал"
        if messages:
            note += " За 7 дней, время ПК. " + " • ".join(messages[:12])
            if len(messages) > 12:
                note += " • Показаны последние 12."
        # Храним для сравнения те же 100 строк. Изменение за этим пределом
        # тоже должно вернуть замечание, без сохранения дополнительных записей.
        tail = hashlib.sha256(json.dumps(messages[100:]).encode()).hexdigest() if len(messages) > 100 else None
        add(key, title, level, value, note, messages[:100], tail=tail)

    if "authorized" in facts:
        files = facts["authorized"]
        if files is None:
            add("authorized", "SSH-ключи пользователей", note="Не удалось проверить все стандартные файлы authorized_keys.")
        else:
            keys = [user + " · " + fp for user, data in files.items() for fp in data["keys"]]
            add("authorized", "SSH-ключи пользователей", "info", "Ключей — %d" % len(keys),
                "Проверены ~/.ssh/authorized_keys локальных пользователей. Изменения видны в журнале. " +
                " • ".join(keys), files)


def audit_rows(srv, f, settings, backup, now):
    rows = []

    def add(key, title, level="unknown", value="Нет данных", note="", token=None, tail=None):
        rows.append(dict(id=key, title=title, group=group, level=level, value=value,
                         note=note or "Не удалось получить достоверный результат. Повторите проверку.",
                         token=value if token is None else token))
        if tail:
            rows[-1]["tail"] = tail

    def inventory(key, title, items, note):
        if items is None:
            add(key, title)
        else:
            items = sorted(set(items))
            add(key, title, "info", str(len(items)), note + " " + (", ".join(items) or "Список пуст."), items)

    group = ACCESS
    ssh = f.get("ssh") or {}
    root = ssh.get("permitrootlogin")
    if root:
        labels = {"no": "Запрещён", "yes": "Разрешён", "without-password": "Пароль запрещён",
                  "prohibit-password": "Пароль запрещён", "forced-commands-only": "Только команды"}
        add("root", "Вход root по SSH", "info", labels.get(root, root),
            "Общая настройка PermitRootLogin. Для отдельных адресов и пользователей возможны исключения.")
    else:
        add("root", "Вход root по SSH")
    if ssh.get("passwordauthentication") and ssh.get("pubkeyauthentication"):
        allowed = [label for key, label in (("passwordauthentication", "Пароль"), ("pubkeyauthentication", "Ключ"),
                   ("kbdinteractiveauthentication", "Диалог")) if ssh.get(key) == "yes"]
        add("auth", "Авторизация SSH", "info", ", ".join(allowed) or "Другие методы",
            "Настройки sshd по умолчанию. AuthenticationMethods — " + ssh.get("authenticationmethods", "неизвестно"),
            {k:v for k,v in ssh.items() if k != "permitrootlogin"})
    else:
        add("auth", "Авторизация SSH")
    access_events(add, f, settings)
    state = f.get("fail2ban")
    labels = {"protected": ("ok", "Правило sshd активно"), "inactive": ("bad", "Служба остановлена"),
              "no_jail": ("warn", "Нет правила sshd"), "missing": ("warn", "Не установлен"),
              "active": ("unknown", "Статус sshd неизвестен")}
    add("f2b", "Fail2ban", *labels.get(state, ("unknown", "Нет данных")),
        note="Проверяем службу и активность стандартной группы правил sshd. Правила с другими именами не оцениваются.")
    inventory("admins", "Администраторы", f.get("admins"), "Локальные учётные записи с UID 0 или в группах sudo и wheel. Отдельные записи sudoers не учитываются.")

    group = NETWORK
    ufw = f.get("ufw") or {}
    status = ufw.get("state")
    if status in ("on", "off", "missing"):
        add("ufw", "Фаервол UFW", "ok" if status == "on" else "warn",
            {"on": "Включён", "off": "Выключен", "missing": "Не установлен"}[status],
            "Помимо UFW на сервере могут действовать другие средства фильтрации.")
    else:
        add("ufw", "Фаервол UFW")
    raw = f.get("firewall") or {}
    if raw.get("listen_ok") and not (raw.get("xui") or {}).get("error"):
        ports = fw.plan(srv, raw)["rows"]
        unknown = sorted("%s/%s (%s)" % (r["port"], r["proto"], r.get("proc") or "процесс неизвестен")
                         for r in ports if r.get("warn"))
        add("ports", "Неизвестные порты", "warn" if unknown else "ok",
            str(len(unknown)) if unknown else "Не найдены",
            "Назначение слушающих портов определено по правилам вкладки «Фаервол». Доступность из интернета отдельно не проверялась. " + ", ".join(unknown), unknown)
    else:
        add("ports", "Неизвестные порты")
    missing_nft = f.get("nft_missing") is True
    if missing_nft:
        note = "UFW включён. " if status == "on" else ""
        add("nft", "nftables", "info", "Утилита не установлена",
            note + "Без утилиты nft панель не может прочитать таблицы и правила nftables.")
    else:
        inventory("tables", "Таблицы nftables", f.get("tables"), "Семейство и имя каждой таблицы.")
    for key, title, fingerprint in (("ufw_rules", "Правила UFW", ufw.get("rules")), ("rules", "Правила nftables", f.get("rules"))):
        if key == "rules" and missing_nft:
            continue
        if fingerprint:
            add(key, title, "info", "Снимок получен", "Для сравнения сохраняется только отпечаток правил.", fingerprint)
        elif key != "ufw_rules" or status != "missing":
            add(key, title)
    ip6 = f.get("ipv6")
    if ip6:
        add("ipv6", "IPv6", "warn" if ip6 == "unconfirmed" else "info",
            {"none": "Нет адреса scope global", "drop": "Есть политика DROP", "unconfirmed": "Проверить фильтрацию"}[ip6],
            "Проверяются адреса scope global и политика входящих цепочек IPv6. Отдельные разрешения и облачный фаервол здесь не видны.")
    else:
        add("ipv6", "IPv6")

    group = WEB
    web = f.get("web")
    local_panel = bool(web and web.get("up") is True and web.get("exposed") is False)
    if web is not None or srv["role"] == "entry":
        if not web or not web.get("up") or web.get("exposed") is None:
            add("web", "Веб-панель 3X-UI", note="Нет сведений о слушающем порте панели.")
        elif local_panel:
            add("web", "Веб-панель 3X-UI", "ok", "Только локально", "Панель слушает только локальный адрес VPS.")
        else:
            add("web", "Веб-панель 3X-UI", "warn", "Внешний интерфейс",
                "Сервис слушает внешний интерфейс. Проверьте ограничения доступа к порту.")
            reach = f.get("reach")
            note = "Проверяется TCP-соединение с домашнего ПК. Доступ из других сетей может отличаться."
            if reach is None:
                add("reach", "Доступ к 3X-UI с ПК", note=note + " Не получен однозначный ответ.")
            else:
                add("reach", "Доступ к 3X-UI с ПК", "bad" if reach else "info",
                    "Порт доступен" if reach else "Соединение отклонено", note)
    for prefix, service in (("web", "3X-UI"), ("sub", "подписки")):
        key = prefix + "_cert"
        if key not in f:
            continue
        cert = f[key]
        title = "Сертификат " + service
        tls = f.get(prefix + "_tls")
        local_web = prefix == "web" and local_panel
        if prefix + "_tls" in f or (cert and cert.get("configured")):
            add(prefix + "_tls", "TLS " + service, *tls_status(tls, local_panel=local_web))
        if cert is None:
            add(key, title)
            continue
        if not cert["configured"]:
            add(key, title, "info" if prefix == "web" and not (web or {}).get("exposed") else "warn",
                "Не задан", "В настройках сервиса нет сертификата. TLS может обслуживать отдельный прокси.")
            continue
        if cert.get("missing"):
            add(key, title, "bad", "Файл отсутствует", "Файл из настроек сервиса не найден.")
            continue
        days = (cert["end"] - now) / 86400
        limit = 0.5 if cert["end"] - cert["start"] < 864000 else settings.get("cert_days", 10)
        level = "bad" if days <= 0 or cert["start"] > now else "warn" if days < limit else "ok"
        expiry = time.strftime("%d.%m.%Y %H:%M", time.localtime(cert["end"]))
        status = ("Истёк " if days <= 0 else "Ещё не действует") if level == "bad" else (
            "Истекает " if level == "warn" else "Действует до ")
        add(key, title, level, status + (expiry if cert["start"] <= now else ""),
            "Срок сертификата на диске по времени домашнего ПК.", [cert["fp"], level])
        acme = cert.get("acme")
        title = "Продление " + service
        if acme:
            problem = acme["standalone"] and acme["port80"] is False
            add(prefix + "_renew", title, "warn" if problem or not acme["cron"] else "ok",
                "Проверить порт 80" if problem else "Есть задание cron" if acme["cron"] else "Нет задания cron",
                "Проверяется acme.sh и доступность порта 80 по правилам UFW для standalone. Другие способы продления не оцениваются.")
        elif local_web and isinstance(tls, dict) and tls.get("code") == 18:
            add("web_renew", title, "info", "Без acme.sh",
                "Для самоподписанного сертификата локальной 3X-UI настройка acme.sh не требуется. "
                "Срок действия указан в строке «Сертификат 3X-UI».")
        else:
            add(prefix + "_renew", title, note="Настройки acme.sh для этого сертификата не найдены. "
                "Если сертификат продлевается другим способом, панель этого не видит.")

    group = SYSTEM
    rows.append(package_row(f.get("packages")))
    add("kernel", "Ядро Linux", "info", f["kernel"], "Версия работающего ядра.")
    add("reboot", "Перезагрузка", "warn" if f["reboot"] else "ok", "Требуется" if f["reboot"] else "Не требуется",
        "По системному признаку reboot-required.")
    if "awg" in f or f.get("awg_channels"):
        add("awg", "Каналы AmneziaWG", *awg_status(f))
    if "integrity" in f:
        title = "Целостность системных файлов"
        report = f["integrity"]
        if report is None:
            add("integrity", title, note="Не удалось завершить сверку с dpkg. Проверьте доступность базы пакетов и повторите аудит.")
        else:
            issues = report["problems"]
            add("integrity", title, "warn" if issues else "ok",
                "Расхождений — %d" % len(issues) if issues else "Расхождений нет",
                "Сверка с локальной базой dpkg охватывает системные программы и файлы systemd. "
                "Конфигурации в /etc и вручную установленные программы исключены. "
                "Проверенные пакеты — " + ", ".join(report["packages"]) + ".", issues)
            rows[-1]["files"] = [[path, file_status(code)] for path, code in sorted(issues.items())]
    if "cron" in f:
        title = "Задания cron"
        cron = f["cron"]
        if cron is None:
            add("cron", title, note="Не удалось полностью прочитать файлы cron. Предыдущий снимок сохранён.")
        else:
            add("cron", title, "info", "Файлов — %d" % len(cron),
                "Системные и пользовательские расписания и периодические скрипты. "
                "Сравниваем содержимое и права файлов. Для ссылок проверяем путь назначения. "
                "Тексты заданий остаются на сервере.", cron)
            rows[-1]["inventory"] = sorted(cron)
    units = f.get("units")
    if units:
        enabled = sorted(k for k, v in units.items() if v in ("enabled", "enabled-runtime"))
        add("startup", "Автозагрузка systemd", "info", "Включено — %d" % len(enabled),
            "Список включённых служб, сокетов и таймеров. Панель также замечает появление новых "
            "служб, даже если автозапуск пока выключен.", units)
        rows[-1]["inventory"] = enabled
    else:
        add("startup", "Автозагрузка systemd", note="Не удалось прочитать список служб, сокетов и таймеров.")
    if units:
        important = {k:v for k,v in units.items() if k in ("ssh.service","sshd.service","ssh.socket","x-ui.service",
                     "mihomo.service","sudoku.service","fail2ban.service") or k.startswith("awg-quick@") and k != "awg-quick@.service"}
        disabled = [k for k,v in important.items() if v in ("disabled","masked") and not
                    (k.startswith("ssh") and any(x.startswith("ssh") and y == "enabled" for x,y in important.items()))]
        if important:
            add("core", "Основные службы", "warn" if disabled else "info", "Проверить автозапуск" if disabled else "Проверено",
                ", ".join(k + " — " + v for k,v in sorted(important.items())), important)
    if backup is not None:
        level, value, note = backup
        add("backup", "Резервная копия", level, value, note)
    group = SOFTWARE
    for key, name in (("xui","3X-UI"),("xray","Xray"),("mihomo","Mihomo"),("sudoku","Sudoku"),("awg_version","AmneziaWG")):
        if f.get(key):
            add(key, name, "info", f[key], "Версия по данным сервера.")
        elif key in f:
            add(key, name)
    return rows


def file_status(code):
    if code is None:
        return "Нет расхождения"
    return "Файл отсутствует" if code == "missing" else "Изменён"


def unit_state(state):
    return {"enabled": "Включено", "enabled-runtime": "Включено до перезагрузки",
            "disabled": "Выключено", "masked": "Заблокировано", "static": "Статическое",
            "alias": "Псевдоним"}.get(state, state)


def changes(old, new):
    key, a, b = new["id"], old["token"], new["token"]
    if key in ("logins", "guest"):
        fresh = [x for x in b if x not in a]
        if fresh:
            yield "—", " • ".join(fresh[:12]), "warn"
        return
    if key == "authorized":
        for user in sorted(set(a) | set(b)):
            if a.get(user) == b.get(user):
                continue
            before, after = (Counter(t.get(user, {}).get("keys", [])) for t in (a, b))
            for fp in sorted((before - after).elements()):
                yield user + " · " + fp, "Ключ удалён", "warn"
            for fp in sorted((after - before).elements()):
                yield "Ключа не было", user + " · " + fp, "warn"
            if before == after:
                if user not in b:
                    yield user + " · authorized_keys", "Файл удалён", "warn"
                elif user not in a:
                    yield "—", user + " · создан пустой файл ключей", "changed"
                elif a[user]["hash"] != b[user]["hash"]:
                    yield user + " · authorized_keys", "Изменено содержимое, отпечатки прежние", "warn"
                else:
                    yield user + " · authorized_keys", "Обновлено время файла, содержимое прежнее", "changed"
        return
    if key == "integrity":
        for path in sorted(set(a) | set(b)):
            if a.get(path) != b.get(path):
                before, after = file_status(a.get(path)), file_status(b.get(path))
                yield (path + " · " + before, "Изменён повторно" if before == after else after,
                       "warn" if path in b else "ok")
        return
    if key == "cron":
        for path in sorted(set(a) | set(b)):
            if path not in a:
                yield "—", path, "warn"
            elif path not in b:
                yield path, "Файл удалён", "warn"
            elif a[path] != b[path]:
                yield path, "Изменено содержимое, права или ссылка", "warn"
        return
    if key == "startup" and isinstance(b, dict):
        if isinstance(a, list):
            # До обновления знали только включённые службы и сокеты, без таймеров.
            a = dict.fromkeys(a, "enabled")
            b = {k:v for k,v in b.items() if not k.endswith(".timer") and (k in a or v == "enabled")}
        for name in sorted(set(a) | set(b)):
            if a.get(name) == b.get(name):
                continue
            enabled = b.get(name) in ("enabled", "enabled-runtime")
            before, after = (name + " · " + unit_state(t[name]) if name in t else "—" for t in (a, b))
            yield before, after, "warn" if enabled or name not in a else "changed"
        return
    if key == "packages":
        # В старых снимках вместо числа хранилась строка «0 (старые списки)».
        if isinstance(a, str):
            count = a.partition(" ")[0]
            a = int(count) if count.isdigit() else a
        if a != b:
            yield old["value"], new["value"], "warn" if b else "ok"
        return
    if a == b:
        return
    # Старые записи AWG отражали только состояние файлов, а не проверку каналов.
    if key == "awg" and (isinstance(a, list) or a == "Есть для всех ядер"):
        return
    if key in ("tables", "ports", "admins", "startup") and isinstance(a, list) and isinstance(b, list):
        for item in sorted(set(b) - set(a)):
            yield "—", item, "warn"
        for item in sorted(set(a) - set(b)):
            yield item, "—", "ok" if key == "ports" else "changed"
        return
    before, after = old["value"], new["value"]
    delta = RANK[new["level"]] - RANK[old["level"]]
    trend = new["level"] if delta > 0 else "ok" if delta < 0 else "changed"
    if key in ("rules", "ufw_rules"):
        before, after, trend = "Отпечаток " + a[:8], "Отпечаток " + b[:8], "warn"
    elif key in ("core", "auth"):
        for name in sorted(set(a) | set(b)):
            if a.get(name) != b.get(name):
                yield name + " " + a.get(name, "—"), name + " " + b.get(name, "—"), "warn"
        return
    elif key.endswith("_cert") and before == after:
        after += " (заменён)"
    yield before, after, trend


def review_code(key, row):
    """Версия именно той строки, которую видел пользователь, включая её отметку."""
    return hashlib.sha256(json.dumps([key, row], sort_keys=True).encode()).hexdigest()


def keep_review(old, prev, row):
    if not old or not old.get("reviewed") or not prev or old["level"] != row["level"]:
        return False
    if row["id"] in ("logins", "guest"):
        # Старые события уходят из окна в 7 дней. Любое новое, даже с тем же
        # адресом, пользователем и ключом, требует отдельного просмотра.
        return (prev.get("tail") == row.get("tail")
                and not (Counter(row["token"]) - Counter(prev["token"])))
    if prev["token"] != row["token"] or old["value"] != row["value"]:
        return False
    # В пояснении APT постоянно меняется возраст списков.
    return row["id"] == "packages" or old["note"] == row["note"]


PENDING = "acknowledged=0 AND superseded=0 AND trend IN ('warn','bad')"


class Journal:
    """Снимок, предыдущие достоверные значения и события обновляются одной транзакцией."""
    def __init__(self, hist):
        self.db = hist.db
        self.lock = hist.lock
        self.revision = 0
        self.cache = {}
        with self.lock, self.db:
            self.db.executescript("""
                CREATE TABLE IF NOT EXISTS security_state (
                    server TEXT PRIMARY KEY, attempt REAL, result TEXT, baseline TEXT, error TEXT);
                CREATE TABLE IF NOT EXISTS security_changes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, server TEXT, at REAL, title TEXT,
                    previous TEXT, current TEXT, trend TEXT, acknowledged INTEGER DEFAULT 0);
                CREATE INDEX IF NOT EXISTS security_by_server ON security_changes(server, id);
                CREATE INDEX IF NOT EXISTS security_time ON security_changes(at);
            """)
            # Не приписываем пользователю ручное подтверждение устаревших событий.
            columns = {r[1] for r in self.db.execute("PRAGMA table_info(security_changes)")}
            if "superseded" not in columns:
                self.db.execute("ALTER TABLE security_changes ADD COLUMN superseded INTEGER NOT NULL DEFAULT 0")
            for key, baseline in self.db.execute("SELECT server,baseline FROM security_state").fetchall():
                last = json.loads(baseline).get("packages", {})
                self._retire_packages(key, last.get("level") == "ok")
                self._refresh(key)

    def _retire_packages(self, key, clear):
        # В старой истории тип проверки хранится только в title. Порядок задаёт id,
        # даже если у двух изменений одинаковое время или часы ПК перевели назад.
        sql = "UPDATE security_changes SET superseded=1 WHERE server=? AND title=? AND " + PENDING
        args = (key, PACKAGES_TITLE)
        if not clear:
            sql += " AND id < (SELECT max(id) FROM security_changes WHERE server=? AND title=?)"
            args += args
        self.db.execute(sql, args)

    def _refresh(self, key):
        attempt, result, error = self.db.execute(
            "SELECT attempt,result,error FROM security_state WHERE server=?", (key,)).fetchone()
        rows = json.loads(result)
        # На обзоре об обновлениях уже сообщает аудит. В журнале оставляем все события.
        pending, other = self.db.execute(
            "SELECT count(*), count(CASE WHEN title<>? THEN 1 END) FROM security_changes WHERE server=? AND " + PENDING,
            (PACKAGES_TITLE, key)).fetchone()
        has_updates = any(r["id"] == "packages" and r["level"] == "warn" for r in rows)
        active = [r for r in rows if not r.get("reviewed")]
        self.cache[key] = dict(attempt=attempt, error=error, pending=pending,
                               overviewPending=other if has_updates and not error else pending,
                               at=max((r["at"] for r in rows if r["id"] != "packages"), default=0),
                               issues=sum(r["level"] in ("bad", "warn") for r in active),
                               reviewed=len(rows) - len(active),
                               missing=sum(r["level"] == "unknown" for r in rows),
                               critical=any(r["level"] == "bad" for r in active))
        self.revision += 1

    def _observe(self, key, last, row, at, old=None):
        row["at"] = at
        row.pop("reviewed", None)
        item = row["id"]
        prev = last.get(item)
        if row["level"] == "unknown":
            if prev and row["value"] == "Нет данных":
                row["note"] += " Последний результат от %s — %s." % (
                    time.strftime("%d.%m %H:%M", time.localtime(prev["at"])), prev["value"])
            return
        if not prev and item in ("logins", "guest"):
            prev = {"token": []}
        if prev:
            events = list(changes(prev, row))
            if events and item in ("authorized", "cron", "startup"):
                row["diff"] = [[before, after] for before, after, _ in events]
                if any(trend == "warn" for _, _, trend in events):
                    row["level"] = "warn"
                    row["value"] = "Изменений — %d" % len(events)
            for before, after, trend in events:
                self.db.execute("INSERT INTO security_changes(server,at,title,previous,current,trend) "
                                "VALUES (?,?,?,?,?,?)", (key, at, row["title"], before, after, trend))
        if item == "packages":
            self._retire_packages(key, row["level"] == "ok")
        if row["level"] in ("bad", "warn") and keep_review(old, prev, row):
            row["reviewed"] = True
        last[item] = {k: row[k] for k in ("at", "value", "token", "level")}
        if "tail" in row:
            last[item]["tail"] = row.pop("tail")

    def record(self, srv, rows, at, error=""):
        key = identity(srv)
        with self.lock:
            with self.db:
                stored = self.db.execute("SELECT result,baseline FROM security_state WHERE server=?", (key,)).fetchone()
                result, baseline = stored or ("[]", "{}")
                if not error:
                    last = json.loads(baseline)
                    old = {r["id"]: r for r in json.loads(result)}
                    for row in rows:
                        self._observe(key, last, row, at, old.get(row["id"]))
                    baseline = json.dumps(last, ensure_ascii=False)
                    result = json.dumps([{k:v for k,v in row.items() if k != "token"} for row in rows], ensure_ascii=False)
                self.db.execute("INSERT OR REPLACE INTO security_state VALUES (?,?,?,?,?)",
                                (key, at, result, baseline, error))
            self._refresh(key)

    def note_apt_refresh(self, srv, pkgs, at):
        # Меняется только строка APT. Время, ошибка и расписание полного аудита сохраняются.
        key = identity(srv)
        with self.lock:
            with self.db:
                stored = self.db.execute("SELECT attempt,result,baseline,error FROM security_state WHERE server=?",
                                         (key,)).fetchone()
                attempt, result, baseline, error = stored or (0, "[]", "{}", "")
                rows, last = json.loads(result), json.loads(baseline)
                last["_apt"] = dict(at=at, packages=pkgs)
                for i, old in enumerate(rows):
                    if old["id"] == "packages":
                        row = package_row(pkgs)
                        self._observe(key, last, row, at, old)
                        row.pop("token")
                        rows[i] = row
                        break
                self.db.execute("INSERT OR REPLACE INTO security_state VALUES (?,?,?,?,?)",
                                (key, attempt, json.dumps(rows, ensure_ascii=False), json.dumps(last, ensure_ascii=False), error))
            self._refresh(key)

    def apt_refresh(self, srv):
        with self.lock:
            row = self.db.execute("SELECT baseline FROM security_state WHERE server=?", (identity(srv),)).fetchone()
            return json.loads(row[0]).get("_apt") if row else None

    def prune(self, servers, days, now):
        keys = {identity(s) for s in servers}
        with self.lock:
            with self.db:
                removed = set(self.cache) - keys
                for key in removed:
                    self.db.execute("DELETE FROM security_changes WHERE server=?", (key,))
                    self.db.execute("DELETE FROM security_state WHERE server=?", (key,))
                count = self.db.execute("DELETE FROM security_changes WHERE at < ?", (now - days * 86400,)).rowcount
            for key in removed:
                self.cache.pop(key)
                self.revision += 1
            if count:
                for key in self.cache:
                    self._refresh(key)

    def summary(self, servers):
        with self.lock:
            return dict(rev=self.revision, servers={s["id"]: self.cache.get(identity(s), {}) for s in servers})

    def review(self, servers, sid, item, code, reviewed):
        """Меняем только локальный снимок. Сравнение и журнал изменений независимы."""
        if type(reviewed) is not bool or not isinstance(code, str):
            return False
        srv = next((s for s in servers if s["id"] == sid), None)
        if not srv:
            return False
        key = identity(srv)
        with self.lock:
            stored = self.db.execute("SELECT result FROM security_state WHERE server=?", (key,)).fetchone()
            rows = json.loads(stored[0]) if stored else []
            row = next((r for r in rows if r["id"] == item), None)
            if (not row or row["level"] not in ("warn", "bad") or bool(row.get("reviewed")) == reviewed
                    or code != review_code(key, row)):
                return False
            row["reviewed"] = reviewed
            with self.db:
                self.db.execute("UPDATE security_state SET result=? WHERE server=?",
                                (json.dumps(rows, ensure_ascii=False), key))
            self._refresh(key)
            return True

    def acknowledge(self, servers, eid):
        if type(eid) is not int or not 0 < eid < 2**63:
            return False
        with self.lock:
            row = self.db.execute("SELECT server FROM security_changes WHERE id=? AND superseded=0 AND trend IN ('warn','bad')", (eid,)).fetchone()
            if not row or row[0] not in {identity(s) for s in servers}:
                return False
            with self.db:
                self.db.execute("UPDATE security_changes SET acknowledged=1 WHERE id=?", (eid,))
            self._refresh(row[0])
            return True

    def view(self, servers, sid="", trend="", offset=0):
        mapping = {identity(s): s for s in servers}
        keys = [k for k,s in mapping.items() if not sid or sid == s["id"]]
        with self.lock:
            results = {}
            for key, srv in mapping.items():
                row = self.db.execute("SELECT result FROM security_state WHERE server=?", (key,)).fetchone()
                results[srv["id"]] = json.loads(row[0]) if row else []
                for item in results[srv["id"]]:
                    if item["level"] in ("warn", "bad"):
                        item["reviewCode"] = review_code(key, item)
            query = " FROM security_changes WHERE server IN (" + ",".join("?" for _ in keys) + ")"
            if trend == "pending":
                query += " AND " + PENDING
            elif trend:
                query += " AND trend=?"
                keys.append(trend)
            count = self.db.execute("SELECT count(*)" + query, keys).fetchone()[0]
            rows = self.db.execute("SELECT id,server,at,title,previous,current,trend,acknowledged,superseded" + query +
                                   " ORDER BY id DESC LIMIT 50 OFFSET ?", [*keys, offset])
            events = [{"id": i, "server": mapping[k]["id"], "name": mapping[k]["name"], "at": at,
                       "title": title, "from": before, "to": after, "trend": t, "ack": bool(ack), "superseded": bool(superseded)}
                      for i,k,at,title,before,after,t,ack,superseded in rows]
            return dict(rev=self.revision, results=results, events=events, count=count)


class Security:
    def __init__(self, dash, probe):
        self.d = dash
        self.journal = Journal(dash.hist)
        self.script = 'MODE = "lib"\n' + probe + "\n" + PROBE
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=2)
        self.next_cleanup = 0
        self.days = None
        self.retry_after = {}

    def tick(self):
        now = time.time()
        cfg = self.d.cfg
        days = int(cfg.settings.get("security_days", 30))
        if now >= self.next_cleanup or self.days != days:
            with self.d.lock:
                self.journal.prune(cfg.servers, days, now)
            self.next_cleanup, self.days = now + 3600, days
        interval = int(cfg.settings.get("security_hours", 6))
        if not interval:
            return
        state = self.journal.summary(cfg.servers)["servers"]
        batch = {}
        for srv in list(cfg.servers):
            sid = srv["id"]
            last = state.get(sid, {})
            wait = min(interval * 3600, 900) if last.get("error") else interval * 3600
            if now - last.get("attempt", 0) >= wait and now >= self.retry_after.get(sid, 0):
                self.retry_after[sid] = now + 60
                self.start(sid, scheduled=batch)

    def start(self, sid="", *, scheduled=None):
        # Один канал одновременно относится к входу и выходу. Проверяем его один раз за запуск.
        batch = {} if scheduled is None else scheduled
        since = time.time() - (120 if scheduled is not None else 0)
        queued = 0
        for srv in list(self.d.cfg.servers):
            if sid and srv["id"] != sid:
                continue
            key = "security:" + srv["id"]
            if not self.d.cfg.get_pw(srv["id"]):
                continue
            with self.d.lock:
                if key in self.d.running:
                    continue
                self.d.running.add(key)
            try:
                self.pool.submit(self._audit, dict(srv), key, batch, since)
            except RuntimeError:
                with self.d.lock:
                    self.d.running.discard(key)
                raise
            queued += 1
        return queued

    def note_apt_refresh(self, srv, pkgs):
        with self.d.lock:
            current = self.d.cfg.by_id(srv["id"])
            if current and identity(current) == identity(srv):
                snapshot = dict(pkgs, checked=0) if pkgs else None
                self.journal.note_apt_refresh(srv, snapshot, time.time())

    def after_upgrade(self, srv):
        """После успешного apt update и установки проверить оставшиеся пакеты без полного аудита."""
        try:
            code, out, _ = self.d.ssh.run(srv, "python3 -", stdin=self.script + "\nprint(json.dumps(packages()))\n",
                                         timeout=40, retry=True)
            if code:
                return False
            pkgs = json.loads(out.strip().splitlines()[-1])
            if not pkgs or pkgs["age"] is None:
                return False
            self.note_apt_refresh(srv, pkgs)
            return True
        except Exception:
            return False  # сбой проверки не отменяет состоявшуюся установку

    def packages(self, srv, pkgs, at, started=None):
        refresh = self.journal.apt_refresh(srv)
        if not refresh or not 0 <= at - refresh["at"] <= 48 * 3600:
            return pkgs
        saved = refresh["packages"]
        if started is not None and refresh["at"] >= started:  # ответ старого аудита пришёл после ручной проверки
            return saved
        if pkgs and saved and pkgs.get("index") == saved.get("index"):
            elapsed = int((at - refresh["at"]) / 3600)
            if pkgs.get("checked") is None or pkgs["checked"] > elapsed:
                return dict(pkgs, checked=elapsed)
        return pkgs

    def _backup(self, srv, facts, now):
        if (self.d.backup_target() or {}).get("id") != srv["id"]:
            return None
        hours = self.d.cfg.settings.get("backup_hours", 24)
        if not hours:
            return "info", "Расписание выключено", "Автоматическое резервное копирование выключено."
        short = facts.get("hostname") or ""
        if not short or short == "localhost":
            return "unknown", "Нет данных", "Не удалось связать архив с уникальным именем сервера."
        pattern = r"vpn-backup-" + re.escape(short) + r"-\d{4}-\d{2}-\d{2}_\d{4}\.tar\.gz"
        try:
            files = [x for x in self.d.backups_list() if x["size"] and re.fullmatch(pattern, x["name"])]
        except OSError:
            return "unknown", "Нет данных", "Не удалось прочитать папку с архивами."
        if not files:
            return "warn", "Не найден", "На ПК нет архива с текущим именем этого сервера."
        last = files[0]["mtime"]
        stale = now - last > (hours + 1) * 3600
        return ("warn" if stale else "ok", "Устарела" if stale else "Актуальна",
                "Архив по имени хоста на ПК от %s. Содержимое не проверялось." % time.strftime("%d.%m %H:%M", time.localtime(last)))

    def _check_awg(self, entry, key, host, since):
        rk = entry + ":" + key
        with self.d.lock:
            result = self.d.results.get(rk, {})
        if not since <= result.get("at", 0) <= time.time():
            self.d.check_channel(entry, key)
            with self.d.lock:
                result = self.d.results.get(rk, {})
        with self.d.lock:
            current = next((ch for ch in self.d.channels.get(entry, []) if ch["key"] == key), None)
            if not current or current.get("host") != host or not since <= result.get("at", 0) <= time.time():
                return "unknown"
        return awg_channel_status(result, host)

    def _awg_channels(self, sid, batch, since):
        pending = []
        with self.d.lock:
            for entry, key in self.d._fw_channels(sid):
                if not key.startswith("awg:"):
                    continue
                ch = next(c for c in self.d.channels[entry] if c["key"] == key)
                route = (entry, key, ch.get("host"))
                if route not in batch:
                    batch[route] = self.d.leaf.submit(self._check_awg, *route, since)
                pending.append(batch[route])
        if not pending:
            return []
        done, _ = concurrent.futures.wait(pending, timeout=int(self.d.cfg.settings.get("channel_timeout", 15)) + 30)
        return [job.result() if job in done and not job.cancelled() and not job.exception() else "unknown"
                for job in pending]

    def _audit(self, srv, key, batch=None, since=None):
        try:
            # Пока задание стояло в очереди, адрес сервера мог измениться.
            with self.d.lock:
                current = self.d.cfg.by_id(srv["id"])
                if not current or identity(current) != identity(srv):
                    return
            try:
                started = time.time()
                script = self.script + "\nprint(json.dumps(security_collect(%r)))\n" % srv["host"]
                code, out, _ = self.d.ssh.run(srv, "python3 -", stdin=script, timeout=130, retry=True)
                if code or not out.strip():
                    raise ValueError("пустой ответ")
                facts = json.loads(out.strip().splitlines()[-1])
                facts["reach"] = web_reach(srv, facts.get("web"))
                facts["awg_channels"] = self._awg_channels(srv["id"], batch if batch is not None else {}, since or time.time())
                at = time.time()
                backup = self._backup(srv, facts, at)
            except Exception:
                facts = None
            with self.d.lock:
                current = self.d.cfg.by_id(srv["id"])
                if current and identity(current) == identity(srv):
                    # Между выбором отметки APT и записью аудита не должна вклиниться ручная проверка.
                    rows, error = [], "Аудит не завершён. Проверьте связь по SSH и повторите проверку."
                    if facts is not None:
                        try:
                            facts["packages"] = self.packages(srv, facts.get("packages"), time.time(), started)
                            rows = audit_rows(srv, facts, self.d.cfg.settings, backup, at)
                            error = ""
                        except Exception:
                            pass  # ответ SSH может содержать адреса, параметры подключения и чужой текст
                    self.journal.record(srv, rows, time.time(), error)
        except Exception:
            self.d.note("bad", "Не удалось сохранить аудит безопасности в локальную историю.")
        finally:
            with self.d.lock:
                self.d.running.discard(key)
