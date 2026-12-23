"""Смена учётных данных канала. Ключи не попадают в API, параметры и журналы задач."""
import ipaddress
import json
import re
import secrets
import time
from pathlib import Path

WORKER = Path(__file__).with_name("rotation_worker.py").read_text(encoding="utf-8")
ERRORS = {
    "busy": "На VPS осталась незавершённая смена ключей. Проверьте прежнюю задачу.",
    "changed": "Конфигурация изменилась во время проверки.",
    "peer": "Не совпали параметры канала на входе и выходе.",
    "live": "Работающий интерфейс AWG отличается от конфигурации.",
    "expired": "Истекло время, отведённое на смену ключей.",
    "keygen": "Установленная версия Sudoku не выдала новую пару ключей.",
    "command": "Не прошла проверка утилиты, службы или применение конфигурации.",
    "config": "Не удалось безопасно обработать конфигурацию. Нужны штатные AWG без Docker или Sudoku без sing-box и Mihomo с PyYAML.",
}


class Failed(Exception):
    pass


def plan(d, entry, exit_id, key):
    e, x = d.cfg.by_id(entry), d.cfg.by_id(exit_id)
    if not e or not x or e["role"] != "entry" or x["role"] != "exit":
        raise ValueError("Выберите вход и выход из панели.")
    if not isinstance(key, str) or not re.fullmatch(r"awg:wg[0-9]{1,4}|socks:[0-9]{1,5}", key):
        raise ValueError("Канал не поддерживается.")
    kind = "AWG" if key.startswith("awg:") else "Sudoku"
    ipaddress.ip_address(x["host"])
    routes = []
    for srv in d.cfg.servers:
        if srv["role"] != "entry" or (kind == "AWG" and srv["id"] != entry):
            continue
        for c in d.channels.get(srv["id"], []):
            if c["kind"] != kind or c.get("exit_id") != exit_id or c["host"] != x["host"]:
                continue
            if kind == "AWG" and c["key"] != key:
                continue
            expected = "awg:" + c["iface"] if kind == "AWG" else "socks:%d" % c["port"]
            if c["key"] != expected or any(r[0] == srv["id"] for r in routes):
                raise ValueError("Неоднозначная связка. Проверьте настройки входа.")
            routes.append((srv["id"], expected))
    if (entry, key) not in routes:
        raise ValueError("Канал изменился. Обновите список связей.")
    ids = [sid for sid, _ in routes] + [exit_id]
    servers = [d.cfg.by_id(sid) for sid in ids]
    if any(not d.cfg.get_pw(sid) for sid in ids):
        raise ValueError("Для каждого участника нужен прямой доступ по SSH.")
    return dict(entry=entry, exit=exit_id, key=key, kind=kind, routes=routes,
                servers=[{k:s.get(k) for k in ("id", "host", "name", "role", "port", "user")} for s in servers])


def remote(d, srv, op, token, **params):
    req = dict(op=op, token=token, **params)
    script = "source = %r\nexec(source)\nhandle(%r, source)\n" % (WORKER, req)
    try:
        rc, stdout, _ = d.ssh.run(srv, "python3 -", stdin=script, timeout=85, retry=False)
        if rc:
            raise ValueError()
        msg = json.loads(stdout)
        if "result" in msg and isinstance(msg["result"], dict):
            return msg["result"]
        reason = ERRORS.get(msg.get("error"), ERRORS["config"])
    except Exception:
        reason = "Нет подтверждения операции по SSH."
    raise Failed(srv["name"] + ". " + reason)


def perform(d, job, approved):
    token = secrets.token_hex(12)
    kind, routes = approved["kind"], approved["routes"]
    x = dict(d.cfg.by_id(approved["exit"]))
    entries = [dict(d.cfg.by_id(sid)) for sid, _ in routes]
    servers = [x] + entries
    names = ", ".join(e["name"] for e in entries) + " → " + x["name"]
    job.plan([("before", "Проверка каналов и состава связки", names),
              ("prepare", "Выпуск ключей и подготовка отката", kind),
              ("apply", "Применение настроек", names),
              ("verify", "Проверка трафика и подтверждение", names)])
    staged = []
    applied = False

    def validate():
        if approved != plan(d, approved["entry"], x["id"], approved["key"]):
            raise Failed("Состав связки изменился. Запросите новый план.")

    def check():
        for sid, key in routes:
            result = d.check_channel(sid, key) or {}
            if result.get("status") not in ("ok", "warn") or result.get("ip") != x["host"]:
                raise Failed("Не подтверждён выход через нужный адрес. " + d.cfg.by_id(sid)["name"])
        validate()

    def prepare(srv, **kwargs):
        staged.append(srv)
        return remote(d, srv, "prepare", token, role=srv["role"], kind=kind, host=x["host"], **kwargs)

    try:
        job.begin("before")
        validate()
        if kind == "Sudoku":
            for srv in list(d.cfg.servers):
                if srv["role"] == "entry":
                    actual = remote(d, srv, "inspect", token, host=x["host"])
                    if actual["count"] != sum(sid == srv["id"] for sid, _ in routes):
                        raise Failed("Набор прокси Mihomo изменился. Повторите полную проверку серверов.")
        check()
        job.end("before")
        job.begin("prepare")
        if kind == "AWG":
            data = prepare(entries[0], iface=approved["key"].split(":")[1])
            prepare(x, handoff=data)
        else:
            data = prepare(x)
            for e, (_, key) in zip(entries, routes):
                prepare(e, port=int(key.split(":")[1]), handoff=data)
        job.end("prepare")
        validate()
        job.begin("apply")
        applied = True
        for srv in servers:
            remote(d, srv, "apply", token)
        job.end("apply")
        job.begin("verify")
        time.sleep(2)
        check()
        for srv in servers:
            remote(d, srv, "commit", token)
        job.end("verify")
    except Exception as exc:
        reason = str(exc) if isinstance(exc, Failed) else "Не удалось проверить состав или состояние связки."
        uncertain = []
        for srv in reversed(staged):
            try:
                remote(d, srv, "cancel", token, must_restore=applied)
            except Exception:
                uncertain.append(srv["name"])
        if applied:
            try:
                check()
            except Exception:
                uncertain.append("прохождение трафика")
        if uncertain:
            reason += " Возврат прежних настроек не подтверждён. Проверьте вручную — " + ", ".join(uncertain)
        elif applied:
            reason += " Прежние ключи возвращены, трафик проверен. Старые ключи снова действуют."
        else:
            reason += " Рабочие настройки не менялись."
        raise Failed(reason) from None
    dirty = []
    for srv in servers:
        try:
            remote(d, srv, "clean", token)
        except Exception:
            dirty.append(srv["name"])
    if dirty:
        raise Failed("Новые ключи работают. Не подтверждена очистка временных копий — " + ", ".join(dirty))
    job.log("Ключи заменены. Все указанные каналы проверены через ожидаемый выход.")
