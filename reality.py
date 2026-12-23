"""Смена сайта REALITY на одном входящем. План в памяти, запись только после подтверждения."""
import ipaddress
import json
import secrets
import time
from pathlib import Path

import hosted
import neighbors
from provision import Job, Stop

WORKER = Path(__file__).with_name("reality_worker.py").read_text(encoding="utf-8")
CHANGED = "Настройки изменились. Откройте подтверждение заново."
MESSAGES = {
    "changed": CHANGED,
    "service": "Проверьте службу x-ui, файл конфигурации Xray и наличие ss. Настройки не изменены.",
    "db": "Не удалось проверить базу 3X-UI. Нужна версия с общей таблицей клиентов.",
    "dns": "С входа имя указывает на другой адрес. Повторите проверку соседей.",
    "tls": "С входа не подтвердились сертификат, TLS 1.3 и h2. Выберите другой сайт.",
    "restored": "Xray не подтвердил новые настройки. Прежние настройки восстановлены.",
    "rollback": "Не удалось подтвердить откат. Проверьте вход и Xray в 3X-UI.",
}


class Error(Exception):
    pass


def call(d, srv, op, **args):
    script = WORKER + "\nprint(json.dumps(handle(%r)))\n" % dict(args, op=op)
    try:
        rc, out, _ = d.ssh.run(srv, "python3 -", stdin=script, timeout=165 if op == "apply" else 30, retry=False)
        reply = json.loads(out)
        if not rc and isinstance(reply, dict):
            if reply.get("error") in MESSAGES:
                raise Error(MESSAGES[reply["error"]])
            valid = reply.get("ok") is True if op == "apply" else isinstance(reply.get("options"), list)
            if valid:
                return reply
    except Error:
        raise
    except Exception:
        pass
    raise Error("Ответ по SSH потерян. Проверьте SNI и публикации вручную." if op == "apply" else
                "Не удалось прочитать входящие 3X-UI по SSH.")


def candidate(d, sid, name, ip):
    with d.lock:
        srv = d.cfg.by_id(sid)
        nb = d.nb.get(sid) or {}
        if not srv or srv["role"] != "entry" or not any(
                r.get("name") == name and r.get("ip") == ip and neighbors.eligible(r) for r in nb.get("genuine", [])):
            raise Error("Выберите подходящий сайт из результатов проверки этого входа.")
        srv = srv.copy()
    host = neighbors.public_ip(srv["host"])
    if (not host or host != nb.get("ip") or host == ip
            or ipaddress.ip_address(ip) not in ipaddress.ip_network(host + "/24", strict=False)):
        raise Error("Адрес входа изменился. Проверьте соседей заново.")
    return srv


def plan(d, sid, name, ip):
    srv = candidate(d, sid, name, ip)
    rows = call(d, srv, "plan")["options"]
    if not rows:
        raise Error("На сервере нет активных локальных входящих VLESS REALITY.")
    with hosted.LOCK:
        state = hosted.load()
    choices = []
    for row in rows:
        keys = [sid + ":" + str(cid) for cid in row.pop("clients")]
        row["keys"] = keys
        devices = [x["name"] for x in state["devices"] if set(keys).intersection(x["live"])]
        choices.append(dict(id=row["id"], port=row["port"], remark=row["remark"], devices=devices,
                            dest=row["dest"], names=row["names"]))
    token = secrets.token_urlsafe(24)
    offer = dict(srv=srv, name=name, ip=ip, rows=rows, version=state["version"])
    with d.lock:
        d.prov.reality_offer = (token, time.monotonic() + 180, offer)
    return dict(token=token, choices=choices, server=srv["name"], name=name)


def perform(d, job, offer, row, publish):
    srv, name, ip = offer["srv"], offer["name"], offer["ip"]
    sid, port = srv["id"], row["port"]
    job.plan([("site", "Проверка сайта и смена Target и SNI", srv["name"]),
              ("publish", "Подписки устройств", ""), ("status", "Проверка входа", srv["name"])])
    job.begin("site")
    if candidate(d, sid, name, ip) != srv:
        raise Error(CHANGED)
    with hosted.LOCK:
        state = hosted.load()
    if state["version"] != offer["version"]:
        raise Error(CHANGED)
    keys = row["keys"]
    total = sum(bool(set(keys).intersection(x["live"])) for x in state["devices"])
    job.log("Порт %s. %s → %s:443" % (port, row["dest"], name))
    call(d, srv, "apply", name=name, ip=ip, id=row["id"], rev=row["rev"])
    job.end("site", note="Xray слушает порт %s. Новый SNI — %s" % (port, name))
    if total:
        job.begin("publish")
        try:
            count = hosted.rotated(d, keys, job, publish_now=publish,
                                   expected=dict(keys=keys, port=port, name=name))
        except Exception:
            count = 0
            job.log("Проверьте публикации вручную в «Моих подписках».")
        note = "Опубликовано %d из %d. " % (count, total)
        note += "Обновите подписки на устройствах." if count == total else "Проверьте «Мои подписки» и опубликуйте оставшиеся."
        job.end("publish", "ok" if count == total else "warn", note)
    else:
        job.skip("publish", "Связанных публикаций нет. Обновите профили на устройствах.")
    job.begin("status")
    started = time.time()
    d.check_server(sid)
    status = d.status.get(sid) or {}
    entry = (status.get("data") or {}).get("entry") or {}
    masks = entry.get("mask") or []
    fresh = status.get("at", 0) >= started and any(m.get("port") == port and m.get("sni") == name for m in masks)
    if not fresh:
        # Не оставляем на странице устаревшие подсказки после успешной записи.
        masks = [dict(port=r["port"], names=[name] if r is row else r["names"]) for r in offer["rows"]]
    with d.lock:
        d.nb[sid] = neighbors.with_reality(d.nb[sid], masks)
        # Результат с ПК относился к старому профилю.
        d.pc_e2e.pop(sid, None)
    d.addr_save()
    if not fresh:
        job.end("status", "warn", "SNI изменён. Повторите проверку сервера.")
    elif not any(m.get("port") == port and m.get("sni") == name and m.get("ok")
                 and m.get("tls") == "TLSv1.3" and m.get("alpn") == "h2" for m in masks):
        job.end("status", "warn", "После смены SNI сайт не прошёл повторную проверку.")
    elif (entry.get("e2e") or {}).get("ok") is False and not entry["e2e"].get("skip"):
        job.end("status", "warn", "Сайт работает, но сквозная проверка не прошла. См. обзор.")
    else:
        job.end("status", note="Сайт доступен с входа, TLS 1.3 и h2 подтверждены.")


def handle(d, body):
    if not isinstance(body, dict):
        raise Error("Проверьте параметры.")
    if body.get("action") == "plan" and all(isinstance(body.get(k), str) for k in ("sid", "name", "ip")):
        try:
            return plan(d, body["sid"], body["name"], body["ip"])
        except hosted.Error as exc:
            raise Error(str(exc)) from None
    if body.get("action") != "start" or body.get("confirm") is not True or type(body.get("id")) is not int:
        raise Error("Выберите входящий и подтвердите смену SNI.")
    p = d.prov
    with d.lock:
        saved = getattr(p, "reality_offer", None)
        if not saved or body.get("token") != saved[0] or saved[1] < time.monotonic():
            raise Error("Откройте подтверждение заново. Оно действует три минуты.")
        offer = saved[2]
        row = next((r for r in offer["rows"] if r["id"] == body["id"]), None)
        if not row:
            raise Error(CHANGED)
        srv = offer["srv"]
        if row["names"] == [offer["name"]] and row["dest"] == offer["name"] + ":443":
            raise Error("Этот сайт уже используется.")
        if d.running.intersection({"rotate", "backup", "xui:" + srv["id"]}) or any(
                j.status == "run" for j in list(p.jobs.values())):
            raise Error("Дождитесь окончания других задач и бэкапа.")
        p.reality_offer = None
        job = Job(p, "reality", dict(sid=srv["id"], name=srv["name"]))
        p.jobs[job.id] = job
        d.running.add("rotate")

    def execute(job, _):
        try:
            perform(d, job, offer, row, body.get("publish") is True)
        except (Error, hosted.Error) as exc:
            raise Stop(str(exc)) from None
        except Exception:
            raise Stop("Проверьте SNI в 3X-UI и подписки устройств. Не удалось подтвердить все этапы.") from None
        finally:
            with d.lock:
                d.running.discard("rotate")

    return dict(job=p._spawn(job, execute, None))
