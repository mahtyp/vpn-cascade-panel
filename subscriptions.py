"""Подписки 3X-UI. Постоянно храним только журнал этапов без адресов и ключей."""
import json
import secrets
import time
import uuid
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import subscription_networks
from provision import Job, Stop
from subscription_worker import digest, endpoint

WORKER = Path(__file__).with_name("subscription_worker.py").read_text(encoding="utf-8")
MESSAGES = {
    "export": "Сервис подписок 3X-UI не вернул данные локально. Проверьте порт, путь и доступ через 127.0.0.1.",
    "schema": "Нужна 3X-UI с общей таблицей клиентов и внешними ссылками.",
    "size": "Поддерживается до 5000 клиентов на входе.",
    "changed": "Настройки изменились. Обновите список.",
    "token": "Проверьте поддержку именованных API-токенов 3X-UI.",
    "live": "Xray не подтвердил UUID действующего клиента.",
    "unsupported": "Эту подписку нельзя изменить через панель.",
    "verify": "3X-UI не подтвердила параметры после записи.",
    "api": "Не удалось подтвердить операцию через локальный API 3X-UI.",
    "read": "Не удалось прочитать данные 3X-UI по SSH.",
}


class Error(Exception):
    pass


def call(d, srv, op, **params):
    script = WORKER + "\nhandle(%r)\n" % dict(params, op=op, host=srv["host"])
    try:
        rc, out, _ = d.ssh.run(srv, "python3 -", stdin=script, timeout=180 if op == "apply" else 60, retry=False)
        reply = json.loads(out)
        if not rc and isinstance(reply.get("result"), dict):
            return reply["result"]
        reason = MESSAGES.get(reply.get("error"), MESSAGES["read"])
    except Exception:
        reason = "Ответ по SSH потерян." if op == "apply" else MESSAGES["read"]
    raise Error(srv["name"] + ". " + reason)


def revision(s, r):
    key = s["id"] + ":" + str(r["id"])
    return digest([key, s["host"], s.get("port"), s.get("user"), s["name"] + " / " + r["name"],
                   r["meta"], r["uid"], r["sub"], r["refs"], r["editable"]])


def addresses(d, key, rev):
    sid, sep, cid = key.rpartition(":")
    if not sep or not cid.isdecimal() or len(cid) > 19 or not isinstance(rev, str):
        raise Error(MESSAGES["changed"])
    with d.lock:
        srv = next((s.copy() for s in d.cfg.servers if s["id"] == sid and s["role"] == "entry"), None)
    if not srv:
        raise Error(MESSAGES["changed"])
    reply = call(d, srv, "ips", id=int(cid))
    client = reply["client"]
    if str(client["id"]) != cid or revision(srv, client) != rev:
        raise Error(MESSAGES["changed"])
    rows, status = subscription_networks.describe(reply["addresses"])
    return dict(addresses=rows, count=client["ips"], networkStatus=status)


def scan(d):
    with d.lock:
        servers = [s.copy() for s in d.cfg.servers if s["role"] == "entry"]
    rows, errors, matches = {}, {}, defaultdict(list)

    def read(s):
        try:
            return call(d, s, "list")["clients"], None
        except Error as exc:
            return [], str(exc)

    with ThreadPoolExecutor(max_workers=4) as pool:
        for s, (clients, error) in zip(servers, pool.map(read, servers)):
            if error:
                errors[s["id"]] = error
            for r in clients:
                key = s["id"] + ":" + str(r["id"])
                r.update(key=key, srv=s, label=s["name"] + " / " + r["name"], parents=[])
                r["rev"] = revision(s, r)
                rows[key] = r
                if r["match"]:
                    matches[r["match"]].append(key)
    for r in rows.values():
        for link in r["links"]:
            targets = matches.get(link["match"], [])
            link["target"] = targets[0] if len(targets) == 1 else None
            if link["target"]:
                rows[link["target"]]["parents"].append(r["label"])
    return servers, rows, errors


def inventory(d):
    servers, rows, errors = scan(d)

    def public(r):
        links = []
        for l in r["links"]:
            target = rows.get(l["target"])
            label = target["label"] if target else ("Внешняя подписка" if l["remote"] else "Отдельная ссылка")
            links.append(dict(label=label, known=bool(target), enabled=l["enabled"], remote=l["remote"],
                              failed=l["failed"], fetched=l["fetched"]))
        fields = ("key", "rev", "name", "label", "active", "protocols", "ips", "up", "down", "last", "http", "parents")
        return dict({k:r[k] for k in fields}, links=links, canCopy=bool(r["match"]), editable=r["editable"])

    return dict(at=time.time(), complete=not errors, servers=[
        dict(name=s["name"], error=errors.get(s["id"]),
             clients=[public(r) for r in rows.values() if r["srv"] is s]) for s in servers])


def selected(rows, key, rev):
    r = rows.get(key)
    if not r or rev != r["rev"]:
        raise Error(MESSAGES["changed"])
    return r


def request(d, r, op):
    return call(d, r["srv"], op, id=r["id"], meta=r["meta"], sub=r["sub"], uid=r["uid"])


def plan(rows, key, rev, mode, group):
    root = selected(rows, key, rev)
    if mode not in ("both", "link", "uuid") or type(group) is not bool:
        raise Error("Выберите способ перевыпуска.")
    targets, visiting, edits = [], set(), {}

    def add(k):
        if k in visiting:
            raise Error("Подписки ссылаются друг на друга по кругу.")
        if k in targets:
            return
        r = rows[k]
        if not r["editable"]:
            raise Error(r["label"] + ". " + MESSAGES["unsupported"])
        if any(other["key"] != k and other["match"] == r["match"] for other in rows.values()):
            raise Error("Один адрес принадлежит нескольким клиентам. Проверьте 3X-UI.")
        targets.append(k)
        visiting.add(k)
        if group:
            for l in r["links"]:
                if l["remote"]:
                    if not l["target"]:
                        raise Error(r["label"] + ". Не удалось сопоставить все резервы. Проверьте адреса в 3X-UI.")
                    add(l["target"])
        visiting.remove(k)

    add(key)
    subs = {rows[k]["sub"] for k in targets}
    uids = {rows[k]["uid"] for k in targets}
    if mode != "uuid":
        for k, r in rows.items():
            for i, l in enumerate(r["links"]):
                if l["target"] in targets:
                    edits.setdefault(k, []).append((i, l["target"]))
                elif not l["target"] and l["sub"] in subs:
                    raise Error(r["label"] + ". Найден тот же ID подписки по другому адресу. Проверьте ссылки в 3X-UI.")
    others = [r["label"] for k, r in rows.items() if k not in targets and mode != "link" and r["uid"] in uids]
    return dict(args=(key, rev, mode, group), targets=targets, edits=edits, others=others,
                revisions={k:rows[k]["rev"] for k in targets + list(edits)}, name=root["label"])


def build(d, args):
    _, rows, errors = scan(d)
    if errors:
        raise Error("Не удалось проверить все входы. " + next(iter(errors.values())))
    return rows, plan(rows, *args)


def perform(d, job, offer):
    job.plan([("check", "Проверка состава и UUID в Xray", ""), ("clients", "Перевыпуск", ""),
              ("links", "Замена ссылок в сборных подписках", ""), ("verify", "Сверка с 3X-UI", "")])
    attempted, keys, replacements = [], {}, {}
    job.begin("check")
    rows, fresh = build(d, offer["args"])
    if fresh != offer:
        raise Error(MESSAGES["changed"])
    mode = offer["args"][2]
    targets, edits = offer["targets"], offer["edits"]
    for k in targets:
        r = rows[k]
        sub, uid = request(d, r, "prepare")["keys"]
        if digest(sub) != r["sub"] or digest(uid) != r["uid"]:
            raise Error(MESSAGES["changed"])
        # Одинаковые UUID в выбранной группе остаются одинаковыми.
        new_uid = uid if mode == "link" else replacements.setdefault(uid, str(uuid.uuid4()))
        keys[k] = ([sub, uid], [sub if mode == "uuid" else secrets.token_hex(16), new_uid])
    job.end("check")

    def change(k, kind, before, after, **options):
        r = rows[k]
        job.log(r["label"])
        op = dict(kind=kind, id=r["id"], meta=r["meta"], before=before, after=after, **options)
        attempted.append((r["srv"], op))  # даже при потере ответа запись могла пройти
        call(d, r["srv"], "apply", undo=False, **op)

    try:
        job.begin("clients")
        for k in targets:
            change(k, "client", *keys[k])
        job.end("clients")
        if edits:
            job.begin("links")
            for k, pairs in edits.items():
                change(k, "links", [keys[t][0][0] for _, t in pairs], [keys[t][1][0] for _, t in pairs],
                       indices=[i for i, _ in pairs], refs=rows[k]["refs"])
            job.end("links")
        else:
            job.skip("links", "Замена не требуется")
        job.begin("verify")
        _, check, errors = scan(d)
        if errors:
            raise Error("Не удалось повторно прочитать все входы.")
        for k in offer["revisions"]:
            r, old = check[k], rows[k]
            expected = [digest(v) for v in keys[k][1]] if k in keys else [old["sub"], old["uid"]]
            if (r["meta"] != old["meta"] or [r["sub"], r["uid"]] != expected
                    or (k not in edits and r["refs"] != old["refs"])
                    or any(r["links"][i]["target"] != t for i, t in edits.get(k, []))):
                raise Error(MESSAGES["verify"])
        job.end("verify")
        job.log("Перевыпуск подтверждён. Обновите подписки на устройствах.")
    except Exception as exc:
        ok = True
        for srv, op in reversed(attempted):
            try:
                call(d, srv, "apply", undo=True, **dict(op, before=op["after"], after=op["before"]))
            except Exception:
                ok = False
        try:
            ok = ok and build(d, offer["args"])[1] == offer
        except Exception:
            ok = False
        reason = str(exc) if isinstance(exc, Error) else "Не удалось завершить перевыпуск."
        raise Error(reason + (" Прежние параметры восстановлены и проверены." if ok else
                              " Откат не подтверждён. Проверьте клиентов и ссылки в 3X-UI вручную.")) from None

    if mode != "link":
        try:
            import hosted
            hosted.rotated(d, targets, job)
        except Exception:
            job.log("UUID уже заменён. Проверьте публикации в «Моих подписках» вручную.")


def start(d, token):
    p = d.prov
    with d.lock:
        saved = getattr(p, "subscription_offer", None)
        if not saved or token != saved[0] or saved[1] < time.monotonic():
            raise Error("Составьте план заново. Он действует три минуты.")
        if d.running.intersection({"rotate", "backup"}) or any(j.status == "run" for j in list(p.jobs.values())):
            raise Error("Дождитесь окончания других задач и бэкапа.")
        offer = saved[2]
        p.subscription_offer = None
        job = Job(p, "subscriptions", dict(name=offer["name"], action=offer["args"][2]))
        p.jobs[job.id] = job
        d.running.add("rotate")

    def execute(job, _):
        try:
            perform(d, job, offer)
        except Error as exc:
            raise Stop(str(exc)) from None
        except Exception:
            raise Stop("Не удалось подтвердить перевыпуск. Проверьте 3X-UI.") from None
        finally:
            with d.lock:
                d.running.discard("rotate")

    return p._spawn(job, execute, None)


def handle(d, body):
    if not isinstance(body, dict):
        raise Error("Неверные параметры.")
    action = body.get("action")
    if action == "start" and body.get("confirm") is True:
        return dict(job=start(d, body.get("token")))
    if action == "list":
        return inventory(d)
    key, rev = body.get("key"), body.get("rev")
    if isinstance(key, str) and action == "ips":
        return addresses(d, key, rev)
    if isinstance(key, str) and action == "url":
        r = selected(scan(d)[1], key, rev)
        value = request(d, r, "url")["url"]
        if not r["match"] or endpoint(value) != r["match"]:
            raise Error(MESSAGES["changed"])
        return dict(url=value)
    if isinstance(key, str) and action == "plan":
        rows, offer = build(d, (key, rev, body.get("mode"), body.get("group")))
        token = secrets.token_urlsafe(24)
        with d.lock:
            d.prov.subscription_offer = (token, time.monotonic() + 180, offer)
        return dict(token=token, targetKeys=offer["targets"], targets=[rows[k]["label"] for k in offer["targets"]],
                    edits=[rows[k]["label"] for k in offer["edits"]], others=offer["others"],
                    external=any(not l["target"] for k in offer["targets"] for l in rows[k]["links"]))
    raise Error("Проверьте параметры и подтверждение.")
