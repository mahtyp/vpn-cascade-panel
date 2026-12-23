"""Как клиенты основного входа получают резервы. Только отпечатки, без обращений по ссылкам."""
import inspect
from collections import defaultdict

from subscription_worker import base_url, digest, endpoint


def source_binding(key, host, name, birth):
    # Тот же клиент 3X-UI даже после смены его UUID. Номер строки может использоваться повторно.
    return digest([key, host, name, birth])


# На VPS те же правила сопоставления адресов, что во вкладке «Подписки».
# В обычную проверку не передаём код записи и работы с API 3X-UI.
URL_HELPERS = "from urllib.parse import urlsplit\n" + "\n".join(
    inspect.getsource(fn) for fn in (digest, endpoint, base_url, source_binding))

REASONS = {
    "failed": "3X-UI не загрузила резерв при последней попытке",
    "disabled": "ссылка на резерв отключена",
    "expired": "истёк срок ссылки на резерв",
    "inactive": "клиент резерва неактивен",
    "off": "выдача подписок отключена",
    "missing": "резерв не найден в сборной подписке",
    "different": "не найдены ни общая подписка, ни общий UUID",
    "pending": "ссылка на резерв есть, загрузка ещё не подтверждена",
    "unknown": "не удалось сверить подписки",
}


def coverage(main, fps, routes, published=()):
    """Результаты по резервам. Связи конкретного клиента важнее совпадения UUID."""
    if not fps.get(main) or len(fps) < 2:
        return {}
    targets = defaultdict(list)
    for sid, data in routes.items():
        for address, owner, active in data.get("targets", []):
            targets[address].append((sid, owner, active))

    def paths(name):
        # Подписки бывают вложенными. Не ходим по кругу, успешный путь важнее запасного.
        todo, seen, found = [(main, name, "ok")], set(), {}
        rank = {"ok": 3, "pending": 2}
        while todo:
            sid, owner, state = todo.pop()
            if (sid, owner, state) in seen:
                continue
            seen.add((sid, owner, state))
            for address, link in routes[sid].get("links", {}).get(owner, []):
                matches = targets.get(address, [])
                if len(matches) != 1:
                    continue
                dest, client, active = matches[0]
                result = state
                if state in rank and link != "ok":
                    result = link
                if not active and result in rank:
                    result = "inactive"
                if dest not in found or rank.get(result, 1) > rank.get(found[dest], 1):
                    found[dest] = result
                todo.append((dest, client, result))
        return found

    # Связь есть, только если оба активных клиента входят в один опубликованный файл.
    # Не объединяем состав разных устройств и не переносим связь на соседнего клиента.
    groups = defaultdict(set)
    for i, bindings in enumerate(published):
        for binding in bindings:
            groups[binding].add(i)

    source = routes.get(main, {})
    primary = {name: groups[binding] for name, binding in source.get("sources", {}).items()
               if binding in groups}
    aggregate = {n: paths(n) for n in fps[main] if source.get("links", {}).get(n)}
    out = {}
    for sid, clients in fps.items():
        if sid == main:
            continue
        have = set(clients.values())
        data = routes.get(sid, {})
        available = set()
        for client, binding in data.get("sources", {}).items():
            if client in clients:
                available.update(groups.get(binding, ()))
        issues = defaultdict(list)
        for name, fp in fps[main].items():
            if name in primary and not primary[name].isdisjoint(available):
                continue
            if name in aggregate:
                if source.get("off") or data.get("off"):
                    result = "off"
                elif not data or data.get("unknown"):
                    result = "unknown"
                else:
                    result = aggregate[name].get(sid, "missing")
            elif fp in have:
                result = "ok"
            else:
                result = "unknown" if source.get("unknown") else "different"
            if result != "ok":
                issues[result].append(name)
        if issues:
            parts = []
            for code, text in REASONS.items():
                if code in issues:
                    names = sorted(issues[code])
                    rest = " и ещё %d" % (len(names) - 6) if len(names) > 6 else ""
                    parts.append("%s (%s%s)" % (text, ", ".join(names[:6]), rest))
            warning = bool(issues.keys() - {"pending", "unknown"})
            out[sid] = dict(lvl="warn" if warning else "none", text=". ".join(parts))
    return out
