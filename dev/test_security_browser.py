#!/usr/bin/env python3
"""Безопасность на временной панели с имитаторами VPS. SSH и внешние API не используются."""
import json
import os
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace


def check(d, url):
    from playwright.sync_api import sync_playwright, expect
    errors, requests, calls = [], [], []
    d.check_fw = calls.append
    d.prov = SimpleNamespace(list=lambda: [], jobs={})
    facts, failed = {}, set()
    awg_result = [0, "192.0.2.3\n200 0.120", ""]
    refresh = []
    d.check_server = lambda sid: None

    def fake_run(srv, cmd, **kwargs):
        if cmd.startswith("curl "):
            assert "--interface wg0" in cmd and srv["id"] == "0"
            return tuple(awg_result)
        assert cmd == "python3 -"
        if "def inspect_disk(" in kwargs["stdin"]:
            assert kwargs["retry"] and kwargs["stdin"].endswith("')\n")
            return 0, json.dumps(dict(current="6.8.0-163-generic", fallback="6.8.0-155-generic", awg=True,
                                      packages={"linux-image-6.8.0-147-generic": 15 << 20},
                                      cache=0, free=295 << 20, total=5 << 30, sizes={"/boot": 293 << 20},
                                      host="a"*64, token="b"*64)), ""
        if kwargs["stdin"].startswith('MODE = "pkgs"'):
            refresh.append("REFRESH = True" in kwargs["stdin"])
            info = {"items":[], "security_info":facts[srv["id"]]["packages"]}
            if refresh[-1]:
                if len(refresh) == 2:
                    raise TimeoutError("SSH timeout")
                info["refresh_rc"] = 100 if len(refresh) == 3 else 0
                info["list_error"] = len(refresh) == 4
            return 0, json.dumps({"pkgs":info}), ""
        assert "security_collect" in kwargs["stdin"]
        if srv["id"] in failed:
            raise TimeoutError("private ssh text")
        return 0, json.dumps(facts[srv["id"]]), ""
    d.ssh.run = fake_run
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=shutil.which("chromium") or shutil.which("google-chrome"))
        page = browser.new_page(viewport={"width": 1366, "height": 900}, locale="ru-RU")
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("request", lambda r: requests.append(r.url))
        page.goto(url + "#/security")
        expect(page.locator("#sec-body")).to_contain_text("Добавьте сервер")
        at = time.time() - 100
        for i in range(5):
            sid = str(i)
            role = "entry" if i < 2 else "exit"
            d.cfg.servers.append(dict(id=sid, name="Сервер " + sid, role=role, host=f"192.0.2.{i+1}", port=22))
            d.cfg.mem_pw[sid] = "test"
            facts[sid] = dict(kernel="6.8.0", reboot=False, fail2ban="protected", admins=["root"],
                              tables=["ip filter"], ufw={"state":"on"}, firewall={"listen_ok":True},
                              ssh={"permitrootlogin":"yes", "passwordauthentication":"yes",
                                   "pubkeyauthentication":"yes"}, web={"up": True, "exposed":False},
                              packages={"count":0,"age":1292,"checked":1277,"index":12345}, xray="1.0.0", units={"ssh.service":"enabled"},
                              web_cert={"configured":True, "start":at-3600, "end":at+30*86400, "fp":"sample"},
                              web_tls={"code":64 if i == 0 else 18, "configured":False})
            d.fw[sid] = {"ok": True, "at": at, "plan": {"state": "on", "rows": [], "notes": [], "cmds": []}}
        facts["0"].update(nft_missing=True, tables=None)
        facts["2"].update(nft_missing=False, tables=None, rules=None)
        page.evaluate("load()")
        expect(page.locator(".sec-audit h2")).to_have_text("Сервер 0")
        expect(page.locator("#sec-tabs [role=tab]")).to_have_count(3)
        expect(page.locator(".nav.on")).to_have_text("Безопасность")
        page.click("[data-sec-action=all]")
        expect(page.locator("[data-sec-check=f2b]")).to_contain_text("Правило sshd активно")
        page.locator("[data-sec-check=web] summary").click()
        page.evaluate("load()")
        expect(page.locator("[data-sec-check=web]")).to_have_attribute("open", "")
        expect(page.locator("[data-sec-check=web_tls]")).to_contain_text("Адрес SSH не совпал")
        nft = page.locator("[data-sec-check=nft]")
        expect(nft.locator(".pill.info")).to_have_text("Утилита не установлена")
        expect(nft).to_contain_text("UFW включён")
        expect(page.locator("[data-sec-check=tables], [data-sec-check=rules]")).to_have_count(0)
        page.click(".sec-server[data-sec-id='2']")
        page.click("#sec-missing")
        for key in ("tables", "rules"):
            expect(page.locator(f"[data-sec-check={key}] .pill.unknown")).to_have_text("Нет данных")
        page.click(".sec-server[data-sec-id='1']")
        expect(page.locator("[data-sec-check=root] .pill.info")).to_have_text("Разрешён")
        expect(page.locator("[data-sec-check=web_tls] .pill.info")).to_have_text("Самоподписанный сертификат")
        expect(page.locator("[data-sec-check=web_renew] .pill.info")).to_have_text("Без acme.sh")
        page.click("#sec-issues")
        expect(page.locator(".sec-audit details")).to_have_count(0)
        page.click(".empty [data-sec-scope=missing]")
        expect(page.locator("#sec-missing")).to_have_attribute("aria-pressed", "true")
        expect(page.locator("[data-sec-check=web_renew]")).to_have_count(0)
        expect(page.locator("[data-sec-check=packages] .sec-explain")).to_be_visible()
        expect(page.locator(".sec-audit details:not([open])")).to_have_count(0)
        page.goto(url + "#/")
        page.click(".chips [data-sec-id='0'][data-sec-start=missing]")
        expect(page.locator("#sec-missing")).to_have_attribute("aria-pressed", "true")
        expect(page.locator("[data-sec-check=web_renew] .sec-explain")).to_be_visible()
        expect(nft).to_have_count(0)
        page.click(".sec-server[data-sec-id='0']")
        expect(page.locator("#sec-all")).to_have_attribute("aria-pressed", "true")
        page.click("#sec-missing")
        expect(page.locator("[data-sec-check=web_renew] .sec-explain")).to_contain_text("acme.sh")
        expect(page.locator("[data-sec-check=web_renew] .sec-explain")).to_be_visible()
        expect(page.locator(".sec-audit .dot:not(.unknown)")).to_have_count(0)
        page.click("#sec-all")
        packages = page.locator("[data-sec-check=packages]")
        expect(packages).to_contain_text("свежесть неизвестна")
        packages.locator("summary").click()
        packages.locator("[data-act=pkgs]").click()
        expect(page.locator("#pkg-body")).to_contain_text("По локальным спискам")
        expect(page.locator("#pkg-body")).to_contain_text("По спискам обновлений нет")
        page.click("[data-act=pkgs-refresh]")
        expect(page.locator("#pkg-body")).to_contain_text("SSH timeout")
        page.click("[data-act=pkgs-refresh]")
        expect(page.locator("#pkg-body")).to_contain_text("APT не смог обновить")
        expect(page.locator("#pkg-body")).not_to_contain_text("ставить нечего")
        page.click("[data-act=pkgs-refresh]")
        expect(page.locator("#pkg-body")).to_contain_text("Не удалось получить список")
        assert not d.security.journal.apt_refresh(d.cfg.servers[0])
        expect(packages).to_contain_text("свежесть неизвестна")
        page.click("[data-act=pkgs-refresh]")
        expect(page.locator("#pkg-body")).to_contain_text("Списки APT проверены")
        page.click("[data-act=close-pkgs]")
        expect(packages.locator(".pill.ok")).to_contain_text("APT проверен")
        expect(packages).not_to_contain_text("Проверить заново")
        packages.locator("[data-act=pkgs]").click()
        expect(page.locator("#pkg-body")).to_contain_text("проверены менее часа назад")
        page.click("[data-act=close-pkgs]")
        assert refresh == [False, True, True, True, True, False]
        before = d.security.journal.revision
        page.click("[data-sec-action=audit]")
        page.wait_for_function("rev => S.security.rev > rev", arg=before)
        expect(packages).to_contain_text("APT проверен")
        failed.add("0")
        page.click("[data-sec-action=audit]")
        expect(page.locator(".sec-audit")).to_contain_text("Аудит не завершён")
        expect(page.locator("[data-sec-check=f2b]")).to_contain_text("Правило sshd активно")
        assert "private ssh text" not in page.content()
        failed.clear()
        page.locator("#sec-audit").focus()
        page.keyboard.press("ArrowRight")
        expect(page.locator("#sec-changes")).to_be_focused()
        expect(page.locator(".sec-log")).to_contain_text("Пока без изменений")
        facts["0"]["fail2ban"] = "inactive"
        facts["1"]["tables"].append("inet <svg onload=alert(1)>")
        page.click("#sec-audit")
        page.click("[data-sec-action=all]")
        expect(page.locator("[data-sec-check=f2b]")).to_contain_text("Служба остановлена")
        page.click("#sec-issues")
        expect(page.locator(".sec-audit details")).to_have_count(1)
        def review_item(item):
            detail = page.locator(f"[data-sec-check={item}]")
            if not detail.evaluate("el => el.open"):
                detail.locator("summary").click()
            button = detail.locator("[data-sec-action=review]")
            assert button.evaluate("b => getComputedStyle(b).flexGrow === '0' && b.offsetWidth < 260")
            button.click()

        # Скрывается также критическое замечание. Событие в журнале остаётся.
        review_item("f2b")
        expect(page.locator("#sec-issues")).to_have_text("Замечания · 0")
        expect(page.locator("#sec-reviewed")).to_have_text("Просмотренные · 1")
        expect(page.locator(".sec-audit details")).to_have_count(0)
        page.goto(url + "#/")
        expect(page.locator('#srvtbl [data-sid="0"] .chips [data-sec-start=issues]')).to_have_count(0)
        expect(page.locator("[data-sec-pending='0']")).to_be_visible()
        page.goto(url + "#/security")
        page.click(".sec-server[data-sec-id='0']")
        page.click("#sec-reviewed")
        expect(page.locator(".sec-reviewed")).to_contain_text("Служба остановлена")
        expect(page.locator(".sec-reviewed")).to_contain_text("Вернуть в замечания")
        review_item("f2b")
        expect(page.locator("#sec-reviewed")).to_have_text("Просмотренные · 0")
        page.click("#sec-issues")
        expect(page.locator("#sec-issues")).to_have_text("Замечания · 1")
        page.click("#sec-changes")
        expect(page.locator(".sec-log td:first-child")).to_have_count(2)
        expect(page.locator(".sec-log svg")).to_have_count(0)
        page.select_option("#sec-filter", "0")
        expect(page.locator(".sec-log td:first-child")).to_have_count(1)
        page.locator(".sec-log td a").click()
        expect(page.locator(".sec-audit h2")).to_have_text("Сервер 0")
        page.goto(url + "#/")
        page.locator("[data-sec-pending='0']").click()
        expect(page.locator("#sec-trend")).to_have_value("pending")
        page.click("[data-sec-action=ack]")
        expect(page.locator(".sec-log")).to_contain_text("По этим фильтрам изменений нет")
        page.goto(url + "#/")
        expect(page.locator("[data-sec-pending='0']")).to_have_count(0)
        page.locator(".chips [data-sec-id='0']").click()
        expect(page.locator("[data-sec-check=f2b]")).to_contain_text("Служба остановлена")
        assert not calls
        page.goto(url + "#/fw")
        expect(page.locator("#sec-fw")).to_have_attribute("aria-selected", "true")
        expect(page.locator("[data-act=fw-check]")).to_have_count(6)
        page.locator('[data-act=fw-check][data-id="1"]').click()
        page.locator("#sec-audit").click()
        page.evaluate("load()")
        expect(page.locator(".sec-audit")).to_be_visible()
        assert calls == ["1"], calls
        page.goto(url + "#/security/changes")
        page.reload()
        expect(page.locator(".sec-log")).to_contain_text("Подтверждено")
        expect(page.locator(".sec-log td:first-child")).to_have_count(2)
        page.click("#sec-audit")
        page.click(".sec-server[data-sec-id='0']")
        d.channels["0"] = [dict(key="awg:wg0", kind="AWG", iface="wg0", host="192.0.2.3",
                                exit_id="2", exit="Сервер 2", n=1, via="wg0")]
        facts["0"]["awg"] = []
        awg = page.locator("[data-sec-check=awg]")
        page.click("[data-sec-action=audit]")
        expect(awg.locator(".pill.ok")).to_have_text("Работает")
        facts["0"]["awg"] = ["6.9.0-10-generic"]
        page.click("[data-sec-action=audit]")
        expect(awg.locator(".pill.warn")).to_have_text("Риск после перезагрузки")
        expect(awg.locator("summary")).not_to_contain_text("6.9.0-10")
        awg.locator("summary").click()
        expect(awg.locator(".sec-explain")).to_contain_text("6.9.0-10")
        awg_result[0] = 45
        page.click("[data-sec-action=audit]")
        expect(awg.locator(".pill.bad")).to_have_text("Не работает")
        facts["0"]["awg"] = []
        awg_result[0] = 28
        page.click("[data-sec-action=audit]")
        expect(awg.locator(".pill.unknown")).to_have_text("Нет данных")
        page.click('a[href="#/settings/security"]')
        expect(page.locator("#security-settings")).to_be_focused()
        expect(page.locator("#set-security_hours")).to_have_value("6")
        expect(page.locator("#set-security_days")).to_have_value("30")
        page.fill("#set-security_trusted", "192.0.2.0/24")
        page.fill("#set-security_hours", "0")
        page.fill("#set-security_days", "12")
        page.click("[data-act=save-settings]")
        page.wait_for_function("() => S.settings.security_hours === 0")
        assert d.cfg.settings["security_days"] == 12
        assert d.cfg.settings["security_trusted"] == "192.0.2.0/24"
        d.cfg.servers[0]["name"] = "Тестоград"
        entries = [dict(at=at+i, ip="198.51.100.4", method="publickey", user="root", fp="SHA256:"+"B"*43)
                   for i in range(3)]
        entries[0].update(method="password", fp="")
        entries[1].update(ip="2001:db8:abcd:abcd:abcd:abcd:abcd:ffff", user="<test>")
        facts["0"].update(logins=dict(events=entries, source="auth"),
                          guest=dict(events=[dict(at=at, keys=True)]), authorized={})
        page.goto(url + "#/security")
        page.click(".sec-server[data-sec-id='0']")
        page.click("[data-sec-action=audit]")
        expect(page.locator("[data-sec-check=logins]")).to_contain_text("198.51.100.4")
        login_check = page.locator("[data-sec-check=logins]")
        expect(login_check).to_contain_text("auth.log")
        if not login_check.evaluate("el => el.open"):
            login_check.locator("summary").click()
        table = login_check.locator(".sec-events")
        expect(table.locator("tbody tr")).to_have_count(3)
        expect(table.locator("tbody tr").first.locator("td")).to_have_text(
            [time.strftime("%d.%m %H:%M:%S", time.localtime(at+2)), "198.51.100.4", "root", "По ключу", "SHA256:"+"B"*43])
        expect(table.locator("tbody tr").last).to_contain_text("Пароль")
        expect(table).to_contain_text("<test>")
        expect(table.locator("test")).to_have_count(0)
        expect(page.locator("[data-sec-check=guest] tbody tr")).to_have_count(1)
        page.evaluate("document.fonts.ready")
        for width in (1850, 1366, 1160):
            page.set_viewport_size({"width":width, "height":900})
            assert table.evaluate("t => t.scrollWidth <= t.parentElement.clientWidth && t.clientWidth >= t.parentElement.clientWidth - 2")
            first = table.locator("tbody tr").first
            assert first.evaluate("r => r.cells[4].offsetTop > r.cells[0].offsetTop") == (width < 1800)
        page.set_viewport_size({"width":1366, "height":900})
        expect(page.locator("[data-sec-check=guest]")).to_contain_text("SSH-ключи")
        expect(page.locator("[data-sec-check=authorized]")).to_contain_text("Ключей — 0")
        review_item("logins")
        expect(login_check.locator("summary")).to_contain_text("Просмотрено")
        review_item("guest")
        expect(page.locator("#sec-reviewed")).to_have_text("Просмотренные · 2")
        before = d.security.journal.revision
        page.click("[data-sec-action=audit]")
        page.wait_for_function("rev => S.security.rev > rev", arg=before)
        expect(page.locator("#sec-reviewed")).to_have_text("Просмотренные · 2")
        expect(table.locator("tbody tr")).to_have_count(3)
        facts["0"]["guest"]["events"].append(dict(at=at+20, keys=True))
        page.click("[data-sec-action=audit]")
        expect(page.locator("#sec-reviewed")).to_have_text("Просмотренные · 1")
        expect(page.locator("[data-sec-check=guest] .pill.warn")).to_contain_text("Событий — 2")
        facts["0"]["logins"] = dict(source="auth", journal_error="timeout", error="empty")
        page.click("[data-sec-action=audit]")
        expect(login_check.locator(".pill.unknown")).to_have_text("Нет данных")
        expect(login_check).to_contain_text("12 секунд")
        expect(login_check).to_contain_text("auth.log")
        expect(table).to_have_count(0)
        facts["0"]["logins"] = dict(source="auth", events=[], journal_error="timeout", since=at,
                                    partial=True, problem="size")
        page.click("[data-sec-action=audit]")
        expect(login_check.locator(".pill.unknown")).to_have_text("Неполный журнал")
        expect(login_check).to_contain_text("2 ГиБ")
        expect(login_check).to_contain_text("Самая ранняя запись SSH")
        facts["0"]["logins"] = dict(source="auth", events=[], journal_error="timeout", since=at)
        page.click("[data-sec-action=audit]")
        expect(login_check.locator(".pill.info")).to_contain_text("Данные с")
        facts["0"]["logins"] = dict(source="auth", events=[])
        page.click("[data-sec-action=audit]")
        expect(login_check.locator(".pill.ok")).to_have_text("За 7 дней без замечаний")

        # События аудита видны и в раскрытой строке, и в журнале. Произвольные имена — только текст.
        facts["0"].update(cron={"/etc/cron.d/nightly":"first"},
                          integrity=dict(packages=["bash", "dpkg"], problems={}))
        page.click("[data-sec-action=audit]")
        expect(page.locator("[data-sec-check=integrity] .pill.ok")).to_have_text("Расхождений нет")
        expect(page.locator("[data-sec-check=cron] .sec-inventory")).to_contain_text("nightly")
        facts["0"]["authorized"] = {"root": dict(keys=["SHA256:"+"C"*43], stamp=123, hash="synthetic")}
        facts["0"]["cron"]["/etc/cron.d/nightly"] = "second"
        facts["0"]["units"]["<demo>.timer"] = "enabled"
        facts["0"]["integrity"]["problems"] = {"/usr/bin/bash":"changed:sample", "/usr/bin/dpkg":"missing"}
        page.click("[data-sec-action=audit]")
        expect(page.locator("[data-sec-check=integrity] .pill.warn")).to_contain_text("Расхождений — 2")
        page.click("#sec-issues")
        for item, text in (("cron", "nightly"), ("startup", "<demo>.timer"), ("authorized", "SHA256:"+"C"*43),
                           ("integrity", "Файл отсутствует")):
            section = page.locator(f"[data-sec-check={item}]")
            if not section.evaluate("el => el.open"):
                section.locator("summary").click()
            diff = section.locator(".sec-diff")
            expect(diff).to_be_visible()
            expect(diff).to_contain_text(text)
            assert diff.evaluate("t => t.scrollWidth <= t.parentElement.clientWidth")
        expect(page.locator(".sec-diff demo")).to_have_count(0)
        assert "changed:sample" not in page.content()
        page.click("#sec-all")
        page.click("#sec-changes")
        page.select_option("#sec-filter", "0")
        for text in ("nightly", "<demo>.timer", "SHA256:"+"C"*43, "/usr/bin/bash"):
            expect(page.locator(".sec-log")).to_contain_text(text)
        login = page.locator(".sec-log tr").filter(has_text="Успешные входы по SSH")
        expect(login.locator("a")).to_have_text("Тестоград")
        page.evaluate("document.fonts.ready")
        for width in (1280, 1800):
            page.set_viewport_size({"width":width, "height":900})
            assert login.locator("a").evaluate("a => a.getClientRects().length") == 1
            assert page.locator(".sec-log thead th").evaluate_all(
                "cells => cells.every(c => c.clientHeight - parseFloat(getComputedStyle(c).paddingTop)*2 <= 21)")
            assert page.locator(".sec-log table").evaluate("t => t.scrollWidth <= t.parentElement.clientWidth")
        expect(login.locator("td:nth-child(5) .sec-next")).to_have_count(2)
        d.cfg.servers[0]["name"] = "Сервер 0"
        page.set_viewport_size({"width":1366, "height":900})

        # Два просмотренных замечания без пропусков. Слева обычный зелёный статус.
        import security
        checks = security.audit_rows(d.cfg.servers[0], facts["0"], d.cfg.settings, None, time.time())
        d.security.journal.record(d.cfg.servers[0], [r for r in checks if r["id"] in ("f2b", "guest")], time.time())
        page.evaluate("load()")
        page.click("#sec-audit")
        page.click(".sec-server[data-sec-id='0']")
        expect(page.locator("#sec-all")).to_have_text("Все · 2")
        review_item("f2b")
        expect(page.locator("#sec-issues")).to_have_text("Замечания · 1")
        review_item("guest")
        expect(page.locator("#sec-reviewed")).to_have_text("Просмотренные · 2")
        expect(page.locator(".sec-server[data-sec-id='0'] .pill.ok")).to_have_text("В порядке")
        review_item("guest")
        expect(page.locator(".sec-server[data-sec-id='0'] .pill.warn")).to_have_text("1 замечание")

        import rotation
        from provision import Provisioner
        from unittest.mock import patch
        root = Path(rotation.__file__).parent
        d.prov = Provisioner(d, root, root / "server-scripts", {})
        sdk = dict(key="socks:1080", kind="Sudoku", port=1080, host="192.0.2.3", exit_id="2", exit="Сервер 2")
        d.channels["0"].append(sdk)
        d.channels["1"] = [sdk]
        d.check_channel = lambda *_: dict(status="ok", ip="192.0.2.3")
        proto = {sid:dict(links=[dict(c, tag=c["key"], label=c["kind"], pins=[], of=len(cs)) for c in cs])
                 for sid, cs in d.channels.items()}
        d.proto_view = lambda: dict(at=time.time(), servers=d.cfg.servers, proto=proto, tests={})
        page.evaluate("() => { AWG.tested=true; }")
        page.goto(url + "#/awg")
        page.click("[data-act=proto-tab][data-tab=links]", timeout=6000)
        buttons = page.locator("[data-act=rotate-plan]")
        expect(buttons).to_have_count(3)
        buttons.first.click()
        expect(page.locator("#rotate-body")).to_contain_text("Сервер 0 → Сервер 2")
        expect(page.locator("#rotate-start")).to_be_disabled()
        page.click("#rotate-modal .head button")
        assert not d.prov.jobs
        buttons.nth(1).click()
        expect(page.locator("#rotate-body")).to_contain_text("Сервер 0, Сервер 1 → Сервер 2")
        expect(page.locator("#rotate-start")).to_be_disabled()
        with patch.object(rotation, "remote", return_value={"count":1}):
            page.check("#rotate-accept")
            page.click("#rotate-start")
            expect(page.locator("#job-body")).to_contain_text("Ключи заменены", timeout=12000)
        page.locator("#job-body [data-act=close-job]").click()
        page.click("[data-act=rotate-log]", timeout=5000)
        expect(page.locator("#job-body")).to_contain_text("Ключи заменены")
        page.locator("#job-body [data-act=close-job]").click()

        import subscriptions
        from test_subscriptions import sample
        from subscription_worker import summary, url as sub_url
        reserve = sample("192.0.2.2", "private-reserve", "private-uuid")
        main_client = sample("192.0.2.1", "private-main", "private-id", [sub_url(reserve)])

        seen = [dict(ip="2001:db8:1234:5678:1234:5678:1234:5678", last=1700000000),
                dict(ip="192.0.2.90", last=None)]
        main_client["ips"] = len(seen)

        def read(d, srv, op, **kwargs):
            client = summary(main_client if srv["id"] == "0" else reserve)
            if op == "ips":
                if srv["id"] == "1":
                    raise subscriptions.Error("Нет связи с выбранным входом")
                assert srv["id"] == "0" and kwargs == {"id": 1}
                return dict(client=client, addresses=seen)
            assert op == "list"
            return dict(clients=[client])

        def networks(rows):
            return [dict(row, country="FI", provider="<b>Тестовая сеть</b>", asn=64500)
                    for row in rows], "stale"

        with patch.object(subscriptions, "call", read), patch.object(subscriptions.subscription_networks, "describe", networks):
            page.click("[data-act=proto-tab][data-tab=subscriptions]")
            page.click("[data-hs=clients]")
            expect(page.locator(".sub-table")).to_have_count(2)
            expect(page.locator(".sub-table").first).to_contain_text("Сервер 1 / client")
            expect(page.locator(".sub-table").last).to_contain_text("Входит в Сервер 0 / client")
            assert "private-reserve" not in page.content()
            assert seen[0]["ip"] not in page.content()
            counter = page.locator("[data-act=sub-ips]").first
            expect(counter).to_have_text("2")
            counter.click()
            body = page.locator("#sub-ips-body")
            expect(body).to_contain_text(seen[0]["ip"])
            expect(body).to_contain_text("Финляндия")
            expect(body).to_contain_text("<b>Тестовая сеть</b>")
            expect(body).to_contain_text("AS64500")
            expect(body).to_contain_text("сохранённые данные")
            expect(body.locator("tbody tr").first.locator("td").last).to_contain_text("2023")
            expect(body.locator("tbody tr").last.locator("td").last).to_have_text("—")
            assert body.evaluate("e => e.scrollWidth <= e.clientWidth")
            page.keyboard.press("Escape")
            expect(body).to_be_empty()
            expect(counter).to_be_focused()
            counter.click()
            expect(body).to_contain_text(seen[1]["ip"])
            seen.clear()
            main_client["ips"] = 0
            page.click("[data-act=sub-ips-refresh]")
            expect(body).to_contain_text("нет замеченных IP")
            page.click("[data-act=sub-ips-close]")
            expect(counter).to_have_text("0")
            page.locator("[data-act=sub-ips]").last.click()
            expect(body).to_have_text("Нет связи с выбранным входом")
            expect(page.locator("[data-act=sub-ips-refresh]")).to_be_enabled()
            page.click("[data-act=sub-ips-close]")
            page.locator("[data-act=sub-open]").first.click()
            expect(page.locator("#sub-group")).not_to_be_checked()
            page.check("#sub-group")
            page.click("#sub-next")
            expect(page.locator("#sub-body")).to_contain_text("Сервер 1 / client")
            expect(page.locator("#sub-next")).to_be_disabled()
            page.check("#sub-accept")
            expect(page.locator("#sub-next")).to_be_enabled()
            page.click("#sub-modal .head button")
            page.locator("[data-act=sub-open]").last.click()
            page.select_option("#sub-mode", "uuid")
            page.click("#sub-next")
            expect(page.locator("#sub-body")).to_contain_text("По прежней ссылке")
            expect(page.locator("#sub-next")).to_be_disabled()
            page.keyboard.press("Escape")
            assert all(j.kind != "subscriptions" for j in d.prov.jobs.values())
        # Реальный опрос двух тестовых баз через тот же stdin, который получил бы VPS.
        from test_subscription_coverage import fixture
        import sqlite3
        paths = {}
        for s in d.cfg.servers[:2]:
            path = paths[s["id"]] = root / ("xui-" + s["id"] + ".db")
            db = sqlite3.connect(path)
            fixture(db, s["host"])
            db.close()

        def status(srv, cmd, stdin, **kwargs):
            assert cmd == "python3 -" and stdin.startswith('MODE = "status"')
            ns = {}
            script = stdin.replace('MODE = "status"', 'MODE = "lib"', 1)
            exec(script.replace("/etc/x-ui/x-ui.db", paths[srv["id"]].as_posix()), ns)
            ns.update(sh=lambda _: "", unit_active=lambda _: True, xray_running=lambda: True)
            xui = ns["xui"]()
            assert "error" not in xui and "sub_routes" in xui
            data = dict(system={}, entry=dict(xui=xui, e2e=dict(ok=True, ip="192.0.2.3")))
            return 0, json.dumps(data), ""

        def refresh():
            type(d).check_server(d, "0")
            assert d.status["0"]["ok"], d.status["0"]
            page.evaluate("load()")

        d.ssh.run = status
        type(d).check_server(d, "1")
        d.pc_e2e["1"] = dict(ok=True, ip="192.0.2.3", at=time.time())
        refresh()
        assert d.client_fps["0"] != d.client_fps["1"]
        assert "subscription" not in d.principle()["1"]
        page.goto(url + "#/")
        card = page.locator('#srvtbl [data-sid="1"]')
        expect(card).to_contain_text("с ПК")
        expect(card).not_to_contain_text("нет клиентов основного")
        db = sqlite3.connect(paths["0"])
        db.execute("UPDATE client_external_links SET last_fetch_error='private-fetch-error'")
        db.commit()
        refresh()
        expect(card.locator(".iss.warn").filter(has_text="не загрузила")).to_be_visible()
        assert d.principle()["1"]["client"]["lvl"] == "ok"
        assert any("не загрузила" in message for message in d.overall()[1])
        snapshot = json.dumps(d.snapshot())
        for field in ("sub_routes", "clients_fp", "private-token", "private-fetch-error", "private-uuid"):
            assert field not in snapshot
        page.goto(url + "#/servers")
        expect(page.locator("#drift-box")).to_contain_text("не загрузила")
        db.execute("UPDATE client_external_links SET last_fetch_error='', last_fetch_at=0")
        db.commit()
        refresh()
        expect(page.locator("#drift-box")).to_contain_text("загрузка ещё не подтверждена")
        db.execute("UPDATE client_external_links SET last_fetch_at=567")
        db.commit()
        db.close()
        refresh()
        expect(page.locator("#drift-box")).not_to_contain_text("загрузка ещё не подтверждена")
        assert "subscription" not in d.principle()["1"]
        # После удаления вложенных ссылок резерв остаётся в файле на хостинге.
        import hosted
        from cryptography.fernet import Fernet
        db = sqlite3.connect(paths["0"])
        db.execute("DELETE FROM client_external_links")
        db.commit()
        db.close()
        refresh()
        expect(page.locator("#drift-box")).to_contain_text("ни общий UUID")
        page.goto(url + "#/")
        expect(card).to_contain_text("ни общий UUID")
        bindings = {s["id"]+":1":hosted.source_id(dict(key=s["id"]+":1", srv=s, name="user", birth=0))
                    for s in d.cfg.servers[:2]}
        device = dict(token="private-hosted-token", bindings=bindings, live=list(bindings))
        state = dict(version=0, devices=[device])
        with patch.object(hosted, "cipher", return_value=Fernet(Fernet.generate_key())):
            hosted.save(state)
            page.evaluate("load()")
            expect(card).not_to_contain_text("ни общий UUID")
            expect(card).to_contain_text("с ПК")
            assert "subscription" not in d.principle()["1"]
            assert not any("ни общий UUID" in msg for msg in d.overall()[1])
            snapshot = json.dumps(d.snapshot())
            assert all(value not in snapshot for value in [device["token"], *bindings.values()])
            page.goto(url + "#/servers")
            expect(page.locator("#drift-box")).not_to_contain_text("ни общий UUID")
            device["stale"] = True
            hosted.save(state)
            page.evaluate("load()")
            expect(page.locator("#drift-box")).to_contain_text("ни общий UUID")
            hosted.FILE.unlink()
        # Два последовательных предупреждения по одному серверу. Проверка APT
        # с нулевым результатом снимает и счётчик на обзоре, и последний сигнал.
        srv = d.cfg.servers[3]
        d.status["3"] = dict(ok=True, at=time.time(), data=dict(system=dict(updates=10, kernel="6.8")))
        for n in (0, 1, 8):
            d.security.note_apt_refresh(srv, dict(facts["3"]["packages"], count=n, total=10))
        page.goto(url + "#/")
        page.evaluate("load()")
        notice = page.locator("[data-sec-pending='3']")
        server = page.locator('#srvtbl [data-sid="3"]')
        d.ssh.run = fake_run
        server.locator(".meter [data-act=disk]").click()
        disk = page.locator("#disk-modal")
        expect(disk).to_contain_text("295,0 МБ")
        expect(disk).to_contain_text("запасное 6.8.0-155-generic")
        disk.locator("summary").first.click()
        expect(disk.locator(".mono")).to_contain_text("linux-image-6.8.0-147-generic")
        auto = disk.locator("#disk-auto")
        expect(auto).not_to_be_checked()
        page.once("dialog", lambda dialog: dialog.accept())
        auto.check()
        expect(disk).to_contain_text("Автоочистка включена.")
        assert d.cfg.data["disk_cleanup"] == {"3":"a"*64}
        disk.locator("[data-act=close-disk]").click()
        server.locator("[data-act=pkgs]").click()
        page.click("[data-act=disk-pkgs]")
        expect(auto).to_be_checked()
        auto.uncheck()
        expect(disk).to_contain_text("Автоочистка выключена.")
        disk.locator("[data-act=disk-clean]").click()  # Playwright отклоняет без обработчика
        expect(disk).to_be_visible()
        assert not any(j.kind == "cleanup" for j in d.prov.jobs.values())
        page.once("dialog", lambda dialog: dialog.accept())
        disk.locator("[data-act=disk-clean]").click()
        expect(page.locator("#job-body")).to_contain_text("стенд")
        page.click("#job-body [data-act=close-job]")
        expect(server.locator("[data-act=pkgs]")).to_have_text("обновления")
        expect(server).not_to_contain_text("обновлений:")
        expect(notice).to_have_count(0)
        badge = server.locator("[data-sec-id='3']")
        expect(badge).to_have_text("Аудит · 1 замечание")
        badge.click()
        expect(page.locator("#sec-issues")).to_have_attribute("aria-pressed", "true")
        expect(packages.locator("summary")).to_contain_text("Обновления пакетов")
        expect(packages.locator(".pill.warn")).to_have_text("Всего — 10 · по безопасности — 8")
        expect(packages.locator("[data-act=pkgs]")).to_have_count(1)
        review_item("packages")
        expect(page.locator("#sec-reviewed")).to_have_text("Просмотренные · 1")
        page.goto(url + "#/")
        expect(server).to_be_visible()
        expect(notice).to_have_count(0)
        expect(server.locator("[data-sec-start=issues]")).to_have_count(0)
        page.goto(url + "#/security/changes")
        page.select_option("#sec-filter", "3")
        page.select_option("#sec-trend", "pending")
        expect(page.locator(".sec-log td:first-child")).to_have_count(1)
        expect(page.locator(".sec-log td:nth-child(5)")).to_have_text("Доступно обновлений — 8")
        d.security.note_apt_refresh(srv, dict(facts["3"]["packages"], total=2))
        page.evaluate("load()")
        expect(page.locator(".sec-log")).to_contain_text("По этим фильтрам изменений нет")
        page.select_option("#sec-trend", "")
        expect(page.locator(".sec-log td:first-child")).to_have_count(3)
        expect(page.locator(".sec-log .pill").filter(has_text="Неактуально")).to_have_count(2)
        expect(page.locator(".sec-log [data-sec-action=ack]")).to_have_count(0)
        page.goto(url + "#/")
        expect(notice).to_have_count(0)
        expect(server).not_to_contain_text("обновлений:")
        page.goto(url + "#/security")
        page.click(".sec-server[data-sec-id='3']")
        expect(packages.locator(".pill.ok")).to_have_text("Всего — 2 · по безопасности — 0")
        assert not errors, errors
        assert all(r.startswith(url) for r in requests)
        browser.close()


def main():
    os.environ["VPN_DASH_STAND"] = "1"
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory() as tmp:
        for path in [*root.glob("*.py"), root / "index.html"]:
            shutil.copyfile(path, Path(tmp) / path.name)
        for name in ("static", "server-scripts"):
            shutil.copytree(root / name, Path(tmp) / name)
        sys.path.insert(0, tmp)
        import dash
        dash.keyring = None
        dash.D = dash.Dash()
        dash.D.cfg.data["servers"] = []
        with dash.QuietServer(("127.0.0.1", 0), dash.Handler) as server:
            host = "%s:%d" % server.server_address
            dash.ALLOWED_HOSTS = {host}
            dash.ALLOWED_ORIGINS = {"http://" + host}
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                check(dash.D, "http://" + host + "/")
            finally:
                server.shutdown()
    print("PASS: Аудит, Изменения, Фаервол, 5 имитаторов, потеря связи, повтор, старая ссылка, доступ по SSH, смена ключей, подписки")


if __name__ == "__main__":
    main()
