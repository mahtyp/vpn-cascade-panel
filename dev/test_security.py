"""Аудит и локальный журнал без внешних соединений и рабочих данных."""
import json
import runpy
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import security
import security_probe as probe


VPS = dict(id="one", name="Тест", host="192.0.2.1", role="entry")
AT = 1700000000


def rows(**extra):
    facts = dict(kernel="6.8", reboot=False, fail2ban="protected", admins=["root"],
                 units={"ssh.service": "enabled"}, tables=["ip filter"], xray="1.0.0")
    facts.update(extra)
    return security.audit_rows(VPS, facts, {}, None, AT)


class JournalTest(unittest.TestCase):
    def setUp(self):
        self.hist = SimpleNamespace(db=sqlite3.connect(":memory:", check_same_thread=False), lock=threading.Lock())
        self.addCleanup(self.hist.db.close)
        self.j = security.Journal(self.hist)

    def finding(self, item, srv=VPS):
        results = self.j.view([srv])["results"][srv["id"]]
        return next(r for r in results if r["id"] == item)

    def review(self, item, flag=True):
        self.assertTrue(self.j.review([VPS], VPS["id"], item, self.finding(item)["reviewCode"], flag))

    def test_cron_diff_and_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            schedule = root / "var/spool/cron/crontabs/root"
            schedule.parent.mkdir(parents=True)
            script = root / "etc/cron.daily/check"
            script.parent.mkdir(parents=True)
            schedule.write_text("* * * * * PRIVATE_COMMAND\n")
            first = probe.cron_files(root)
            self.assertNotIn("PRIVATE_COMMAND", str(first))
            self.j.record(VPS, rows(cron=first), AT)
            self.assertEqual(self.j.view([VPS])["count"], 0)
            schedule.write_text("* * * * * PRIVATE_CHANGED\n")
            script.write_text("PRIVATE_SCRIPT")
            self.j.record(VPS, rows(cron=None), AT+1)
            self.assertEqual(self.finding("cron")["level"], "unknown")
            current = probe.cron_files(root)
            self.j.record(VPS, rows(cron=current), AT+2)
            self.assertEqual(len(self.finding("cron")["diff"]), 2)
            self.assertEqual(self.j.view([VPS], trend="pending")["count"], 2)
            self.j.record(VPS, rows(cron=current), AT+3)
            self.assertEqual(self.j.view([VPS])["count"], 2)
            script.unlink()
            self.j.record(VPS, rows(cron=probe.cron_files(root)), AT+4)
            self.assertEqual(self.finding("cron")["diff"], [["/etc/cron.daily/check", "Файл удалён"]])
            self.assertNotIn("PRIVATE", str(self.j.view([VPS])))
            self.assertNotIn(current["/var/spool/cron/crontabs/root"], str(self.j.view([VPS])))

    def test_startup_migration_timer_and_new_service(self):
        old = rows()
        next(r for r in old if r["id"] == "startup")["token"] = ["ssh.service"]
        self.j.record(VPS, old, AT)
        base = {"ssh.service":"enabled", "old.timer":"enabled", "other.service":"static"}
        self.j.record(VPS, rows(units=base), AT+1)
        self.assertEqual(self.j.view([VPS])["count"], 0)
        new = {**base, "daily.timer":"enabled", "example.service":"disabled"}
        self.j.record(VPS, rows(units=new), AT+2)
        self.assertEqual(self.j.view([VPS], trend="pending")["count"], 2)
        self.assertEqual(self.finding("startup")["level"], "warn")
        self.assertIn("daily.timer", self.finding("startup")["inventory"])
        new["example.service"] = "enabled"
        self.j.record(VPS, rows(units=new), AT+3)
        self.assertEqual(self.finding("startup")["diff"], [
            ["example.service · Выключено", "example.service · Включено"]])

    def test_integrity_review_and_restore(self):
        def check(at, code):
            issues = {"/usr/bin/bash":code} if code else {}
            self.j.record(VPS, rows(integrity=dict(packages=["bash"], problems=issues)), AT+at)
        check(0, "changed:a")
        self.assertEqual(self.finding("integrity")["level"], "warn")
        self.review("integrity")
        check(1, "changed:a")
        self.assertTrue(self.finding("integrity")["reviewed"])
        check(2, "changed:b")
        self.assertFalse(self.finding("integrity").get("reviewed"))
        self.assertEqual(self.j.view([VPS], trend="pending")["count"], 1)
        self.j.record(VPS, rows(integrity=None), AT+3)
        self.assertEqual(self.finding("integrity")["level"], "unknown")
        check(4, None)
        self.assertEqual(self.j.view([VPS], trend="ok")["count"], 1)

    def test_dpkg_verify_parse_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(probe, "run", create=True) as run:
            root = Path(tmp)
            files = root / "var/lib/dpkg/info"
            files.mkdir(parents=True)
            for name in ("bash", "dpkg", "coreutils"):
                (files / (name + ".md5sums")).write_text("checksum")
            binary = root / "usr/bin/bash"
            binary.parent.mkdir(parents=True)
            binary.write_text("test")
            installed = (0, "bash installed\ndpkg installed\ncoreutils installed\nsudo config-files\n", "")
            run.side_effect = [installed, (0, "??5?????? c /etc/bash.bashrc\nmissing     /usr/share/man/bash.1\n"
                                              "??5??????   /usr/bin/bash\nmissing     /usr/bin/dpkg\n", "")]
            result = probe.integrity(root)
            self.assertEqual(result["packages"], ["bash", "coreutils", "dpkg"])
            self.assertEqual(set(result["problems"]), {"/usr/bin/bash", "/usr/bin/dpkg"})
            self.assertEqual(result["problems"]["/usr/bin/dpkg"], "missing")
            for fail in ((-9, "", ""), (0, "malformed output", ""), (0, "", "warning")):
                run.side_effect = [installed, fail]
                self.assertIsNone(probe.integrity(root))

    def test_ssh_key_swap_changes_and_touch(self):
        def record(at, fp, signature):
            data = {"root": dict(keys=[fp], stamp=at, hash=signature)}
            self.j.record(VPS, rows(authorized=data), AT+at)
        record(0, "SHA256:first", "one")
        record(1, "SHA256:second", "two")
        self.assertEqual(self.finding("authorized")["diff"], [
            ["root · SHA256:first", "Ключ удалён"], ["Ключа не было", "root · SHA256:second"]])
        record(2, "SHA256:second", "three")
        self.assertIn("отпечатки прежние", self.finding("authorized")["diff"][0][1])
        record(3, "SHA256:second", "three")
        self.assertEqual(self.finding("authorized")["level"], "info")
        self.assertEqual(self.j.view([VPS], trend="pending")["count"], 3)

    def test_review_persists_without_acknowledging_changes_or_altering_severity(self):
        self.j.record(VPS, rows(), AT)
        self.j.record(VPS, rows(fail2ban="inactive", reboot=True), AT+1)
        before = self.j.view([VPS])["events"]
        self.review("f2b")
        self.j = security.Journal(self.hist)
        self.j.record(VPS, rows(fail2ban="inactive", reboot=True), AT+2)
        st = self.j.summary([VPS])["servers"]["one"]
        self.assertEqual((st["issues"], st["reviewed"], st["critical"]), (1, 1, False))
        self.assertEqual(self.finding("f2b")["level"], "bad")
        self.assertEqual(self.j.view([VPS])["events"], before)
        self.review("reboot")
        self.assertEqual(self.j.summary([VPS])["servers"]["one"]["issues"], 0)
        self.review("f2b", False)
        self.assertTrue(self.j.summary([VPS])["servers"]["one"]["critical"])
        self.assertTrue(self.finding("reboot")["reviewed"])

    def test_review_rejects_stale_click_other_host_and_non_issues(self):
        self.j.record(VPS, rows(fail2ban="missing"), AT)
        code = self.finding("f2b")["reviewCode"]
        for item in ("kernel", "reboot", "auth"):
            self.assertNotIn("reviewCode", self.finding(item))
            self.assertFalse(self.j.review([VPS], "one", item, code, True))
        self.assertFalse(self.j.review([VPS], "one", "f2b", code, 1))
        other = dict(VPS, host="192.0.2.2")
        self.j.record(other, rows(fail2ban="missing"), AT)
        self.assertFalse(self.j.review([other], "one", "f2b", code, True))
        self.j.record(VPS, rows(fail2ban="inactive"), AT+1)
        self.assertFalse(self.j.review([VPS], "one", "f2b", code, True))
        self.review("f2b")
        self.assertFalse(self.finding("f2b", other).get("reviewed"))

    def test_review_resets_on_change_or_recurrence(self):
        for middle in ("no_jail", "inactive", "protected", None):
            with self.subTest(middle=middle):
                self.j.record(VPS, rows(fail2ban="missing"), AT)
                self.review("f2b")
                self.j.record(VPS, rows(fail2ban=middle), AT+1)
                self.assertFalse(self.finding("f2b").get("reviewed"))
                self.j.record(VPS, rows(fail2ban="missing"), AT+2)
                self.assertFalse(self.finding("f2b").get("reviewed"))

    def test_review_apt_manual_and_error(self):
        pkgs = dict(count=2, age=1, checked=1)
        self.j.record(VPS, rows(packages=pkgs), AT)
        self.review("packages")
        self.j.record(VPS, [], AT+1, "Ошибка SSH")
        self.assertTrue(self.finding("packages")["reviewed"])
        self.j.note_apt_refresh(VPS, dict(pkgs, total=9, checked=0), AT+2)
        self.assertTrue(self.finding("packages")["reviewed"])
        self.j.note_apt_refresh(VPS, dict(pkgs, count=3), AT+3)
        self.assertFalse(self.finding("packages").get("reviewed"))

    def test_review_events_expire_and_new_events_reopen_same_ip(self):
        def audit(*times):
            logins = [dict(at=t, ip="198.51.100.1", user="root", method="publickey", fp="SHA256:sample") for t in times]
            return rows(logins=dict(events=logins), guest=dict(events=[dict(at=t, keys=True) for t in times]))
        self.j.record(VPS, audit(AT, AT+1), AT+2)
        self.review("logins")
        self.review("guest")
        self.j.record(VPS, audit(AT+1), AT+3)
        self.assertEqual(self.j.summary([VPS])["servers"]["one"]["reviewed"], 2)
        self.j.record(VPS, audit(AT+4), AT+5)
        self.assertEqual(self.j.summary([VPS])["servers"]["one"]["issues"], 2)
        self.review("logins")
        self.j.record(VPS, audit(AT+4, AT+4), AT+6)
        self.assertFalse(self.finding("logins").get("reviewed"))
        self.j.record(VPS, audit(*range(AT, AT+105)), AT+106)
        self.review("guest")
        self.j.record(VPS, audit(*range(AT+1, AT+105), AT-1), AT+107)
        self.assertFalse(self.finding("guest").get("reviewed"))
        self.assertNotIn("tail", self.finding("guest"))

    def test_partial_and_total_failure_preserve_comparison(self):
        self.j.record(VPS, rows(), AT)
        self.j.record(VPS, [], AT+1, "Ошибка SSH")
        self.assertEqual(self.j.summary([VPS])["servers"]["one"]["at"], AT)
        self.j.record(VPS, rows(tables=None), AT+2)
        view = self.j.view([VPS])
        self.assertEqual(view["events"], [])
        item = next(r for r in view["results"]["one"] if r["id"] == "tables")
        self.assertIn("Последний результат", item["note"])
        self.assertNotIn("token", item)
        for t in (3, 4):
            self.j.record(VPS, rows(tables=["ip filter", "inet sample"]), AT+t)
        event, = self.j.view([VPS])["events"]
        self.assertEqual((event["from"], event["to"], event["trend"]), ("—", "inet sample", "warn"))

    def test_missing_nft_is_informational_and_preserves_last_good_rules(self):
        self.j.record(VPS, rows(rules="old"), AT)
        before = self.j.summary([VPS])["servers"]["one"]
        self.j.record(VPS, rows(nft_missing=True, tables=None), AT+1)
        after = self.j.summary([VPS])["servers"]["one"]
        self.assertEqual((after["missing"], after["issues"]), (before["missing"], before["issues"]))
        self.assertEqual(self.j.view([VPS])["events"], [])
        self.j.record(VPS, rows(tables=["ip filter", "inet sample"], rules="new"), AT+2)
        events = self.j.view([VPS], trend="warn")["events"]
        self.assertCountEqual([e["title"] for e in events], ["Таблицы nftables", "Правила nftables"])

    def test_missing_nft_keeps_ufw_status_and_read_errors_separate(self):
        for state, level in (("on", "ok"), ("off", "warn"), ("missing", "warn"), (None, "unknown")):
            result = {r["id"]:r for r in rows(nft_missing=True, tables=None, ufw={"state":state})}
            self.assertNotIn("tables", result)
            self.assertNotIn("rules", result)
            self.assertEqual(result["nft"]["level"], "info")
            self.assertEqual("UFW включён" in result["nft"]["note"], state == "on")
            self.assertEqual(result["ufw"]["level"], level)
        for missing in (False, None):
            result = {r["id"]:r for r in rows(nft_missing=missing, tables=None, rules=None)}
            self.assertNotIn("nft", result)
            self.assertEqual([result[k]["level"] for k in ("tables", "rules")], ["unknown", "unknown"])

    def test_confirmation_retained_after_restart(self):
        self.j.record(VPS, rows(), AT)
        self.j.record(VPS, rows(fail2ban="inactive", xray="1.0.1"), AT+1)
        self.assertEqual(self.j.view([VPS])["count"], 2)
        event, = self.j.view([VPS], trend="pending")["events"]
        self.assertEqual(event["trend"], "bad")
        self.assertFalse(self.j.acknowledge([], event["id"]))
        self.assertFalse(self.j.acknowledge([VPS], True))
        self.assertTrue(self.j.acknowledge([VPS], event["id"]))
        after = security.Journal(self.hist)
        self.assertTrue(after.view([VPS], trend="bad")["events"][0]["ack"])
        status = after.summary([VPS])["servers"]["one"]
        self.assertTrue(status["critical"])
        self.assertEqual(status["pending"], 0)
        after.record(VPS, rows(xray="1.0.1"), AT+2)
        self.assertEqual(after.view([VPS], trend="ok")["count"], 1)

    def test_changes_filter_pages_and_retention(self):
        self.j.record(VPS, rows(), AT)
        self.j.record(VPS, rows(admins=["root"] + ["new%d" % i for i in range(55)]), AT+1)
        self.assertEqual(len(self.j.view([VPS])["events"]), 50)
        self.assertEqual(len(self.j.view([VPS], "one", "pending", 50)["events"]), 5)
        self.assertEqual(self.j.view([VPS], "absent")["count"], 0)
        self.j.prune([VPS], 30, AT+31*86400)
        self.assertEqual(self.j.view([VPS])["events"], [])
        self.assertEqual(self.j.summary([VPS])["servers"]["one"]["pending"], 0)
        moved = dict(VPS, host="192.0.2.2")
        self.assertFalse(self.j.view([moved])["results"]["one"])
        self.j.prune([moved], 30, AT+32*86400)
        self.assertFalse(self.j.view([VPS])["results"]["one"])

    def test_external_timeout_is_not_improvement(self):
        web = dict(exposed=True, up=True, port=8000)
        for i, reach in enumerate((True, None, True)):
            self.j.record(VPS, rows(web=web, reach=reach), AT+i)
        self.assertEqual(self.j.view([VPS])["count"], 0)
        self.j.record(VPS, rows(web=web, reach=False), AT+3)
        self.assertEqual(self.j.view([VPS], trend="ok")["count"], 1)

    def test_ssh_ports_and_rules(self):
        ssh = dict(permitrootlogin="no", passwordauthentication="no", pubkeyauthentication="yes")
        self.j.record(VPS, rows(firewall={"listen_ok":True}, ssh=ssh, rules="a"*64), AT)
        ports = [dict(port=p, proto="tcp", addr="*", proc="sample") for p in (22, 8787)]
        self.j.record(VPS, rows(firewall={"listen_ok":True, "listen":ports},
                      ssh=dict(ssh, permitrootlogin="yes"), rules="b"*64), AT+1)
        view = self.j.view([VPS], trend="pending")
        self.assertEqual(view["count"], 2)
        values = {e["to"] for e in view["events"]}
        self.assertEqual(values, {"8787/tcp (sample)", "Отпечаток bbbbbbbb"})
        event, = self.j.view([VPS], trend="changed")["events"]
        self.assertEqual((event["title"], event["from"], event["to"]),
                         ("Вход root по SSH", "Запрещён", "Разрешён"))

    def test_local_panel_and_root_do_not_count_as_issues(self):
        cert = dict(configured=True, start=AT-3600, end=AT+30*86400, fp="sample")
        facts = dict(ssh={"permitrootlogin":"yes"}, web={"up": True, "exposed": False},
                     web_cert=cert, web_tls={"code": 18, "configured": False})
        self.j.record(VPS, rows(**facts), AT)
        status = self.j.summary([VPS])["servers"]["one"]
        self.assertEqual(status["issues"], 0)
        self.assertFalse(status["critical"])
        facts["web"]["exposed"] = True
        self.j.record(VPS, rows(**facts), AT+1)
        self.assertTrue(self.j.summary([VPS])["servers"]["one"]["critical"])
        self.assertTrue(self.j.view([VPS], trend="pending")["count"])

    def test_certificates_and_modules(self):
        cert = dict(configured=True, start=AT-5*86400, end=AT+86400, fp="secret-test-hash",
                    acme=dict(standalone=True, port80=False, cron=True))
        self.j.record(VPS, rows(web_cert=cert, web_tls="invalid", awg=["6.9"], awg_version="1.2"), AT)
        view = self.j.view([VPS])
        self.assertNotIn("secret-test-hash", str(view))
        levels = {x["id"]:x["level"] for x in view["results"]["one"]}
        self.assertEqual([levels[k] for k in ("web_cert","web_renew","web_tls","awg")], ["ok","warn","bad","warn"])

    def service(self):
        d = Mock(hist=self.hist, lock=threading.Lock(), running=set())
        d.cfg.servers, d.cfg.settings = [VPS], {}
        d._fw_channels.return_value = []
        d.cfg.by_id.return_value = VPS
        d.backup_target.return_value = VPS
        svc = security.Security(d, "")
        self.addCleanup(svc.pool.shutdown)
        return svc

    def test_ordinary_updates_do_not_raise_security_warnings(self):
        svc = self.service()
        pkgs = dict(count=0, total=0, age=1, checked=1, index=123)
        svc.journal.record(VPS, rows(packages=pkgs), AT)
        svc.note_apt_refresh(VPS, dict(pkgs, total=6))
        view = svc.journal.view([VPS])
        row = next(r for r in view["results"]["one"] if r["id"] == "packages")
        self.assertEqual((row["total"], row["securityCount"], row["level"]), (6, 0, "ok"))
        self.assertEqual(view["events"], [])
        self.assertEqual(svc.journal.apt_refresh(VPS)["packages"]["total"], 6)
        self.assertEqual(security.package_row(dict(pkgs, total=4, age=70, checked=None))["level"], "unknown")

    def test_only_latest_package_warning_until_confirmed_zero(self):
        other = dict(VPS, id="two", host="192.0.2.2")
        servers = [VPS, other]
        fresh = dict(count=0, age=1, checked=1)
        for srv in servers:
            self.j.record(srv, rows(packages=fresh), AT)
            self.j.record(srv, rows(packages=dict(fresh, count=1)), AT+1)
        self.j.record(VPS, rows(packages=dict(fresh, count=8), fail2ban="inactive"), AT+2)
        status = self.j.summary(servers)["servers"]
        self.assertEqual(status["one"]["pending"], 2)
        self.assertEqual(status["one"]["overviewPending"], 1)
        self.assertEqual(status["two"]["pending"], 1)
        self.assertEqual(status["two"]["overviewPending"], 0)
        events = self.j.view(servers, "one", "pending")["events"]
        self.assertCountEqual([e["to"] for e in events if e["title"] == security.PACKAGES_TITLE],
                              ["Доступно обновлений — 8"])
        for pkgs in (None, dict(count=0, age=80), dict(count=0, age=None, checked=0)):
            self.j.record(VPS, rows(packages=pkgs, fail2ban="inactive"), AT+3)
        self.assertEqual(self.j.summary(servers)["servers"]["one"]["overviewPending"], 2)
        self.j.record(VPS, [], AT+4, "Ошибка SSH")
        self.assertEqual(self.j.view(servers, "one", "pending")["count"], 2)
        self.j.note_apt_refresh(VPS, fresh, AT+5)
        self.assertEqual(self.j.summary(servers)["servers"]["one"]["pending"], 1)
        self.assertEqual(self.j.view(servers, "two", "pending")["count"], 1)
        remaining, = self.j.view(servers, "one", "pending")["events"]
        self.assertEqual(remaining["trend"], "bad")
        obsolete = self.j.view(servers, "one", "warn")["events"]
        self.assertEqual(len(obsolete), 2)
        for event in obsolete:
            self.assertTrue(event["superseded"])
            self.assertFalse(event["ack"])
            self.assertFalse(self.j.acknowledge(servers, event["id"]))
        self.j.note_apt_refresh(VPS, dict(fresh, count=8), AT+6)
        newest = self.j.view(servers, "one", "pending")["events"][0]
        self.assertEqual(newest["to"], "Доступно обновлений — 8")
        self.assertTrue(self.j.acknowledge(servers, newest["id"]))
        self.j.note_apt_refresh(VPS, fresh, AT+7)
        self.assertTrue(self.j.view(servers, "one", "warn")["events"][0]["ack"])

    def test_legacy_package_backlog_reconciled_on_start(self):
        # Имитируем базу старой панели с несколькими неподтверждёнными предупреждениями.
        second = dict(VPS, id="two", host="192.0.2.2")
        for srv, count in [(VPS, 0), (second, 8)]:
            self.j.record(srv, rows(packages=dict(count=count, age=1)), AT+5)
        with self.hist.db as db:
            db.execute("DROP TABLE security_changes")
            db.execute("CREATE TABLE security_changes(id INTEGER PRIMARY KEY AUTOINCREMENT, server TEXT, at REAL, "
                       "title TEXT, previous TEXT, current TEXT, trend TEXT, acknowledged INTEGER DEFAULT 0)")
            for srv in [VPS, second]:
                for n in (1, 8):
                    db.execute("INSERT INTO security_changes(server,at,title,previous,current,trend) VALUES(?,?,?,?,?,?)",
                               (security.identity(srv), AT, "Обновления безопасности", "—", str(n), "warn"))
        for _ in range(2):
            journal = security.Journal(self.hist)
            servers = [VPS, second]
            self.assertEqual(journal.view(servers)["count"], 4)
            only, = journal.view(servers, trend="pending")["events"]
            self.assertEqual((only["server"], only["to"]), ("two", "8"))
            status = journal.summary(servers)["servers"]
            self.assertEqual((status["one"]["pending"], status["two"]["pending"]), (0, 1))

    def test_packages_after_upgrade(self):
        svc = self.service()
        pkgs = dict(count=0, age=101, checked=0, index=123)
        for i, count in enumerate([0, 8]):
            svc.journal.record(VPS, rows(packages=dict(pkgs, count=count)), AT+i)
        for answer in [(1, "", ""), (0, "null", ""), (0, json.dumps(dict(pkgs, age=None)), "")]:
            svc.d.ssh.run.return_value = answer
            self.assertFalse(svc.after_upgrade(VPS))
            self.assertEqual(svc.journal.view([VPS], trend="pending")["count"], 1)
        for count in (2, 0):
            svc.d.ssh.run.return_value = (0, json.dumps(dict(pkgs, count=count)), "")
            self.assertTrue(svc.after_upgrade(VPS))
            self.assertEqual(svc.journal.view([VPS], trend="pending")["count"], int(count > 0))
            self.assertEqual(svc.journal.apt_refresh(VPS)["packages"]["count"], count)
        self.assertEqual(svc.journal.summary([VPS])["servers"]["one"]["attempt"], AT+1)

    def test_apt_refresh_updates_only_package_row_and_survives_restart(self):
        svc = self.service()
        stale = dict(count=0, age=1292, checked=1277, index=AT-1292*3600)
        svc.journal.record(VPS, rows(packages=stale), AT-100)
        svc.journal.record(VPS, [], AT-50, "Сбой SSH")
        before = svc.journal.summary([VPS])["servers"]["one"]
        with patch("security.time.time", return_value=AT):
            svc.note_apt_refresh(VPS, stale)
        svc = self.service()
        after = svc.journal.summary([VPS])["servers"]["one"]
        self.assertEqual(after, dict(before, missing=before["missing"]-1))
        result = svc.journal.view([VPS])["results"]["one"]
        for row in result:
            if row["id"] == "packages":
                self.assertEqual((row["at"], row["level"]), (AT, "ok"))
                self.assertNotIn("Проверить заново", row["note"])
            else:
                self.assertEqual(row["at"], AT-100)
        self.assertEqual(svc.packages(VPS, stale, AT+3600)["checked"], 1)
        self.assertEqual(svc.packages(VPS, stale, AT+48*3600+1), stale)
        self.assertEqual(svc.packages(VPS, stale, AT-1), stale)
        self.assertEqual(svc.packages(dict(VPS, host="192.0.2.2"), stale, AT), stale)
        other = dict(stale, index=AT-800*3600)
        self.assertEqual(svc.packages(VPS, other, AT), other)
        self.assertIsNone(svc.packages(VPS, None, AT))

    def test_apt_manual_during_audit_keeps_new_count_and_one_change(self):
        svc = self.service()
        old = dict(count=0, age=10, checked=1, index=AT-36000)
        svc.journal.record(VPS, rows(packages=old), AT-100)
        def run(*args, **kwargs):
            svc.note_apt_refresh(VPS, dict(old, count=2))
            return 0, json.dumps(dict(packages=old, kernel="6.8", reboot=False)), ""
        svc.d.ssh.run.side_effect = run
        svc.d.backup_target.return_value = None
        svc._audit(VPS, "security:one")
        result = svc.journal.view([VPS])
        item = next(r for r in result["results"]["one"] if r["id"] == "packages")
        self.assertEqual(item["level"], "warn")
        self.assertEqual(len([e for e in result["events"] if e["title"] == item["title"]]), 1)
        self.assertNotIn("token", item)

    def test_apt_without_audit_does_not_invent_full_audit(self):
        svc = self.service()
        svc.note_apt_refresh(VPS, dict(count=0, age=None, index=None))
        self.assertEqual(svc.journal.summary([VPS])["servers"]["one"]["attempt"], 0)
        self.assertFalse(svc.journal.view([VPS])["results"]["one"])
        svc.journal.prune([], 30, AT)
        self.assertIsNone(svc.journal.apt_refresh(VPS))

    def test_schedule_deduplication_retry_and_manual(self):
        svc = self.service()
        with patch.object(svc.pool, "submit") as submit, patch("security.time.time", return_value=AT):
            svc.d.cfg.settings["security_hours"] = 0
            svc.tick()
            self.assertFalse(submit.called)
            self.assertEqual(svc.start("one"), 1)
            self.assertEqual(svc.start("one"), 0)
            svc.d.running.clear()
            svc.d.cfg.settings.clear()
            svc.journal.record(VPS, rows(), AT-5*3600)
            svc.tick()
            self.assertEqual(submit.call_count, 1)
            svc.journal.record(VPS, [], AT-800, "Сбой")
            svc.tick()
            self.assertEqual(submit.call_count, 1)
            svc.journal.record(VPS, [], AT-901, "Сбой")
            svc.tick()
            self.assertEqual(submit.call_count, 2)

    def test_backup_age_only_for_configured_server(self):
        svc = self.service()
        svc.d.backups_list.return_value = [dict(name="vpn-backup-node-2026-01-01_1200.tar.gz", size=120, mtime=AT)]
        self.assertIsNone(svc._backup(dict(VPS, id="two"), {}, AT))
        self.assertEqual(svc._backup(VPS, {"hostname":"node"}, AT)[0], "ok")
        self.assertEqual(svc._backup(VPS, {"hostname":"node"}, AT+26*3600)[0], "warn")
        self.assertEqual(svc._backup(VPS, {"hostname":"other"}, AT)[0], "warn")
        self.assertEqual(svc._backup(VPS, {"hostname":"localhost"}, AT)[0], "unknown")

    def test_old_ssh_response_discarded_after_server_replacement(self):
        svc = self.service()
        svc.d.ssh.run.return_value = (0, json.dumps(dict(kernel="6.8", reboot=False)), "")
        svc.d.cfg.by_id.side_effect = [VPS, dict(VPS, host="192.0.2.2")]
        svc._audit(VPS, "security:one")
        self.assertEqual(svc.journal.summary([VPS])["servers"]["one"], {})


class AwgAuditTest(unittest.TestCase):
    @patch.object(probe, "run", create=True)
    @patch.object(probe.shutil, "which", return_value="/usr/sbin/modinfo")
    @patch.object(probe.os.path, "isfile", return_value=True)
    @patch.object(probe.glob, "glob")
    @patch.object(probe.os, "uname", create=True)
    def test_only_current_and_newer_kernels_are_checked(self, uname, glob, isfile, which, run):
        uname.return_value = SimpleNamespace(release="6.8.0-155-generic")
        glob.side_effect = lambda pattern: (["/boot/vmlinuz-6.8.0-%s-generic" % i for i in (99, 147, 149, 155, 160)]
                                            if "vmlinuz" in pattern else [])
        def invoke(cmd, timeout):
            if cmd.startswith("dpkg "):
                self.assertTrue(cmd.endswith("gt 6.8.0-155"))
                return (0 if "6.8.0-160 " in cmd else 1), "", ""
            if "6.8.0-155-generic" in cmd:
                return 0, "module.ko", ""
            return 1, "", "modinfo: ERROR: Module amneziawg not found."
        run.side_effect = invoke
        self.assertEqual(probe.awg_modules(), ["6.8.0-160-generic"])
        calls = [c.args[0] for c in run.call_args_list if "modinfo" in c.args[0]]
        self.assertEqual(len(calls), 2)
        self.assertFalse(any("147" in cmd or "149" in cmd or "-99-" in cmd for cmd in calls))
        run.side_effect = None
        run.return_value = (-9, "", "timeout")
        self.assertIsNone(probe.awg_modules())

    def test_expected_exit_is_required(self):
        for result, verdict in [
            (dict(status="ok", ip="192.0.2.1"), "passed"),
            (dict(status="warn", ip="192.0.2.1"), "passed"),
            (dict(status="bad", ip="192.0.2.2"), "wrong"),
            (dict(status="bad", bind_failed=True), "bind"),
            (dict(status="bad", error="timeout"), "unknown"),
            (dict(status="ok"), "unknown"),
        ]:
            self.assertEqual(security.awg_channel_status(result, "192.0.2.1"), verdict)

    def test_live_status_and_reboot_risk(self):
        for channels, missing, level, title in [
            (["passed"], [], "ok", "Работает"),
            (["passed"], ["6.9.0"], "warn", "Риск после перезагрузки"),
            (["wrong"], [], "bad", "Не работает"),
            (["passed", "bind"], ["6.9.0"], "bad", "Не работает 1 из 2"),
            (["unknown", "passed"], [], "unknown", "Нет данных"),
            ([], [], "unknown", "Нет данных"),
        ]:
            with self.subTest(channels=channels, missing=missing):
                row = next(r for r in rows(awg=missing, awg_channels=channels) if r["id"] == "awg")
                self.assertEqual((row["level"], row["value"]), (level, title))
                if missing:
                    self.assertIn("6.9.0", row["note"])

    def test_scheduled_reuse_and_stale_or_failed_check(self):
        d = SimpleNamespace(lock=threading.Lock(), check_channel=Mock(),
                            channels={"one":[dict(key="awg:wg0", host="192.0.2.1")]},
                            results={"one:awg:wg0":dict(at=AT, status="ok", ip="192.0.2.1")})
        svc = security.Security.__new__(security.Security)
        svc.d = d
        self.assertEqual(svc._check_awg("one", "awg:wg0", "192.0.2.1", AT-10), "passed")
        d.check_channel.assert_not_called()
        self.assertEqual(svc._check_awg("one", "awg:wg0", "192.0.2.1", AT+1), "unknown")
        d.check_channel.assert_called_once_with("one", "awg:wg0")
        self.assertEqual(svc._check_awg("one", "awg:wg0", "192.0.2.2", AT-10), "unknown")


class AuditDiagnosisTest(unittest.TestCase):
    def test_self_signed_exception_requires_confirmed_local_web_listener(self):
        cert = dict(configured=True, start=AT-86400, end=AT-3600, fp="sample")
        tls = {"code": 18, "configured": True}
        for web, expected in (({"up": True, "exposed": False}, "info"),
                              ({"up": True, "exposed": True}, "bad"),
                              ({"up": False, "exposed": False}, "bad"),
                              ({"up": True}, "bad"), (None, "bad")):
            with self.subTest(web=web):
                result = rows(web=web, web_cert=cert, web_tls=tls, sub_cert=cert, sub_tls=tls)
                levels = {r["id"]: r["level"] for r in result}
                self.assertEqual(levels["web_tls"], expected)
                self.assertEqual(levels["web_cert"], "bad")
                self.assertEqual(levels["sub_tls"], "bad")
                self.assertEqual(levels["web_renew"], "info" if expected == "info" else "unknown")
                self.assertEqual(levels["sub_renew"], "unknown")

    def test_local_renewal_keeps_configured_acme_checks(self):
        cert = dict(configured=True, start=AT-3600, end=AT+30*86400, fp="sample")
        web = dict(up=True, exposed=False)
        tls = {"code": 18, "configured": False}
        for result, acme, expected in (
                (tls, None, "info"),
                (tls, dict(standalone=True, port80=False, cron=True), "warn"),
                (tls, dict(standalone=False, cron=False), "warn"),
                (tls, dict(standalone=False, cron=True), "ok"),
                ({"version":"TLSv1.3", "configured":True}, None, "unknown"),
                ({"code":19, "configured":False}, None, "unknown"),
                (None, None, "unknown")):
            with self.subTest(tls=result, acme=acme):
                result_rows = rows(web=web, web_cert=dict(cert, acme=acme), web_tls=result)
                self.assertEqual(next(r["level"] for r in result_rows if r["id"] == "web_renew"), expected)

    def test_local_panel_still_reports_other_tls_failures(self):
        for code in (9, 10, 19, 20, 21, 62, 64):
            tls = {"code": code, "configured": True}
            self.assertEqual(security.tls_status(tls, local_panel=True)[0], "bad")

    def test_only_inferred_name_is_inconclusive(self):
        for code in (62, 64):
            inferred = security.tls_status({"code":code, "configured":False})
            self.assertEqual(inferred[:2], ("unknown", "Адрес SSH не совпал"))
            self.assertEqual(security.tls_status({"code":code, "configured":True})[0], "bad")
        self.assertEqual(security.tls_status({"version":"TLSv1.3", "configured":False})[0], "ok")
        self.assertEqual(security.tls_status(None)[0], "unknown")

    def test_certificate_failures_stay_red_even_with_no_domain(self):
        for code, text in [(9,"ещё"), (10,"истёк"), (18,"Самоподписанный"), (20,"цепочки"),
                           (21,"цепочки"), (999,"Ошибка")]:
            level, value, note = security.tls_status({"code":code, "configured":False})
            self.assertEqual(level, "bad")
            self.assertIn(text, value)
            self.assertIn(str(code), note)

    @patch.object(probe.socket, "create_connection")
    @patch.object(probe.ssl, "create_default_context")
    def test_strict_tls_uses_configured_identity_and_keeps_exception_private(self, context, connect):
        error = probe.ssl.SSLCertVerificationError("private diagnostic")
        error.verify_code = 64
        wrap = context.return_value.wrap_socket
        wrap.side_effect = error
        for domain in ("", "ui.example"):
            result = probe.tls_local(443, domain, "192.0.2.1")
            self.assertEqual(result, {"code":64, "configured":bool(domain)})
            self.assertEqual(wrap.call_args.kwargs["server_hostname"], domain or "192.0.2.1")
            self.assertEqual(connect.call_args.args[0], ("127.0.0.1",443))

    def test_age_does_not_invent_available_updates(self):
        for count, age, checked, expected in [(0,1279,None,"unknown"), (0,1279,1,"ok"),
                                               (0,1279,100,"unknown"), (0,None,1,"unknown"),
                                               (0,8,None,"ok"), (1,1279,None,"warn"), (3,1,1,"warn")]:
            pkgs = dict(count=count, age=age, checked=checked)
            self.assertEqual(security.package_status(pkgs)[0], expected)
        self.assertEqual(security.package_status(None)[0], "unknown")

    def test_packages_ignore_legacy_label_in_history(self):
        prev = {"token":"0 (старые списки)", "level":"warn", "value":"0 (старые списки)"}
        row = next(r for r in rows(packages=dict(count=0,age=1279,checked=1)) if r["id"]=="packages")
        self.assertEqual(list(security.changes(prev, row)), [])

    @patch.object(probe, "apt_metadata", create=True)
    @patch.object(probe, "output")
    @patch.object(probe.time, "time", return_value=AT)
    def test_apt_counts_all_and_security_separately_and_uses_security_index(self, now, output, meta):
        meta.return_value = {"lists_at":AT, "security_at":AT-1279*3600, "checked_at":AT-3600}
        output.return_value = "Listing...\na/noble-updates,noble-security 1 amd64\nb/noble 2 amd64"
        lib = runpy.run_path(str(Path(security.__file__).with_name("probe.py")), init_globals={"MODE":"lib"})
        with patch.object(probe, "apt_security_info", lib["apt_security_info"], create=True):
            self.assertEqual(probe.packages(), {"total":2, "count":1, "age":1279, "checked":1, "index":AT-1279*3600})
            output.return_value = None
            self.assertIsNone(probe.packages())


class ProbeTest(unittest.TestCase):
    @patch.object(probe, "output")
    def test_nft_handle_and_set_elements_ignored(self, output):
        def fingerprint(handle, verdict):
            output.return_value = json.dumps({"nftables":[{"rule":{"handle":handle, "expr":[verdict]}},
                                                          {"set":{"elem":[handle]}}]})
            return probe.nft_rules()
        self.assertEqual(fingerprint(1,"allow"), fingerprint(2,"allow"))
        self.assertNotEqual(fingerprint(1,"allow"), fingerprint(1,"drop"))
        output.return_value = None
        self.assertIsNone(probe.nft_rules())

    @patch.object(probe, "output")
    def test_fail2ban_needs_sshd_jail(self, output):
        output.side_effect = ["ActiveState=active", None, "Jail list: sample"]
        self.assertEqual(probe.fail2ban(), "no_jail")
        output.side_effect = ["ActiveState=active", None, None]
        self.assertEqual(probe.fail2ban(), "active")
        output.side_effect = ["ActiveState=active", "Status for the jail: sshd"]
        self.assertEqual(probe.fail2ban(), "protected")

    @patch.object(probe, "output")
    def test_ipv6_filtering(self, output):
        output.side_effect = ["global", None, '{"nftables":[{"chain":{"family":"inet","hook":"input","policy":"drop"}}]}']
        self.assertEqual(probe.ipv6_info(), "drop")
        output.side_effect = ["global", None, None]
        self.assertEqual(probe.ipv6_info(), "unconfirmed")
        output.side_effect = ["global", None]
        self.assertEqual(probe.ipv6_info(skip_nft=True), "unconfirmed")
        output.side_effect = ["global", "-P INPUT DROP"]
        self.assertEqual(probe.ipv6_info(skip_nft=True), "drop")
