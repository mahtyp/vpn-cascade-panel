"""Синтетические события безопасности, без внешнего журнала и ключей пользователей."""
import base64
import hashlib
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import security
import security_probe as probe


VPS = dict(id="e", name="Вход", host="192.0.2.1", role="entry")
AT = 1700000000


def audit(settings=None, **extra):
    return security.audit_rows(VPS, dict(kernel="test", reboot=False, **extra), settings or {}, None, AT)


def log(*msgs):
    return "\n".join(json.dumps(dict(MESSAGE=m, __REALTIME_TIMESTAMP=(AT+i)*1000000))
                     for i, m in enumerate(msgs))


class Access(unittest.TestCase):
    def setUp(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        self.j = security.Journal(SimpleNamespace(db=db, lock=threading.Lock()))

    @patch.dict(os.environ, {"SSH_CONNECTION":"192.0.2.1 22 192.0.2.2 22"})
    @patch.object(probe, "output")
    def test_logins_new_source_and_key_twice_no_duplicates(self, output):
        fp = "SHA256:" + "B"*43
        output.return_value = log("Accepted password for root from 192.0.2.1 port 43 ssh2",
                                  "Failed password for root from 192.0.2.9 port 11 ssh2",
                                  "Accepted publickey for root from 198.51.100.10 port 42 ssh2: ED25519 " + fp,
                                  "Accepted publickey for root from 198.51.100.11 port 23 ssh2: ED25519 " + fp)
        facts = probe.login_events()
        for i in range(2):
            self.j.record(VPS, audit(logins=facts), AT+i)
        events = [e for e in self.j.view([VPS])["events"] if "SSH" in e["title"]]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["trend"], "warn")
        self.assertEqual(events[0]["to"].count(fp), 2)
        self.assertNotIn("192.0.2.", events[0]["to"])
        settings = {"security_trusted":"198.51.100.0/24\n192.0.2.1"}
        row = next(r for r in audit(settings, logins=facts) if r["id"] == "logins")
        self.assertEqual(row["level"], "ok")

    @patch.object(probe, "output")
    def test_qemu_redacts_command_and_ssh_fails_closed(self, output):
        output.return_value = log('info: guest-exec called: echo NEVER_LOG > /root/.ssh/authorized_keys',
                                  'info: guest-exec-status called, pid 12')
        facts = probe.login_events(True)
        self.assertNotIn("NEVER_LOG", str(facts))
        self.assertEqual(facts["events"], [dict(at=AT, keys=True)])
        self.j.record(VPS, audit(guest=facts), AT)
        self.assertIn("SSH-ключи", self.j.view([VPS])["events"][0]["to"])
        output.return_value = None
        self.assertIsNone(probe.login_events())
        output.return_value = log("Accepted malformed")
        row = next(r for r in audit(logins=probe.login_events()) if r["id"] == "logins")
        self.assertEqual(row["level"], "unknown")

    @patch.object(probe, "run", create=True)
    def test_empty_filter_does_not_count_routine_agent_messages(self, run):
        noise = log("guest-exec-status called, pid 12")
        run.side_effect = [(1, "", ""), (0, noise, ""), (0, noise, "")]
        info = probe.login_events(True)
        self.assertFalse(info["partial"])
        self.assertEqual(info["events"], [])
        self.assertIn("--grep", run.call_args_list[0].args[0])
        for call in run.call_args_list[1:]:
            self.assertIn("-n 1 </dev/null", call.args[0])
        self.assertEqual(next(r for r in audit(guest=info) if r["id"] == "guest")["level"], "ok")

    @patch.object(probe, "run", create=True)
    def test_filter_failure_does_not_clear_warning(self, run):
        for result in ((-9, "", "timeout"), (1, "", "failed"), (1, "truncated", "")):
            run.return_value = result
            self.assertIsNone(probe.login_events(True))
        run.side_effect = [(1, "", ""), (0, "", "")]
        self.assertIsNone(probe.login_events(True))

    @patch.dict(os.environ, {"SSH_CONNECTION":"192.0.2.1 22 192.0.2.2 22"})
    @patch.object(probe, "output")
    def test_busy_ssh_journal_and_real_limit(self, output):
        home = "Accepted password for root from 192.0.2.1 port 43 ssh2"
        other = "Accepted publickey for root from 198.51.100.10 port 42 ssh2"
        def check(*messages):
            output.return_value = log(*messages)
            return next(r for r in audit(logins=probe.login_events()) if r["id"] == "logins")
        self.assertEqual(check(*([home]*1200))["level"], "ok")
        self.assertEqual(check(*([home]*1200 + [other]))["level"], "warn")
        row = check(*([home]*5001))
        self.assertEqual(row["level"], "unknown")
        self.assertIn("последние 5000", row["note"])
        row = check(other, "Accepted malformed", home.replace("192.0.2.1", "unknown"))
        self.assertEqual(row["level"], "warn")
        self.assertIn("198.51.100.10", row["note"])
        self.assertIn("разобрать записей — 2", row["note"])

    def test_authorized_keys_changes_and_disappearance(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            (home / ".ssh").mkdir()
            path = home / ".ssh/authorized_keys"
            data = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(range(32))
            key = base64.b64encode(data).decode()
            passwd = home / "passwd"
            passwd.write_text("test:x:0:0::/home/test:/bin/sh\n")
            def collect():
                with patch.object(probe, "Path", side_effect={"/etc/passwd":passwd, "/home/test":home}.__getitem__):
                    return probe.authorized_keys()
            self.j.record(VPS, audit(authorized=collect()), AT)
            path.write_text('command="no secret",no-pty ssh-ed25519 ' + key + ' PRIVATE_COMMENT\n')
            sample = collect()
            self.assertNotIn(key, str(sample))
            self.assertNotIn("PRIVATE_COMMENT", str(sample))
            self.j.record(VPS, audit(authorized=sample), AT+1)
            added = self.j.view([VPS])["events"][0]
            self.assertIn(base64.b64encode(hashlib.sha256(data).digest()).decode().rstrip("="), added["to"])
            self.j.record(VPS, audit(authorized=collect()), AT+2)
            path.write_text("")
            self.j.record(VPS, audit(authorized=collect()), AT+3)
            self.assertEqual(len(self.j.view([VPS],trend="warn")["events"]),2)


@patch.dict(os.environ, {"SSH_CONNECTION":"192.0.2.1 22 192.0.2.2 22"})
class SshSources(unittest.TestCase):
    home = "Accepted password for root from 192.0.2.1 port 43 ssh2"
    other = "Accepted publickey for root from 198.51.100.10 port 42 ssh2: ED25519 SHA256:" + "B"*43

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.current = self.root / "auth.log"

    def record(self, at, msg):
        from datetime import datetime, timezone
        return datetime.fromtimestamp(at, timezone.utc).isoformat() + " host sshd[1]: " + msg + "\n"

    def scan(self, journal=None):
        with patch.object(probe, "Path", return_value=self.root), patch.object(probe.time, "time", return_value=AT), \
             patch.object(probe, "run", create=True, return_value=journal or (-9, "", "timeout")) as run:
            info = probe.ssh_logins()
        row = next(r for r in audit(logins=info) if r["id"] == "logins")
        return info, row, run

    def test_week_with_rotated_archive_skips_slow_journal(self):
        import gzip
        self.current.write_text(self.record(AT, self.home))
        with gzip.open(self.root / "auth.log.1.gz", "wt") as f:
            f.write(self.record(AT-8*86400, self.other) + self.record(AT-5*86400, self.other+" NEVER_LOG"))
        info, row, run = self.scan()
        run.assert_not_called()
        self.assertEqual(len(info["events"]), 2)
        self.assertNotIn("NEVER_LOG", str(info))
        self.assertIn("198.51.100.10", row["note"])
        self.assertNotIn("192.0.2.1", row["note"])
        self.assertEqual(row["level"], "warn")

    def test_login_across_block_boundary_and_large_unrelated_traffic(self):
        noise = self.record(AT-8*86400, "Failed password for user")
        before = noise * (1048576//len(noise)-1)
        before += self.record(AT-8*86400, "x" * (1048576-len(before)-len(noise)-20))
        self.current.write_bytes((before + self.record(AT-60, self.other) + self.record(AT, self.home)).encode())
        info, row, run = self.scan()
        run.assert_not_called()
        self.assertEqual(row["level"], "warn")
        self.assertEqual(len(info["events"]), 2)

    @patch.object(probe, "AUTH_BLOCK", 256)
    @patch.object(probe, "AUTH_BYTES", 1024)
    def test_old_prefix_does_not_consume_budget_even_after_rotation(self):
        old = self.record(AT-8*86400, "Failed password") * 100
        cutoff = AT-7*86400
        (self.root / "auth.log.1").write_text(old + self.record(cutoff, self.other))
        self.current.write_text(self.record(AT, self.home))
        info, row, run = self.scan()
        run.assert_not_called()
        self.assertFalse(info["partial"])
        self.assertIsNone(info["since"])
        self.assertEqual([e["at"] for e in info["events"]], [AT, cutoff])
        self.assertEqual(row["level"], "warn")

    def test_reverse_blocks_keep_each_login_once(self):
        records = [self.record(AT-i, self.other) for i in range(7, -1, -1)]
        text = self.record(AT-8*86400, self.other) + "".join(records)
        # В том числе границы ровно на переводе строки и запись длиннее блока.
        for block in (41, len(records[0])-1, len(records[0]), len(records[0])+1):
            for data in (text, text.rstrip()):
                with self.subTest(block=block, final_newline=data.endswith("\n")), \
                     patch.object(probe, "AUTH_BLOCK", block):
                    self.current.write_text(data)
                    info, row, run = self.scan()
                    run.assert_not_called()
                    self.assertEqual([e["at"] for e in info["events"]], list(range(AT, AT-8, -1)))
                    self.assertEqual(row["value"], "Вне списка — 8")

    @patch.object(probe, "AUTH_BLOCK", 256)
    @patch.object(probe, "AUTH_BYTES", 256)
    def test_size_limit_keeps_newest_warning_but_cannot_certify_week(self):
        for login, level in ((self.home, "unknown"), (self.other, "warn")):
            self.current.write_text(self.record(AT-60, "Failed password") * 20 + self.record(AT, login))
            info, row, run = self.scan()
            run.assert_called_once()
            self.assertEqual(info["problem"], "size")
            self.assertEqual(info["events"][0]["at"], AT)
            self.assertTrue(info["partial"])
            self.assertIn("2 ГиБ", row["note"])
            self.assertEqual(row["level"], level)
        self.assertIn("198.51.100.10", row["note"])

    @patch.object(probe, "AUTH_BLOCK", 256)
    def test_file_timeout_distinct_from_size_limit(self):
        self.current.write_text(self.record(AT-60, "Failed password") * 20 + self.record(AT, self.home))
        with patch.object(probe.time, "monotonic", side_effect=[0, 1, 13]):
            info, row, _ = self.scan()
        self.assertEqual(info["problem"], "timeout")
        self.assertEqual(row["level"], "unknown")
        self.assertIn("не удалось дочитать auth.log", row["note"])
        self.assertNotIn("ГиБ", row["note"])

    @patch.object(probe, "SSH_LIMIT", 3)
    @patch.object(probe, "AUTH_BLOCK", 256)
    def test_recent_login_limit_in_plain_and_gzip(self):
        import gzip
        self.current.write_text(self.record(AT, self.home))
        text = self.record(AT-8*86400, self.other) + "".join(self.record(AT-i, self.other) for i in range(9, 0, -1))
        rotated = self.root / "auth.log.1"
        for compressed in (False, True):
            if compressed:
                rotated.unlink()
                (self.root / "auth.log.1.gz").write_bytes(gzip.compress(text.encode()))
            else:
                rotated.write_text(text)
            info, row, _ = self.scan()
            self.assertEqual(info["limited"], 3)
            self.assertEqual([e["at"] for e in info["events"]], [AT, AT-1, AT-2])
            self.assertEqual(row["value"], "Вне списка — 2")

    def test_timeout_without_files_is_not_ok(self):
        info, row, _ = self.scan()
        self.assertEqual(row["level"], "unknown")
        self.assertIn("12 секунд", row["note"])
        self.assertIn("auth.log", row["note"])
        self.assertNotIn("timeout", row["note"])

    def test_short_file_reports_available_period_and_preserves_warning(self):
        self.current.write_text(self.record(AT-60, self.home))
        info, row, _ = self.scan()
        self.assertEqual(row["level"], "info")
        self.assertIn("Данные с", row["value"])
        self.current.write_text(self.record(AT-60, self.other))
        info, row, _ = self.scan()
        self.assertEqual(row["level"], "warn")
        self.assertIn("198.51.100.10", row["note"])

    def test_two_sources_are_combined_without_duplicates(self):
        self.current.write_text(self.record(AT-42, self.home) + self.record(AT, self.other))
        info, row, _ = self.scan((0, log(self.other, self.other.replace(".10 ", ".11 ")), ""))
        self.assertEqual(len(info["events"]), 3)
        self.assertEqual(row["value"], "Вне списка — 2")
        self.assertIn("198.51.100.11", row["note"])

    def test_corrupt_archive_and_stale_file(self):
        self.current.write_text(self.record(AT, self.home))
        archive = self.root / "auth.log.1.gz"
        archive.write_bytes(b"bad")
        self.assertEqual(self.scan()[1]["level"], "unknown")
        archive.unlink()
        self.current.write_text(self.record(AT-3*86400, self.home))
        self.assertEqual(self.scan()[1]["level"], "unknown")

    def test_legacy_timestamp_at_new_year(self):
        from datetime import datetime
        now = datetime(2026,1,1,1).timestamp()
        stamp = probe.auth_time("Dec 31 23:59:58", now)
        self.assertEqual(stamp, datetime(2025,12,31,23,59,58).timestamp())
