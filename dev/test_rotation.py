import json
import os
import time
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from provision import Provisioner
import rotation


class Rotation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        servers = [dict(id=s, name=s, host="192.0.2.%d" % i, role="exit" if s=="x" else "entry")
                   for i,s in enumerate(("a","b","x"),1)]
        cfg = SimpleNamespace(servers=servers, by_id={s["id"]:s for s in servers}.get, get_pw=lambda sid:True)
        channels = {sid:[dict(kind="AWG", key="awg:wg0", host="192.0.2.3", exit_id="x", iface="wg0"),
                         dict(kind="Sudoku", key="socks:1080", host="192.0.2.3", exit_id="x", port=1080)]
                    for sid in ("a","b")}
        self.d = SimpleNamespace(cfg=cfg, channels=channels, lock=threading.RLock(), running=set(), proto_tests={},
                                 check_channel=lambda sid,key:dict(status="ok",ip="192.0.2.3"))
        self.p = Provisioner(self.d, tmp.name, tmp.name, {})
        self.p._spawn = self.sync
        self.calls = []
        self.failure = None
        def remote(d, srv, op, token, **params):
            self.calls.append((srv["id"], op))
            if self.failure == (srv["id"], op):
                raise RuntimeError("PRIVATE_MATERIAL")
            return dict(count=1, new="PRIVATE_MATERIAL")
        for mock in (patch.object(rotation, "remote", remote), patch.object(rotation.time, "sleep")):
            mock.start()
            self.addCleanup(mock.stop)

    def sync(self, job, fn, pw):
        from provision import Stop
        try:
            fn(job,pw)
            job.status = "ok"
        except Stop as exc:
            job.status, job.error = "error", str(exc)
        job.save()
        self.assertNotIn("PRIVATE_MATERIAL", json.dumps(job.snapshot()))
        self.assertNotIn("PRIVATE_MATERIAL", (self.p.dir / (job.id + ".json")).read_text())
        self.assertNotIn("rotate", self.d.running)
        return job

    def test_awg_excludes_other_entry_and_uses_one_time_token(self):
        offer = self.p.rotation_plan("a","x","awg:wg0")
        self.assertEqual(offer["entries"],["a"])
        self.assertFalse(self.calls)
        job = self.p.start_rotation(offer["token"])
        self.assertEqual(job.status,"ok")
        self.assertFalse(any(s=="b" for s,op in self.calls))
        self.assertEqual(self.calls[-2:],[("x","clean"),("a","clean")])
        with self.assertRaises(ValueError):
            self.p.start_rotation(offer["token"])

    def test_shared_exit_failure_rolls_back_every_participant(self):
        offer = self.p.rotation_plan("a","x","socks:1080")
        self.assertEqual(offer["entries"],["a","b"])
        self.failure = ("b","apply")
        job = self.p.start_rotation(offer["token"])
        self.assertEqual(job.status,"error")
        self.assertEqual({s for s,op in self.calls if op=="cancel"},{"a","b","x"})
        self.assertIn("возвращены",job.error)

    def test_wrong_exit_and_failed_rollback_never_succeed(self):
        offer = self.p.rotation_plan("a","x","awg:wg0")
        self.d.check_channel = lambda *_:dict(status="ok",ip="192.0.2.1" if ("a","apply") in self.calls else "192.0.2.3")
        self.failure = ("x","cancel")
        job = self.p.start_rotation(offer["token"])
        self.assertIn("не подтверждён",job.error)
        self.assertFalse(any(op=="commit" for _,op in self.calls))

    def test_reject_stale_offer_or_bad_selector(self):
        for key in ("awg:wg0;id", "socks:9999", None):
            with self.assertRaises(ValueError):
                self.p.rotation_plan("a","x",key)
        offer = self.p.rotation_plan("a","x","socks:1080")
        self.d.channels["b"].clear()
        with self.assertRaises(ValueError):
            self.p.start_rotation(offer["token"])
        self.assertFalse(self.calls)

    def test_partial_confirmation_attempts_rollback_on_both_hosts(self):
        offer = self.p.rotation_plan("a", "x", "awg:wg0")
        self.failure = ("a", "commit")
        job = self.p.start_rotation(offer["token"])
        self.assertEqual(job.status, "error")
        self.assertIn(("x", "commit"), self.calls)
        self.assertEqual(self.calls[-2:], [("x", "cancel"), ("a", "cancel")])
        self.assertNotIn(("x", "clean"), self.calls)

    def test_incomplete_sudoku_inventory_stops_before_writes(self):
        self.d.channels["b"].clear()
        offer = self.p.rotation_plan("a", "x", "socks:1080")
        job = self.p.start_rotation(offer["token"])
        self.assertEqual(job.status, "error")
        self.assertTrue(all(op == "inspect" for _, op in self.calls))


@unittest.skipUnless(os.name == "posix", "Помощник VPS использует flock")
class LocalRollback(unittest.TestCase):
    def setUp(self):
        import rotation_worker as worker
        self.worker = worker
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name)
        root = home / "pending"
        root.mkdir()
        self.path = home / "config"
        self.path.write_text("before")
        self.token = "a" * 24
        state = dict(token=self.token, deadline=time.monotonic()+120, unit="example",
                     files=[[str(self.path), "before", "after"]])
        (root / "state").write_text(json.dumps(state))
        for mock in (patch.object(worker, "ROOT", root), patch.object(worker, "run")):
            mock.start()
            self.addCleanup(mock.stop)
        self.addCleanup(os.umask, os.umask(0o077))

    def call(self, op, **args):
        self.worker.dispatch(dict(op=op, token=self.token, **args))

    def test_timeout_restores_uncommitted_only(self):
        self.call("apply")
        self.assertEqual(self.path.read_text(), "after")
        self.call("expire")
        self.assertEqual(self.path.read_text(), "before")
        self.assertFalse(self.worker.ROOT.exists())
        with self.assertRaises(self.worker.Invalid):
            self.call("cancel", must_restore=True)

    def test_timeout_after_confirmation_and_stale_timer(self):
        self.call("apply")
        self.call("commit")
        with self.assertRaises(self.worker.Invalid):
            self.worker.dispatch(dict(op="expire", token="b"*24))
        self.assertTrue(self.worker.ROOT.exists())
        self.call("expire")
        self.assertEqual(self.path.read_text(), "after")
        self.assertFalse(self.worker.ROOT.exists())

    def test_external_change_does_not_get_overwritten(self):
        self.call("apply")
        self.path.write_text("edited elsewhere")
        with self.assertRaises(self.worker.Invalid):
            self.call("cancel")
        self.assertEqual(self.path.read_text(), "edited elsewhere")
        self.assertTrue((self.worker.ROOT / "state").is_file())
