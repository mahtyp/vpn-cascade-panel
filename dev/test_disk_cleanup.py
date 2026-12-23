"""Диск на маленьком Ubuntu VPS. Все операции с пакетами имитируются."""
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import disk_worker as worker
import provision


def simulated(names):
    return "0 upgraded, 0 newly installed, %d to remove and 0 not upgraded.\n" % len(names) + "\n".join(
        "Purg %s [1.0]" % name for name in names)


class DiskTests(unittest.TestCase):
    def setUp(self):
        self.current = "6.8.0-163-generic"
        self.dkms = ["149", "155", "163"]
        self.reboot = False
        self.extra = []
        self.sizes = {}
        for kernel in ("147", "149", "155", "163"):
            for kind in ("image", "modules", "headers", "tools"):
                self.sizes["linux-%s-6.8.0-%s-generic" % (kind, kernel)] = 100
            for kind in ("headers", "tools"):
                self.sizes["linux-%s-6.8.0-%s" % (kind, kernel)] = 100
        self.sizes["linux-modules-extra-6.8.0-147-generic"] = 100
        self.sizes["wireless-regdb"] = 5
        self.old = [k for k in self.sizes if ("-147" in k or "-149" in k) and "headers-6.8.0-147" not in k]
        self.auto = self.old + ["wireless-regdb"]
        for mock in (patch.object(worker, "read", self.read), patch.object(Path, "is_file", return_value=True),
                     patch.object(Path, "is_dir", return_value=True),
                     patch.object(Path, "exists", lambda p: self.reboot or "amneziawg" in str(p))):
            mock.start()
            self.addCleanup(mock.stop)

    def read(self, *cmd):
        if cmd[0] == "dpkg":
            return ""
        if cmd[0] == "dpkg-query":
            return "\n".join("ii \t%s\t%d" % pair for pair in self.sizes.items()) + "\nun \tlinux-unknown\t"
        if cmd[0] == "dkms":
            return "\n".join("amneziawg/1.0.0, 6.8.0-%s-generic, x86_64: installed" % k for k in self.dkms)
        self.assertEqual(cmd[0], "apt-get")
        self.assertIn("-s", cmd)
        if "autoremove" in cmd:
            return simulated(self.auto)
        self.assertIn("APT::Get::AutomaticRemove=false", cmd)
        return simulated(list(cmd[cmd.index("purge")+1:]) + self.extra)

    def test_only_old_automatic_kernel_packages(self):
        info = {"current": self.current}
        self.auto += [k for k in self.sizes if "-155" in k or "-163" in k]
        self.assertEqual(set(worker.kernel_plan(info)), set(self.old))
        self.assertEqual(len(self.old), 11)
        self.assertEqual(info["fallback"], "6.8.0-155-generic")
        self.assertTrue(info["awg"])

    def test_reject_unsafe_changes(self):
        with self.assertRaisesRegex(ValueError, "последним"):
            worker.kernel_plan({"current": "6.8.0-155-generic"})
        self.extra = ["linux-virtual"]
        with self.assertRaisesRegex(ValueError, "другие пакеты"):
            worker.kernel_plan({"current": self.current})
        self.dkms.remove("155")
        with self.assertRaisesRegex(ValueError, "AmneziaWG"):
            worker.kernel_plan({"current": self.current})
        self.reboot = True
        with self.assertRaisesRegex(ValueError, "перезагрузка"):
            worker.kernel_plan({"current": self.current})

    def test_no_mixed_flavors(self):
        self.sizes["linux-image-6.8.0-149-azure"] = 123
        with self.assertRaisesRegex(ValueError, "generic"):
            worker.kernel_plan({"current": self.current})

    def test_preview_binding_and_no_change_with_free_space(self):
        usage = SimpleNamespace(total=5 << 30, free=295 << 20)
        with (patch.object(worker.os, "geteuid", return_value=0),
              patch.object(worker.os, "uname", return_value=SimpleNamespace(release=self.current)),
              patch.object(worker.shutil, "disk_usage", return_value=usage),
              patch.object(Path, "read_text", return_value="1"*32),
              patch.object(Path, "glob", return_value=[])):
            first = worker.inspect_disk("one", False)
            self.assertEqual(len(first["packages"]), 11)
            usage.free += 10
            self.assertEqual(first["token"], worker.inspect_disk("one", False)["token"])
            self.assertNotEqual(first["host"], worker.inspect_disk("two", False)["host"])
            self.reboot = True
            after = worker.inspect_disk("one", False)
            self.assertNotEqual(first["token"], after["token"])
            self.assertFalse(after["packages"])

    @patch("builtins.print")
    def test_never_run_autoremove_or_stale_plan(self, _print):
        info = dict(host="test", token="plan", cache=42, packages=worker.kernel_plan({"current": self.current}),
                    current=self.current, fallback="6.8.0-155-generic", free=10)
        with patch.object(worker, "inspect_disk", return_value=info), patch.object(worker.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                worker.clean("id", "test", "stale")
            with self.assertRaises(ValueError):
                worker.clean("id", "replacement", None)
            run.assert_not_called()
            worker.clean("id", "test", "plan")
            self.assertEqual(run.call_count, 2)
            self.assertEqual(run.call_args_list[0].args[0][-1], "clean")
            command = run.call_args.args[0]
            self.assertNotIn("autoremove", command)
            self.assertEqual(set(command[command.index("purge")+1:]), set(self.old))


class PanelTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.srv = dict(id="one", name="Тест", host="192.0.2.1", role="entry")
        self.d = Mock(lock=threading.RLock(), status={}, running=set())
        self.d.cfg.data = {}
        self.d.cfg.by_id.return_value = self.srv
        self.prov = provision.Provisioner(self.d, self.tmp.name, self.tmp.name, {})

    def upgrade(self):
        job = provision.Job(self.prov, "upgrade", dict(sid="one"))
        self.prov.detached = Mock(return_value=0)
        self.prov._upgrade(job, None)
        return job

    def test_automatic_only_if_enabled(self):
        with patch.object(self.prov, "_clean_step") as clean:
            self.upgrade()
            clean.assert_not_called()
            self.prov.disk_action(self.srv, dict(action="auto", host="a"*64, enabled=True))
            job = self.upgrade()
            clean.assert_called_once_with(job, self.srv, "a"*64)
            self.d.cfg.save.assert_called_once()
            self.prov.disk_action(self.srv, dict(action="auto", host="a"*64, enabled=False))
            self.upgrade()
            self.assertEqual(clean.call_count, 1)

    def test_manual_requires_preview_and_exclusion(self):
        args = dict(action="clean", host="b"*64)
        with self.assertRaises(ValueError):
            self.prov.disk_action(self.srv, args)
        self.prov.jobs["other"] = SimpleNamespace(kind="upgrade", status="run")
        with self.assertRaises(ValueError):
            self.prov.disk_action(self.srv, dict(args, token="a"*64))
        self.prov.jobs["other"].kind = "cleanup"
        with self.assertRaises(ValueError):
            self.prov.start_upgrade(self.srv, False)

    @patch.object(provision, "STAND", False)
    def test_detached_result(self):
        def detached(job, srv, key, script, timeout):
            self.assertEqual(key, "cleanup")
            self.assertIn("def inspect_disk(", script)
            self.assertIn("'plan'", script)
            job.log("Свободно 295 → 712 МБ")
            return 0
        self.prov.detached = detached
        job = provision.Job(self.prov, "cleanup", dict(sid="one", host_hash="test", token="plan"))
        self.prov._cleanup(job, None)
        self.assertEqual(job.steps[0]["status"], "ok")
        self.assertIn("712 МБ", job.steps[0]["note"])
        self.d.check_server.assert_called_once_with("one")

    @patch.object(provision, "STAND", False)
    def test_cleanup_failure_does_not_cancel_upgrade(self):
        self.d.cfg.data["disk_cleanup"] = {"one": "a"*64}
        job = self.upgrade()  # нет подтверждения завершения очистки
        self.assertEqual(job.steps[1]["status"], "warn")
        self.d.check_all.assert_called_once()
