"""Публикация на изолированный хостинг. Никаких внешних адресов и системного keyring."""
import base64
import hashlib
import io
import json
import stat
import tempfile
import threading
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import hosted
import publisher
import subscriptions
import subscription_worker as worker
from test_subscriptions import sample


class Files:
    def __init__(self):
        self.items = {}
        self.listing = self.corrupt = False
        self.folders = set()
        self.headers = True
        self.exposed = False

    def mkdir(self, path, mode):
        assert path not in self.folders
        self.folders.add(path)

    def rmdir(self, path):
        assert not any(n.startswith(path + "/") for n in self.items)
        self.folders.remove(path)

    def open(self, name, mode):
        if mode == "rb":
            if name not in self.items:
                raise FileNotFoundError()
            return io.BytesIO(self.items[name])
        assert mode == "wx" and name not in self.items
        class Writer(io.BytesIO):
            def close(stream):
                if not stream.closed:
                    self.items[name] = stream.getvalue()
                super().close()
        return Writer()

    def lstat(self, path):
        return SimpleNamespace(st_mode=stat.S_IFDIR)

    def chdir(self, path):
        pass

    def chmod(self, name, mode):
        assert mode == 0o644

    def remove(self, name):
        self.items.pop(name, None)

    def posix_rename(self, a, b):
        self.items[b] = self.items.pop(a)

    def web(self, c, name, *, profile=False):
        if not name:
            return (200 if self.listing else 403), b""
        if name.endswith(".htaccess") and not self.exposed:
            return 403, b""
        if name not in self.items:
            return 404, b""
        if profile:
            config = name.rpartition("/")[0] + ("/" if "/" in name else "") + ".htaccess"
            route = hashlib.sha1(("/s/" + name).encode(), usedforsecurity=False).hexdigest()
            headers = {}
            for line in self.items.get(config, b"").decode().splitlines():
                if route in line and self.headers:
                    headers[line.split()[2]] = line.split('"')[1].replace("%%", "%")
            return 200, self.items[name], {k: headers[k] for k in publisher.PROFILE_HEADERS if k in headers}
        if self.corrupt and len(name) == 43:
            self.corrupt = False
            return 200, b"cached"
        return 200, self.items[name]

    @contextmanager
    def session(self, c, pair=None):
        if pair:
            assert c["fingerprint"] == "SHA256:test"
        yield self if pair else "SHA256:test"


class Stand:
    def __init__(self, d, temp):
        self.d = d
        self.fs = Files()
        self.offline = False
        self.clients = [sample("192.0.2.1", "secret-main", "uid-one"),
                        sample("192.0.2.2", "secret-backup", "uid-two")]
        self.file = Path(temp) / "hosted.bin"
        self.cfg = dict(domain="site.example", host="sftp.example", port=22, login="alice",
                        path="/home/alice/site.example/www/s", auto=True)

    def patches(self):
        vault = {}
        return [patch.object(hosted, "FILE", self.file),
                patch("keyring.get_password", side_effect=lambda s, u: vault.get(u)),
                patch("keyring.set_password", side_effect=lambda s, u, v: vault.update({u: v})),
                patch.object(publisher, "session", self.fs.session),
                patch.object(publisher, "web", self.fs.web),
                patch.object(subscriptions, "call", self.call)]

    def call(self, d, srv, op, **args):
        i = int(srv["id"])
        if self.offline and i == 1:
            raise subscriptions.Error("Нет связи")
        client = self.clients[i]
        if op == "list":
            return dict(clients=[worker.summary(client)])
        assert op == "export"
        uid = client["client"]["uuid"]
        raw = ("vless://%s@192.0.2.%d:443?security=reality#A\n"
               "vless://%s@192.0.2.3:443#External\nvless://wrong@192.0.2.%d:443#Wrong\n" %
               (uid, i+1, uid, i+1)).encode()
        if i:
            raw = base64.b64encode(raw)
        return dict(body=base64.b64encode(raw).decode(), host=srv["host"])


class TestHosted(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        servers = [dict(id=str(i), role="entry", name="Вход "+str(i), host="192.0.2."+str(i+1)) for i in range(2)]
        self.d = SimpleNamespace(lock=threading.RLock(), cfg=SimpleNamespace(servers=servers),
                                 running=set(), prov=SimpleNamespace(jobs={}))
        self.stand = Stand(self.d, temp.name)
        for p in self.stand.patches():
            p.start()
            self.addCleanup(p.stop)
        self.fs = self.stand.fs
        self.do("key")
        self.cfg = self.stand.cfg
        result = self.do("configure", config=self.cfg)
        self.do("configure", config=self.cfg, fingerprint=result["fingerprint"])
        self.assertFalse(self.fs.items)
        self.do("add", name="iPhone", app="Happ")

    def do(self, action, home=True, **opts):
        state = hosted.load()
        body = dict(action=action, version=state["version"], confirm=True)
        if state["devices"]:
            body["id"] = state["devices"][0]["id"]
        if action in ("publish", "reissue"):
            body["revisions"] = {k:r["rev"] for k, r in subscriptions.scan(self.d)[1].items()}
        return hosted.handle(self.d, {**body, **opts}, home)

    def test_coverage_uses_only_confirmed_live_bindings(self):
        keys = ["0:1", "1:1"]
        self.assertEqual(hosted.published_groups(), ())
        self.do("publish", keys=keys)
        state = hosted.load()
        device = state["devices"][0]
        expected = (frozenset(device["bindings"].values()),)
        with patch.object(hosted, "load", wraps=hosted.load) as read:
            self.assertEqual(hosted.published_groups(), expected)
            self.assertEqual(hosted.published_groups(), expected)
            read.assert_called_once()
        for flag, value in (("stale", True), ("pending", {"token":"secret"}), ("error", "failed"),
                            ("revoked", True), ("token", ""), ("live", ["0:1"]), ("bindings", {})):
            state["devices"] = [{**device, flag:value}]
            hosted.save(state)
            self.assertEqual(hosted.published_groups(), (), flag)
        state["devices"] = [dict(device, want=["0:1"])]
        hosted.save(state)
        self.assertEqual(hosted.published_groups(), expected)
        self.do("revoke")
        self.assertEqual(hosted.published_groups(), ())
        self.stand.file.write_bytes(b"corrupt")
        self.assertEqual(hosted.published_groups(), ())

    def test_lifecycle_and_privacy(self):
        res = self.do("publish", keys=["0:1"])
        self.assertNotIn("failure", res)
        url = self.do("url", home=False)["url"]
        token = url.split("/")[-1]
        self.assertEqual(base64.b64decode(self.fs.items[token]).count(b"vless://"), 1)
        self.do("publish", keys=["0:1", "1:1"])
        self.assertEqual(self.do("url")["url"], url)
        raw = base64.b64decode(self.fs.items[token])
        self.assertEqual(raw.count(b"vless://"), 2)
        self.assertNotIn(b"External", raw)
        self.assertNotIn(b"wrong", raw)
        public = json.dumps(self.do("list", home=False))
        for value in ("uid-one", "secret-main", token, "alice", "PRIVATE KEY", "ssh-ed25519"):
            self.assertNotIn(value, public)
            self.assertNotIn(value.encode(), self.stand.file.read_bytes())
        self.do("reissue")
        self.assertNotIn(token, self.fs.items)
        self.assertNotEqual(self.do("url")["url"], url)
        self.do("revoke")
        self.assertFalse(self.fs.items)
        with self.assertRaises(publisher.Error):
            self.do("url")

    def test_import_title_is_local_and_optional(self):
        self.do("publish", keys=["0:1"])
        before = self.fs.items.copy()
        plain = self.do("url")["url"]
        private_name = "personal-device"
        self.do("edit", name=private_name, app="Streisand", title="  Альфа #1 / 50% 🍀  ")
        named = self.do("url", named=True, home=False)["url"]
        self.assertEqual(named, plain + "#%D0%90%D0%BB%D1%8C%D1%84%D0%B0%20%231%20%2F%2050%25%20%F0%9F%8D%80")
        self.assertNotIn(private_name, named)
        self.assertEqual(self.do("url")["url"], plain)
        self.assertEqual(self.fs.items, before)
        for bad in ["a\nb", "x"*61, 123, "\udfff"]:
            with self.assertRaises(publisher.Error):
                self.do("edit", name=private_name, app="Streisand", title=bad)
        self.do("edit", name=private_name, app="Streisand", title="")
        self.assertEqual(self.do("url", named=True)["url"], plain)
        state = hosted.load()
        del state["devices"][0]["title"]
        hosted.save(state)
        self.assertEqual(self.do("list")["data"]["devices"][0]["title"], "Каскад")
        self.assertEqual(self.do("url", named=True)["url"], plain + "#%D0%9A%D0%B0%D1%81%D0%BA%D0%B0%D0%B4")
        self.assertEqual(self.fs.items, before)

    def test_title_headers_and_reissue(self):
        self.do("publish", keys=["0:1"])
        url = self.do("url")["url"]
        name = url.split("/")[-1]
        raw = self.fs.items[name]
        title = 'Альфа #1 ⭐ " / %'
        self.do("edit", name="private-device", app="Streisand", title=title)
        self.do("site_title")
        self.assertEqual(self.do("url", named=True)["url"], url)
        self.assertEqual(self.fs.items[name], raw)
        self.assertNotIn(name.encode(), self.fs.items[".htaccess"])
        self.assertNotIn(b"private-device", self.fs.items[".htaccess"])
        code, result, headers = self.fs.web({}, name, profile=True)
        self.assertEqual((code, result), (200, raw))
        self.assertEqual(base64.b64decode(headers["Profile-Title"].removeprefix("base64:")).decode(), title)
        self.assertTrue(headers["Content-Disposition"].startswith("attachment; filename*=UTF-8''%D0%90"))
        self.assertEqual(len(self.fs.items), 2)
        self.assertFalse(self.fs.folders)
        self.do("reissue")
        new = self.do("url")["url"].split("/")[-1]
        self.assertNotEqual(name, new)
        self.assertEqual(self.fs.web({}, new, profile=True)[2], headers)
        self.do("clear_title")
        self.assertEqual(self.fs.items, {new: raw})
        self.do("site_title")
        self.do("revoke")
        self.assertFalse(self.fs.items)

    def test_headers_are_isolated_and_reversible(self):
        self.do("publish", keys=["0:1"])
        before = self.fs.items.copy()
        self.fs.headers = False
        with self.assertRaisesRegex(publisher.Error, "mod_headers"):
            self.do("site_title")
        self.assertEqual(self.fs.items, before)
        self.fs.headers = True
        self.fs.exposed = True
        with self.assertRaisesRegex(publisher.Error, "разрешает читать"):
            self.do("site_title")
        self.assertEqual(self.fs.items, before)
        self.fs.exposed = False
        self.fs.items[".htaccess"] = b"# existing"
        with self.assertRaisesRegex(publisher.Error, "другой"):
            self.do("site_title")
        self.assertEqual(self.fs.items.pop(".htaccess"), b"# existing")
        self.do("site_title")
        managed = self.fs.items.copy()
        self.do("edit", name="iPhone", app="Streisand", title="New")
        web = self.fs.web

        def stale(c, name, *, profile=False):
            if profile and name in before:
                return 200, before[name], {}
            return web(c, name, profile=profile)

        with patch.object(publisher, "web", stale), self.assertRaisesRegex(publisher.Error, "нужное имя"):
            self.do("site_title")
        self.assertEqual(self.fs.items, managed)
        self.assertEqual(self.do("list")["data"]["devices"][0]["siteTitle"], "Каскад")
        self.assertFalse(self.fs.folders)

    def test_interval_independent_of_title_and_other_devices(self):
        self.do("publish", keys=["0:1"])
        self.do("site_title")
        url = self.do("url")["url"]
        first = url.split("/")[-1]
        original = self.fs.items.copy()
        title = self.fs.web({}, first, profile=True)[2]
        self.assertNotIn("Profile-Update-Interval", title)
        self.do("edit", name="iPhone", app="Streisand", title="local only")
        self.do("site_interval", hours=12, home=False)
        self.assertEqual(self.fs.web({}, first, profile=True)[2], {**title, "Profile-Update-Interval": "12"})
        self.assertEqual(self.do("url")["url"], url)
        self.assertEqual(self.fs.items[first], original[first])
        self.do("site_interval", hours=0)
        self.assertEqual(self.fs.items, original)
        self.do("site_interval", hours=6)
        other = self.do("add", name="TV", app="v2rayNG")["selected"]
        self.do("publish", id=other, keys=["1:1"])
        second = self.do("url", id=other)["url"].split("/")[-1]
        self.assertEqual(self.fs.web({}, second, profile=True)[2], {})
        self.do("site_interval", id=other, hours=24)
        self.do("clear_title")
        self.assertEqual(self.fs.web({}, first, profile=True)[2], {"Profile-Update-Interval": "6"})
        self.do("site_title")
        self.do("reissue")
        new = self.do("url")["url"].split("/")[-1]
        self.assertNotEqual(first, new)
        self.assertEqual(self.fs.web({}, new, profile=True)[2]["Profile-Update-Interval"], "6")
        self.do("revoke")
        self.assertEqual(self.fs.web({}, second, profile=True)[2], {"Profile-Update-Interval": "24"})
        self.do("site_interval", id=other, hours=0)
        self.assertEqual(set(self.fs.items), {second})

    def test_interval_validation_and_rollback(self):
        with self.assertRaises(publisher.Error):
            self.do("site_interval", hours=6)
        self.do("publish", keys=["0:1"])
        token = self.do("url")["url"].split("/")[-1]
        for bad in (-1, 1.0, False, None, "1\nHeader set X-Test invalid", 999):
            with self.assertRaises(publisher.Error):
                self.do("site_interval", hours=bad)
        self.do("site_interval", hours=3)
        previous = self.fs.items.copy()
        web = self.fs.web

        def stale(c, name, *, profile=False):
            if profile and name == token:
                return 200, previous[name], {"Profile-Update-Interval": "3"}
            return web(c, name, profile=profile)

        with patch.object(publisher, "web", stale):
            for hours in (6, 0):
                with self.assertRaisesRegex(publisher.Error, "интервал"):
                    self.do("site_interval", hours=hours)
                self.assertEqual(self.fs.items, previous)
                self.assertEqual(self.do("list")["data"]["devices"][0]["intervalHours"], 3)

    def test_failures_preserve_published_file(self):
        self.do("publish", keys=["0:1"])
        before = self.fs.items.copy()
        self.stand.offline = True
        self.assertIn("failure", self.do("publish", keys=["0:1","1:1"]))
        self.assertEqual(self.fs.items, before)
        self.stand.offline = False
        self.fs.listing = True
        self.assertIn("failure", self.do("publish", keys=["0:1","1:1"]))
        self.assertEqual(self.fs.items, before)
        self.fs.listing = False
        self.fs.corrupt = True
        self.assertIn("failure", self.do("publish", keys=["0:1","1:1"]))
        self.assertEqual(self.fs.items, before)
        self.assertTrue(self.do("list")["data"]["devices"][0]["pending"])
        self.assertFalse(self.do("recover")["data"]["devices"][0]["pending"])
        with patch.object(publisher, "erase", side_effect=publisher.Error("обрыв")):
            self.assertIn("failure", self.do("reissue"))
        self.assertEqual(len(self.fs.items), 2)
        self.do("recover")
        self.assertEqual(len(self.fs.items), 1)
        self.assertNotIn(next(iter(before)), self.fs.items)

    def test_sni_refresh_checks_export_before_upload(self):
        self.do("publish", keys=["0:1"])
        before = self.fs.items.copy()
        expected = dict(keys=["0:1"], port=443, name="new.example")
        job = SimpleNamespace(log=lambda _:None)
        for enabled in (False, True):
            with patch.object(publisher, "install") as install:
                self.assertEqual(hosted.rotated(self.d, ["0:1"], job, publish_now=enabled, expected=expected), 0)
                install.assert_not_called()
            self.assertEqual(self.fs.items, before)
            device = self.do("list")["data"]["devices"][0]
            self.assertTrue(device["stale"])
            self.assertEqual(bool(device["error"]), enabled)

    def test_rotation(self):
        self.do("publish", keys=["0:1"])
        old = self.do("url")["url"]
        self.stand.clients[0]["client"]["uuid"] = "changed"
        hosted.rotated(self.d, ["0:1"], SimpleNamespace(log=lambda _:None))
        self.assertEqual(self.do("url")["url"], old)
        self.assertIn(b"changed", base64.b64decode(next(iter(self.fs.items.values()))))
        self.do("configure", config=dict(self.cfg, auto=False))
        hosted.rotated(self.d, ["0:1"], SimpleNamespace(log=lambda _:None))
        self.assertTrue(self.do("list")["data"]["devices"][0]["stale"])

    def test_guards(self):
        self.do("publish", keys=["0:1"])
        for params in (dict(version=0), dict(confirm=False), dict(config=dict(self.cfg, path="/bad/../s")),
                       dict(config=dict(self.cfg, domain="other.example")), dict(home=False, config=self.cfg)):
            with self.assertRaises(publisher.Error):
                self.do("configure", **params)
        self.d.running.add("rotate")
        with self.assertRaises(publisher.Error):
            self.do("revoke")
        self.assertEqual(len(self.fs.items), 1)
        with patch("publisher.socket.socket") as sock:
            with self.assertRaises(OSError):
                publisher.connect("127.0.0.1", 22)
            sock.assert_not_called()


    def test_key_rotation_keeps_old_until_verified(self):
        old = hosted.load()["pair"]
        for home in (False, True):
            if not home:
                with self.assertRaises(publisher.Error):
                    self.do("replace_key", home=False)
            else:
                self.do("replace_key")
        new = hosted.load()["next_pair"]
        self.assertNotEqual(old, new)
        self.fs.listing = True
        with self.assertRaises(publisher.Error):
            self.do("configure", config=self.cfg)
        self.assertEqual(hosted.load()["pair"], old)
        self.fs.listing = False
        self.do("configure", config=self.cfg)
        self.assertEqual(hosted.load()["pair"], new)
        self.assertNotIn("next_pair", hosted.load())

    def test_local_worker(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                requests.append((self.headers["Host"], self.path))
                if len(requests) == 1:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"vless://uid-one@192.0.2.1:443#A")
                else:
                    self.send_response(302)
                    self.send_header("Location", "/redirect")
                    self.end_headers()

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                st = dict(subPort=server.server_port, subPath="/custom/")
                row = self.stand.clients[0]
                result = worker.export_vless(st, row)
                self.assertEqual(result["host"], "192.0.2.1")
                self.assertEqual(base64.b64decode(result["body"]), b"vless://uid-one@192.0.2.1:443#A")
                with self.assertRaises(worker.Problem):
                    worker.export_vless(st, row)
                self.assertEqual(requests, [("192.0.2.1", "/custom/secret-main")] * 2)
            finally:
                server.shutdown()
