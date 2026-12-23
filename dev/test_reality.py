"""Изолированная база входа и сохранённые результаты. Сети и systemd нет."""
import json
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import neighbors
import reality
import reality_worker as worker

SITE = "shop.example.org"
IP = "192.0.2.50"


def summary():
    def host(last, name, fit=None):
        return dict(ip="192.0.2." + str(last), own=[name], san=[name], tls="TLSv1.2", issuer=["Example CA"], fit=fit)
    raw = dict(ip="192.0.2.1", net="192.0.2.0/24", hosts=[
        dict(ip="192.0.2.3", san=["www.google.com"]),
        host(4, "old.example.org", dict(ok=False, tls="TLSv1.2", alpn="h2")),
        host(5, "unchecked.example.org"), host(6, "ip.sslip.io", dict(ok=True)),
        host(50, SITE, dict(name=SITE, ok=True, tls="TLSv1.3", alpn="h2"))],
        reality=[dict(port=443, names=["old.example.org"], sni="old.example.org", ok=True,
                      tls="TLSv1.2", alpn="h2", ip="192.0.2.4")])
    return dict(neighbors.summarize(raw), at=time.time())


def database(path):
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE inbounds(id PRIMARY KEY,port,tag,remark,enable,protocol,node_id,stream_settings,settings)")
        db.execute("CREATE TABLE client_inbounds(inbound_id,client_id)")
        for i, port, node, enabled in [(1,443,None,1), (2,8443,0,1), (3,8001,3,1), (4,8002,None,0)]:
            r = dict(serverNames=["old.example.org", "www.old.example.org"], privateKey="test-private",
                     shortIds=["test-id"], settings=dict(serverName="old.example.org", fingerprint="firefox"))
            r["dest" if i == 2 else "target"] = "old.example.org:443"
            raw = json.dumps(dict(security="reality", realitySettings=r))
            db.execute("INSERT INTO inbounds VALUES(?,?,?,?,?,?,?,?,?)",
                       (i, port, "in-"+str(i), "Вход "+str(i), enabled, "vless", node, raw, "other"))
            db.execute("INSERT INTO client_inbounds VALUES(?,?)", (i, i))
    db.close()


class Reality(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "x-ui.db"
        database(path)
        self.db = sqlite3.connect(path)
        self.addCleanup(self.db.close)
        self.verify_site = worker.verify_site
        for key, value in [("DB", path.as_uri()), ("check_service", lambda:None), ("verify_site", lambda *_:None)]:
            p = patch.object(worker, key, value)
            p.start()
            self.addCleanup(p.stop)
        self.plan = worker.handle(dict(op="plan"))
        self.req = dict(op="apply", id=1, rev=self.plan["options"][0]["rev"], name=SITE, ip=IP)

    def rows(self):
        return self.db.execute("SELECT stream_settings,settings FROM inbounds ORDER BY id").fetchall()

    def test_order_and_notes(self):
        nb = summary()
        self.assertEqual(nb["fit"], [SITE])
        self.assertEqual(nb["genuine"][0]["name"], SITE)
        self.assertEqual(nb["genuine"][0]["tls"], "TLSv1.3")
        self.assertIn("не проверяли", nb["genuine"][-1]["fit_why"])
        self.assertFalse(any(x["level"] == "ok" and "old.example" in x["text"] for x in nb["notes"]))
        self.assertFalse(neighbors.eligible(dict(name="bad;host.example", fit=True)))
        self.assertFalse(neighbors.eligible(dict(name="foo.sslip.io", fit=True)))

    def test_single_inbound_and_legacy_dest(self):
        self.assertEqual([x["id"] for x in self.plan["options"]], [1,2])
        self.assertNotIn("test-private", json.dumps(self.plan))
        before = self.rows()
        with patch.object(worker, "restart") as restart:
            self.assertEqual(worker.handle(self.req), {"ok": True})
            restart.assert_called_once()
            self.assertEqual(worker.handle(self.req), {"error":"changed"})
        after = self.rows()
        self.assertEqual(before[1:], after[1:])
        self.assertEqual(after[0][1], "other")
        r = json.loads(after[0][0])["realitySettings"]
        self.assertEqual(r["target"], SITE + ":443")
        self.assertEqual(r["serverNames"], [SITE])
        self.assertEqual(r["settings"]["serverName"], SITE)
        self.assertEqual(r["privateKey"], "test-private")
        self.assertEqual(r["shortIds"], ["test-id"])
        self.assertEqual(json.loads(worker.changed(before[1][0], SITE))["realitySettings"]["dest"], SITE+":443")

    def test_fails_closed_and_rolls_back(self):
        before = self.rows()
        with patch.object(worker, "verify_site", side_effect=worker.Failure("tls")), patch.object(worker, "restart") as restart:
            self.assertEqual(worker.handle(self.req)["error"], "tls")
            restart.assert_not_called()
        for result, code in [(None, "restored"), (ValueError(), "rollback")]:
            with patch.object(worker, "restart", side_effect=[ValueError(), result]):
                self.assertEqual(worker.handle(self.req)["error"], code)
            self.assertEqual(before, self.rows())

    def test_restart_requires_matching_config_and_listener(self):
        raw = worker.changed(self.rows()[0][0], SITE)
        config = dict(inbounds=[dict(tag="in-1", port=443, streamSettings=json.loads(raw))])
        with patch.object(worker, "CONFIG") as file, patch.object(worker.subprocess, "run") as run, \
                patch.object(worker.time, "sleep"), patch.object(worker.time, "monotonic", side_effect=[0,1,2,23]):
            file.read_text.return_value = json.dumps(config)
            run.side_effect = [None, SimpleNamespace(stdout=b'"other"'), SimpleNamespace(stdout=b'"xray-linux"')]
            worker.restart("in-1", 443, raw)
            self.assertEqual(run.call_count, 3)
        with patch.object(worker, "CONFIG") as file, patch.object(worker.subprocess, "run") as run, \
                patch.object(worker.time, "sleep"), patch.object(worker.time, "monotonic", side_effect=[0,1,23]):
            file.read_text.return_value = json.dumps(config)
            with self.assertRaises(worker.Failure):
                worker.restart("in-1", 443, self.rows()[0][0])
            self.assertEqual(run.call_count, 1)

    def test_dns_change_before_write(self):
        with patch.object(worker, "verify_site", self.verify_site), \
                patch.object(worker.socket, "getaddrinfo", return_value=[(None,None,None,None,("127.0.0.1",443))]), \
                patch.object(worker.socket, "create_connection") as connect:
            self.assertEqual(worker.handle(self.req), {"error":"dns"})
            connect.assert_not_called()

    def test_plan_and_confirmation(self):
        srv = dict(id="a", name="A", role="entry", host="192.0.2.1")
        d = SimpleNamespace(lock=threading.RLock(), cfg=SimpleNamespace(by_id=lambda sid:srv), nb={"a":summary()},
                            running=set(), prov=SimpleNamespace(jobs={}))
        body = dict(action="plan", sid="a", name=SITE, ip=IP)
        with patch.object(neighbors, "public_ip", return_value=srv["host"]), patch.object(reality, "call", return_value=self.plan), \
                patch.object(reality.hosted, "load", return_value=dict(version=1, devices=[dict(name="TV", live=["a:1"])])):
            for bad in [dict(name="fake.example"), dict(ip="192.0.2.2"), dict(name="old.example.org", ip="192.0.2.4")]:
                with self.assertRaises(reality.Error):
                    reality.handle(d, dict(body, **bad))
            plan = reality.handle(d, body)
            self.assertEqual([x["devices"] for x in plan["choices"]], [["TV"], []])
            req = dict(action="start", id=1, token=plan["token"], confirm=True)
            for bad in [dict(id=4), dict(confirm=False), dict(token="bad")]:
                with self.assertRaises(reality.Error):
                    reality.handle(d, dict(req, **bad))
            d.running.add("backup")
            with self.assertRaises(reality.Error):
                reality.handle(d, req)
            self.assertFalse(d.prov.jobs)
