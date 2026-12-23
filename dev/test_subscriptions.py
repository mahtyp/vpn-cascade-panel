"""Два входа с одинаковыми именами клиентов. Внешних запросов нет."""
import json
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from provision import Provisioner, Stop
import subscription_worker as worker
import subscriptions as subs


def sample(host, token, uid, links=()):
    client = dict(id=1, email="client", enable=True, sub_id=token, uuid=uid, created_at=123456)
    return dict(client=client, base="https://" + host + "/sub/", traffic={}, ips=None,
                inbound=[dict(protocol="vless", enable=True, node_id=None, tag="demo")],
                links=[dict(kind="subscription", value=v, enable=True, name_prefix="keep", expiry_time=0,
                            last_fetch_at=0, last_fetch_error="", remark="keep") for v in links])


class Subscriptions(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        servers = [dict(id=k, name=k.upper(), role="entry", host="192.0.2." + str(i))
                   for i, k in enumerate("ab", 1)]
        self.d = SimpleNamespace(lock=threading.RLock(), running=set(), cfg=SimpleNamespace(servers=servers))
        self.p = self.d.prov = Provisioner(self.d, tmp.name, tmp.name, {})
        self.p._spawn = self.sync
        b = sample("192.0.2.2", "private-b", "uuid-b")
        a = sample("192.0.2.1", "private-a", "uuid-a", [worker.url(b) + "?p=1#test"])
        self.rows = dict(a=a, b=b)
        self.writes = []
        self.failure = None
        self.offline = False
        mock = patch.object(subs, "call", self.remote)
        mock.start()
        self.addCleanup(mock.stop)

    def sync(self, job, fn, pw):
        try:
            fn(job, pw)
            job.status = "ok"
        except Stop as exc:
            job.status, job.error = "error", str(exc)
        job.save()
        return job.id

    def remote(self, d, srv, op, **params):
        sid = srv["id"]
        row = self.rows[sid]
        if self.offline and sid == "a":
            raise subs.Error("Нет связи")
        if op == "list":
            return dict(clients=[worker.summary(row)])
        req = dict(op=op, host=srv["host"], **params)

        def api(st, path, body=None):
            c = row["client"]
            if path.startswith("get/"):
                return dict(client=dict(id=1, uuid=c["uuid"], subId=c["sub_id"]))
            if path.startswith("update/"):
                c.update(uuid=body["id"], sub_id=body["subId"])
            else:
                self.assertEqual(path, "client/externalLinks")
                for link, value in zip(row["links"], body["externalLinks"]):
                    link["value"] = value["value"]

        with patch.object(worker, "load", return_value=({}, {1:row})), patch.object(worker, "api", api), \
                patch.object(worker, "live"):
            if op == "apply":
                self.writes.append((sid, req["undo"]))
                if self.failure == "undo" and req["undo"]:
                    raise TimeoutError("private-error")
            result = worker.dispatch(req)
            if op == "apply" and self.failure and not req["undo"] and sid == "a":
                raise TimeoutError("private-error")
            return result

    def preview(self, sid="b", mode="both", group=False):
        r = subs.scan(self.d)[1][sid + ":1"]
        return subs.handle(self.d, dict(action="plan", key=r["key"], rev=r["rev"], mode=mode, group=group))

    def test_seen_addresses(self):
        raw = json.dumps(["192.0.2.1", "2001:db8::1", "bad", None, {}, 5,
                          dict(ip="::ffff:192.0.2.1", timestamp=1700000000000),
                          dict(ip="192.0.2.1", timestamp=1600000000),
                          dict(ip="2001:0db8::1", timestamp=1700000002),
                          dict(ip="192.0.2.3", timestamp=-1)])
        self.assertEqual(worker.ip_count(raw), 3)
        self.assertEqual(worker.ip_entries(raw), [
            dict(ip="2001:db8::1", last=1700000002), dict(ip="192.0.2.1", last=1700000000),
            dict(ip="192.0.2.3", last=None)])
        self.assertIsNone(worker.ip_count('["invalid"]'))
        self.assertEqual(worker.ip_count("[]"), 0)

    def test_read_only_ip_query(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "test.db"
            con = sqlite3.connect(db)
            con.executescript("""
                CREATE TABLE settings(key,value);
                CREATE TABLE clients(id,email,sub_id,uuid,enable);
                CREATE TABLE client_external_links(id,client_id,sort_index);
                CREATE TABLE client_inbounds(client_id,inbound_id);
                CREATE TABLE inbounds(id,protocol,enable,tag,node_id);
                CREATE TABLE inbound_client_ips(client_email,ips);
                INSERT INTO clients VALUES(1,'first','token','uid',1),(2,'other','another','uid2',1);
                INSERT INTO inbound_client_ips VALUES('first','[{"ip":"192.0.2.7","timestamp":1700000000}]'),
                                                     ('other','["192.0.2.8"]');
            """)
            con.close()
            original = db.read_bytes()
            with patch.object(worker, "DB", str(db)):
                data = worker.dispatch(dict(host="example.org", op="list"))
                self.assertEqual([r["ips"] for r in data["clients"]], [1, 1])
                self.assertNotIn("192.0.2.", json.dumps(data))
                reply = worker.dispatch(dict(host="example.org", op="ips", id=1))
                self.assertEqual(reply["addresses"], [dict(ip="192.0.2.7", last=1700000000)])
                self.assertNotIn("192.0.2.8", json.dumps(reply))
            self.assertEqual(original, db.read_bytes())

    def test_ips_only_for_selected_client(self):
        raw = '["192.0.2.74"]'
        self.rows["b"].update(ips=1, addresses=worker.ip_entries(raw))
        data = subs.inventory(self.d)
        self.assertNotIn("192.0.2.74", json.dumps(data))
        client = data["servers"][1]["clients"][0]
        body = dict(action="ips", key=client["key"], rev=client["rev"])
        with patch.object(subs, "call", wraps=self.remote) as calls:
            result = subs.handle(self.d, body)
            calls.assert_called_once_with(self.d, self.d.cfg.servers[1], "ips", id=1)
        self.assertEqual(result, dict(count=1, addresses=[dict(ip="192.0.2.74", special=True, last=None)],
                                      networkStatus="local"))
        self.rows["b"]["client"]["uuid"] = "changed"
        with self.assertRaises(subs.Error):
            subs.handle(self.d, body)
        self.assertEqual(self.writes, [])

    def test_reserve_and_single_use(self):
        data = subs.inventory(self.d)
        self.assertNotIn("private-", json.dumps(data))
        r = data["servers"][1]["clients"][0]
        self.assertEqual(r["parents"], ["A / client"])
        self.assertEqual(subs.handle(self.d, dict(action="url", key=r["key"], rev=r["rev"]))["url"],
                         worker.url(self.rows["b"]))
        offer = self.preview()
        self.assertEqual(offer["edits"], ["A / client"])
        self.assertNotIn("private-", json.dumps(offer))
        job = self.p.jobs[subs.start(self.d, offer["token"])]
        self.assertEqual(job.status, "ok")
        self.assertEqual(self.writes, [("b", False), ("a", False)])
        a, b = self.rows.values()
        self.assertEqual(a["client"]["sub_id"], "private-a")
        self.assertNotEqual(b["client"]["sub_id"], "private-b")
        self.assertNotEqual(b["client"]["uuid"], "uuid-b")
        self.assertEqual(a["links"][0]["value"], worker.url(b) + "?p=1#test")
        saved = (self.p.dir / (job.id + ".json")).read_text()
        for val in ("private-", "uuid-b", b["client"]["sub_id"], b["client"]["uuid"]):
            self.assertNotIn(val, saved)
        with self.assertRaises(subs.Error):
            subs.start(self.d, offer["token"])
        self.assertFalse(self.d.running)

    def test_group_link_only(self):
        self.rows["a"]["links"][0]["enable"] = False
        offer = self.preview("a", "link", True)
        self.assertEqual(offer["targets"], ["A / client", "B / client"])
        self.assertEqual(self.p.jobs[subs.start(self.d, offer["token"])].status, "ok")
        for k, r in self.rows.items():
            self.assertEqual(r["client"]["uuid"], "uuid-" + k)
            self.assertNotEqual(r["client"]["sub_id"], "private-" + k)
        self.assertFalse(self.rows["a"]["links"][0]["enable"])

    def test_uuid_only(self):
        offer = self.preview(mode="uuid")
        self.assertEqual(offer["edits"], [])
        self.assertEqual(self.p.jobs[subs.start(self.d, offer["token"])].status, "ok")
        self.assertEqual(self.writes, [("b", False)])
        self.assertEqual(self.rows["b"]["client"]["sub_id"], "private-b")

    def test_lost_reply_and_rollback(self):
        self.failure = "lost"
        offer = self.preview()
        job = self.p.jobs[subs.start(self.d, offer["token"])]
        self.assertIn("восстановлены", job.error)
        self.assertNotIn("private-", json.dumps(job.snapshot()))
        self.assertEqual(self.writes, [("b", False), ("a", False), ("a", True), ("b", True)])
        self.assertEqual(self.rows["b"]["client"]["sub_id"], "private-b")

    def test_failed_rollback(self):
        self.failure = "undo"
        job = self.p.jobs[subs.start(self.d, self.preview()["token"])]
        self.assertIn("Откат не подтверждён", job.error)
        self.assertNotIn("private-", json.dumps(job.snapshot()))

    def test_stale_plan_ignores_fetch_time_but_checks_urls(self):
        token = self.preview()["token"]
        link = self.rows["a"]["links"][0]
        link.update(last_fetch_at=123, last_fetch_error="private-error")
        self.assertNotIn("private-error", json.dumps(subs.inventory(self.d)))
        link["value"] += "changed"
        self.assertEqual(self.p.jobs[subs.start(self.d, token)].status, "error")
        self.assertFalse(self.writes)

    def test_unknown_alias_cycle_and_missing_entry(self):
        link = self.rows["a"]["links"][0]
        link["value"] = "https://alias.example/sub/private-b"
        with self.assertRaises(subs.Error):
            self.preview()
        with self.assertRaises(subs.Error):
            self.preview("a", group=True)
        link["value"] = worker.url(self.rows["a"])
        with self.assertRaises(subs.Error):
            self.preview("a", group=True)
        self.offline = True
        self.assertFalse(subs.inventory(self.d)["complete"])
        with self.assertRaises(subs.Error):
            self.preview()
        self.assertFalse(self.writes)

    def test_confirmation_expiry_and_lock(self):
        token = self.preview()["token"]
        with self.assertRaises(subs.Error):
            subs.handle(self.d, dict(action="start", token=token))
        self.d.running.add("backup")
        with self.assertRaises(subs.Error):
            subs.start(self.d, token)
        self.d.running.clear()
        with patch.object(time, "monotonic", return_value=time.monotonic()+181):
            with self.assertRaises(subs.Error):
                subs.start(self.d, token)
        self.assertFalse(self.writes)

    def test_unsupported_and_ip_count(self):
        self.rows["b"]["client"]["limit_hwid"] = 1
        with self.assertRaises(subs.Error):
            self.preview()
        self.assertEqual(worker.ip_count('[{"ip":"192.0.2.1"},"192.0.2.1","192.0.2.3"]'), 2)
        self.assertIsNone(worker.ip_count("bad"))
