"""Проверка подписок во время обычного опроса VPS без HTTP-запросов."""
import json
import sqlite3
import unittest
from pathlib import Path

from subscription_coverage import URL_HELPERS, coverage
from subscription_worker import endpoint

ROOT = Path(__file__).resolve().parents[1]
DEMO = "https://192.0.2.2:2096/demo/private-token"


def fixture(db, host):
    """Минимальная копия таблиц или база, созданная тестовой 3X-UI."""
    db.executescript("""
        CREATE TABLE IF NOT EXISTS settings(key TEXT, value TEXT);
        CREATE TABLE IF NOT EXISTS clients(id INTEGER, email TEXT, sub_id TEXT, enable INTEGER, expiry_time INTEGER);
        CREATE TABLE IF NOT EXISTS client_inbounds(client_id INTEGER,inbound_id INTEGER);
        CREATE TABLE IF NOT EXISTS inbounds(id INTEGER,enable INTEGER,protocol TEXT,settings TEXT,
                                           stream_settings TEXT, port INTEGER,remark TEXT);
        CREATE TABLE IF NOT EXISTS client_external_links(client_id INTEGER,kind TEXT,value TEXT,
            enable INTEGER,expiry_time INTEGER,last_fetch_at INTEGER,last_fetch_error TEXT);
        CREATE TABLE IF NOT EXISTS client_traffics(email TEXT,enable INTEGER);
        INSERT INTO client_inbounds(client_id,inbound_id) VALUES(1,1);
        INSERT INTO clients(id,email,sub_id,enable,expiry_time) VALUES(1,'user','private-token',1,0);
    """)
    db.execute("DELETE FROM settings")
    db.executemany("INSERT INTO settings(key,value) VALUES(?,?)",
                   [("subPort","2096"),("subPath","/demo/"),("subCertFile","cert"),("subKeyFile","key")])
    data = json.dumps(dict(clients=[dict(email="user",id="private-uuid-" + host,enable=True)]))
    db.execute("INSERT INTO inbounds(id,enable,protocol,settings,stream_settings,port,remark) "
               "VALUES(1,1,'vless',?,'{}',443,'test')", (data,))
    if host == "192.0.2.1":
        db.execute("INSERT INTO client_external_links(client_id,kind,value,enable,expiry_time,last_fetch_at,last_fetch_error) "
                   "VALUES(1,'subscription',?,1,0,123,'')", (DEMO + "?format=base64#name",))
    db.commit()


class Coverage(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        fixture(self.db, "192.0.2.1")
        ns = {}
        exec('MODE = "lib"\n' + URL_HELPERS + '\n' + (ROOT / 'probe.py').read_text(encoding="utf-8"), ns)
        self.collect = ns["subscription_status"]
        self.settings = dict(self.db.execute("SELECT key,value FROM settings"))
        self.fps = {"a":{"user":"first"}, "b":{"user":"other"}}

    def result(self):
        main = self.collect(self.db, self.settings, "192.0.2.1")
        self.assertNotIn("private-", json.dumps(main))
        reserve = dict(targets=[(endpoint(DEMO), "another", True)])
        return coverage("a", self.fps, {"a":main, "b":reserve})

    def test_published_together_only_for_selected_active_clients(self):
        from hosted import source_id
        self.db.execute("DELETE FROM client_external_links")
        self.db.execute("ALTER TABLE clients ADD COLUMN created_at INTEGER DEFAULT 123456")
        def collect(sid):
            return self.collect(self.db, self.settings, "192.0.2.1" if sid == "a" else "192.0.2.2", sid)
        routes = {sid:collect(sid) for sid in ("a", "b")}
        bindings = [source_id(dict(key=sid + ":1", srv=dict(host="192.0.2." + i), name="user", birth=123))
                    for sid, i in (("a", "1"), ("b", "2"))]
        def result(groups):
            return coverage("a", self.fps, routes, groups)
        self.assertIn("b", result([{bindings[0], "other"}, {bindings[1], "other"}]))
        self.assertEqual(result([bindings]), {})
        self.fps["a"]["another"] = "else"
        issue = result([bindings])["b"]["text"]
        self.assertIn("another", issue)
        self.assertNotIn("user", issue)
        self.fps["a"].pop("another")
        self.fps["b"].clear()
        self.assertIn("b", result([bindings]))
        self.fps["b"]["user"] = "other"
        for update in ("enable=0", "enable=1,expiry_time=1", "expiry_time=0,created_at=125000"):
            self.db.execute("UPDATE clients SET " + update)
            routes["b"] = collect("b")
            self.assertIn("b", result([bindings]))

    def test_external_subscription_diff_uuid_and_diff_owner(self):
        self.assertEqual(self.result(), {})
        self.fps["a"]["second"] = "else"
        issue = self.result()["b"]
        self.assertIn("second", issue["text"])
        self.assertNotIn("user", issue["text"])

    def test_failed_pending_and_recovery(self):
        self.db.execute("UPDATE client_external_links SET last_fetch_error=?", ("error " + DEMO,))
        self.assertIn("не загрузила", self.result()["b"]["text"])
        self.db.execute("UPDATE client_external_links SET last_fetch_error='',last_fetch_at=0")
        self.assertEqual(self.result()["b"]["lvl"], "none")
        self.db.execute("UPDATE client_external_links SET last_fetch_at=456")
        self.assertEqual(self.result(), {})

    def test_disabled_expired_missing_and_uuid_fallback(self):
        self.fps["b"]["user"] = "first"
        self.db.execute("UPDATE client_external_links SET enable=0")
        self.assertIn("отключена", self.result()["b"]["text"])
        self.db.execute("UPDATE client_external_links SET enable=1,expiry_time=1")
        self.assertIn("истёк", self.result()["b"]["text"])
        self.db.execute("UPDATE client_external_links SET expiry_time=0,value=?", (DEMO.replace(".2:",".3:"),))
        self.assertIn("не найден", self.result()["b"]["text"])
        self.db.execute("UPDATE client_external_links SET kind='link'")
        self.assertEqual(self.result(), {})
        self.fps["b"].clear()
        self.assertIn("ни общий UUID", self.result()["b"]["text"])

    def test_inactive_target_and_older_database(self):
        self.db.execute("INSERT INTO client_traffics(email,enable) VALUES('user',0)")
        reserve = self.collect(self.db, self.settings, "192.0.2.2")
        main = self.collect(self.db, self.settings, "192.0.2.1")
        result = coverage("a", self.fps, {"a":main, "b":reserve})
        self.assertIn("неактивен", result["b"]["text"])
        self.db.execute("DROP TABLE client_external_links")
        self.assertEqual(self.collect(self.db, self.settings, "192.0.2.1"), {})
        self.assertEqual(coverage("a", self.fps, {"a":main, "b":{}})["b"]["lvl"], "none")

    def test_nested_links_duplicates_and_cycles(self):
        routes = {"a":{"links":{"user":[("b", "ok"), ("c", "failed")]}},
                  "b":{"targets":[("b","backup",True)], "links":{"backup":[("c","ok")]}},
                  "c":{"targets":[("c","extra",True)], "links":{"extra":[("b","ok")]}}}
        self.fps["c"] = {}
        self.assertEqual(coverage("a", self.fps, routes), {})
        routes["b"]["links"]["backup"] = []
        self.assertEqual(coverage("a", self.fps, routes)["c"]["lvl"], "warn")
