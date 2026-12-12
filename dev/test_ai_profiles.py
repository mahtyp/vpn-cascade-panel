#!/usr/bin/env python3
"""Профили ИИ: совместимость со старыми ключами, переключение, безопасность."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from ai_profiles import ProfileManager
from analyst import Analyst, DEFAULTS, MODELS


class FakeCfg:
    def __init__(self):
        self.settings = {
            "ai_model_manual": "claude-sonnet-5-5",
            "ai_model_daily": "claude-haiku-5-5",
            "ai_model_alarm": "claude-opus-5-5",
        }
        self.secrets = {
            "_anthropic_key": "sk-ant-" + "x" * 24,
            "_anthropic_proxy": "http://127.0.0.1:18080",
        }
        self.saved = 0
        self.servers = []

    def get_pw(self, key):
        return self.secrets.get(key)

    def set_pw(self, key, val):
        if val:
            self.secrets[key] = val
        else:
            self.secrets.pop(key, None)
        return "keyring"

    def save(self):
        self.saved += 1


class FakeDash:
    def __init__(self, cfg):
        self.cfg = cfg


class TestProfiles(unittest.TestCase):
    def setUp(self):
        self.cfg = FakeCfg()
        self.busy = False
        self.m = ProfileManager(self.cfg, DEFAULTS, lambda: self.busy)

    def test_legacy_credentials_without_migration(self):
        self.assertEqual(self.m.active_id(), "anthropic")
        self.assertEqual(self.m.secret("key"), self.cfg.secrets["_anthropic_key"])
        self.assertEqual(self.m.secret("proxy"), self.cfg.secrets["_anthropic_proxy"])
        self.assertEqual(self.m.model("ai_model_alarm"), "claude-opus-5-5")
        self.assertEqual(self.cfg.saved, 0)
        self.assertNotIn("ai_profiles", self.cfg.settings)

    def test_independent_keys_proxy_and_models(self):
        original_key = self.m.secret("key")
        other = self.m.create("Claude резерв")
        self.assertEqual(self.m.active_id(), "anthropic")
        self.m.select(other)
        self.assertEqual(self.m.secret("key"), "")
        self.assertEqual(self.m.secret("proxy"), "")
        self.m.set_secret("key", "test-reserve")
        self.m.set_secret("proxy", "http://127.0.0.1:8000")
        self.m.save_models({"ai_model_manual": "claude-haiku-5-5"}, MODELS)
        self.assertEqual(self.m.model("ai_model_manual"), "claude-haiku-5-5")
        self.assertEqual(self.cfg.settings["ai_model_manual"], "claude-sonnet-5-5")
        self.m.select("anthropic")
        self.assertEqual(self.m.secret("key"), original_key)
        self.assertEqual(self.m.secret("proxy"), "http://127.0.0.1:18080")
        self.assertEqual(self.m.model("ai_model_manual"), "claude-sonnet-5-5")
        self.assertNotIn("test-reserve", json.dumps(self.cfg.settings))
        self.assertNotIn("18080", json.dumps(self.cfg.settings))
        self.assertNotIn("8000", json.dumps(self.cfg.settings))
        self.m.delete(other)
        self.assertEqual(len(self.m.all()), 1)
        self.assertFalse(any("p_" in k for k in self.cfg.secrets))

    def test_delete_legacy_active_and_last_profiles(self):
        new = self.m.create("Another", "openai")
        self.m.delete("anthropic")
        self.assertNotIn("_anthropic_key", self.cfg.secrets)
        self.assertNotIn("_anthropic_proxy", self.cfg.secrets)
        self.assertIsNone(self.m.active_id())
        self.assertFalse(self.m.auto_enabled())
        self.m.select(new)
        self.m.set_secret("key", "synthetic-only")
        self.m.delete(new)
        reloaded = ProfileManager(self.cfg, DEFAULTS, lambda: False)
        self.assertEqual(reloaded.all(), [])
        self.assertIsNone(reloaded.active_id())
        self.assertEqual(reloaded.secret("key"), "")
        self.assertEqual(self.cfg.secrets, {})
        with self.assertRaises(ValueError):
            reloaded.select(new)
        fresh = reloaded.create("Новый профиль", "openai")
        self.assertEqual(reloaded.active_id(), fresh)
        self.assertFalse(reloaded.auto_enabled())

    def test_failed_delete_save_keeps_profile_and_credentials(self):
        original = dict(self.cfg.secrets)

        def fail_save():
            raise OSError("test disk write failure")

        self.cfg.save = fail_save
        with self.assertRaises(OSError):
            self.m.delete("anthropic")
        self.assertEqual(self.m.active_id(), "anthropic")
        self.assertEqual(self.cfg.secrets, original)

    def test_prevent_mutation_during_run(self):
        other = self.m.create("Other")
        self.busy = True
        for action in (
            lambda: self.m.create("Third"),
            lambda: self.m.select(other),
            lambda: self.m.rename(other, "Renamed"),
            lambda: self.m.delete(other),
            lambda: self.m.set_secret("key", "x"),
            lambda: self.m.save_models({"ai_model_manual": "claude-haiku-5-5"}, MODELS),
        ):
            with self.assertRaises(ValueError):
                action()
        self.assertEqual(self.m.active_id(), "anthropic")

    def test_invalid_names_and_duplicate(self):
        self.m.create("Резерв")
        for name in ("", "  ", "x\nz", "x" * 65, "резерв"):
            with self.assertRaises(ValueError):
                self.m.create(name)

    def test_state_does_not_leak_credentials(self):
        self.m.create("Second")
        safe = json.dumps(self.m.public_state(), ensure_ascii=False)
        self.assertNotIn("sk-ant-", safe)
        self.assertNotIn("127.0.0.1", safe)
        self.assertIn('"key": true', safe)


class TestAnalyst(unittest.TestCase):
    def test_analyst_switches_active_key_and_keeps_history(self):
        cfg = FakeCfg()
        with tempfile.TemporaryDirectory() as tmp:
            a = Analyst(FakeDash(cfg), Path(tmp) / "history.db")
            self.assertTrue(a.has_key())
            legacy = a.profiles.active_id()
            second = a.profiles.create("Резерв Claude")
            a.select_profile(second)
            self.assertFalse(a.has_key())
            a.set_key("sk-ant-" + "q" * 25)
            self.assertTrue(a.has_key())
            a.set_proxy("http://127.0.0.1:18080")
            a.save_settings({"ai_model_manual": "claude-haiku-5-5"})
            self.assertEqual(a.st("ai_model_manual"), "claude-haiku-5-5")
            self.assertEqual(a.state()["active_profile"], second)
            a.select_profile(legacy)
            self.assertEqual(a.key(), cfg.secrets["_anthropic_key"])
            self.assertEqual(a.st("ai_model_manual"), "claude-sonnet-5-5")
            self.assertFalse("profile_id" not in [r[1] for r in a.db.execute("pragma table_info(reports)")])
            self.assertEqual(a.list(), [])
            a.db.close()

    def test_migrates_previous_reports_without_loss(self):
        cfg = FakeCfg()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history.db"
            db = sqlite3.connect(str(path))
            db.execute("create table reports(id integer primary key autoincrement, at real, trigger text, model text, "
                       "level text, summary text, body text, steps text, tok_in integer, tok_out integer, "
                       "cost real, err text, secs real)")
            db.execute("insert into reports(at, trigger, model, level, summary, body, steps, cost) "
                       "values(?,?,?,?,?,?,?,?)",
                       (1, "daily", "claude-haiku-5-5", "ok", "До обновления", "Отчёт", "[]", 0.01))
            db.commit()
            db.close()
            a = Analyst(FakeDash(cfg), path)
            self.assertEqual(a.list()[0]["profile"], "anthropic")
            self.assertEqual(a.get(1)["body"], "Отчёт")
            self.assertEqual(a.get(1)["profile"], "anthropic")
            a.db.close()


if __name__ == "__main__":
    unittest.main()
