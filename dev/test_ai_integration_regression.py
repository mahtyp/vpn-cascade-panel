#!/usr/bin/env python3
"""Проверка совместимости настроек и API на локальном стенде."""
import ast
import copy
import json
import tempfile
import threading
from http.server import ThreadingHTTPServer
import time
import types
import unittest
from pathlib import Path

from analyst import Analyst, MODELS
from test_ai_profiles import FakeCfg, FakeDash as MinimalDash
from test_ai_providers import FakeDash
from fake_ai_api import FakeAIHandler

ROOT = Path(__file__).resolve().parent.parent


class LegacyAndSettingsRegression(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.cfg = FakeCfg()
        self.dash = FakeDash(self.cfg)
        self.ai = Analyst(self.dash, Path(self.temp.name) / "history.db")

    def tearDown(self):
        self.ai.db.close()
        self.temp.cleanup()

    def snapshot(self):
        return copy.deepcopy(self.cfg.settings), copy.deepcopy(self.cfg.secrets), self.cfg.saved

    def test_invalid_model_does_not_partially_change_daily_settings(self):
        before = self.snapshot()
        with self.assertRaises(ValueError):
            self.ai.save_settings({"ai_daily": False, "ai_hour": 15,
                                   "ai_model_daily": "not-in-claude-list"})
        self.assertEqual(self.snapshot(), before)

    def test_invalid_proxy_does_not_partially_change_settings(self):
        before = self.snapshot()
        with self.assertRaises(ValueError):
            self.ai.save_settings({"ai_daily": False, "ai_hour": 21,
                                   "ai_model_daily": "claude-haiku-5-5",
                                   "ai_proxy": "socks5://127.0.0.1:9090"})
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.ai.proxy(), "http://127.0.0.1:18080")

    def test_nan_and_infinite_budget_never_enter_json(self):
        for raw in ("nan", "NaN", "Infinity", "-inf"):
            with self.subTest(raw=raw):
                before = self.snapshot()
                with self.assertRaises(ValueError):
                    self.ai.save_settings({"ai_daily": False, "ai_month_usd": raw})
                self.assertEqual(self.snapshot(), before)

    def test_settings_cannot_change_while_agent_or_connection_check_running(self):
        for busy in ("agent", "probe"):
            with self.subTest(busy=busy):
                self.ai.run = {"at": 1} if busy == "agent" else None
                self.ai.testing = busy == "probe"
                before = self.snapshot()
                with self.assertRaises(ValueError):
                    self.ai.save_settings({"ai_hour": 3, "ai_proxy_clear": True})
                self.assertEqual(self.snapshot(), before)
        self.ai.run = None
        self.ai.testing = False

    def test_legacy_anthropic_fake_agent_uses_old_key_and_denies_unsafe_tool(self):
        self.cfg.secrets["_anthropic_key"] = "stand"
        self.ai._key_set = None
        self.cfg.servers = [{"id": "fake-entry", "role": "entry",
                             "name": "Фиктивный вход", "host": "198.51.100.7"}]
        invoked = []

        def safe_call(red, name, args):
            invoked.append((name, dict(args)))
            if args.get("check") == "rm":
                return "отказ: проверка rm не разрешена"
            return red("Это вымышленный результат из стенда", 8000)

        self.ai.tools = lambda: [
            {"name": name, "description": "Только тест", "input_schema": {
                "type": "object", "properties": {}}}
            for name in ("panel_overview", "all_servers_check", "server_check", "submit_report")
        ]
        self.ai.call_tool = safe_call
        self.ai.run = {
            "at": time.time(), "trigger": "manual", "model": "claude-sonnet-5-5",
            "profile": "anthropic", "format": "anthropic", "pricing": None,
            "use_builtin": True, "steps": [], "cost": 0.0, "question": "",
            "scope": [], "scope_ids": []
        }
        self.ai._go()
        reports = self.ai.list()
        self.assertEqual(len(reports), 1)
        self.assertEqual(reports[0]["profile"], "anthropic")
        self.assertEqual(reports[0]["level"], "warn")
        self.assertGreater(reports[0]["cost"], 0)
        self.assertEqual(len(invoked), 4)
        self.assertTrue(any(x.get("check") == "rm" for _, x in invoked))
        self.assertEqual(self.cfg.secrets["_anthropic_key"], "stand")
        self.assertEqual(self.cfg.secrets["_anthropic_proxy"], "http://127.0.0.1:18080")
        self.assertFalse(self.ai.run)

    def test_ssh_exception_is_redacted_before_model_receives_it(self):
        self.cfg.servers = [{"id": "fake-entry", "role": "entry",
                             "name": "Фиктивный вход", "host": "203.0.113.5"}]

        def raise_error(*_args, **_kwargs):
            raise OSError("SSH 203.0.113.5 → 203.0.113.123 denied")

        self.dash.ro = types.SimpleNamespace(run=raise_error)
        result = self.ai.call_tool(self.ai.redactor(), "server_check", {
            "server": "Фиктивный вход", "check": "services"})
        self.assertIn("не выполнилось", result)
        self.assertNotIn("203.0.113.5", result)
        self.assertNotIn("203.0.113.123", result)
        self.assertIn("[адрес-", result)

    def test_profile_switch_preserves_original_credential_store(self):
        original = copy.deepcopy(self.cfg.secrets)
        new_id = self.ai.profiles.create("Резервный провайдер", "openrouter")
        self.ai.select_profile(new_id)
        self.ai.set_key("synthetic-test-token")
        self.ai.set_proxy("http://127.0.0.1:9001")
        self.ai.select_profile("anthropic")
        self.assertEqual(self.ai.key(), original["_anthropic_key"])
        self.assertEqual(self.ai.proxy(), original["_anthropic_proxy"])
        self.assertNotIn("synthetic-test-token", json.dumps(self.cfg.settings))
        self.ai.profiles.delete(new_id)
        self.assertEqual(self.cfg.secrets, original)

    def test_deleting_active_profile_disables_runs_and_preserves_history(self):
        self.ai.db.execute("insert into reports (summary, profile_id) values (?, ?)", ("Тестовый отчёт", "anthropic"))
        self.ai.db.commit()
        self.assertTrue(self.ai.has_key())
        self.ai.profiles.create("Другой профиль", "openai")
        self.ai.delete_profile("anthropic")
        after = self.ai.state()
        self.assertIsNone(after["active_profile"])
        self.assertFalse(after["key"])
        self.assertFalse(self.ai.profiles.auto_enabled())
        self.assertEqual(after["list"][0]["summary"], "Тестовый отчёт")
        self.assertEqual(after["list"][0]["profile"], "anthropic")

    def test_schedule_save_checks_prices_and_active_profile_before_writing(self):
        pid = self.ai.profiles.create("OpenAI", "openai")
        self.ai.select_profile(pid)
        self.ai.configure_profile(pid, {"ai_model_manual": "mock/model"})
        schedule = {"profile_id": pid, "auto_enabled": True, "ai_hour": 14,
                    "ai_model_daily": "mock/model", "ai_model_alarm": "mock/model"}
        old_hour = self.ai.st("ai_hour")
        with self.assertRaisesRegex(ValueError, "тариф"):
            self.ai.save_settings(schedule)
        self.assertEqual(self.ai.st("ai_hour"), old_hour)
        self.assertEqual(self.ai.st("ai_model_alarm"), "")
        self.ai.profiles.set_model_pricing(pid, "mock/model", {"price_input": 2, "price_output": 10})
        self.ai.save_settings(schedule)
        self.assertTrue(self.ai.profiles.auto_enabled())
        self.assertEqual(self.ai.st("ai_hour"), 14)
        self.ai.select_profile("anthropic")
        with self.assertRaisesRegex(ValueError, "активный ИИ-профиль"):
            self.ai.save_settings(schedule)

    def test_custom_anthropic_stand_key_must_call_real_configured_api(self):
        """Стендовая заглушка разрешена только исходному Claude."""
        FakeAIHandler.requests = []
        FakeAIHandler.failure_mode = None
        server = ThreadingHTTPServer(("127.0.0.1", 0), FakeAIHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            pid = self.ai.profiles.create("Custom Anthropic", "custom")
            self.ai.select_profile(pid)
            self.ai.configure_profile(pid, {
                "format": "anthropic", "no_auth": True,
                "base_url": "http://127.0.0.1:%d/v1" % server.server_port,
                "ai_model_manual": "fake/tool-model"})
            self.ai.set_key("stand")
            self.ai.fake = lambda *_: self.fail("custom API must not be substituted by stand.fake")
            response = self.ai.api("stand", {
                "model": "fake/tool-model", "max_tokens": 64,
                "messages": [{"role": "user", "content": [{"type": "text", "text": "READY"}]}]},
                fmt="anthropic", max_attempts=1, timeout=3)
            self.assertEqual(response["content"][0]["text"], "READY")
            self.assertEqual(len(FakeAIHandler.requests), 1)
            self.assertEqual(FakeAIHandler.requests[0]["path"], "/v1/messages")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_original_daily_schedule_is_not_inherited_by_new_provider(self):
        # Виртуальный профиль Claude наследует старый график, новый нет.
        self.cfg.settings.update({"ai_daily": True, "ai_hour": 0, "ai_alarm": False})
        scheduled = []
        self.ai.start = lambda trigger, **_kw: scheduled.append(trigger)
        self.assertTrue(self.ai.profiles.auto_enabled())
        self.ai.tick()
        self.assertEqual(scheduled, ["daily"])
        pid = self.ai.profiles.create("Новый ИИ", "openai")
        self.ai.select_profile(pid)
        self.ai.configure_profile(pid, {
            "ai_model_manual": "model/a", "ai_model_daily": "model/a",
            "ai_model_alarm": "model/a"})
        self.ai.set_key("synthetic-key")
        self.assertFalse(self.ai.profiles.auto_enabled())
        scheduled.clear()
        self.ai.last_daily = ""
        self.ai.tick()
        self.assertEqual(scheduled, [], "Новый профиль не должен запускаться по чужому расписанию")

    def test_custom_anthropic_auto_requires_known_model_prices(self):
        pid = self.ai.profiles.create("Anthropic-compatible", "custom")
        self.ai.select_profile(pid)
        self.ai.configure_profile(pid, {
            "format": "anthropic", "base_url": "https://api.example.com/v1",
            "ai_model_manual": "model/test", "ai_model_daily": "model/test",
            "ai_model_alarm": "model/test"})
        with self.assertRaisesRegex(ValueError, "тариф"):
            self.ai.configure_profile(pid, {"auto_enabled": True})
        self.assertFalse(self.ai.profiles.auto_enabled())
        self.ai.profiles.set_model_pricing(pid, "model/test",
                                           {"price_input": 1, "price_output": 4})
        self.ai.configure_profile(pid, {"auto_enabled": True})
        self.assertTrue(self.ai.profiles.auto_enabled())

    def test_empty_custom_api_cannot_fall_back_to_anthropic(self):
        from ai_profiles import endpoint
        pid = self.ai.profiles.create("Без адреса", "custom")
        self.ai.select_profile(pid)
        with self.assertRaises(ValueError):
            endpoint(self.ai.profiles.active())
        self.assertEqual(endpoint({"id": "anthropic", "format": "anthropic"}),
                         "https://api.anthropic.com/v1/messages")

    def test_change_api_endpoint_invalidates_prices_and_disables_automation(self):
        pid = self.ai.profiles.create("Другой API", "openai")
        self.ai.select_profile(pid)
        self.ai.configure_profile(pid, {
            "format": "responses", "base_url": "https://api.openai.com/v1",
            "ai_model_manual": "model/a", "ai_model_daily": "model/a",
            "ai_model_alarm": "model/a"})
        self.ai.profiles.set_model_pricing(pid, "model/a",
                                           {"price_input": 2, "price_output": 8})
        self.ai.configure_profile(pid, {"auto_enabled": True})
        self.assertTrue(self.ai.profiles.auto_enabled())
        self.ai.configure_profile(pid, {
            "format": "chat", "base_url": "https://other.example.com/v1",
            "auto_enabled": True})
        self.assertFalse(self.ai.profiles.auto_enabled())
        self.assertIsNone(self.ai.profiles.pricing_for("model/a"))
        self.assertFalse(self.ai.price_known("model/a"))
        self.ai.profiles.set_model_pricing(pid, "model/a",
                                           {"price_input": 1, "price_output": 3})
        self.ai.configure_profile(pid, {"auto_enabled": True})
        self.assertTrue(self.ai.profiles.auto_enabled())

    def test_no_price_on_new_model_after_legacy_tariff_migration(self):
        pid = self.ai.profiles.create("Тарифы", "openai")
        self.ai.select_profile(pid)
        self.ai.configure_profile(pid, {
            "base_url": "https://api.openai.com/v1", "format": "responses",
            "ai_model_manual": "model/a", "ai_model_daily": "model/a",
            "ai_model_alarm": "model/b"})
        self.ai.profiles.set_model_pricing(pid, "model/a", {
            "price_input": 1, "price_output": 2})
        self.ai.profiles.set_model_pricing(pid, "model/b", {
            "price_input": 10, "price_output": 20})
        self.assertEqual(self.ai.profiles.pricing_for("model/a")["output"], 2)
        self.assertEqual(self.ai.profiles.pricing_for("model/b")["output"], 20)
        self.ai.configure_profile(pid, {"ai_model_manual": "model/new"})
        self.assertIsNone(self.ai.profiles.pricing_for("model/new"))
        self.assertTrue(self.ai.price_known("model/a"))
        self.assertFalse(self.ai.price_known("model/new"))


class RemoteRouteRegression(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """Компилируем только ai_api метод из dash.py, без импорта SSH или запуска панели."""
        tree = ast.parse((ROOT / "dash.py").read_text(encoding="utf-8"))
        dash = next(node for node in tree.body
                    if isinstance(node, ast.ClassDef) and node.name == "Dash")
        method = next(node for node in dash.body
                      if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                      and node.name == "ai_api")
        module = ast.fix_missing_locations(ast.Module(body=[method], type_ignores=[]))
        namespace = {}
        exec(compile(module, "dash.py[Dash.ai_api]", "exec"), namespace)
        cls.route = staticmethod(namespace["ai_api"])

    def setUp(self):
        self.writes = []
        self.fake = types.SimpleNamespace(ai=types.SimpleNamespace(
            save_settings=lambda payload: self.writes.append(dict(payload))))

    def test_stale_tab_cannot_run_or_probe_a_different_profile(self):
        self.fake.ai.profiles = types.SimpleNamespace(active_id=lambda: "active")
        for action in ("run", "profile_probe", "key", "clearkey"):
            result = self.route(self.fake, {"action": action, "profile_id": "previous"}, home=True)
            self.assertIn("профиль изменился", result["error"])

    def test_remote_model_and_price_are_isolated_from_connection_and_schedule(self):
        cfg = FakeCfg()
        panel = FakeDash(cfg)
        with tempfile.TemporaryDirectory() as tmp:
            panel.ai = Analyst(panel, Path(tmp) / "history.db")
            try:
                pm = panel.ai.profiles
                pid = pm.create("Тест", "openai")
                pm.select(pid)
                pm.configure(pid, dict.fromkeys(("ai_model_manual", "ai_model_daily", "ai_model_alarm"), "old"))
                # Профиль до перехода на индивидуальные цены.
                pm.active().pop("model_pricing")
                pm.active().update(pricing={"input": 1, "output": 2}, auto_enabled=True)
                model = {"action": "settings", "profile_id": pid, "ai_model_manual": "new"}
                price = {"action": "profile_price", "id": pid, "model": "new",
                         "price_input": "3", "price_output": "5", "price_cached": "0,25"}
                self.assertEqual(self.route(panel, model, home=False), {"ok": True})
                self.assertEqual(pm.model("ai_model_manual"), "new")
                self.assertIsNone(pm.pricing_for("new"))
                self.assertEqual(self.route(panel, price, home=False), {"ok": True})
                self.assertEqual(pm.pricing_for("new"), {"input": 3, "output": 5, "cached": .25})
                self.assertEqual(pm.pricing_for("old"), {"input": 1, "output": 2})
                self.assertEqual(pm.model("ai_model_daily"), "old")
                self.assertEqual(pm.model("ai_model_alarm"), "old")
                before = copy.deepcopy((cfg.settings, cfg.secrets, cfg.saved))
                for bad in (dict(model, profile_id="anthropic"), dict(model, ai_model_manual="  "),
                            dict(model, ai_model_manual="bad id"), dict(model, ai_model_daily="unpriced"),
                            dict(price, id="anthropic"), dict(price, price_input="-1"),
                            dict(price, model="unlisted"), dict(price, price_output="NaN"),
                            dict(price, model="old", price_input="", price_output="", price_cached="")):
                    with self.subTest(payload=bad):
                        self.assertIn("error", self.route(panel, bad, home=False))
                        self.assertEqual(before, (cfg.settings, cfg.secrets, cfg.saved))
                panel.ai.testing = True
                for request in (model, price):
                    self.assertIn("error", self.route(panel, request, home=False))
                self.assertEqual(before, (cfg.settings, cfg.secrets, cfg.saved))
            finally:
                panel.ai.db.close()

    def test_remote_rejects_protected_fields_even_in_valid_saves(self):
        for action in ("profile_config", "profile_select", "profile_create", "profile_rename",
                       "profile_delete", "profile_probe", "key", "clearkey"):
            self.assertIn("error", self.route(self.fake, {"action": action}, home=False))
        self.assertIn("error", self.route(self.fake, {"action": "profile_price"}, home=False))
        for field in ("format", "base_url", "no_auth", "key", "ai_proxy", "ai_proxy_clear", "auto_enabled"):
            for payload in ({"action": "settings", "profile_id": "test", "ai_model_manual": "new"},
                            {"action": "profile_price", "id": "test", "model": "new",
                             "price_input": "1", "price_output": "2"}):
                with self.subTest(action=payload["action"], field=field):
                    self.assertIn("error", self.route(self.fake, {**payload, field: True}, home=False))
        self.assertEqual(self.writes, [])

    def test_remote_cannot_set_or_clear_anthropic_proxy(self):
        for payload in (
            {"action": "settings", "ai_proxy": "http://attacker.invalid:8888"},
            {"action": "settings", "ai_proxy_clear": True},
            {"action": "settings", "ai_proxy": "http://user:pass@attacker.invalid"},
        ):
            with self.subTest(payload=payload):
                out = self.route(self.fake, payload, home=False)
                self.assertIn("error", out)
                self.assertEqual(self.writes, [])

    def test_remote_can_still_adjust_safe_nonsecret_preferences(self):
        out = self.route(self.fake, {
            "action": "settings", "ai_daily": False, "ai_hour": 21}, home=False)
        self.assertTrue(out["ok"])
        self.assertEqual(self.writes[-1]["ai_hour"], 21)

    def test_remote_cannot_enable_profile_automation(self):
        out = self.route(self.fake, {"action": "settings", "auto_enabled": True}, home=False)
        self.assertIn("error", out)
        self.assertEqual(self.writes, [])

    def test_local_proxy_configuration_remains_compatible(self):
        out = self.route(self.fake, {
            "action": "settings", "ai_proxy": "http://127.0.0.1:18080"}, home=True)
        self.assertTrue(out["ok"])
        self.assertEqual(len(self.writes), 1)


if __name__ == "__main__":
    unittest.main()
