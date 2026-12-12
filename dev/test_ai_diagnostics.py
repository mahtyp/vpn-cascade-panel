#!/usr/bin/env python3
"""Цена для каждой модели + 3 шага проверки API без обращения к VPN."""
import json
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from ai_profiles import ProfileManager
from analyst import Analyst, DEFAULTS
from fake_ai_api import FakeAIHandler
from test_ai_profiles import FakeCfg
from test_ai_providers import FakeDash


class ModelPrices(unittest.TestCase):
    def setUp(self):
        self.cfg = FakeCfg()
        self.manager = ProfileManager(self.cfg, DEFAULTS, lambda: False)
        self.pid = self.manager.create("Разные модели", "openai")
        self.manager.select(self.pid)
        self.manager.configure(self.pid, {
            "ai_model_manual": "vendor/small", "ai_model_daily": "vendor/small",
            "ai_model_alarm": "vendor/large",
            "format": "responses", "base_url": "https://api.openai.com/v1"})

    def test_price_saved_separately_and_zero_means_free(self):
        self.assertIsNone(self.manager.pricing_for("vendor/small"))
        self.assertIsNone(self.manager.pricing_for("vendor/large"))
        self.manager.set_model_pricing(self.pid, "vendor/small",
                                        {"price_input": "0", "price_output": "0", "price_cached": ""})
        self.assertEqual(self.manager.pricing_for("vendor/small")["output"], 0)
        self.assertIsNone(self.manager.pricing_for("vendor/large"))
        self.manager.set_model_pricing(self.pid, "vendor/large",
                                        {"price_input": "2,5", "price_output": "10", "price_cached": "0.5"})
        self.assertEqual(self.manager.pricing_for("vendor/large")["input"], 2.5)
        self.assertEqual(self.manager.pricing_for("vendor/small")["input"], 0)
        self.assertNotIn("_anthropic_key", json.dumps(self.manager.public_state()))

    def test_delete_price_and_reject_invalid_prices(self):
        self.manager.set_model_pricing(self.pid, "vendor/small",
                                        {"price_input": 1, "price_output": 3})
        for bad in ("-1", "NaN", "Inf", "1001", "a"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.manager.set_model_pricing(self.pid, "vendor/large",
                                                {"price_input": bad, "price_output": 4})
        self.manager.set_model_pricing(self.pid, "vendor/small",
                                        {"price_input": "", "price_output": "", "price_cached": ""})
        self.assertIsNone(self.manager.pricing_for("vendor/small"))

    def test_no_auto_without_each_model_price(self):
        self.manager.set_model_pricing(self.pid, "vendor/small",
                                        {"price_input": 1, "price_output": 2})
        with self.assertRaisesRegex(ValueError, "тариф"):
            self.manager.configure(self.pid, {"auto_enabled": True})
        self.assertFalse(self.manager.auto_enabled())
        self.manager.set_model_pricing(self.pid, "vendor/large",
                                        {"price_input": 4, "price_output": 16})
        self.manager.configure(self.pid, {"auto_enabled": True})
        self.assertTrue(self.manager.auto_enabled())
        with self.assertRaises(ValueError):
            self.manager.set_model_pricing(self.pid, "vendor/large",
                                            {"price_input": "", "price_output": ""})

    def test_legacy_stage2_pricing_migrates_only_existing_models(self):
        p = self.manager.active()
        p.pop("model_pricing", None)
        p["pricing"] = {"input": 0.5, "output": 3}
        self.assertEqual(self.manager.pricing_for("vendor/large")["output"], 3)
        self.manager.configure(self.pid, {"ai_model_manual": "vendor/new"})
        self.assertEqual(self.manager.pricing_for("vendor/small")["output"], 3)
        self.assertIsNone(self.manager.pricing_for("vendor/new"))
        self.assertNotIn("pricing", self.manager.active())
        self.assertEqual(self.manager.pricing_for("vendor/large")["output"], 3)

    def test_cache_reads_and_writes_are_not_mispriced(self):
        rate = {"input": 3, "output": 15, "cached": 0.3}
        no_usage = Analyst.usage_cost("anthropic", "custom", rate, {})
        self.assertIsNone(no_usage)
        write_missing = Analyst.usage_cost("anthropic", "custom", rate, {
            "input_tokens": 100, "output_tokens": 20,
            "cache_read_input_tokens": 50, "cache_creation_input_tokens": 60})
        self.assertIsNone(write_missing)
        rate["cache_write"] = 3.75
        complete = Analyst.usage_cost("anthropic", "custom", rate, {
            "input_tokens": 100, "output_tokens": 20,
            "cache_read_input_tokens": 50, "cache_creation_input_tokens": 60})
        expected = (100*3 + 20*15 + 50*0.3 + 60*3.75) / 1e6
        self.assertAlmostEqual(complete, expected)

    def test_custom_anthropic_gateway_does_not_inherit_official_price(self):
        self.manager.configure(self.pid, {
            "format": "anthropic", "ai_model_manual": "claude-sonnet-5-5"})
        with tempfile.TemporaryDirectory() as tmp:
            a = Analyst(FakeDash(self.cfg), Path(tmp)/"history.db")
            self.assertFalse(a.price_known("claude-sonnet-5-5"))
            usage = {"input_tokens": 100, "output_tokens": 20}
            self.assertIsNone(Analyst.usage_cost("anthropic", "claude-sonnet-5-5", None, usage))
            self.assertGreater(Analyst.usage_cost("anthropic", "claude-sonnet-5-5", None, usage,
                                                  use_builtin=True), 0)
            a.db.close()

    def test_unknown_reports_mark_month_total_incomplete(self):
        import time
        with tempfile.TemporaryDirectory() as tmp:
            a = Analyst(FakeDash(self.cfg), Path(tmp)/"history.db")
            self.assertFalse(a.month_has_unknown_costs())
            a.db.execute("insert into reports(at, trigger, model, level, cost) values (?,?,?,?,NULL)",
                         (time.time(), "manual", "x", "warn"))
            a.db.commit()
            self.assertTrue(a.month_has_unknown_costs())
            self.assertTrue(a.state()["month_unknown"])
            a.db.close()

    def test_start_uses_selected_model_tariff(self):
        with tempfile.TemporaryDirectory() as temp:
            a = Analyst(FakeDash(self.cfg), Path(temp) / "history.db")
            self.assertFalse(a.price_known("vendor/large"))
            a.profiles.set_model_pricing(self.pid, "vendor/small",
                                         {"price_input": 0.5, "price_output": 3})
            self.assertTrue(a.price_known("vendor/small"))
            self.assertFalse(a.price_known("vendor/large"))
            a.db.close()


class ConnectionProbe(unittest.TestCase):
    def setUp(self):
        FakeAIHandler.requests = []
        FakeAIHandler.failure_mode = None
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeAIHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.temp = tempfile.TemporaryDirectory()
        self.cfg = FakeCfg()
        self.analyst = Analyst(FakeDash(self.cfg), Path(self.temp.name) / "history.db")
        self.pid = self.analyst.profiles.create("Fake compatible API", "custom")
        self.analyst.select_profile(self.pid)
        self.analyst.configure_profile(self.pid, {
            "format": "chat", "base_url": "http://127.0.0.1:%d/v1" % self.server.server_port,
            "ai_model_manual": "mock/tool-model", "ai_model_daily": "mock/tool-model",
            "ai_model_alarm": "mock/tool-model"})
        self.analyst.set_key("synthetic-only-token")
        # Доказательство отсутствия SSH, vpn-ro и панельных проверок.
        self.analyst.tools = lambda: self.fail("Probe must not call panel tools")
        self.analyst.call_tool = lambda *_: self.fail("Probe must not execute VPN/SSH checks")

    def tearDown(self):
        self.analyst.db.close()
        self.temp.cleanup()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_chat_complete_tool_roundtrip(self):
        a = self.analyst
        a.profiles.set_model_pricing(self.pid, "mock/tool-model", {
            "price_input": 1, "price_output": 4, "price_cached": ""})
        result = a.check_connection()
        self.assertTrue(result["ok"], result)
        self.assertTrue(result["api"] and result["model"] and result["tools"])
        self.assertEqual(result["requests"], 3)
        self.assertGreater(result["cost"], 0)
        self.assertEqual(len(FakeAIHandler.requests), 3)
        self.assertTrue(all(req["path"] == "/v1/chat/completions" for req in FakeAIHandler.requests))
        self.assertTrue(all(req["authorization"] == "Bearer synthetic-only-token"
                            for req in FakeAIHandler.requests))
        self.assertEqual(a.list(), [])
        self.assertFalse(a.testing)

    def test_responses_complete_tool_roundtrip(self):
        self.analyst.configure_profile(self.pid, {"format": "responses"})
        result = self.analyst.check_connection()
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["requests"], 3)
        self.assertIsNone(result["cost"], "Without tariff, cost must be unknown")
        self.assertTrue(all(req["path"] == "/v1/responses" for req in FakeAIHandler.requests))
        self.assertFalse(FakeAIHandler.requests[0]["body"]["store"])

    def test_anthropic_compatible_roundtrip(self):
        self.analyst.configure_profile(self.pid, {"format": "anthropic"})
        result = self.analyst.check_connection()
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["requests"], 3)
        self.assertTrue(all(req["path"] == "/v1/messages" for req in FakeAIHandler.requests))

    def test_missing_usage_never_reports_zero_cost(self):
        self.analyst.profiles.set_model_pricing(self.pid, "mock/tool-model",
                                                {"price_input": 1, "price_output": 4})
        FakeAIHandler.failure_mode = "missing_usage"
        result = self.analyst.check_connection()
        self.assertTrue(result["ok"], result)
        self.assertIsNone(result["cost"])

    def test_anthropic_missing_usage_never_returns_free_price(self):
        self.analyst.configure_profile(self.pid, {"format": "anthropic"})
        self.analyst.profiles.set_model_pricing(
            self.pid, "mock/tool-model", {"price_input": 2, "price_output": 12})
        FakeAIHandler.failure_mode = "missing_usage"
        result = self.analyst.check_connection()
        self.assertTrue(result["ok"], result)
        self.assertIsNone(result["cost"])

    def test_rejects_wrong_tool_arguments(self):
        FakeAIHandler.failure_mode = "bad_nonce"
        result = self.analyst.check_connection()
        self.assertFalse(result["ok"])
        self.assertTrue(result["api"] and result["model"])
        self.assertFalse(result["tools"])
        self.assertEqual(result["requests"], 2)

    def test_missing_text_and_api_auth_error(self):
        FakeAIHandler.failure_mode = "empty"
        result = self.analyst.check_connection()
        self.assertFalse(result["ok"])
        self.assertTrue(result["api"])
        self.assertFalse(result["model"])
        self.assertEqual(result["requests"], 1)
        FakeAIHandler.requests = []
        FakeAIHandler.failure_mode = "401"
        result = self.analyst.check_connection()
        self.assertFalse(result["ok"])
        self.assertFalse(result["api"])
        self.assertEqual(result["requests"], 1)
        self.assertNotIn("synthetic-only-token", json.dumps(result))

    def test_prevents_probe_while_busy(self):
        self.analyst.run = {"at": 1}
        with self.assertRaises(ValueError):
            self.analyst.check_connection()
        self.analyst.run = None
        self.analyst.testing = True
        # Test the profile guard itself rather than simulating an illegal nested probe.
        with self.assertRaises(ValueError):
            self.analyst.profiles.create("Cannot change")
        self.analyst.testing = False


if __name__ == "__main__":
    unittest.main()
