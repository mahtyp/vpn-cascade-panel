#!/usr/bin/env python3
"""Без реального ИИ: тестируем OpenAI API-протоколы, HTTP, цикл agent tool calling и SQLite."""
import json
import sqlite3
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from ai_profiles import ProfileManager, PRESETS, endpoint, validated_base_url
from ai_protocols import request_payload, normalized_response
from analyst import Analyst, DEFAULTS
from test_ai_profiles import FakeCfg


TOOLS = [
    {"name": "panel_overview", "description": "Информация", "input_schema": {"type": "object", "properties": {}}},
    {"name": "submit_report", "description": "Отчёт", "input_schema": {"type": "object", "properties": {
        "level": {"type": "string"}, "summary": {"type": "string"}, "body": {"type": "string"}}}},
]
SUMMARY = {"level": "ok", "summary": "Тестовый анализ завершён", "body": "## Итог\nДанные получены со стенда."}
PROMPT = [{"role": "user", "content": [{"type": "text", "text": "Проверь демо"}]}]


class APIServer(BaseHTTPRequestHandler):
    calls = []
    mode = "chat"

    def log_message(self, format, *args):
        pass

    def do_POST(self):
        length = int(self.headers["Content-Length"])
        body = json.loads(self.rfile.read(length))
        type(self).calls.append((self.path, body, dict(self.headers.items())))
        n = len(type(self).calls)
        name = "panel_overview" if n == 1 else "submit_report"
        args = {} if n == 1 else SUMMARY
        if type(self).mode == "chat":
            assert self.path.endswith("/chat/completions")
            answer = {"choices": [{"message": {
                "role": "assistant", "content": None,
                "tool_calls": [{"id": "call_%d" % n, "type": "function",
                                "function": {"name": name, "arguments": json.dumps(args, ensure_ascii=False)}}]}}],
                "usage": {"prompt_tokens": 130, "completion_tokens": 55,
                          "prompt_tokens_details": {"cached_tokens": 20}}}
        else:
            assert self.path.endswith("/responses")
            answer = {"status": "completed", "output": [
                {"type": "function_call", "call_id": "call_%d" % n,
                 "name": name, "arguments": json.dumps(args, ensure_ascii=False)}],
                "usage": {"input_tokens": 130, "output_tokens": 55,
                          "input_tokens_details": {"cached_tokens": 20}}}
        out = json.dumps(answer).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


class FakeDash:
    def __init__(self, cfg):
        self.cfg = cfg
        self.notes = []

    def note(self, level, message):
        self.notes.append((level, message))

    def overall(self):
        return "ok", []


class TestProfilesV2(unittest.TestCase):
    def setUp(self):
        self.cfg = FakeCfg()
        self.pm = ProfileManager(self.cfg, DEFAULTS, lambda: False)

    def test_presets_url_and_legacy(self):
        self.assertEqual(endpoint(self.pm.active()), "https://api.anthropic.com/v1/messages")
        self.assertEqual(endpoint({"format": "chat", "base_url": PRESETS["gemini"]["base_url"]}),
                         "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions")
        self.assertEqual(endpoint({"format": "responses", "base_url": PRESETS["openai"]["base_url"]}),
                         "https://api.openai.com/v1/responses")
        self.assertEqual(endpoint({"format": "chat", "base_url": "https://api.test/v1/chat/completions"}),
                         "https://api.test/v1/chat/completions")

    def test_https_only_external_and_no_url_credentials(self):
        for bad in ("http://api.example.com/v1", "http://192.0.2.1:11434/v1",
                    "https://user:pw@api.example.com/v1", "https://api.example.com/v1?a=b",
                    "file:///etc/shadow", "https://api.example.com/v1#foo"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validated_base_url(bad)
        self.assertEqual(validated_base_url("http://127.0.0.1:11434/v1"),
                         "http://127.0.0.1:11434/v1")

    def test_custom_settings_and_keyless_loopback(self):
        pid = self.pm.create("Ollama", "ollama")
        self.pm.select(pid)
        self.assertEqual(self.pm.format(), "chat")
        self.pm.configure(pid, {
            "base_url": "http://127.0.0.1:11434/v1", "format": "chat",
            "no_auth": True, "ai_model_manual": "llama3.2",
            "ai_model_daily": "llama3.2", "ai_model_alarm": "llama3.2",
            "price_input": 0, "price_output": 0, "price_cached": ""})
        self.assertTrue(self.pm.accepts_no_key())
        self.assertFalse(self.pm.auto_enabled(), "новые провайдеры не должны запускаться по старому расписанию")
        self.assertEqual(self.pm.model("ai_model_manual"), "llama3.2")
        self.assertEqual(self.pm.pricing()["output"], 0)
        self.assertFalse(self.pm.public_state()[-1]["key"])
        self.assertNotIn("_anthropic_key", json.dumps(self.pm.public_state()))

    def test_no_keyless_to_remote(self):
        pid = self.pm.create("Custom", "custom")
        self.pm.select(pid)
        with self.assertRaises(ValueError):
            self.pm.configure(pid, {"format":"chat", "base_url":"https://api.example.com/v1", "no_auth":True})

    def test_unknown_price_not_fabricated(self):
        pid = self.pm.create("Custom", "custom")
        self.pm.select(pid)
        self.pm.configure(pid, {"format":"chat","base_url":"https://api.example.com/v1",
                                "ai_model_manual":"provider/demo-1","ai_model_daily":"provider/demo-1",
                                "ai_model_alarm":"provider/demo-1"})
        self.assertIsNone(self.pm.pricing())
        self.assertNotIn("sk-ant", json.dumps(self.pm.public_state()))

    def test_atomic_validation_keeps_previous(self):
        pid = self.pm.create("Other", "openai")
        self.pm.select(pid)
        before = json.dumps(self.pm.active(), sort_keys=True)
        with self.assertRaises(ValueError):
            self.pm.configure(pid, {"base_url": "http://bad.example/v1",
                                    "ai_model_manual": "model", "price_input": 0.4})
        self.assertEqual(before, json.dumps(self.pm.active(), sort_keys=True))


class TestProtocols(unittest.TestCase):
    def test_chat_two_turn_tool_messages(self):
        req = request_payload("chat", "test-model", "system", TOOLS, PROMPT, 1000)
        self.assertEqual(req["messages"][0]["role"], "system")
        self.assertEqual(req["tools"][0]["function"]["name"], "panel_overview")
        resp = normalized_response("chat", {"choices": [{"message": {"tool_calls": [{
            "id":"call1", "type":"function", "function":{"name":"panel_overview", "arguments":"{}"}}]}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 4}})
        msgs = PROMPT + [{"role":"assistant","content":resp["content"]},
                         {"role":"user","content":[{"type":"tool_result","tool_use_id":"call1","content":"OK"}]}]
        next_req = request_payload("chat", "test-model", "system", TOOLS, msgs, 1000, final=True)
        self.assertEqual(next_req["messages"][-1]["role"], "tool")
        self.assertEqual(next_req["messages"][-1]["tool_call_id"], "call1")
        self.assertEqual(next_req["tool_choice"]["function"]["name"], "submit_report")

    def test_responses_stateless_encrypted_output(self):
        req = request_payload("responses", "test-model", "system", TOOLS, PROMPT, 1000)
        self.assertFalse(req["store"])
        self.assertIn("reasoning.encrypted_content", req["include"])
        response = {"output":[
            {"type":"reasoning","encrypted_content":"encrypted"},
            {"type":"function_call","call_id":"abc","name":"panel_overview","arguments":"{}"}],
            "usage":{"input_tokens":30,"output_tokens":15}}
        normalized = normalized_response("responses", response)
        msgs = PROMPT + [{"role":"assistant","content":normalized["content"],"_raw_items":normalized["_raw_items"]},
                          {"role":"user","content":[{"type":"tool_result","tool_use_id":"abc","content":"OK"}]}]
        following = request_payload("responses", "model", "system", TOOLS, msgs, 1000, final=True)
        self.assertIn(response["output"][0], following["input"])
        self.assertIn({"type":"function_call_output","call_id":"abc","output":"OK"}, following["input"])
        self.assertEqual(following["tool_choice"]["name"], "submit_report")

    def test_missing_usage_is_not_free(self):
        result = normalized_response("chat", {"choices":[{"message":{"content":"OK"}}]})
        self.assertFalse(result["usage"]["_reported"])
        self.assertIsNone(Analyst.usage_cost("chat", "anything",
                       {"input": 1, "output": 2}, result["usage"]))
        result = normalized_response("responses", {"status":"completed", "output":[]})
        self.assertFalse(result["usage"]["_reported"])
        self.assertIsNone(Analyst.usage_cost("responses", "anything",
                       {"input": 1, "output": 2}, result["usage"]))

    def test_malformed_tool_args_fail_closed(self):
        bad = {"choices":[{"message":{"tool_calls":[{"id":"id","function":{
            "name":"server_check","arguments":"{'check': 'rm'}"}}]}}]}
        with self.assertRaises(RuntimeError):
            normalized_response("chat", bad)
        bad2 = {"output":[{"type":"function_call", "call_id":"abc",
                          "name":"server_check","arguments":"[1,2]"}]}
        with self.assertRaises(RuntimeError):
            normalized_response("responses", bad2)


class TestAPIWithFakeServer(unittest.TestCase):
    def run_agent(self, fmt, with_price):
        APIServer.calls = []
        APIServer.mode = fmt
        server = ThreadingHTTPServer(("127.0.0.1", 0), APIServer)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        with tempfile.TemporaryDirectory() as tmp:
            cfg = FakeCfg()
            dash = FakeDash(cfg)
            a = Analyst(dash, Path(tmp)/"hist.db")
            pid = a.profiles.create("Fake API", "custom")
            a.select_profile(pid)
            vals = {"format":fmt, "base_url":"http://127.0.0.1:%d/v1" % server.server_port,
                    "ai_model_manual":"mock/model", "ai_model_daily":"mock/model",
                    "ai_model_alarm":"mock/model"}
            if with_price:
                vals.update({"price_input":2, "price_output":10, "price_cached":1})
            a.configure_profile(pid, vals)
            a.set_key("fake-secret")
            a.tools = lambda: TOOLS
            a.call_tool = lambda red, name, arg: "Только чтение: все серверы работают"
            a.run = {"at":time.time(), "trigger":"manual", "model":"mock/model", "profile":pid,
                     "format":fmt, "pricing":a.profiles.pricing(),
                     "steps":[], "cost":0.0 if with_price else None, "question":"",
                     "scope":[], "scope_ids":[]}
            a._go()
            report = a.list()[0]
            self.assertEqual(report["level"], "ok")
            self.assertEqual(report["profile"], pid)
            self.assertEqual(report["summary"], SUMMARY["summary"])
            self.assertEqual(len(APIServer.calls), 2)
            self.assertTrue(report["cost"] is not None if with_price else report["cost"] is None)
            history = a.get(report["id"])
            self.assertEqual(history["body"], SUMMARY["body"])
            self.assertEqual(len(history["steps"]), 1)
            self.assertFalse(a.run)
            a.db.close()
        server.shutdown()
        server.server_close()

    def test_chat_agent_loop_with_cost(self):
        self.run_agent("chat", with_price=True)

    def test_responses_agent_loop_unknown_cost(self):
        self.run_agent("responses", with_price=False)


if __name__ == "__main__":
    unittest.main()
