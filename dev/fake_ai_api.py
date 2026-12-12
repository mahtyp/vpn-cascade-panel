#!/usr/bin/env python3
"""Локальный фальшивый ИИ для тестов API-проверки. НЕ подключается к VPS/облаку."""
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FakeAIHandler(BaseHTTPRequestHandler):
    requests = []
    failure_mode = None

    def log_message(self, fmt, *args):
        pass

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        request = json.loads(self.rfile.read(size))
        cls = type(self)
        cls.requests.append({"path": self.path, "body": request,
                             "authorization": self.headers.get("Authorization", ""),
                             "anthropic_key": self.headers.get("x-api-key", "")})
        step = len(cls.requests)
        fmt = "responses" if self.path.endswith("/responses") else (
            "anthropic" if self.path.endswith("/messages") else "chat")
        if cls.failure_mode == "401":
            output = {"error": {"message": "key rejected by fake API"}}
            self._respond(401, output)
            return
        if cls.failure_mode == "missing_usage":
            usage = None
        else:
            usage = ({"input_tokens": 90, "output_tokens": 30} if fmt != "chat" else
                     {"prompt_tokens": 90, "completion_tokens": 30})
        if step == 1:
            answer = "READY" if cls.failure_mode != "empty" else ""
            kind = "text"
        elif step == 2:
            encoded = json.dumps(request, ensure_ascii=False)
            match = re.search(r"nonce=([0-9a-f]{16})", encoded)
            nonce = (match.group(1) if match else "bad")
            if cls.failure_mode == "bad_nonce":
                nonce = "incorrect"
            answer = nonce
            kind = "tool"
        else:
            encoded = json.dumps(request, ensure_ascii=False)
            match = re.search(r"ECHO_OK_[0-9a-f]{16}", encoded)
            answer = match.group(0) if match and cls.failure_mode != "bad_tool_result" else "unknown"
            kind = "text"
        if fmt == "chat":
            msg = {"role": "assistant", "content": answer if kind == "text" else None}
            if kind == "tool":
                msg["tool_calls"] = [{"type": "function", "id": "call_test",
                                      "function": {"name": "probe_echo",
                                                   "arguments": json.dumps({"nonce": answer})}}]
            output = {"choices": [{"message": msg, "finish_reason": "tool_calls" if kind == "tool" else "stop"}]}
        elif fmt == "responses":
            if kind == "tool":
                items = [{"type": "function_call", "call_id": "call_test",
                          "name": "probe_echo", "arguments": json.dumps({"nonce": answer})}]
            else:
                items = [{"type": "message", "role": "assistant",
                          "content": [{"type": "output_text", "text": answer}]}]
            output = {"status": "completed", "output": items}
        else:
            blocks = ([{"type": "tool_use", "id": "tool_test", "name": "probe_echo",
                        "input": {"nonce": answer}}] if kind == "tool" else
                      [{"type": "text", "text": answer}])
            output = {"content": blocks, "stop_reason": "tool_use" if kind == "tool" else "end_turn"}
        if usage is not None:
            output["usage"] = usage
        self._respond(200, output)

    def _respond(self, code, data):
        out = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


if __name__ == "__main__":
    print("FAKE AI: listening on 127.0.0.1:12349", flush=True)
    ThreadingHTTPServer(("127.0.0.1", 12349), FakeAIHandler).serve_forever()
