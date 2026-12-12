"""Адаптеры function calling для OpenAI Responses и OpenAI-compatible Chat Completions.

Внутри панели сохраняется исходный формат сообщений Anthropic:
  user text → assistant text/tool_use → user tool_result.
Адаптеры только преобразуют сообщения и инструменты, не выполняют SSH/команды.
"""
import json

FORMATS = ("anthropic", "responses", "chat")


def _tool_schema(item):
    return {"name": item["name"], "description": item.get("description", ""),
            "parameters": item["input_schema"]}


def _json_args(raw, name):
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str):
        raise RuntimeError("ИИ вернул неправильные аргументы для инструмента %s" % name)
    try:
        value = json.loads(raw)
    except (ValueError, TypeError) as exc:
        raise RuntimeError("ИИ вернул невалидный JSON для инструмента %s" % name) from exc
    if not isinstance(value, dict):
        raise RuntimeError("аргументы инструмента %s должны быть объектом" % name)
    return value


def _chat_history(messages):
    out = []
    for msg in messages:
        blocks = msg.get("content") or []
        if msg["role"] == "assistant":
            text = "\n".join(b["text"] for b in blocks if b.get("type") == "text")
            calls = [
                {"id": b["id"], "type": "function",
                 "function": {"name": b["name"], "arguments": json.dumps(b.get("input") or {}, ensure_ascii=False)}}
                for b in blocks if b.get("type") == "tool_use"
            ]
            row = {"role": "assistant", "content": text or None}
            if calls:
                row["tool_calls"] = calls
            out.append(row)
        elif msg["role"] == "user":
            # Tool messages идут первыми; если агент добавил требование отчёта — отдельный user.
            for block in blocks:
                if block.get("type") == "tool_result":
                    out.append({"role": "tool", "tool_call_id": block["tool_use_id"],
                                "content": str(block.get("content") or "")})
            text = "\n".join(b["text"] for b in blocks if b.get("type") == "text")
            if text:
                out.append({"role": "user", "content": text})
    return out


def _responses_history(messages):
    out = []
    for msg in messages:
        blocks = msg.get("content") or []
        if msg["role"] == "assistant":
            raw = msg.get("_raw_items")
            if isinstance(raw, list):
                # Для reasoning-моделей сохраняем все выданные response.output items,
                # включая encrypted reasoning (store=false, stateless API).
                out.extend(raw)
                continue
            for block in blocks:
                if block.get("type") == "text":
                    out.append({"role": "assistant", "content": block.get("text") or ""})
                elif block.get("type") == "tool_use":
                    out.append({"type": "function_call", "call_id": block["id"],
                                "name": block["name"],
                                "arguments": json.dumps(block.get("input") or {}, ensure_ascii=False)})
        elif msg["role"] == "user":
            for block in blocks:
                if block.get("type") == "tool_result":
                    out.append({"type": "function_call_output", "call_id": block["tool_use_id"],
                                "output": str(block.get("content") or "")})
                elif block.get("type") == "text":
                    out.append({"role": "user", "content": block["text"]})
    return out


def request_payload(fmt, model, system, tools, messages, max_tokens, final=False):
    """Преобразовать каноническую историю в тело выбранного API."""
    if fmt == "chat":
        result = {
            "model": model, "messages": [{"role": "system", "content": system}] + _chat_history(messages),
            "tools": [{"type": "function", "function": _tool_schema(t)} for t in tools],
            "max_tokens": max_tokens,
        }
        if final:
            result["tool_choice"] = {"type": "function", "function": {"name": "submit_report"}}
        return result
    if fmt == "responses":
        result = {
            "model": model, "instructions": system, "input": _responses_history(messages),
            "tools": [{"type": "function", **_tool_schema(t)} for t in tools],
            "max_output_tokens": max_tokens, "store": False,
            "include": ["reasoning.encrypted_content"],
        }
        if final:
            result["tool_choice"] = {"type": "function", "name": "submit_report"}
        return result
    raise ValueError("неизвестный формат API")


def normalized_response(fmt, response):
    """Результат преобразуется в Anthropic-подобные блоки для действующего agent loop."""
    if not isinstance(response, dict):
        raise RuntimeError("API вернул не объект JSON")
    content = []
    raw_items = None
    if fmt == "chat":
        choices = response.get("choices") or []
        if not choices or not isinstance(choices[0], dict):
            raise RuntimeError("Chat Completions: ответ без choices")
        msg = choices[0].get("message") or {}
        text = msg.get("content") or ""
        if isinstance(text, list):
            text = "\n".join(str(x.get("text") or "") for x in text if isinstance(x, dict))
        if text:
            content.append({"type": "text", "text": str(text)})
        for call in msg.get("tool_calls") or []:
            fn = call.get("function") or {}
            name = fn.get("name") or "?"
            if not call.get("id"):
                raise RuntimeError("Chat Completions: вызов инструмента без id")
            content.append({"type": "tool_use", "id": call["id"], "name": name,
                            "input": _json_args(fn.get("arguments"), name)})
        usage = response.get("usage") or {}
        cached = (usage.get("prompt_tokens_details") or {}).get("cached_tokens") or 0
        norm_usage = {"input_tokens": usage.get("prompt_tokens") or 0,
                      "output_tokens": usage.get("completion_tokens") or 0, "cached_input_tokens": cached,
                      "_reported": "prompt_tokens" in usage and "completion_tokens" in usage}
    elif fmt == "responses":
        if response.get("status") in ("failed", "incomplete"):
            detail = response.get("error") or response.get("incomplete_details") or {}
            raise RuntimeError("Responses: ответ не завершён: %s" % str(detail)[:240])
        raw_items = response.get("output") or []
        if not isinstance(raw_items, list):
            raise RuntimeError("Responses: поле output должно быть массивом")
        for item in raw_items:
            if item.get("type") == "function_call":
                name = item.get("name") or "?"
                if not item.get("call_id"):
                    raise RuntimeError("Responses: вызов инструмента без call_id")
                content.append({"type": "tool_use", "id": item["call_id"], "name": name,
                                "input": _json_args(item.get("arguments"), name)})
            elif item.get("type") == "message":
                texts = [b.get("text", "") for b in item.get("content") or []
                         if isinstance(b, dict) and b.get("type") in ("output_text", "text")]
                if texts:
                    content.append({"type": "text", "text": "\n".join(texts)})
        if not content and response.get("output_text"):
            content.append({"type": "text", "text": response["output_text"]})
        usage = response.get("usage") or {}
        cached = (usage.get("input_tokens_details") or {}).get("cached_tokens") or 0
        norm_usage = {"input_tokens": usage.get("input_tokens") or 0,
                      "output_tokens": usage.get("output_tokens") or 0, "cached_input_tokens": cached,
                      "_reported": "input_tokens" in usage and "output_tokens" in usage}
    else:
        raise ValueError("неизвестный формат API")
    return {"content": content, "usage": norm_usage, "_raw_items": raw_items}
