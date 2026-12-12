"""Безопасная ручная проверка ИИ-подключения.

Отправляет только вымышленный маркер и синтетический инструмент probe_echo.
НИКОГДА не вызывает vpn-ro, SSH, panel_overview, server_check и не сохраняет
промпты/ответы. Может совершить до 3 платных API-запросов по кнопке пользователя.
"""
import secrets
import time

from ai_protocols import normalized_response, request_payload

TOOL_NAME = "probe_echo"
SYSTEM = ("Ты выполняешь тест совместимости API. Используй только синтетический "
          "инструмент probe_echo с параметром nonce из сообщения. "
          "Никакие настоящие серверы или команды недоступны.")


def _decode(fmt, response):
    if fmt == "anthropic":
        if not isinstance(response, dict) or not isinstance(response.get("content"), list):
            raise RuntimeError("Anthropic API вернул ответ без content")
        return {"content": response["content"], "usage": response.get("usage") or {},
                "_raw_items": None}
    return normalized_response(fmt, response)


def _text(blocks):
    return "\n".join(str(b.get("text") or "") for b in blocks if b.get("type") == "text").strip()


def _payload(fmt, model, tools, messages, max_tokens=128, forced=False):
    if fmt == "anthropic":
        result = {"model": model, "system": SYSTEM, "max_tokens": max_tokens,
                  "messages": messages}
        if tools:
            result["tools"] = tools
            if forced:
                result["tool_choice"] = {"type": "tool", "name": TOOL_NAME}
        return result
    result = request_payload(fmt, model, SYSTEM, tools, messages, max_tokens)
    if not tools:
        result.pop("tools", None)
    if forced:
        if fmt == "responses":
            result["tool_choice"] = {"type": "function", "name": TOOL_NAME}
        else:
            result["tool_choice"] = {"type": "function", "function": {"name": TOOL_NAME}}
    return result


def probe(analyst, model):
    """Проверить API, существование модели и цикл tool call без доступа к VPS.

    Результат всегда обезличен: не возвращает сырой запрос, ответ или пароль.
    _Не_ является доказательством совместимости любого другого ID модели.
    """
    model = str(model or "").strip()
    fmt = analyst.profiles.format()
    result = {"ok": False, "api": False, "model": False, "tools": False,
              "phase": "api", "model_id": model, "format": fmt,
              "requests": 0, "tokens_in": 0, "tokens_out": 0, "cost": 0.0}
    nonce = secrets.token_hex(8)
    key = analyst.key()
    tariff = analyst.profiles.pricing_for(model)
    if not key and not analyst.profiles.accepts_no_key():
        result["error"] = "У профиля нет сохранённого API-ключа"
        return result
    cost_known = tariff is not None or analyst.price_known(model)
    if not cost_known:
        result["cost"] = None
    started = time.monotonic()

    def send(body):
        nonlocal cost_known
        result["requests"] += 1
        raw = analyst.api(key, body, fmt, max_attempts=1, timeout=35)
        response = _decode(fmt, raw)
        usage = response.get("usage") or {}
        result["tokens_in"] += (usage.get("input_tokens") or 0) + (usage.get("cache_read_input_tokens") or 0)
        result["tokens_out"] += usage.get("output_tokens") or 0
        amount = analyst.usage_cost(fmt, model, tariff, usage,
                                    use_builtin=analyst.profiles.active_id() == "anthropic")
        if amount is None:
            cost_known = False
            result["cost"] = None
        elif cost_known:
            result["cost"] += amount
        return response

    try:
        # 1. Единственный способ подтвердить ключ/URL и модель у разных API —
        # короткий запрос к модели. GET /models не обязателен для сторонних API.
        result["phase"] = "model"
        first = _payload(fmt, model, [], [{"role": "user", "content": [
            {"type": "text", "text": "Ответь одним словом READY, это проверка связи."}]}], max_tokens=128)
        response = send(first)
        result["api"] = True
        if not _text(response["content"]):
            result["error"] = "API отвечает, но модель не вернула текст. Проверьте ID модели или лимит выходных токенов."
            return result
        result["model"] = True

        # 2. Тестируем только фиктивный инструмент, а не диагностику серверов.
        result["phase"] = "tools"
        tool = {"name": TOOL_NAME,
                "description": "Безопасная проверка: возвращает вымышленный nonce, не имеет доступа к системе.",
                "input_schema": {"type": "object", "properties": {
                    "nonce": {"type": "string", "description": "Маркер ровно из вопроса"}
                }, "required": ["nonce"], "additionalProperties": False}}
        messages = [{"role": "user", "content": [{"type": "text",
                    "text": "Вызови probe_echo с nonce=%s. Не отвечай обычным текстом." % nonce}]}]
        response = send(_payload(fmt, model, [tool], messages, max_tokens=256, forced=True))
        calls = [x for x in response["content"] if x.get("type") == "tool_use"]
        if len(calls) != 1 or calls[0].get("name") != TOOL_NAME or (
                calls[0].get("input") or {}).get("nonce") != nonce:
            result["error"] = "Модель не выполнила синтетический вызов инструмента с правильными аргументами"
            return result

        # 3. Удостоверяемся, что модель умеет продолжать после tool_result.
        echo = "ECHO_OK_" + nonce
        assistant = {"role": "assistant", "content": response["content"]}
        if fmt == "responses":
            assistant["_raw_items"] = response.get("_raw_items") or []
        messages.append(assistant)
        messages.append({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": calls[0]["id"], "content": echo},
            {"type": "text", "text": "Подтверди результат инструмента: напиши ровно %s" % echo}
        ]})
        final = send(_payload(fmt, model, [tool], messages, max_tokens=256))
        if echo not in _text(final["content"]):
            result["error"] = "Вызов инструмента прошёл, но модель не подтвердила полученный результат"
            return result
        result["tools"] = True
        result["ok"] = True
        result["phase"] = "complete"
        result["message"] = "API, модель и двусторонний вызов инструмента работают"
        return result
    except (RuntimeError, ValueError) as exc:
        # Без HTTP-заголовков, сырых ответов, полного URL и секретов.
        result["error"] = analyst._safe_error(str(exc), key, analyst.proxy())[:250]
        return result
    except Exception as exc:
        result["error"] = "Сбой проверки API: %s" % type(exc).__name__
        return result
    finally:
        result["elapsed_ms"] = int((time.monotonic() - started) * 1000)
        if result["cost"] is not None:
            result["cost"] = round(result["cost"], 8)
