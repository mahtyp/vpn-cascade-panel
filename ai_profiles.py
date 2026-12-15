"""Профили ИИ: локальные настройки без секретов, один активный провайдер.

Ключи и HTTP(S)-прокси остаются в Windows Credential Manager (через cfg.get_pw/set_pw).
Исходный Claude использует прежние слоты _anthropic_key/_anthropic_proxy без миграции.
"""
import ipaddress
import math
import re
import urllib.parse
import uuid

LEGACY_ID = "anthropic"
FORMAT_ANTHROPIC = "anthropic"
FORMATS = ("anthropic", "responses", "chat")
MAX_PROFILES = 12
MODEL_FIELDS = ("ai_model_manual", "ai_model_daily", "ai_model_alarm")
KEY_SLOT = "_anthropic_key"
PROXY_SLOT = "_anthropic_proxy"

# Путь API добавляется адаптером. Здесь хранится только базовый URL.
PRESETS = {
    "anthropic": {"name": "Anthropic / Claude", "format": "anthropic", "base_url": "https://api.anthropic.com/v1"},
    "openai": {"name": "OpenAI Responses", "format": "responses", "base_url": "https://api.openai.com/v1"},
    "openai-chat": {"name": "OpenAI Chat Completions", "format": "chat", "base_url": "https://api.openai.com/v1"},
    "openrouter": {"name": "OpenRouter", "format": "chat", "base_url": "https://openrouter.ai/api/v1"},
    "gemini": {"name": "Google Gemini", "format": "chat", "base_url": "https://generativelanguage.googleapis.com/v1beta/openai"},
    "ollama": {"name": "Ollama (локально)", "format": "chat", "base_url": "http://127.0.0.1:11434/v1"},
    "lmstudio": {"name": "LM Studio (локально)", "format": "chat", "base_url": "http://127.0.0.1:1234/v1"},
    "custom": {"name": "Мой API", "format": "chat", "base_url": ""},
}
SUFFIXES = {"anthropic": "messages", "responses": "responses", "chat": "chat/completions"}
MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/+@-]{0,159}$")


def model_name(value):
    name = str(value or "").strip()
    if not MODEL_RE.fullmatch(name):
        raise ValueError("ID модели: 1–160 символов (латиница, цифры, . _ / : + @ -)")
    return name


def loopback_address(base_url):
    host = urllib.parse.urlsplit(base_url).hostname
    if not host:
        return False
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def validated_base_url(value, allow_blank=False):
    value = str(value or "").strip()
    if allow_blank and not value:
        return ""
    if not (8 <= len(value) <= 500) or re.search(r"[\s\x00-\x1f\x7f]", value):
        raise ValueError("укажите корректный базовый URL API (до 500 символов)")
    try:
        u = urllib.parse.urlsplit(value)
        if u.scheme not in ("https", "http") or not u.hostname:
            raise ValueError
        if u.username is not None or u.password is not None or u.query or u.fragment:
            raise ValueError
        if u.port is not None and not (1 <= u.port <= 65535):
            raise ValueError
        if u.path.startswith("//") or "\\" in u.path:
            raise ValueError
        if u.scheme != "https" and not loopback_address(value):
            raise ValueError("внешний API должен работать по HTTPS; HTTP разрешён только для localhost/127.0.0.1")
        if u.hostname.lower() in ("0.0.0.0", "::", "169.254.169.254"):
            raise ValueError
    except ValueError as exc:
        if exc.args and isinstance(exc.args[0], str) and exc.args[0].startswith("внешний API"):
            raise
        raise ValueError("URL API: нужен HTTPS или HTTP на localhost, без пароля, ? и #") from exc
    return value.rstrip("/")


def endpoint(profile):
    fmt = profile.get("format", "anthropic")
    if fmt not in SUFFIXES:
        raise ValueError("неподдерживаемый формат API")
    # Только исходный Claude имеет гарантированный URL по умолчанию.
    # Пользовательский профиль без адреса НЕ должен передавать API-ключ на Anthropic.
    base_url = profile.get("base_url")
    if not base_url and profile.get("id") == LEGACY_ID:
        base_url = PRESETS["anthropic"]["base_url"]
    base = validated_base_url(base_url)
    suffix = SUFFIXES[fmt]
    return base if base.endswith("/" + suffix) else base + "/" + suffix


def price_value(value):
    try:
        num = float(str(value).replace(",", "."))
    except (ValueError, TypeError) as exc:
        raise ValueError("тариф должен быть числом в долларах за 1 млн токенов") from exc
    if not math.isfinite(num) or not (0 <= num <= 1000):
        raise ValueError("тариф должен быть от 0 до 1000 $ за 1 млн токенов")
    return num


class ProfileManager:
    def __init__(self, cfg, defaults, is_busy):
        self.cfg = cfg
        self.defaults = defaults
        self.is_busy = is_busy

    def _legacy(self):
        return {
            "id": LEGACY_ID, "name": "Claude (основной)",
            "preset": "anthropic", "format": FORMAT_ANTHROPIC,
            "base_url": PRESETS["anthropic"]["base_url"], "auto_enabled": True,
            "models": {k: self.cfg.settings.get(k, self.defaults[k]) for k in MODEL_FIELDS},
        }

    def all(self):
        saved = self.cfg.settings.get("ai_profiles")
        return saved if isinstance(saved, list) else [self._legacy()]

    def _ensure(self):
        saved = self.cfg.settings.get("ai_profiles")
        if not isinstance(saved, list):
            saved = [self._legacy()]
            self.cfg.settings["ai_profiles"] = saved
        return saved

    def active_id(self):
        return self.active().get("id")

    def active(self):
        wanted = self.cfg.settings.get("ai_active_profile", LEGACY_ID)
        if wanted is None:
            return {}
        profiles = self.all()
        return next((p for p in profiles if p["id"] == wanted), profiles[0] if profiles else {})

    def format(self):
        return self.active().get("format", "anthropic")

    def base_url(self):
        p = self.active()
        return p.get("base_url") or PRESETS["anthropic"]["base_url"] if p.get("id") == LEGACY_ID else p.get("base_url", "")

    def model(self, key):
        if key not in MODEL_FIELDS:
            raise ValueError("неизвестный параметр модели")
        p = self.active()
        if p.get("id") == LEGACY_ID:
            return p.get("models", {}).get(key, self.cfg.settings.get(key, self.defaults[key]))
        return p.get("models", {}).get(key, "")

    def save_models(self, values, valid_models):
        active = self.active()
        if not active:
            if "auto_enabled" in values or any(k in values for k in MODEL_FIELDS):
                raise ValueError("сначала выберите активный ИИ-профиль")
            return
        save_automation = active["id"] != LEGACY_ID and "auto_enabled" in values
        enabled = bool(values.get("auto_enabled"))
        changed = {}
        for k in MODEL_FIELDS:
            if k not in values:
                continue
            m = str(values[k] or "").strip()
            if active["id"] == LEGACY_ID:
                if m not in valid_models:
                    raise ValueError("неизвестная модель Claude")
            elif m:
                model_name(m)
            elif not save_automation:
                # У нового подключения ещё может не быть модели.
                # Это не должно блокировать сохранение расписания и лимитов.
                continue
            changed[k] = m
        if not changed and not save_automation:
            return
        self._can_change()
        prices = self._price_map(active)
        if active["id"] != LEGACY_ID and (enabled if save_automation else active.get("auto_enabled")):
            self._require_auto_prices({**active.get("models", {}), **changed}, prices)
        profile = next(p for p in self._ensure() if p["id"] == active["id"])
        # Привязать старый общий тариф к прежним ID до замены модели.
        if "pricing" in profile:
            profile["model_pricing"] = prices
            profile.pop("pricing")
        profile.setdefault("models", {}).update(changed)
        if profile["id"] == LEGACY_ID:
            self.cfg.settings.update(changed)
        if save_automation:
            profile["auto_enabled"] = enabled

    @staticmethod
    def _name(value):
        name = str(value or "").strip()
        if not (1 <= len(name) <= 64) or any(ord(c) < 32 for c in name):
            raise ValueError("название профиля: от 1 до 64 символов, без переносов строк")
        return name

    def _can_change(self):
        if self.is_busy():
            raise ValueError("агент уже работает — дождитесь окончания анализа")

    def create(self, name, preset="anthropic"):
        self._can_change()
        name = self._name(name)
        if preset not in PRESETS:
            raise ValueError("неизвестный тип ИИ-провайдера")
        saved = self._ensure()
        if len(saved) >= MAX_PROFILES:
            raise ValueError("можно сохранить не больше 12 ИИ-профилей")
        if any(p["name"].casefold() == name.casefold() for p in saved):
            raise ValueError("профиль с таким названием уже существует")
        spec = PRESETS[preset]
        if spec["format"] == "anthropic":
            model_defaults = {k: self.cfg.settings.get(k, self.defaults[k]) for k in MODEL_FIELDS}
        else:
            model_defaults = {k: "" for k in MODEL_FIELDS}
        p = {"id": "p_" + uuid.uuid4().hex[:16], "name": name, "preset": preset,
             "format": spec["format"], "base_url": spec["base_url"],
             "auto_enabled": False, "models": model_defaults}
        saved.append(p)
        if len(saved) == 1:
            self.cfg.settings["ai_active_profile"] = p["id"]
        self.cfg.save()
        return p["id"]

    def select(self, pid):
        self._can_change()
        if not any(p["id"] == pid for p in self.all()):
            raise ValueError("профиль ИИ не найден")
        if pid != self.active_id():
            self._ensure()
            self.cfg.settings["ai_active_profile"] = pid
            self.cfg.save()

    def rename(self, pid, name):
        self._can_change()
        name = self._name(name)
        saved = self._ensure()
        p = next((p for p in saved if p["id"] == pid), None)
        if p is None:
            raise ValueError("профиль ИИ не найден")
        if any(other["id"] != pid and other["name"].casefold() == name.casefold() for other in saved):
            raise ValueError("профиль с таким названием уже существует")
        p["name"] = name
        self.cfg.save()

    def configure(self, pid, values):
        """Обновляем весь набор атомарно: сначала валидируем, потом сохраняем."""
        self._can_change()
        if pid != self.active_id():
            raise ValueError("сначала активируйте профиль")
        if pid == LEGACY_ID:
            raise ValueError("у исходного Claude нельзя менять API: он сохраняет рабочие настройки")
        saved = self._ensure()
        p = next((p for p in saved if p["id"] == pid), None)
        if p is None:
            raise ValueError("профиль ИИ не найден")
        fmt = str(values.get("format", p.get("format", "anthropic")))
        if fmt not in FORMATS:
            raise ValueError("неизвестный формат API")
        fallback_url = PRESETS.get(p.get("preset", "anthropic"), PRESETS["anthropic"])["base_url"]
        base_url = validated_base_url(values.get("base_url", p.get("base_url") or fallback_url))
        no_auth = bool(values.get("no_auth", p.get("no_auth", False)))
        if no_auth and not loopback_address(base_url):
            raise ValueError("без ключа разрешён только API на localhost")
        chosen = {}
        for k in MODEL_FIELDS:
            m = str(values.get(k, p.get("models", {}).get(k, "")) or "").strip()
            if m:
                model_name(m)
            chosen[k] = m
        price_inputs = [values.get("price_input", ""), values.get("price_output", ""),
                        values.get("price_cached", "")]
        if all(str(v).strip() == "" for v in price_inputs):
            pricing = None
        else:
            if not all(str(v).strip() != "" for v in price_inputs[:2]):
                raise ValueError("для расчёта цены нужны тарифы входных и выходных токенов")
            pricing = {"input": price_value(price_inputs[0]), "output": price_value(price_inputs[1])}
            if str(price_inputs[2]).strip():
                pricing["cached"] = price_value(price_inputs[2])
        # Адрес и протокол определяют получателя данных и тариф. При переходе
        # на другой API прежняя цена больше не заслуживает доверия.
        target_changed = (fmt != p.get("format", "anthropic") or
                          base_url != p.get("base_url", ""))
        prices = {} if target_changed else self._price_map(p)
        if pricing is not None:
            manual = chosen.get("ai_model_manual")
            if not manual:
                raise ValueError("для сохранения тарифа укажите модель ручного анализа")
            prices[manual] = pricing
        elif "price_input" in values or "price_output" in values or "price_cached" in values:
            manual = chosen.get("ai_model_manual")
            if manual:
                prices.pop(manual, None)
        # Безопасное умолчание: новый адрес/протокол требует отдельного
        # подтверждения тарифов и нового явного включения расписания.
        auto_enabled = False if target_changed else bool(values.get("auto_enabled", p.get("auto_enabled", False)))
        if auto_enabled:
            self._require_auto_prices(chosen, prices)
        p.update({"format": fmt, "base_url": base_url, "no_auth": no_auth,
                  "auto_enabled": auto_enabled, "models": chosen,
                  "model_pricing": prices})
        p.pop("pricing", None)
        self.cfg.save()

    @staticmethod
    def _require_auto_prices(models, prices):
        if any(models.get(k) not in prices for k in ("ai_model_daily", "ai_model_alarm")):
            raise ValueError("для автоматических запусков задайте тариф каждой модели ежедневного анализа и тревог")

    @staticmethod
    def _price_map(profile):
        if isinstance(profile.get("model_pricing"), dict):
            return dict(profile["model_pricing"])
        # Миграция профилей этапа 2: одно значение тарифа действовало
        # только для моделей, которые уже были указаны в этом профиле.
        old = profile.get("pricing")
        return {m: dict(old) for m in set((profile.get("models") or {}).values()) if m and isinstance(old, dict)}

    def pricing_for(self, model):
        return self._price_map(self.active()).get(model)

    def pricing(self):
        # Для обратной совместимости с кодом этапа 2.
        return self.pricing_for(self.model("ai_model_manual"))

    def set_model_pricing(self, pid, model, values):
        """Тариф для строго одного ID модели; все поля валидируются до записи."""
        self._can_change()
        if pid != self.active_id():
            raise ValueError("сначала выберите нужный активный ИИ-профиль")
        if pid == LEGACY_ID:
            raise ValueError("в исходном Claude используются встроенные тарифы")
        model = model_name(model)
        profile = next((x for x in self._ensure() if x["id"] == pid), None)
        if profile is None:
            raise ValueError("профиль не найден")
        if model not in (profile.get("models") or {}).values():
            raise ValueError("сначала сохраните этот ID модели в настройках подключения")
        values_list = [str(values.get(k, "")).strip() for k in ("price_input", "price_output", "price_cached")]
        prices = self._price_map(profile)
        if all(not v for v in values_list):
            if profile.get("auto_enabled") and model in (
                profile.get("models", {}).get("ai_model_daily"),
                profile.get("models", {}).get("ai_model_alarm")):
                raise ValueError("нельзя убрать тариф модели с включёнными автоматическими запусками")
            prices.pop(model, None)
        else:
            if not values_list[0] or not values_list[1]:
                raise ValueError("укажите оба тарифа: входные и выходные токены")
            rate = {"input": price_value(values_list[0]), "output": price_value(values_list[1])}
            if values_list[2]:
                rate["cached"] = price_value(values_list[2])
            prices[model] = rate
        profile["model_pricing"] = prices
        profile.pop("pricing", None)
        self.cfg.save()

    def auto_enabled(self):
        p = self.active()
        return p.get("id") == LEGACY_ID or bool(p.get("auto_enabled", False))

    def accepts_no_key(self):
        p = self.active()
        return bool(p.get("no_auth")) and loopback_address(p.get("base_url", ""))

    def delete(self, pid):
        self._can_change()
        was_active = pid == self.active_id()
        saved = self._ensure()
        if not any(p["id"] == pid for p in saved):
            raise ValueError("профиль ИИ не найден")
        settings = self.cfg.settings
        previous_active = settings.get("ai_active_profile", LEGACY_ID)
        settings["ai_profiles"] = [p for p in saved if p["id"] != pid]
        if was_active:
            settings["ai_active_profile"] = None
        try:
            self.cfg.save()
        except OSError:
            settings["ai_profiles"] = saved
            if was_active:
                settings["ai_active_profile"] = previous_active
            raise
        for kind in ("key", "proxy"):
            self.cfg.set_pw(self._slot(kind, pid), "")

    @staticmethod
    def _slot(kind, pid):
        if kind not in ("key", "proxy"):
            raise ValueError("неизвестный тип секрета")
        if pid == LEGACY_ID:
            return KEY_SLOT if kind == "key" else PROXY_SLOT
        if not re.fullmatch(r"p_[0-9a-f]{16}", str(pid)):
            raise ValueError("неверный идентификатор профиля")
        return "_ai_%s_%s" % (kind, pid)

    def secret(self, kind):
        pid = self.active_id()
        return (self.cfg.get_pw(self._slot(kind, pid)) or "") if pid else ""

    def set_secret(self, kind, value):
        self._can_change()
        pid = self.active_id()
        if not pid:
            raise ValueError("сначала выберите активный ИИ-профиль")
        return self.cfg.set_pw(self._slot(kind, pid), value)

    def public_state(self):
        return [{
            "id": p["id"], "name": p["name"], "format": p.get("format", "anthropic"),
            "preset": p.get("preset", "anthropic"), "base_url": p.get("base_url", PRESETS["anthropic"]["base_url"]),
            "models": {k: p.get("models", {}).get(k, "") for k in MODEL_FIELDS},
            "pricing": self.pricing_for(p.get("models", {}).get("ai_model_manual", "")) if p["id"] == self.active_id() else self._price_map(p).get(p.get("models", {}).get("ai_model_manual", "")),
            "model_pricing": self._price_map(p), "no_auth": bool(p.get("no_auth")),
            "auto_enabled": p.get("auto_enabled", p["id"] == LEGACY_ID),
            "active": p["id"] == self.active_id(),
            "key": bool(self.cfg.get_pw(self._slot("key", p["id"]))),
            "proxy": bool(self.cfg.get_pw(self._slot("proxy", p["id"]))),
        } for p in self.all()]
