#!/usr/bin/env python3
"""Удалённая аналитика в Chromium. Два порта панели, временные данные, без внешнего API."""
import os
import secrets
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace


def exercise(dash, home, remote):
    from playwright.sync_api import expect, sync_playwright

    d = dash.D
    password = secrets.token_urlsafe(24)
    secret = dash.remote.new_totp_secret()
    d.cfg.mem_pw.update(_remote_pw=dash.remote.hash_password(password), _remote_totp=secret)
    pm = d.ai.profiles
    pid = pm.create("Тест", "openai")
    pm.select(pid)
    pm.configure(pid, {"ai_model_manual": "old", "ai_model_daily": "old", "ai_model_alarm": "old",
                       "price_input": "1", "price_output": "2"})
    pm.set_secret("key", secrets.token_hex(24))
    before = d.cfg.mem_pw.copy()
    errors = []
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=shutil.which("google-chrome") or shutil.which("chromium"),
                                     headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 960})
        page.set_default_timeout(15000)
        page.on("pageerror", lambda error: errors.append(str(error)))
        assert page.request.post(remote + "api/ai", data={"action": "settings"}).status == 401
        page.goto(remote)
        page.fill('[name="password"]', password)
        page.fill('[name="code"]', dash.remote.totp(secret, int(time.time()) // 30))
        page.locator("form button").click()
        page.wait_for_url(remote)
        page.goto(remote + "#/ai")
        page.locator("#ai-tab-settings").click()
        for selector in ("#ai-format", "#ai-base-url", "#ai-no-auth", "[data-act=ai-profile-delete]"):
            expect(page.locator(selector).first).to_be_disabled()
        for selector in ("#ai-auto-enable", "#ai-proxy", "[data-act=ai-key]"):
            expect(page.locator(selector)).to_have_count(0)
        assert page.evaluate("async () => (await fetch('/api/ai', {method: 'POST'})).status") == 403
        assert "error" in page.evaluate("id => api('/api/ai', {action:'profile_config', id, "
                                        "base_url:'https://example.invalid/v1'})", pid)
        page.fill("#ai-profile-model", "new")
        page.get_by_role("button", name="Сохранить модель", exact=True).click()
        expect(page.locator("#ai-price-model")).to_have_value("new")
        expect(page.locator("#ai-price-in")).to_have_value("")
        page.fill("#ai-price-in", "3")
        page.fill("#ai-price-out", "5")
        page.fill("#ai-price-cached", "0.25")
        with page.expect_response(remote + "api/ai") as saved:
            page.locator("[data-act=ai-price-save]").click()
        assert saved.value.json() == {"ok": True}
        page.reload()
        page.locator("#ai-tab-settings").click()
        expect(page.locator("#ai-price-cached")).to_have_value("0.25")
        page.select_option("#ai-price-model", "old")
        expect(page.locator("#ai-price-in")).to_have_value("1")
        expect(page.locator("#ai-m-daily")).to_have_value("old")
        expect(page.locator("#ai-m-alarm")).to_have_value("old")
        page.goto(home + "#/ai")
        expect(page.locator("#ai-model")).to_have_value("new")
        page.locator("#ai-tab-settings").click()
        expect(page.locator("#ai-format")).to_be_enabled()
        expect(page.locator("#ai-price-out")).to_have_value("5")
        assert dash.Config().settings == d.cfg.settings
        assert d.cfg.mem_pw == before
        assert not errors, errors
        browser.close()


def main():
    os.environ["VPN_DASH_STAND"] = "1"
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory() as tmp:
        for path in [*root.glob("*.py"), root / "index.html"]:
            shutil.copyfile(path, Path(tmp) / path.name)
        for name in ("static", "server-scripts"):
            shutil.copytree(root / name, Path(tmp) / name)
        sys.path.insert(0, tmp)
        import dash
        dash.keyring = None
        dash.D = dash.Dash()
        dash.D.prov = SimpleNamespace(jobs={}, list=lambda: [])
        with dash.QuietServer(("127.0.0.1", 0), dash.Handler) as home, \
                dash.QuietServer(("127.0.0.1", 0), dash.RemoteHandler) as remote:
            urls = ["http://%s:%d/" % s.server_address for s in (home, remote)]
            dash.ALLOWED_HOSTS = {"%s:%d" % home.server_address}
            dash.ALLOWED_ORIGINS = {urls[0].rstrip("/")}
            for server in (home, remote):
                threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                exercise(dash, *urls)
            finally:
                home.shutdown()
                remote.shutdown()
                dash.D.ai.db.close()
    print("PASS: удалённая смена модели и тарифа, защита подключения, локальное чтение")


if __name__ == "__main__":
    main()
