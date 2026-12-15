#!/usr/bin/env python3
"""Чистый первый запуск в временном каталоге без servers.json и каких-либо настоящих VPS."""
import json
import os
import secrets
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parent.parent
PORT = 8791


def check_ai_browser():
    """На временной панели с отключённым системным хранилищем и имитатором API."""
    import threading
    from http.server import ThreadingHTTPServer
    from playwright.sync_api import sync_playwright, expect
    from fake_ai_api import FakeAIHandler
    import test_ai_profiles_browser as profiles
    import test_ai_providers_browser as providers
    import test_ai_diagnostics_browser as diagnostics

    with ThreadingHTTPServer(("127.0.0.1", 0), FakeAIHandler) as api, sync_playwright() as pw:
        threading.Thread(target=api.serve_forever, daemon=True).start()
        try:
            chrome = shutil.which("google-chrome") or shutil.which("chromium")
            browser = pw.chromium.launch(executable_path=chrome, headless=True)
            errors = []
            url = "http://127.0.0.1:%d/#/ai" % PORT
            for scenario in (profiles, providers, diagnostics):
                page = browser.new_page(viewport={"width": 1366, "height": 900}, locale="ru-RU")
                page.on("pageerror", lambda error: errors.append(str(error)[:200]))
                page.goto(url, wait_until="domcontentloaded")
                if scenario is diagnostics:
                    scenario.check(page, "http://127.0.0.1:%d/v1" % api.server_port)
                else:
                    scenario.check(page)
                page.close()
            assert len(FakeAIHandler.requests) == 3
            # После удаления последнего профиля Claude не должен создаться снова.
            page = browser.new_page()
            page.on("pageerror", lambda error: errors.append(str(error)[:200]))
            page.on("dialog", lambda dialog: dialog.accept())
            page.goto(url)
            page.get_by_role("tab", name="ИИ и расходы").click()
            buttons = page.locator('[data-act="ai-profile-delete"]')
            expect(buttons).to_have_count(4)
            for left in range(3, -1, -1):
                buttons.first.click()
                expect(buttons).to_have_count(left)
            page.reload()
            expect(page.locator("#ai-active-profile")).to_have_text("Профиль не выбран")
            page.get_by_role("tab", name="ИИ и расходы").click()
            expect(buttons).to_have_count(0)
            expect(page.locator("#ai-key")).to_have_count(0)
            page.locator("#ai-profile-preset").select_option("openai")
            page.locator("#ai-profile-name").fill("Новый профиль")
            page.locator('[data-act="ai-profile-add"]').click()
            expect(page.locator("#ai-active-profile")).to_have_text("Новый профиль")
            expect(page.locator("#ai-key")).to_have_value("")
            assert not errors, errors
            browser.close()
            print("PASS: удаление исходного и последнего профилей, перезагрузка и повторное создание")
        finally:
            api.shutdown()


def main():
    with tempfile.TemporaryDirectory(prefix="vpn-public-fresh-") as tmp:
        dest = Path(tmp) / "app"
        dest.mkdir()
        raw = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT)
        for path in (p.decode() for p in raw.split(b"\0") if p):
            if path.startswith(("dev/", ".github/")) or path.startswith(".git"):
                continue
            src = ROOT / path
            if not src.is_file():
                continue
            dst = dest / path
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
        assert not (dest / "servers.json").exists(), "Конфигурация уже существует"
        env = dict(os.environ, DASH_NO_BROWSER="1", DASH_PORT=str(PORT),
                   PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8", VPN_DASH_STAND="1")
        command = [sys.executable, "-u", "dash.py"]
        browser_test = "--ai-browser" in sys.argv
        if browser_test:
            # Не изменять учётные данные пользователя даже при локальном запуске тестов.
            marker = secrets.token_hex(16)
            command = [sys.executable, "-u", "-c",
                       "import dash; dash.keyring = None; dash.BOOT_ID = %r; dash.main()" % marker]
        proc = subprocess.Popen(command,
                                cwd=dest, env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, encoding="utf-8", errors="replace")
        try:
            for _ in range(45):
                if proc.poll() is not None:
                    raise RuntimeError("Панель завершилась до открытия HTTP: " +
                                       proc.stdout.read()[-1200:])
                try:
                    with urlopen("http://127.0.0.1:%d/api/state" % PORT,
                                 timeout=2) as response:
                        state = json.load(response)
                    break
                except (OSError, ValueError):
                    time.sleep(0.2)
            else:
                raise RuntimeError("HTTP не ответил после чистого запуска")
            assert state.get("servers") == [], "Должен быть пустой список серверов"
            assert state["ai"]["active_profile"] == "anthropic"
            assert len(state["ai"]["profiles"]) == 1
            assert isinstance(state.get("schema"), list), "Нет формы настроек"
            with urlopen("http://127.0.0.1:%d/" % PORT, timeout=3) as response:
                html = response.read().decode("utf-8")
            assert '<main id="main">' in html, "Нет страницы панели"
            print("PASS: чистая панель без servers.json, пустые серверы, настройки и HTML")
            if browser_test:
                if state["boot"] != marker:
                    raise RuntimeError("На тестовом порту уже работает другая панель")
                check_ai_browser()
                subprocess.run([sys.executable, str(ROOT / "dev" / "test_ai_remote_browser.py")], check=True)
        finally:
            proc.terminate()
            try:
                proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()

if __name__ == "__main__":
    main()
