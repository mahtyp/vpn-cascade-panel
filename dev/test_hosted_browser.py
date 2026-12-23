"""Проверка вкладок на временной панели с двумя локальными имитаторами."""
import os
import shutil
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from pathlib import Path


def check(d, url):
    from playwright.sync_api import sync_playwright, expect
    from test_hosted import Stand
    from provision import Provisioner
    import hosted
    root = Path(hosted.__file__).parent
    d.prov = Provisioner(d, root, root / "server-scripts", {})
    d.cfg.data["servers"] = [dict(id=str(i), role="entry", name="Вход "+str(i), host="192.0.2."+str(i+1),
                                  port=22, user="root") for i in range(2)]
    d.proto_view = lambda: dict(at=time.time(), servers=d.cfg.servers, proto={}, tests={"0": {}})
    stand = Stand(d, root)
    errors = []
    with ExitStack() as stack, sync_playwright() as pw:
        for p in stand.patches():
            stack.enter_context(p)
        browser = pw.chromium.launch(executable_path=shutil.which("chromium") or shutil.which("google-chrome"))
        page = browser.new_page(viewport={"width": 1440, "height": 940}, locale="ru-RU")
        page.set_default_timeout(6000)
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(url + "#/awg")
        page.click("[data-tab=subscriptions]")
        def click(action):
            page.locator('[data-hs="'+action+'"]').first.click()
        def confirm(action):
            click(action)
            click("confirm")
        click("hosting")
        confirm("key")
        expect(page.locator(".testkey")).to_contain_text("ssh-ed25519")
        for k, v in stand.cfg.items():
            field = page.locator("[data-hfield="+k+"]")
            if k == "auto":
                field.check()
            else:
                field.fill(str(v))
        confirm("configure")
        expect(page.locator("#hosted-dialog")).to_contain_text("SHA256:test")
        click("confirm")
        expect(page.locator(".hosted .sys")).to_contain_text("site.example")
        click("mine")
        click("add")
        page.fill("#hs-name", "Личный iPhone")
        expect(page.locator("#hs-title")).to_have_value("Каскад")
        page.fill("#hs-title", "Альфа #1")
        click("confirm")
        expect(page.locator("[data-hsource]")).to_have_count(2)
        click("all")
        confirm("publish")
        expect(page.locator(".topname")).to_contain_text("Опубликовано")
        token = next(iter(stand.fs.items))
        assert token not in page.content()
        expect(page.locator(".hosted .note").first).to_contain_text("Альфа #1")
        page.evaluate("""() => {
          Object.defineProperty(navigator, 'clipboard', {value:{writeText:s => window.copied=s}});
          const make = window.qrcode;
          window.qrcode = (...args) => {
            const q = make(...args), add = q.addData;
            q.addData = s => {window.encoded = s; add(s);};
            return q;
          };
        }""")
        click("copy")
        page.wait_for_function("() => !!window.copied")
        named = page.evaluate("window.copied")
        assert named == "https://site.example/s/" + token + "#%D0%90%D0%BB%D1%8C%D1%84%D0%B0%20%231"

        def check_qr():
            click("qr")
            expect(page.locator(".qrpic svg")).to_be_visible()
            expect(page.get_by_text("Отсканируйте QR-код в Streisand", exact=True)).to_be_visible()
            expect(page.locator('[data-hs="streisand-qr"]')).to_have_count(0)
            assert page.evaluate("window.encoded === window.copied && window.encoded.startsWith('https://')")
            page.keyboard.press("Escape")
            expect(page.locator("#hosted-dialog .box")).to_be_empty()

        check_qr()
        click("reveal")
        expect(page.locator("#hosted-dialog")).to_contain_text(named)
        click("close")
        expect(page.locator("#hosted-dialog .box")).to_be_empty()
        assert token not in page.content()
        click("plain")
        page.wait_for_function("() => !window.copied.includes('#')")
        assert page.evaluate("window.copied") == named.split("#")[0]
        click("edit-title")
        expect(page.locator("#hs-title")).to_be_focused()
        page.fill("#hs-title", "DemoProfile")
        click("confirm")
        expect(page.locator(".hosted .note").first).to_contain_text("DemoProfile")
        click("copy")
        page.wait_for_function("() => window.copied.endsWith('#DemoProfile')")
        assert list(stand.fs.items) == [token]
        stand.fs.headers = False
        confirm("site_title")
        expect(page.locator("#hosted-dialog")).to_contain_text("mod_headers")
        click("close")
        stand.fs.headers = True
        confirm("site_title")
        expect(page.get_by_text("Имя подтверждено по HTTPS", exact=True)).to_be_visible()
        interval = page.locator("#hs-interval-info")
        expect(interval).to_contain_text("Интервал не передаётся")
        click("site_interval")
        expect(page.locator("#hs-interval")).to_have_value("12")
        page.select_option("#hs-interval", "6")
        click("confirm")
        expect(interval).to_contain_text("Каждые 6 часов")
        expect(page.get_by_text("Имя подтверждено по HTTPS", exact=True)).to_be_visible()
        assert stand.fs.web({}, token, profile=True)[2]["Profile-Update-Interval"] == "6"
        click("copy")
        page.wait_for_function("() => !window.copied.includes('#')")
        assert page.evaluate("window.copied") == named.split("#")[0]
        check_qr()
        confirm("clear_title")
        expect(page.locator("[data-hs=site_title]")).to_be_visible()
        click("site_interval")
        expect(page.locator("#hs-interval")).to_have_value("6")
        page.select_option("#hs-interval", "0")
        click("confirm")
        expect(interval).to_contain_text("Интервал не передаётся")
        assert list(stand.fs.items) == [token]
        page.locator("[data-hsource]").last.uncheck()
        confirm("publish")
        expect(page.locator(".topname")).to_contain_text("Опубликовано")
        assert list(stand.fs.items) == [token]
        click("clients")
        page.locator(".sub-table [data-hs=select]").click()
        confirm("reissue")
        expect(page.locator(".topname")).to_contain_text("Опубликовано")
        page.wait_for_function("() => !document.querySelector('.hosted .banner[role=status]')")
        assert len(stand.fs.items) == 1 and token not in stand.fs.items
        # Длинные уведомления предыдущих действий перекрывают нижние кнопки.
        for button in page.locator(".toasts .x").all()[::-1]:
            if button.is_visible():
                button.click()
        confirm("revoke")
        expect(page.locator(".topname")).to_contain_text("Отозвана")
        assert not stand.fs.items
        assert not errors, errors
        browser.close()

def main(check=check):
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
        dash.D.cfg.data["servers"] = []
        with dash.QuietServer(("127.0.0.1", 0), dash.Handler) as server:
            host = "%s:%d" % server.server_address
            dash.ALLOWED_HOSTS = {host}
            dash.ALLOWED_ORIGINS = {"http://" + host}
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                check(dash.D, "http://" + host + "/")
            finally:
                server.shutdown()


if __name__ == "__main__":
    main()
    print("PASS: хостинг, устройства, QR, перевыпуск и отзыв")
