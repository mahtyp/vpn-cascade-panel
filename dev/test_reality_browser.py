"""Качество → смена SNI. Изолированная панель с временной SQLite и имитатором хостинга."""
import base64
import shutil
import time
from unittest.mock import patch

from test_hosted_browser import main


def check(d, url):
    from pathlib import Path
    from playwright.sync_api import sync_playwright, expect
    from provision import Provisioner
    from test_hosted import Stand
    from test_reality import database, summary, SITE, IP
    import hosted
    import neighbors
    import reality

    root = Path(hosted.__file__).parent
    d.prov = Provisioner(d, root, root / "server-scripts", {})
    d.cfg.data["servers"] = [dict(id="0", role="entry", name="Вход", host="192.0.2.1", port=22, user="root"),
                             dict(id="1", role="exit", name="Выход", host="192.0.2.2", port=22, user="root")]
    d.nb = {"0":summary(), "1":summary()}
    stand = Stand(d, root)
    path = root / "server.db"
    database(path)
    writes = []
    def ssh(srv, cmd, stdin, **kwargs):
        import contextlib
        import io
        assert srv["id"] == "0" and not kwargs["retry"] and stdin.startswith(reality.WORKER)
        stub = ("\nDB = %r\ncheck_service = lambda:None\nverify_site = lambda *a:None\nrestart = lambda *a:writes.append(a[:2])\n" % path.as_uri())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            exec(stdin.replace(reality.WORKER, reality.WORKER+stub), dict(writes=writes))
        return 0, out.getvalue(), ""
    def status(sid):
        mask = dict(port=443, names=[SITE], sni=SITE, ip=IP, ok=True, tls="TLSv1.3", alpn="h2")
        d.status[sid] = dict(at=time.time(), ok=True, data=dict(entry=dict(mask=[mask])))
    def export(d, srv, op, **args):
        reply = stand.call(d, srv, op, **args)
        if op == "export" and writes:
            data = base64.b64decode(reply["body"]).replace(b"#A", b"&sni="+SITE.encode()+b"#A")
            reply["body"] = base64.b64encode(data).decode()
        return reply
    from contextlib import ExitStack
    import subscriptions
    with ExitStack() as stack, sync_playwright() as pw:
        for p in stand.patches():
            stack.enter_context(p)
        stack.enter_context(patch.object(subscriptions, "call", export))
        stack.enter_context(patch.object(neighbors, "public_ip", side_effect=lambda h:h))
        d.ssh.run = ssh
        d.check_server = status
        def do(action, **kw):
            state = hosted.load()
            return hosted.handle(d, dict(action=action, version=state["version"], confirm=True, **kw), True)
        do("key")
        fp = do("configure", config=stand.cfg)["fingerprint"]
        do("configure", config=stand.cfg, fingerprint=fp)
        device = do("add", name="Телевизор", app="v2rayNG")["data"]["devices"][0]
        do("publish", id=device["id"], keys=["0:1"], revisions={"0:1":subscriptions.scan(d)[1]["0:1"]["rev"]})
        token = next(iter(stand.fs.items))
        errors = []
        browser = pw.chromium.launch(executable_path=shutil.which("chromium") or shutil.which("google-chrome"))
        page = browser.new_page(viewport={"width":1440, "height":940}, locale="ru-RU")
        page.set_default_timeout(7000)
        page.on("pageerror", lambda e:errors.append(str(e)))
        page.goto(url + "#/addr")
        button = page.locator("[data-act=sni-plan]")
        expect(button).to_have_count(1)
        expect(page.locator("#addr-0 .nb-t tbody tr").first).to_contain_text(SITE)
        page.click("#addr-0 details summary")
        expect(page.locator("#addr-0 details")).to_contain_text("нет TLS 1.3")
        button.click()
        expect(page.locator("#sni-publish")).to_be_checked()
        page.select_option("#sni-port", "1")
        expect(page.locator("#sni-publish")).to_have_count(0)
        page.click("#sni-modal [data-act=sni-close]")
        assert not writes
        button.click()
        expect(page.locator("#sni-details")).to_contain_text("Телевизор")
        page.click("#sni-start")
        expect(page.locator("#job-body")).to_contain_text("Опубликовано 1 из 1")
        assert writes == [("in-1",443)]
        assert list(stand.fs.items) == [token]
        assert ("sni="+SITE).encode() in base64.b64decode(stand.fs.items[token])
        page.click("#job-modal [data-act=close-job]")
        expect(page.locator("#addr-0 .nb-t").first).to_contain_text("SNI · 443")
        expect(page.locator("#addr-0")).not_to_contain_text("маскируется под old.example.org")
        button.click()
        expect(page.locator("#sni-start")).to_be_disabled()
        expect(page.locator("#sni-details")).to_contain_text("Уже используется")
        assert "test-private" not in page.content()
        assert not errors, errors
        browser.close()


if __name__ == "__main__":
    main(check)
    print("PASS: подходящие соседи, выбор входящего, смена SNI, публикация")
