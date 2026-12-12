"""Chromium: создаём Ollama-профиль без ключа, затем настраиваем OpenAI API."""


def create(page, preset, name):
    from playwright.sync_api import expect
    page.locator("#ai-profile-preset").select_option(preset)
    page.locator("#ai-profile-name").fill(name)
    # Фоновое обновление интерфейса не должно сбрасывать тип провайдера и имя.
    page.locator("#main h1").click()
    page.evaluate("renderAi()")
    expect(page.locator("#ai-profile-preset")).to_have_value(preset)
    expect(page.locator("#ai-profile-name")).to_have_value(name)
    page.locator('[data-act="ai-profile-add"]').click()
    button = page.locator('[data-act="ai-profile-select"]').filter(has_text=name)
    expect(button).to_be_visible(timeout=12000)
    identifier = button.get_attribute("data-id")
    button.click()
    expect(page.locator('[data-act="ai-profile-select"][data-id="%s"]' % identifier)).to_contain_text("✓", timeout=12000)
    return identifier


def check(page):
    from playwright.sync_api import expect
    expect(page.locator("#main h1")).to_have_text("Аналитика", timeout=40000)
    page.get_by_role("tab", name="ИИ и расходы").click()

    ollama = create(page, "ollama", "Демо Ollama")
    expect(page.locator("#ai-base-url")).to_have_value("http://127.0.0.1:11434/v1")
    expect(page.locator("#ai-format")).to_have_value("chat")
    page.locator("#ai-profile-model").fill("llama3.2")
    page.locator("#ai-m-daily").fill("llama3.2")
    page.locator("#ai-m-alarm").fill("llama3.2")
    page.locator("#ai-no-auth").check()
    expect(page.locator("#ai-auto-enable")).not_to_be_checked()
    page.locator('[data-act="ai-profile-save"]').click()
    expect(page.locator("#ai-profile-model")).to_have_value("llama3.2", timeout=12000)
    expect(page.locator("#ai-model")).to_have_value("llama3.2")
    page.locator("#ai-price-in").fill("0")
    page.locator("#ai-price-out").fill("0")
    page.locator('[data-act="ai-price-save"]').click()
    page.wait_for_function("() => !!S.ai.price_known")
    page.reload(wait_until="domcontentloaded")
    page.get_by_role("tab", name="ИИ и расходы").click()
    expect(page.locator("#ai-price-in")).to_have_value("0")
    expect(page.locator("#ai-price-out")).to_have_value("0")
    expect(page.locator("#ai-panel-work")).not_to_contain_text("Добавьте ключ API")
    expect(page.locator("#ai-panel-settings")).to_contain_text("Без ключа")
    expect(page.locator('[data-act="ai-key-clear"]')).to_have_count(0)
    print("PASS: Ollama, localhost без ключа, индивидуальная модель и бесплатный тариф")

    page.locator('[data-act="ai-profile-select"][data-id="anthropic"]').click()
    openai = create(page, "openai", "Демо OpenAI")
    expect(page.locator("#ai-format")).to_have_value("responses")
    expect(page.locator("#ai-base-url")).to_have_value("https://api.openai.com/v1")
    page.locator("#ai-profile-model").fill("my-response-model")
    page.locator("#ai-m-daily").fill("my-response-model")
    page.locator("#ai-m-alarm").fill("my-response-model")
    page.locator('[data-act="ai-profile-save"]').click()
    expect(page.locator("#ai-profile-model")).to_have_value("my-response-model", timeout=12000)
    expect(page.locator("#ai-model")).to_have_value("my-response-model")
    page.locator("#ai-price-in").fill("2")
    page.locator("#ai-price-out").fill("8")
    page.locator('[data-act="ai-price-save"]').click()
    page.wait_for_function("() => !!S.ai.price_known")
    page.reload(wait_until="domcontentloaded")
    page.get_by_role("tab", name="ИИ и расходы").click()
    expect(page.locator("#ai-price-in")).to_have_value("2")
    expect(page.locator("#ai-price-out")).to_have_value("8")
    assert openai != ollama
    print("PASS: OpenAI Responses, URL, model id and token tariffs")

    # Изначальный Claude остаётся доступен, с прежним списком моделей.
    page.locator('[data-act="ai-profile-select"][data-id="anthropic"]').click()
    expect(page.locator("#ai-model")).to_have_count(1)
    expect(page.locator("#ai-model")).to_have_js_property("tagName", "SELECT")
