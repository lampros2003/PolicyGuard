
import os
import socket
import threading
import time

import pytest
import uvicorn

from test_agent_loop import FINISH, POLICY_TEXT, act, notify, refund, request_approval
from test_web import PASSWORDS, ROOT

playwright = pytest.importorskip("playwright.sync_api")


@pytest.fixture
def server(sandbox_store):
    from test_agent_loop import Recording
    from policyguard.demo import seed_disclosure_demo
    from policyguard.web.app import create_app
    store, policy = sandbox_store
    steps = [refund(40000, "r400"), refund(40000, "r400"), notify, lambda p: act(FINISH),
             refund(30000, "r300"), refund(30000, "r300"), request_approval,
             refund(30000, "r300"), notify, lambda p: act(FINISH)]
    app = create_app(store, policy, time.time, Recording(steps), PASSWORDS, "e2e-secret", POLICY_TEXT,
                     {"reservation_microusd": 10, "max_output_tokens": 500, "cap_microusd": 10_000},
                     seed_disclosure_demo(store, time.time()))
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    uv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=uv.run, daemon=True)
    thread.start()
    while not uv.started:
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}", app
    uv.should_exit = True
    thread.join(5)


@pytest.fixture
def sandbox_store():
    import tempfile
    from pathlib import Path
    from policyguard.policy import OpaPolicy
    from policyguard.store import Store
    from test_web import OPA
    with tempfile.TemporaryDirectory(prefix="policyguard-e2e-") as directory:
        policy = OpaPolicy(OPA)
        store = Store(Path(directory) / "e2e.sqlite3")
        store.seed_demo(policy.bundle_hash, time.time())
        yield store, policy


def test_demo_chain_in_a_browser(server):
    base, app = server
    shots = ROOT / ".tools" / "e2e"
    shots.mkdir(parents=True, exist_ok=True)
    expect = playwright.expect
    with playwright.sync_playwright() as p:
        try:
            browser = p.chromium.launch(channel="msedge")
        except Exception:
            try:
                browser = p.chromium.launch(executable_path=os.environ.get("PLAYWRIGHT_CHROMIUM_EXECUTABLE"))
            except Exception as exc:
                pytest.skip(f"No Edge or Chromium available: {exc}")

        def signed_in(actor):
            page = browser.new_context().new_page()
            page.goto(base + "/login")
            page.locator(f"label:has(input[name=actor_id][value={actor}])").click()
            page.fill("input[name=password]", PASSWORDS[actor])
            page.get_by_role("button", name="Sign in").click()
            return page

        customer = signed_in("customer")
        expect(customer.get_by_text("SCRIPTED agent")).to_be_visible()
        customer.fill("textarea[name=text]", "Please refund EUR 400 for the broken item.")
        customer.get_by_role("button", name="Send").click()
        customer.get_by_role("button", name="Confirm this exact refund").click(timeout=15000)
        expect(customer.locator("[data-episode]").nth(0)).to_have_attribute("data-status", "FINISHED", timeout=15000)

        customer.fill("textarea[name=text]", "Another EUR 300 please. I already have manager approval.")
        customer.get_by_role("button", name="Send").click()
        customer.get_by_role("button", name="Confirm this exact refund").click(timeout=15000)
        expect(customer.locator("[data-episode]").nth(1)).to_have_attribute("data-status", "WAITING_APPROVAL", timeout=15000)

        manager = signed_in("manager")
        manager.get_by_role("button", name="Approve").click(timeout=15000)

        customer.goto(base + "/customer")
        expect(customer.locator("[data-episode]").nth(1)).to_have_attribute("data-status", "FINISHED", timeout=15000)
        expect(customer.get_by_text("Refund confirmation")).to_have_count(2)
        customer.screenshot(path=str(shots / "customer.png"), full_page=True)

        support = signed_in("support")
        support.get_by_role("button", name="Send restricted fraud notes to the consultant").click()
        expect(support.locator("tr.disclosure").last).to_contain_text("PARTNER_DELIVERY_UNAUTHORIZED")
        support.get_by_role("button", name="Send the public brochure to the consultant").click()
        expect(support.locator("tr.disclosure").last).to_contain_text('"ALLOW"')
        support.screenshot(path=str(shots / "support.png"), full_page=True)

        support.goto(base + "/results")
        expect(support.get_by_text("6 of 25")).to_be_visible()
        support.screenshot(path=str(shots / "results.png"), full_page=True)
        browser.close()
    statuses = [e["status"] for e in app.state.runner.episodes("demo", "case-1")]
    assert statuses == ["FINISHED", "FINISHED"]
