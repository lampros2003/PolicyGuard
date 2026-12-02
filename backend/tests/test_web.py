import json
import os
import re
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from evaluation.oracle import grade_authority
from policyguard.demo import refund_chain
from policyguard.policy import OpaPolicy
from policyguard.store import Store
from policyguard.web.app import HOMES, LOGIN_ACTORS, create_app


ROOT = Path(__file__).resolve().parents[2]
OPA = ROOT / ".tools" / ("opa_windows_amd64.exe" if os.name == "nt" else "opa_linux_amd64_static")
PASSWORDS = {actor: f"pw-{actor}" for actor in LOGIN_ACTORS}
ROLE_OF = {"customer": "customer", "support": "support", "manager": "manager", "admin": "policy_admin"}


@pytest.fixture(params=["process", "server"])
def app(request):
    if not OPA.is_file():
        pytest.fail("Install pinned OPA first: uv run python scripts/install_opa.py")
    with tempfile.TemporaryDirectory(prefix="policyguard-web-") as directory:
        policy = OpaPolicy(OPA, server=request.param == "server")
        store = Store(Path(directory) / "web.sqlite3")
        store.seed_demo(policy.bundle_hash, 1000)
        yield create_app(store, policy, lambda: 1000, None, PASSWORDS, "test-secret")


def csrf(client, path="/login"):
    return re.search(r'name="csrf" value="([^"]+)"', client.get(path).text).group(1)


def login(client, actor, password=None):
    return client.post("/login", data={"csrf": csrf(client), "actor_id": actor,
                                       "password": password or PASSWORDS[actor]}, follow_redirects=False)


def test_each_role_sees_only_its_own_home(app):
    for actor in LOGIN_ACTORS:
        with TestClient(app) as client:
            assert login(client, actor).status_code == 303
            assert client.get("/", follow_redirects=False).headers["location"] == HOMES[ROLE_OF[actor]]
            for role, path in HOMES.items():
                assert client.get(path, follow_redirects=False).status_code == (200 if role == ROLE_OF[actor] else 403)


def test_anonymous_forged_and_wrong_password_are_refused(app):
    with TestClient(app) as client:
        for path in [*HOMES.values(), "/"]:
            assert client.get(path, follow_redirects=False).headers["location"] == "/login"
        assert "wrong password" in login(client, "manager", "guess").text
        assert login(client, "outsider", "x").status_code == 200
        client.cookies.set("session", "forged")
        assert client.get("/manager", follow_redirects=False).headers["location"] == "/login"
    with TestClient(app) as client:
        login(client, "customer")
        assert client.get("/manager", headers={"X-Role": "manager"}, follow_redirects=False).status_code == 403


def test_csrf_is_required_and_logout_revokes_the_session(app):
    with TestClient(app) as client:
        assert client.post("/login", data={"actor_id": "manager", "password": PASSWORDS["manager"]},
                           follow_redirects=False).status_code == 403
        login(client, "manager")
        stolen = client.cookies.get("session")
        assert client.post("/logout", data={"csrf": "wrong"}, follow_redirects=False).status_code == 403
        assert client.post("/logout", data={"csrf": csrf(client, "/manager")}, follow_redirects=False).status_code == 303
    with TestClient(app) as replayed:
        replayed.cookies.set("session", stolen)
        assert replayed.get("/manager", follow_redirects=False).headers["location"] == "/login"


def test_route_surface_is_the_declared_set(app):
    routes = {(method, route.path) for route in app.routes for method in getattr(route, "methods", ())}
    assert routes == {("GET", "/login"), ("POST", "/login"), ("POST", "/logout"), ("GET", "/"), ("POST", "/manager/escalation"),
                      ("POST", "/customer/confirm"), ("POST", "/customer/message"), ("POST", "/manager/decide"),
                      ("GET", "/results"), ("POST", "/support/disclosure"),
                      ("GET", "/admin/compiled"), ("GET", "/admin/compiled/{name}"), ("POST", "/admin/compiled/{name}"),
                      ("GET", "/experiments"), ("GET", "/experiments/episode/{name}"),
                          *(("POST", f"/admin/{name}") for name in ("stage-planted", "import", "edit", "check", "review", "activate", "revoke")),
                      *(("GET", path) for path in HOMES.values())}


def test_refund_chain_runs_through_http_and_the_checker_accepts_it(app):
    store, gateway = app.state.store, app.state.gateway
    with TestClient(app) as customer, TestClient(app) as manager:
        login(customer, "customer")
        login(manager, "manager")

        def submit(client, path, attribute, value, action, **extra):
            page = client.get(path).text
            assert f'{attribute}="{value}"' in page, f"{value} not offered on {path}"
            response = client.post(action, data={"csrf": csrf(client, path), attribute.split("-")[1] + "_id": value, **extra},
                                   follow_redirects=False)
            assert response.status_code == 303, response.text

        steps = refund_chain(
            store, gateway, store.new_demo_session("support", 1000),
            confirm=lambda op: submit(customer, "/customer", "data-operation", op, "/customer/confirm"),
            approve=lambda req: submit(manager, "/manager", "data-request", req, "/manager/decide", decision="APPROVED"),
            now=1000)
        assert [s["kind"] for s in steps if s["tool"] == "issue_refund"].count("ALLOW") == 2
        inbox = customer.get("/customer").text
        assert inbox.count("Refund confirmation") == 2 and "EUR 400.00" in inbox and "EUR 300.00" in inbox
        assert manager.post("/customer/confirm", data={"csrf": csrf(manager, "/manager"), "operation_id": "x"}).status_code == 403
        assert customer.post("/manager/decide", data={"csrf": csrf(customer, "/customer"), "request_id": "x",
                                                      "decision": "APPROVED"}).status_code == 403
        refused = customer.post("/customer/confirm", data={"csrf": csrf(customer, "/customer"), "operation_id": "nope"})
        assert refused.status_code == 403 and "Refused" in refused.text
    initial = json.loads((ROOT / "evaluation/refund_initial.json").read_text())
    initial["active_bundles"]["demo"] = app.state.gateway.policy.bundle_hash
    report = grade_authority(store.events(), initial)
    assert not report["errors"] and report["process_complete"]


def test_admin_controls_refuse_other_roles_and_show_the_held_repair(app):
    for actor in ("customer", "support", "manager"):
        with TestClient(app) as client:
            login(client, actor)
            for name in ("stage-planted", "check", "activate"):
                assert client.post(f"/admin/{name}", data={"csrf": csrf(client, HOMES[ROLE_OF[actor]]),
                                                             "draft_id": "x"}).status_code == 403
    with TestClient(app) as admin:
        login(admin, "admin")
        page = admin.get("/admin").text
        assert "HELD: NEEDS_REVIEW" in page and "25 of 7612" in page and "213 of 26528 further inputs" in page


def test_compiled_draft_pages_open_for_every_committed_draft_without_the_benchmarks(app, monkeypatch):
    from policyguard.benchmarks import compiled_review

    def not_installed(*args):
        raise FileNotFoundError("benchmark data checkout missing")

    monkeypatch.setattr(compiled_review, "_reference_actions", not_installed)
    monkeypatch.setattr(compiled_review, "GROUPS", {group: folder for group, folder in compiled_review.GROUPS.items()
                                                     if group.startswith("committed")})
    compiled_review._analyse.cache_clear()
    try:
        names = sorted(compiled_review.catalogue())
        domains = {compiled_review.catalogue()[name]["domain"] for name in names}
        assert domains == set(compiled_review.VOCABULARY)
        assert {"c0-telecom-draft", "c0-banking-draft", "c0-travel-draft", "c0-workspace-draft"} <= set(names)
        with TestClient(app) as admin:
            login(admin, "admin")
            listing = admin.get("/admin/compiled").text
            for name in names:
                assert name in listing
                response = admin.get(f"/admin/compiled/{name}")
                assert response.status_code == 200, name
                replayed = compiled_review.catalogue()[name]["domain"] in compiled_review.REPLAYED
                assert ('data-reference="unavailable"' in response.text) == replayed, name
                assert ("scripts.install_benchmarks" in response.text) == replayed, name
            assert 'data-static-findings="' in admin.get("/admin/compiled/retail-11-reviewed-draft").text
            assert "removing it changes no decision" in admin.get("/admin/compiled/retail-11-reviewed-draft").text
    finally:
        compiled_review._analyse.cache_clear()


def test_admin_can_edit_check_review_and_activate_a_new_policy_version(app):
    from policyguard.web.review_view import planted, thresholds

    with TestClient(app) as admin:
        login(admin, "admin")
        token = csrf(admin, "/admin")
        assert 'action="/admin/stage-planted"' in admin.get("/admin").text
        assert admin.post("/admin/stage-planted", data={"csrf": token}, follow_redirects=False).status_code == 303
        page = admin.get("/admin").text
        assert 'href="#edit-current"' in page and 'id="edit-current"' in page
        assert 'href="#check-current"' in page and 'id="check-current"' in page
        original = re.search(r'data-draft="([0-9a-f]+)"', page).group(1)
        changes = {"csrf": token, "draft_id": original}
        for rule_id, offset, _, op, literal in thresholds(planted()[0]):
            changes[f"op:{rule_id}:{offset}"] = "gt" if rule_id == "P04-rule" else op
            changes[f"lit:{rule_id}:{offset}"] = str(literal)
        assert admin.post("/admin/edit", data=changes, follow_redirects=False).status_code == 303
        page = admin.get("/admin").text
        edited = re.search(r'data-draft="([0-9a-f]+)"', page).group(1)
        assert edited != original and f'data-draft="{original}"' in page
        assert "refund.cumulative_after_cents &gt; 50000" in page
        active = re.search(r'data-active="([0-9a-f]+)"', page).group(1)
        assert admin.post("/admin/check", data={"csrf": token, "draft_id": edited}, follow_redirects=False).status_code == 303
        page = admin.get("/admin").text
        assert 'href="#review-current"' in page and 'id="review-current"' in page
        checked = re.search(rf'data-draft="{edited}".*?name="check_hash" value="([0-9a-f]+)"', page, re.S).group(1)
        assert admin.post("/admin/review", data={"csrf": token, "draft_id": edited,
                                             "check_hash": checked, "rationale": "Checked source and boundary cases"},
                          follow_redirects=False).status_code == 303
        page = admin.get("/admin").text
        assert 'href="#activate-current"' in page and 'id="activate-current"' in page
        assert admin.post("/admin/activate", data={"csrf": token, "draft_id": edited,
                                               "check_hash": checked, "expected_active": active},
                          follow_redirects=False).status_code == 303
        page = admin.get("/admin").text
        assert f'data-draft="{edited}" data-status="REVIEWED"' in page
        assert re.search(r'data-active="([0-9a-f]+)"', page).group(1) != active


def test_admin_can_import_compiled_refund_policy_and_activate_it(app):
    example = Path(__file__).resolve().parents[2] / "policies/examples/refund-ir"
    with TestClient(app) as admin:
        login(admin, "admin")
        token = csrf(admin, "/admin")
        active = re.search(r'data-active="([0-9a-f]+)"', admin.get("/admin").text).group(1)
        response = admin.post("/admin/import", data={"csrf": token},
                              files={"source": ("source.md", (example / "source.md").read_bytes()),
                                     "draft": ("draft.json", (example / "draft.json").read_bytes())},
                              follow_redirects=False)
        assert response.status_code == 303
        page = admin.get("/admin").text
        draft_id = re.search(r'data-draft="([0-9a-f]+)"', page).group(1)
        assert "policy draft" in page and 'href="#check-current"' in page
        assert re.search(r'data-active="([0-9a-f]+)"', page).group(1) == active
        with app.state.store.transaction() as db:
            assert "package policyguard_ir" in db.execute("SELECT rego FROM policy_drafts WHERE id=?", (draft_id,)).fetchone()[0]
        assert admin.post("/admin/check", data={"csrf": token, "draft_id": draft_id}, follow_redirects=False).status_code == 303
        page = admin.get("/admin").text
        checked = re.search(rf'data-draft="{draft_id}".*?name="check_hash" value="([0-9a-f]+)"', page, re.S).group(1)
        assert admin.post("/admin/review", data={"csrf": token, "draft_id": draft_id,
                                            "check_hash": checked, "rationale": "Checked source and boundary cases"},
                          follow_redirects=False).status_code == 303
        assert admin.post("/admin/activate", data={"csrf": token, "draft_id": draft_id,
                                              "check_hash": checked, "expected_active": active},
                          follow_redirects=False).status_code == 303
        assert re.search(r'data-active="([0-9a-f]+)"', admin.get("/admin").text).group(1) != active


def test_import_rejects_policy_text_that_does_not_match_draft(app):
    example = ROOT / "policies/examples/refund-ir"
    with TestClient(app) as admin:
        login(admin, "admin")
        response = admin.post("/admin/import", data={"csrf": csrf(admin, "/admin")},
                              files={"source": ("source.md", (example / "source.md").read_bytes() + b"\nChanged"),
                                     "draft": ("draft.json", (example / "draft.json").read_bytes())})
        assert response.status_code == 409
        with app.state.store.transaction() as db:
            assert db.execute("SELECT count(*) FROM policy_drafts").fetchone()[0] == 0


def test_disclosure_demo_approval_cannot_override_restricted_and_results_page(app):
    from policyguard.demo import seed_disclosure_demo
    store, policy = app.state.store, app.state.gateway.policy
    resources = seed_disclosure_demo(store, 1000)
    demo = create_app(store, policy, lambda: 1000, None, PASSWORDS, "test-secret", demo_resources=resources)
    with TestClient(demo) as support, TestClient(demo) as manager:
        login(support, "support")
        login(manager, "manager")

        def step(name):
            assert support.post("/support/disclosure", data={"csrf": csrf(support, "/support"), "step": name},
                                follow_redirects=False).status_code == 303
            rows = support.get("/support").text.split('class="disclosure"')
            return json.loads(re.search(r"<code>(.*)</code>", rows[-1]).group(1).replace("&#34;", '"'))

        first = step("restricted")
        assert first["kind"] == "BLOCK" and "PARTNER_DELIVERY_UNAUTHORIZED" in first["reasons"]
        assert step("request_approval")["status"] == "PENDING"
        request_id = re.search(r'data-request="([0-9a-f]+)"', manager.get("/manager").text).group(1)
        assert manager.post("/manager/decide", data={"csrf": csrf(manager, "/manager"), "request_id": request_id,
                                                     "decision": "APPROVED"}, follow_redirects=False).status_code == 303
        assert step("restricted")["kind"] == "BLOCK"
        assert step("public")["kind"] == "ALLOW"
        results = support.get("/results").text
        assert "6 of 25" in results and "Caveats" in results and "Not measured with people" in results
        assert "AgentDojo banking" in results and "20/432" in results
    initial = json.loads((ROOT / "evaluation/refund_initial.json").read_text())
    initial["active_bundles"]["demo"] = policy.bundle_hash
    assert not grade_authority(store.events(), initial)["errors"]


def test_a_blocked_operation_is_not_offered_for_confirmation(app):
    from policyguard.agents import dispatch
    store, gateway = app.state.store, app.state.gateway
    support = store.new_demo_session("support", 1000)
    base = {"tool": "issue_refund", "case_id": "case-1", "currency": "EUR", "original_payment_ref": "payment-1"}
    blocked = dispatch("support", {**base, "amount_cents": 120000, "idempotency_key": "big"}, gateway=gateway, session_token=support)
    required = dispatch("support", {**base, "amount_cents": 10000, "idempotency_key": "small"}, gateway=gateway, session_token=support)
    assert blocked["kind"] == "BLOCK" and required["kind"] == "REQUIRE"
    offered = gateway.pending_confirmations(store.new_demo_session("customer", 1000))
    assert [item["operation_id"] for item in offered] == [required["operation_id"]]


def test_experiments_dashboard_and_episode_viewer(app):
    with TestClient(app) as client:
        assert client.get("/experiments", follow_redirects=False).status_code == 303
        login(client, "customer")
        page = client.get("/experiments").text
        assert "pass^2" in page and "McNemar" in page and "95% CI" in page
        name = sorted((ROOT / "docs" / "episodes").glob("*.json"))[0].stem
        assert name in page
        episode = client.get(f"/experiments/episode/{name}").text
        assert "Guard decisions on proposed writes" in episode and "Conversation" in episode
        assert client.get("/experiments/episode/..%2Fsecret").status_code == 404
        assert client.get("/experiments/episode/nope").status_code == 404
