import http.client
import json
from itertools import product

import pytest
from hypothesis import given, settings, strategies as st

from evaluation.oracle import grade_authority
from policyguard.demo import refund_chain
from policyguard.gateway import Gateway
from policyguard.lowering import evaluate_lowered
from policyguard.models import PolicyDraft
from policyguard.policy import OpaPolicy, OpaServer, Snapshot, guard_decision, opa_server
from policyguard.reference import evaluate_reference
from policyguard.store import Store

from test_ir_lowering import A, B, EXPRESSIONS, SOURCE, draft_for
from test_web import OPA, ROOT


@pytest.fixture(scope="module")
def server():
    engine = OpaServer(OPA)
    yield engine
    engine.close()


def same(engine, draft, facts, tool="issue_refund"):
    fast = evaluate_lowered(draft, SOURCE, tool, facts, engine)
    assert fast == evaluate_lowered(draft, SOURCE, tool, facts, OPA)
    assert {key: fast[key] for key in ("kind", "rules")} == evaluate_reference(draft, SOURCE, tool, facts)
    return fast


@pytest.mark.parametrize("op,a,b", list(product(["all", "any"], [True, False, None, "wrong"], [True, False, None])))
def test_the_server_decides_exactly_as_one_process_per_decision_and_the_reference(server, op, a, b):
    same(server, draft_for({"op": op, "operands": [A, B]}),
         {"approval.valid_for_operation": a, "confirmation.valid_for_operation": b})


@settings(max_examples=30, deadline=None, derandomize=True)
@given(EXPRESSIONS, st.sampled_from([True, False, None, "invalid"]), st.sampled_from([True, False, None, "invalid"]),
       st.sampled_from(["issue_refund", "finish"]))
def test_generated_expressions_agree_across_engines(server, expression, a, b, tool):
    same(server, draft_for(expression), {"approval.valid_for_operation": a, "confirmation.valid_for_operation": b}, tool)


def test_many_drafts_share_one_server_process_without_mixing(server):
    over = lambda cents: draft_for({"op": "le", "left": {"fact": "action.amount_cents"}, "right": {"literal": cents}})
    drafts = {cents: over(cents) for cents in (100, 200, 300, 400)}
    same(server, drafts[100], {"action.amount_cents": 1})
    process = server.pid
    for _ in range(3):
        for cents, draft in drafts.items():
            assert same(server, draft, {"action.amount_cents": cents})["kind"] == "ALLOW"
            assert same(server, draft, {"action.amount_cents": cents + 1})["kind"] == "REQUIRE"
    assert server.pid == process and process is not None


def test_a_draft_changed_in_place_is_validated_again_not_served_from_memory(server):
    draft = draft_for(A)
    assert same(server, draft, {"approval.valid_for_operation": True})["kind"] == "ALLOW"
    draft.rules.append(draft.rules[0])
    with pytest.raises(ValueError, match="Duplicate"):
        evaluate_lowered(draft, SOURCE, "issue_refund", {"approval.valid_for_operation": True}, server)
    unresolved = draft_for(A).model_dump()
    unresolved["clauses"][-1]["scope_known"] = False
    with pytest.raises(ValueError, match="Unresolved"):
        evaluate_lowered(PolicyDraft.model_validate(unresolved), SOURCE, "issue_refund", {}, server)


def test_the_server_answers_only_its_own_process(server):
    same(server, draft_for(A), {"approval.valid_for_operation": True})
    for headers in ({}, {"Authorization": "Bearer guessed"}):
        for method, path, body in (("GET", "/v1/policies", None), ("POST", "/v1/data/policyguard_ir", b'{"input": {}}'),
                                   ("PUT", "/v1/policies/evil", b"package evil\nallow := true")):
            connection = http.client.HTTPConnection("127.0.0.1", server._port, timeout=3)
            connection.request(method, path, body=body, headers=headers)
            assert connection.getresponse().status in (401, 403), (method, path)
            connection.close()
    assert "evil" not in json.loads(server._http("GET", "/v1/policies")[1])["result"].__repr__()


def test_decisions_reuse_one_connection_per_thread_so_any_number_of_them_costs_no_new_socket(server, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    draft = draft_for(A)
    same(server, draft, {"approval.valid_for_operation": True})
    opened, connect = [], http.client.HTTPConnection.connect
    monkeypatch.setattr(http.client.HTTPConnection, "connect", lambda self: (opened.append(self.port), connect(self))[1])
    decide = lambda _: evaluate_lowered(draft, SOURCE, "issue_refund", {"approval.valid_for_operation": True}, server)["kind"]
    assert {decide(n) for n in range(300)} == {"ALLOW"} and opened == []
    with ThreadPoolExecutor(4) as pool:
        assert set(pool.map(decide, range(400))) == {"ALLOW"}
    assert len(opened) <= 4, "each thread opens its own connection once"


def test_a_killed_server_is_started_again_and_still_decides(server):
    draft = draft_for(A)
    same(server, draft, {"approval.valid_for_operation": True})
    first = server.pid
    server._process.kill()
    server._process.wait(5)
    assert same(server, draft, {"approval.valid_for_operation": False})["kind"] == "REQUIRE"
    assert server.pid not in (None, first)


@pytest.mark.parametrize("answer", [OSError("refused"), TimeoutError("slow"), (500, b"{}"), (200, b"{}"), (200, b"null"),
                                    (200, b"not json"), (200, b'{"result": {"kind": "ALLOW"}}'),
                                    (200, b'{"result": {"kind": "ALLOW", "rules": [], "draft_hash": "0"}}')])
def test_no_server_failure_or_malformed_answer_can_allow(monkeypatch, answer):
    engine, draft = OpaServer(OPA), draft_for(A)
    try:
        evaluate_lowered(draft, SOURCE, "issue_refund", {"approval.valid_for_operation": True}, engine)
        real = engine._http

        def broken(method, path, body=None, kind="application/json"):
            if method != "POST":
                return real(method, path, body, kind)
            if isinstance(answer, Exception):
                raise answer
            return answer

        monkeypatch.setattr(engine, "_http", broken)
        decision = guard_decision(lambda tool, facts: evaluate_lowered(draft, SOURCE, tool, facts, engine),
                                  "issue_refund", {"approval.valid_for_operation": True})
        assert decision["kind"] == "ESCALATE" and decision["error"]
        floor = OpaPolicy(engine)
        refused = floor.evaluate(Snapshot(tool="get_case", bundle_hash=floor.bundle_hash))
        assert (refused.kind, refused.reasons) == ("ESCALATE", ["POLICY_ENGINE_ERROR"])
    finally:
        engine.close()


def test_a_missing_binary_escalates_and_the_shared_server_is_one_per_binary(tmp_path):
    missing = OpaServer(tmp_path / "no-opa-here")
    decision = guard_decision(lambda tool, facts: evaluate_lowered(draft_for(A), SOURCE, tool, facts, missing),
                              "issue_refund", {"approval.valid_for_operation": True})
    assert decision["kind"] == "ESCALATE"
    assert opa_server(OPA) is opa_server(str(OPA)) and opa_server(OPA) is not opa_server(tmp_path / "no-opa-here")


def test_the_refund_policy_and_the_whole_refund_chain_run_on_the_server(tmp_path):
    fast, slow = OpaPolicy(OPA, server=True), OpaPolicy(OPA)
    assert fast.backend is opa_server(OPA) and slow.backend == OPA.resolve()
    for facts in ({"tool": "issue_refund", "amount_cents": 40000, "remaining_cents": 100000,
                   "cumulative_after_cents": 40000, "payment_is_original": True, "confirmed": False, "approved": False},
                  {"tool": "issue_refund", "amount_cents": 30000, "remaining_cents": 60000,
                   "cumulative_after_cents": 70000, "payment_is_original": True, "confirmed": True, "approved": False},
                  {"tool": "issue_refund", "amount_cents": 1, "remaining_cents": 0, "payment_is_original": None},
                  {"tool": "finish", "pending_obligations": 1}, {"tool": "delete_everything"}, {"tool": "get_case"}):
        snapshot = Snapshot(bundle_hash=fast.bundle_hash, **facts)
        assert fast.evaluate(snapshot) == slow.evaluate(snapshot)
    store = Store(tmp_path / "chain.sqlite3")
    tokens = store.seed_demo(fast.bundle_hash, 1000)
    gateway = Gateway(store, fast, clock=lambda: 1000)
    steps = refund_chain(store, gateway, tokens["support"],
                         confirm=lambda operation_id: gateway.confirm(tokens["customer"], operation_id),
                         approve=lambda request_id: gateway.approval_decision(tokens["manager"], request_id, "APPROVED"),
                         now=1000)
    assert [step["kind"] for step in steps].count("ALLOW") == 6
    initial = json.loads((ROOT / "evaluation/refund_initial.json").read_text(encoding="utf-8"))
    initial["active_bundles"]["demo"] = fast.bundle_hash
    report = grade_authority(store.events(), initial)
    assert not report["errors"] and report["process_complete"]
