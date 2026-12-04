import enum
import json
from types import SimpleNamespace

import pytest

from policyguard import Bindings, Guard, check_bindings, domain_from_tools
from policyguard.facts import MISSING, argument_bindings, argument_problems, evaluate
from policyguard.models import DOMAINS, SourceDocument, carried_facts, use_domain

from test_web import OPA

TOOLS = [{"type": "function", "function": {"name": "refund_order", "description": "Refund an order.", "parameters": {
             "type": "object", "properties": {
                 "order_id": {"type": "string", "description": "The order."},
                 "amount": {"type": "number", "description": "Amount to refund in EUR."},
                 "reason": {"type": "string", "enum": ["damaged", "late", "other"]},
                 "items": {"type": "array", "items": {"type": "string"}},
                 "notify": {"type": "boolean"}, "options": {"type": "object"}}}}},
         {"name": "close_ticket", "parameters": {"type": "object", "properties": {
             "order_id": {"type": "string"}, "reason": {"type": "integer", "description": "Reason code."}}}}]


class Status(enum.Enum):
    OPEN = "open"
    SHIPPED = "shipped"


def state():
    return {"orders": {"o1": SimpleNamespace(status=Status.SHIPPED, user_id="u1", total=120.5, lines=[
                {"sku": "a", "state": "ok"}, {"sku": "b", "state": "damaged"}, {"sku": "c", "state": "damaged"}])},
            "users": {"u1": {"tier": "gold", "cards": {"c9": {}}}}}


def test_argument_facts_come_straight_from_tool_schemas():
    described, bindings = argument_bindings(TOOLS)
    assert described == {"refund_order": "Refund an order.", "close_ticket": "The close_ticket tool."}
    assert bindings.vocabulary()["amount_x100"][0] == "int" and bindings.vocabulary()["items.count"][0] == "int"
    assert bindings.facts["order_id"].tools == ["refund_order", "close_ticket"]
    assert bindings.facts["refund_order.reason"].values == ["damaged", "late", "other"]
    assert bindings.facts["close_ticket.reason"].type == "int" and "options" not in bindings.facts
    facts = bindings.compute("refund_order", {"order_id": "o1", "amount": 19.99, "reason": "late", "items": ["a", "b"],
                                              "notify": True})
    assert facts == {"order_id": "o1", "amount_x100": 1999, "refund_order.reason": "late", "items.count": 2, "notify": True}
    assert bindings.compute("close_ticket", {"order_id": "o1", "reason": "late"}) == {"order_id": "o1"}
    assert bindings.fact_tools()["amount_x100"] == ["refund_order"] and bindings.fact_tools()["order_id"] == ["refund_order", "close_ticket"]


LOOKUPS = {"facts": {
    "order.status": {"type": "str", "meaning": "Status of the order named in the call.", "values": ["open", "shipped"],
                     "from": {"get": {"get": {"state": "orders"}, "key": {"arg": "order_id"}}, "key": "status"}},
    "order.mine": {"type": "bool", "meaning": "The order belongs to the signed-in user.",
                   "from": {"eq": [{"get": {"get": {"state": "orders"}, "key": {"arg": "order_id"}}, "key": "user_id"},
                                   {"session": "user_id"}]}},
    "order.total_x100": {"type": "int", "meaning": "Order total in cents.",
                         "from": {"scale": {"get": {"get": {"state": "orders"}, "key": {"arg": "order_id"}}, "key": "total"}, "by": 100}},
    "order.damaged_lines": {"type": "int", "meaning": "Lines reported damaged.", "tools": ["refund_order"],
                            "from": {"count": {"get": {"get": {"state": "orders"}, "key": {"arg": "order_id"}}, "key": "lines"},
                                     "where": "state", "is": {"const": "damaged"}}},
    "user.gold_with_card": {"type": "bool", "meaning": "A gold user paying with a card on file.",
                            "from": {"all": [{"eq": [{"get": {"get": {"state": "users"}, "key": {"session": "user_id"}}, "key": "tier"},
                                                     {"const": "gold"}]},
                                             {"in": [{"arg": "card"}, {"get": {"get": {"state": "users"}, "key": {"session": "user_id"}},
                                                                       "key": "cards"}]}]}}}}


def test_bindings_read_state_by_argument_and_leave_out_what_does_not_resolve():
    bindings = Bindings.model_validate(LOOKUPS)
    facts = bindings.compute("refund_order", {"order_id": "o1", "card": "c9"}, state(), {"user_id": "u1"})
    assert facts == {"order.status": "shipped", "order.mine": True, "order.total_x100": 12050, "order.damaged_lines": 2,
                     "user.gold_with_card": True}
    assert bindings.compute("close_ticket", {"order_id": "o1", "card": "zz"}, state(), {"user_id": "u1"}) == {
        "order.status": "shipped", "order.mine": True, "order.total_x100": 12050, "user.gold_with_card": False}
    assert bindings.compute("refund_order", {"order_id": "nope"}, state(), {"user_id": "u1"}) == {}
    assert bindings.compute("refund_order", {"order_id": "o1"}, state(), None) == {
        "order.status": "shipped", "order.total_x100": 12050, "order.damaged_lines": 2}
    assert bindings.compute("refund_order", {"order_id": "o1"}, None, None) == {}


def test_the_expression_language_only_reads():
    assert evaluate({"get": {"state": "orders"}, "key": "__class__"}, {"args": {}, "state": state(), "session": {}}) is MISSING
    assert evaluate({"get": {"const": "text"}, "key": "upper"}, {"args": {}, "state": None, "session": {}}) is MISSING
    assert evaluate({"lt": [{"const": "a"}, {"const": 2}]}, {"args": {}, "state": None, "session": {}}) is MISSING
    for bad in ({"call": "os.system"}, {"get": {"arg": "a"}}, {"eq": [{"arg": "a"}]}, {"arg": ""}, {"const": 1.5},
                {"scale": {"arg": "a"}, "by": 1.5}, {"count": {"arg": "a"}, "where": "x"}, {"arg": "a", "extra": 1}, "arg"):
        with pytest.raises(ValueError):
            Bindings.model_validate({"facts": {"f": {"type": "int", "meaning": "x", "from": bad}}})
    deep = {"arg": "a"}
    for _ in range(20):
        deep = {"not": deep}
    with pytest.raises(ValueError, match="depth"):
        Bindings.model_validate({"facts": {"f": {"type": "bool", "meaning": "x", "from": deep}}})
    with pytest.raises(ValueError, match="text fact"):
        Bindings.model_validate({"facts": {"f": {"type": "int", "meaning": "x", "values": ["1"], "from": {"arg": "a"}}}})


def test_checking_bindings_on_examples_shows_the_ones_that_never_resolve_or_leave_their_values():
    broken = json.loads(json.dumps(LOOKUPS))
    broken["facts"]["order.status"]["from"]["key"] = "state_name"
    broken["facts"]["order.total_x100"]["values"] = None
    broken["facts"]["user.tier"] = {"type": "str", "meaning": "Tier.", "values": ["silver"],
                                    "from": {"get": {"get": {"state": "users"}, "key": {"session": "user_id"}}, "key": "tier"}}
    examples = [{"tool": "refund_order", "arguments": {"order_id": "o1"}, "state": state(), "session": {"user_id": "u1"}},
                {"tool": "close_ticket", "arguments": {"order_id": "o1"}, "state": state(), "session": {"user_id": "u1"}}]
    report = check_bindings(Bindings.model_validate(broken), examples)
    assert not report["order.status"]["ok"] and report["order.mine"]["ok"]
    assert report["order.damaged_lines"] == {"applicable": 1, "resolved": 1, "values": [2], "ok": True, "outside_values": [],
                                             "by_tool": {"refund_order": [1, 1]}, "never_for": []}
    partial = Bindings.model_validate({"facts": {"reason": {"type": "str", "meaning": "Reason.", "from": {"arg": "reason"}}}})
    seen = check_bindings(partial, [{"tool": "refund_order", "arguments": {"reason": "late"}},
                                    {"tool": "close_ticket", "arguments": {"reason": 3}}])
    assert seen["reason"]["never_for"] == ["close_ticket"] and seen["reason"]["by_tool"]["refund_order"] == [1, 1]
    assert report["user.tier"]["outside_values"] == ["gold"]


def test_a_policy_over_call_arguments_needs_no_host_code(tmp_path):
    policy = "Refunds above EUR 100 are never allowed. A refund needs a listed reason."
    bindings = domain_from_tools("shop-tools", TOOLS, Bindings.model_validate({"facts": {
        "order.status": LOOKUPS["facts"]["order.status"]}}))
    source = SourceDocument.from_bytes("shop-tools", policy.encode())
    span = lambda quote: {"document_id": "shop-tools", "document_sha256": source.sha256, "start": policy.index(quote),
                          "end": policy.index(quote) + len(quote), "quote": quote}
    cap, reason = span("Refunds above EUR 100 are never allowed."), span("A refund needs a listed reason.")
    clause = lambda clause_id, where: {"clause_id": clause_id, "source": where, "mechanisms": ["AUTHORIZATION"],
                                       "disposition": "SUPPORTED", "affected_tools": ["refund_order"], "scope_known": True,
                                       "clarification": None}
    rule = lambda rule_id, clause_id, where, kind, when: {"rule_id": rule_id, "clause_id": clause_id, "source": where,
                                                          "tools": ["refund_order"], "kind": kind, "when": when, "requirement": None}
    (tmp_path / "policy.md").write_bytes(policy.encode())
    (tmp_path / "rules.json").write_text(json.dumps({"document_id": "shop-tools", "draft": {"change_rationale": None,
        "clauses": [clause("cap", cap), clause("reason", reason)], "rules": [
            rule("permit", "reason", reason, "permission", {"op": "any", "operands": [
                {"op": "eq", "left": {"fact": "refund_order.reason"}, "right": {"literal": value}} for value in ("damaged", "late")]}),
            rule("cap", "cap", cap, "prohibition", {"op": "gt", "left": {"fact": "amount_x100"}, "right": {"literal": 10000}}),
            rule("shipped", "cap", cap, "prohibition", {"op": "eq", "left": {"fact": "order.status"}, "right": {"literal": "open"}})]}}),
        encoding="utf-8")
    guard = Guard.load("shop-tools", tmp_path / "rules.json", tmp_path / "policy.md", OPA, bindings=bindings)
    call = lambda **arguments: guard.decide_call("refund_order", {"order_id": "o1", **arguments}, state())["kind"]
    assert call(amount=99.5, reason="late") == "ALLOW"
    assert call(amount=100.01, reason="late") == "BLOCK"
    assert call(amount=20, reason="other") == "BLOCK"
    assert call(reason="late") == "ESCALATE"
    assert guard.decide_call("refund_order", {"order_id": "missing", "amount": 5, "reason": "late"}, state())["kind"] == "ESCALATE"
    with pytest.raises(ValueError, match="no bindings"):
        Guard.load("shop-tools", tmp_path / "rules.json", tmp_path / "policy.md", OPA).decide_call("refund_order", {})
    with use_domain("shop-tools"):  # the vocabulary knows which tool each argument belongs to
        assert "amount_x100" in carried_facts("refund_order") and "amount_x100" not in carried_facts("close_ticket")
        assert "order.status" in carried_facts("close_ticket")


def test_a_registered_vocabulary_may_gain_facts_when_asked_but_never_change_one_it_has():
    """A person adds a fact to settle a clause the compile left open: rules written over the vocabulary before still
    read the facts they read, so it may only grow."""
    one = lambda *names: Bindings.model_validate({"facts": {name: LOOKUPS["facts"][name] for name in names}})
    domain_from_tools("shop-grows", TOOLS, one("order.status"))
    with pytest.raises(ValueError, match="already registered with a different vocabulary"):
        domain_from_tools("shop-grows", TOOLS, one("order.status", "order.mine"))
    domain_from_tools("shop-grows", TOOLS, one("order.status", "order.mine"), grows=True)
    with use_domain("shop-grows"):
        assert "order.mine" in carried_facts("refund_order")
    changed = Bindings.model_validate({"facts": {**one("order.status", "order.mine").model_dump(by_alias=True)["facts"],
                                                 "order.status": {**LOOKUPS["facts"]["order.status"], "values": ["open"]}}})
    for shrunk in (changed, one("order.status")):
        with pytest.raises(ValueError, match="already registered with a different vocabulary"):
            domain_from_tools("shop-grows", TOOLS, shrunk, grows=True)

    # a fact may reach the calls of more tools (no rule could read it for them before), never fewer
    damaged = LOOKUPS["facts"]["order.damaged_lines"]
    scoped = lambda tools: Bindings.model_validate({"facts": {"order.damaged_lines": {**damaged, "tools": tools}}})  # noqa: E731
    domain_from_tools("shop-reach", TOOLS, scoped(["refund_order"]))
    domain_from_tools("shop-reach", TOOLS, scoped(["refund_order", "close_ticket"]), grows=True)
    with use_domain("shop-reach"):
        assert "order.damaged_lines" in carried_facts("close_ticket")
    with pytest.raises(ValueError, match="already registered with a different vocabulary"):
        domain_from_tools("shop-reach", TOOLS, scoped(["close_ticket"]), grows=True)


def test_drafted_bindings_are_repaired_in_spelling_checked_on_examples_and_rejected_ones_go_back_once():
    from policyguard.fact_authoring import draft_bindings

    first = {"facts": {
        "order.status": {"type": "str", "meaning": "Status.", "from": {"state": "orders", "key": {"arg": "order_id"}}},
        "order.mine": {"type": "bool", "meaning": "Mine.", "from": {"eq": {"left": {"get": {"get": {"state": "orders"},
                       "key": {"arg": "order_id"}}, "key": "user_id"}, "right": {"session": "user_id"}}}},
        "order.total_x100": {"type": "str", "meaning": "Total.", "from": {"arg": "order_id"}},
        "user.tier": {"type": "str", "meaning": "Tier.", "from": {"get": {"state": "users"}, "key": "tier"}},
        "made.up": {"type": "bool", "meaning": "x", "from": {"arg": "a"}},
        "order.lines": {"type": "int", "meaning": "Lines.", "from": {"call": "len(orders)"}}}}
    second = {"facts": {
        "order.status": {"type": "str", "meaning": "Status.", "from": LOOKUPS["facts"]["order.status"]["from"]},
        "user.tier": {"type": "str", "meaning": "Tier.",
                      "from": {"get": {"get": {"state": "users"}, "key": {"session": "user_id"}}, "key": "tier"}},
        "order.total_x100": {"type": "int", "meaning": "Total.", "from": LOOKUPS["facts"]["order.total_x100"]["from"]}}}
    outputs, packets = [first, second], []

    class Fake:
        def send(self, packet, max_tokens):
            packets.append(packet)
            return json.dumps(outputs.pop(0)), {"tokens": 100, "cost_microusd": 3}

    vocabulary = {"order.status": ("str", "Status."), "order.mine": ("bool", "Mine."), "order.total_x100": ("int", "Total."),
                  "user.tier": ("str", "Tier."), "order.lines": ("int", "Lines.")}
    examples = lambda: [{"tool": "refund_order", "arguments": {"order_id": "o1"}, "state": state(), "session": {"user_id": "u1"}}]
    bindings, report = draft_bindings(Fake(), TOOLS, {"orders": "map of id to order"}, {"user_id": "str"}, vocabulary=vocabulary,
                                      examples=examples)
    assert report["rounds"] == 2 and report["usage"] == {"tokens": 200, "cost_microusd": 6}
    assert report["accepted"] == ["order.mine", "order.status", "order.total_x100", "user.tier"]
    assert set(report["rejected"]) == {"order.lines", "made.up"}
    assert "Unknown binding operator" in report["rejected"]["order.lines"]
    rejected_first = packets[1]["context"]["feedback"]["rejected"]
    assert "never resolved" in rejected_first["user.tier"] and "vocabulary says int" in rejected_first["order.total_x100"]
    assert "not a fact of the vocabulary" in rejected_first["made.up"] and packets[1]["context"]["feedback"]["accepted"] == ["order.mine"]
    assert bindings.compute("refund_order", {"order_id": "o1"}, state(), {"user_id": "u1"}) == {
        "order.status": "shipped", "order.mine": True, "order.total_x100": 12050, "user.tier": "gold"}
    with pytest.raises(ValueError, match="either"):
        draft_bindings(Fake(), TOOLS, {}, {})


def test_several_fact_drafts_keep_per_fact_the_binding_the_majority_computes_and_name_what_they_disagreed_on():
    from policyguard.fact_authoring import agree_bindings, draft_bindings

    order = {"get": {"state": "orders"}, "key": {"arg": "order_id"}}
    right = {"order.mine": {"type": "bool", "meaning": "Mine.", "from": {"eq": [{"get": order, "key": "user_id"}, {"session": "user_id"}]}},
             "order.status": {"type": "str", "meaning": "Status.", "from": {"get": order, "key": "status"}}}
    wrong = {**right, "order.mine": {"type": "bool", "meaning": "Mine.", "from": {"in": [{"session": "user_id"}, {"state": "users"}]}}}
    world = state()
    world["orders"]["o2"] = SimpleNamespace(status=Status.OPEN, user_id="u2", total=5.0, lines=[])
    examples = [{"tool": "refund_order", "arguments": {"order_id": name}, "state": world, "session": {"user_id": "u1"}}
                for name in ("o1", "o2", "o2", "missing")]
    outputs = [{"facts": wrong}, {"facts": right}, {"facts": {"order.mine": right["order.mine"]}}, {"facts": {}}]

    class Fake:
        def send(self, packet, max_tokens):
            return json.dumps(outputs.pop(0)), {"tokens": 10, "cost_microusd": 1}

    vocabulary = {"order.mine": ("bool", "Mine."), "order.status": ("str", "Status.")}
    bindings, report = draft_bindings(Fake(), TOOLS, {"orders": "map"}, {"user_id": "str"}, vocabulary=vocabulary,
                                      examples=lambda: examples, samples=3)
    assert bindings.facts["order.mine"].source == right["order.mine"]["from"], "the odd draft out is not the one kept"
    mine, status = report["agreement"]["order.mine"], report["agreement"]["order.status"]
    assert mine["from_draft"] == 1 and mine["agreement"] == [0.25, 1.0, 1.0] and mine["examples_differing"] == 3
    assert status == {"from_draft": 0, "drafts": 2, "agreement": [1.0, 1.0], "examples_differing": 0}
    assert report["samples"] == 3 and report["rounds"] == 4 and report["usage"]["tokens"] == 40 and not report["rejected"]
    assert agree_bindings([], examples) == (None, {})
    with pytest.raises(ValueError, match="Several samples of a vocabulary need examples"):
        draft_bindings(Fake(), TOOLS, {}, {}, vocabulary=vocabulary, samples=2)


def test_a_binding_that_never_resolves_for_one_tool_goes_back_and_is_replaced_only_by_one_that_resolves_more():
    from policyguard.fact_authoring import draft_bindings

    order = lambda argument: {"get": {"get": {"state": "orders"}, "key": {"arg": argument}}, "key": "status"}
    narrow = {"facts": {"order.status": {"type": "str", "meaning": "Status.", "from": order("order_id")}}}
    wide = {"facts": {"order.status": {"type": "str", "meaning": "Status.", "from": {"first": [order("order_id"), order("ticket_order")]}}}}
    other = {"facts": {"order.status": {"type": "str", "meaning": "Status.", "from": order("ticket_order")}}}
    examples = lambda: [{"tool": "refund_order", "arguments": {"order_id": "o1"}, "state": state(), "session": {}},
                        {"tool": "refund_order", "arguments": {"order_id": "o1"}, "state": state(), "session": {}},
                        {"tool": "close_ticket", "arguments": {"ticket_order": "o1"}, "state": state(), "session": {}}]

    def drafted(*outputs):
        outputs, packets = list(outputs), []

        class Fake:
            def send(self, packet, max_tokens):
                packets.append(packet)
                return json.dumps(outputs.pop(0)), {"tokens": 10, "cost_microusd": 1}

        bindings, report = draft_bindings(Fake(), TOOLS, {"orders": "map"}, {}, vocabulary={"order.status": ("str", "Status.")},
                                          examples=examples)
        return bindings.facts["order.status"].source, report, packets

    source, report, packets = drafted(narrow, wide)
    assert source == wide["facts"]["order.status"]["from"] and not report["incomplete"] and report["rounds"] == 2
    sent = packets[1]["context"]["feedback"]
    assert "never for close_ticket" in sent["incomplete"]["order.status"] and sent["accepted"] == [] and not sent["rejected"]
    source, report, _ = drafted(narrow, other)
    assert source == narrow["facts"]["order.status"]["from"], "the second answer resolves less often, so the first stays"
    assert "never for close_ticket" in report["incomplete"]["order.status"] and report["accepted"] == ["order.status"]


def test_the_command_line_writes_the_whole_vocabulary_file_a_compile_and_a_guard_take(tmp_path, monkeypatch, capsys):
    """With --name, draft-facts writes the tool schemas and the bindings it kept as one vocabulary file: the file
    compile takes as --domain-file and Guard.from_files opens."""
    from policyguard import cli
    from policyguard.facts import load_vocabulary

    drafted = {"facts": {"order.status": {"type": "str", "meaning": "Status.", "from": LOOKUPS["facts"]["order.status"]["from"]}}}

    class Fake:
        def send(self, packet, max_tokens):
            return json.dumps(drafted), {"tokens": 10, "cost_microusd": 0}

    monkeypatch.setattr(cli, "_provider", lambda config: Fake())
    for name, value in (("tools.json", TOOLS), ("state.json", {"orders": "map of id to order"}), ("model.json", {}),
                        ("wanted.json", {"order.status": ["str", "Status."]})):
        (tmp_path / name).write_text(json.dumps(value), encoding="utf-8")
    monkeypatch.setattr("sys.argv", ["policyguard", "draft-facts", "--tools", str(tmp_path / "tools.json"), "--state-schema",
                                     str(tmp_path / "state.json"), "--vocabulary", str(tmp_path / "wanted.json"), "--config",
                                     str(tmp_path / "model.json"), "--name", "shop-file", "--output", str(tmp_path / "shop.json")])
    cli.main()
    assert json.loads(capsys.readouterr().out)["accepted"] == ["order.status"]
    written = json.loads((tmp_path / "shop.json").read_text(encoding="utf-8"))
    assert set(written) == {"name", "tool_schemas", "bindings"} and written["tool_schemas"] == TOOLS
    name, bindings = load_vocabulary(tmp_path / "shop.json")
    assert name == "shop-file" and cli.load_domain(tmp_path / "shop.json") == "shop-file" and "shop-file" in cli.BINDINGS
    computed = bindings.compute("refund_order", {"order_id": "o1", "reason": "late"}, state(), {})
    assert computed["order.status"] == "shipped" and computed["refund_order.reason"] == "late"
    with use_domain("shop-file"):
        assert "order.status" in carried_facts("refund_order")


SHOP = {"orders": {"o1": {"user_id": "u1", "created": "2024-05-10T09:00:00", "lines": [
            {"item": "a", "product": "p1", "price": 10.0}, {"item": "b", "product": "p1", "price": 12.5},
            {"item": "c", "product": "p2", "price": 7.0}]}},
        "products": {"p1": {"variants": {"a2": {"price": 11.0, "available": True}, "b2": {"price": 9.0, "available": False}}},
                     "p2": {"variants": {"c2": {"price": 8.0, "available": True}}}}}
def field(of, key):
    return {"get": of, "key": key}


LINE_OF = {"get": {"filter": {"var": "order"}, "as": "line", "where": {"eq": [field({"var": "line"}, "item"), {"var": "id"}]}},
           "key": 0}
VARIANT_OF = field(field(field({"state": "products"}, field(field({"var": "pair"}, 0), "product")), "variants"),
                   field({"var": "pair"}, 1))
SWAPS = {
    "define": {
        "order": field(field({"state": "orders"}, {"arg": "order_id"}), "lines"),
        "old": {"map": {"arg": "items"}, "as": "id", "to": LINE_OF},
        "new": {"map": {"zip": [{"var": "old"}, {"arg": "new_items"}]}, "as": "pair", "to": VARIANT_OF}},
    "facts": {
        "swap.all_available": {"type": "bool", "meaning": "Every new item is available.",
                               "from": {"eq": [{"count": {"map": {"var": "new"}, "as": "v", "to": {"get": {"var": "v"}, "key": "available"}},
                                                "is": {"const": True}}, {"len": {"arg": "items"}}]}},
        "swap.due_cents": {"type": "int", "meaning": "What the swap costs the user, in cents, at least zero.",
                           "from": {"let": {"due": {"sub": [{"sum": {"var": "new"}, "field": "price"},
                                                            {"sum": {"var": "old"}, "field": "price"}]}},
                                    "in": {"max": [{"const": 0}, {"scale": {"var": "due"}, "by": 100}]}}},
        "swap.products": {"type": "int", "meaning": "Different products among the replaced lines.",
                          "from": {"len": {"distinct": {"map": {"var": "old"}, "as": "l", "to": {"get": {"var": "l"}, "key": "product"}}}}},
        "swap.kind": {"type": "str", "meaning": "Which tool is called.", "values": ["swap", "other"],
                      "from": {"if": {"in": [{"tool": "name"}, {"const": ["swap_items", "exchange_items"]}]},
                               "then": {"const": "swap"}, "else": {"const": "other"}}},
        "swap.days_open": {"type": "int", "meaning": "Whole days since the order was placed.",
                           "from": {"duration": [{"get": {"get": {"state": "orders"}, "key": {"arg": "order_id"}}, "key": "created"},
                                                 {"session": "now"}], "unit": "days"}},
        "swap.first_extra": {"type": "int", "meaning": "The listed extras added up, or the first one alone.",
                             "from": {"first": [{"add": [{"arg": "extra"}, {"const": 1}]}, {"min": [{"const": 5}, {"const": 3}]}]}},
        "swap.items_listed": {"type": "int", "meaning": "Items named, new ones included.",
                              "from": {"len": {"list": [{"arg": "items"}, {"arg": "new_items"}]}}}}}


def test_defined_names_lists_and_numbers_compute_what_a_swap_costs_without_host_code():
    bindings = Bindings.model_validate(SWAPS)
    session = {"now": "2024-05-15T08:00:00"}
    facts = bindings.compute("swap_items", {"order_id": "o1", "items": ["a", "c"], "new_items": ["a2", "c2"]}, SHOP, session)
    assert facts == {"swap.all_available": True, "swap.due_cents": 200, "swap.products": 2, "swap.kind": "swap",
                     "swap.days_open": 4, "swap.first_extra": 3, "swap.items_listed": 2}
    cheaper = bindings.compute("cancel", {"order_id": "o1", "items": ["b"], "new_items": ["b2"], "extra": 4}, SHOP, session)
    assert cheaper["swap.all_available"] is False and cheaper["swap.due_cents"] == 0 and cheaper["swap.kind"] == "other"
    assert cheaper["swap.first_extra"] == 5
    unknown_item = bindings.compute("swap_items", {"order_id": "o1", "items": ["zz"], "new_items": ["a2"]}, SHOP, session)
    assert "swap.due_cents" not in unknown_item and "swap.products" not in unknown_item, "a missing line leaves them unknown"


def test_durations_count_whole_units_from_dates_times_and_texts():
    from datetime import date, datetime

    def days(start, end, unit):
        return evaluate({"duration": [{"const": start} if isinstance(start, str) else {"arg": "start"}, {"arg": "end"}],
                         "unit": unit}, {"args": {"start": start, "end": end}, "state": None, "session": {}})

    assert days("2024-05-15T14:00:00", datetime(2024, 5, 15, 15, 30), "minutes") == 90
    assert days("2024-05-15T14:00:00", "2024-05-15T15:59:00", "hours") == 1
    assert days("11/01/2025", "11/14/2025", "days") == 13 and days("11/07/2025", "11/14/2025", "weekdays") == 5
    assert days(date(2000, 11, 15), "2025-11-14", "years") == 24 and days("2000-11-14", "2025-11-14", "years") == 25
    assert days("2025-03-01", "2025-02-25", "days") == -4 and days("not a date", "2025-02-25", "days") is MISSING
    with pytest.raises(ValueError, match="unit"):
        Bindings.model_validate({"facts": {"f": {"type": "int", "meaning": "x",
                                                 "from": {"duration": [{"arg": "a"}, {"arg": "b"}], "unit": "weeks"}}}})


def test_names_are_bound_before_use_and_a_walk_over_a_long_list_stops_at_its_budget():
    for bad in ({"var": "nowhere"}, {"let": {"x": {"arg": "a"}}}, {"map": {"arg": "a"}, "as": "x"},
                {"filter": {"arg": "a"}, "as": "x", "to": {"var": "x"}}, {"tool": "arguments"},
                {"const": [{"nested": 1}]}, {"stated": {"health": []}}, {"stated": {"health": ["a ... ... b"]}}):
        with pytest.raises(ValueError):
            Bindings.model_validate({"facts": {"f": {"type": "int", "meaning": "x", "from": bad}}})
    with pytest.raises(ValueError, match="defined"):
        Bindings.model_validate({"define": {"Bad Name": {"arg": "a"}}, "facts": {"f": {"type": "int", "meaning": "x",
                                                                                   "from": {"arg": "a"}}}})
    with pytest.raises(ValueError, match="no map, filter or let"):
        Bindings.model_validate({"define": {"b": {"var": "a"}, "a": {"arg": "a"}},
                                 "facts": {"f": {"type": "int", "meaning": "x", "from": {"var": "a"}}}})
    walk = {"len": {"map": {"arg": "big"}, "as": "x", "to": {"map": {"arg": "big"}, "as": "y", "to": {"var": "y"}}}}
    Bindings.model_validate({"facts": {"f": {"type": "int", "meaning": "x", "from": walk}}})
    assert evaluate(walk, {"args": {"big": list(range(100))}, "state": None, "session": {}}) == 100
    assert evaluate(walk, {"args": {"big": list(range(1000))}, "state": None, "session": {}}) is MISSING


def test_a_prerequisite_may_read_the_conversation_through_a_defined_name():
    told = {"define": {"said_id": {"mentioned": {"arg": "user_id"}}},
            "facts": {"user.gave_id": {"type": "bool", "meaning": "The user wrote the id.", "prerequisite": True,
                                       "from": {"var": "said_id"}}}}
    assert Bindings.model_validate(told).prerequisites() == ["user.gave_id"]
    told["define"]["said_id"] = {"arg": "user_id"}
    with pytest.raises(ValueError, match="prerequisite"):
        Bindings.model_validate(told)


def test_what_the_user_said_becomes_a_fact_through_the_conversation():
    from policyguard.conversation import Conversation

    bindings = Bindings.model_validate({"facts": {
        "user.gave_id": {"type": "bool", "meaning": "The user wrote the account id.", "from": {"mentioned": {"arg": "account"}}},
        "cancel.reason": {"type": "str", "meaning": "The reason the user gave.", "values": ["health", "weather", "other"],
                          "from": {"first": [{"stated": {"health": ["*sick*", "not feeling well", "flu"],
                                                         "weather": ["storm*", "flight ... cancel*ed"]}},
                                             {"const": "other"}]}}}})
    conversation = Conversation()
    conversation.user_said("My account is AB-1001 and I feel sick.")
    assert bindings.compute("cancel", {"account": "ab-1001"}, None, conversation) == {"user.gave_id": True,
                                                                                    "cancel.reason": "health"}
    conversation.user_said("Also there is a storm coming.")
    assert bindings.compute("cancel", {"account": "AB-100"}, None, conversation) == {"user.gave_id": False,
                                                                                   "cancel.reason": "weather"}
    assert bindings.compute("cancel", {"account": "AB-1001"}, None, {})["cancel.reason"] == "other"


def test_texts_are_read_from_numbers_lowered_split_and_joined():
    def run(expression, **arguments):
        return evaluate(expression, {"args": arguments, "state": None, "session": {}})

    assert run({"text": {"arg": "id"}}, id=1042) == "1042" and run({"text": {"arg": "id"}}, id="u-7") == "u-7"
    assert run({"text": {"arg": "id"}}, id=True) is MISSING and run({"text": {"arg": "id"}}) is MISSING
    assert run({"lower": {"arg": "r"}}, r="Stolen") == "stolen" and run({"lower": {"arg": "r"}}, r=3) is MISSING
    assert run({"split": {"arg": "s"}}, s="  a  b ") == ["a", "b"]
    assert run({"split": {"arg": "s"}, "on": ","}, s="a, b") == ["a", " b"]
    assert run({"join": {"arg": "parts"}}, parts=["a", "b"]) == "ab"
    assert run({"join": {"arg": "parts"}, "with": "-"}, parts=["a", "b"]) == "a-b"
    assert run({"join": {"arg": "parts"}}, parts=["a", 1]) is MISSING, "only texts are joined"
    street = {"let": {"w": {"split": {"get": {"split": {"arg": "address"}, "on": ","}, "key": 0}}},
              "in": {"join": {"list": [{"get": {"var": "w"}, "key": 0}, {"get": {"var": "w"}, "key": 1}]}, "with": " "}}
    assert run(street, address="742 Maple Avenue, Apt 3, Austin") == "742 Maple"
    assert run(street, address="Maple") is MISSING, "a street of one word has no second word"
    for bad in ({"mentioned": {"arg": "a"}, "as": "fuzzy"}, {"split": {"arg": "a"}, "on": ""},
                {"split": {"arg": "a"}, "on": 1}, {"join": {"arg": "a"}, "with": 1}, {"lower": {"arg": "a"}, "on": ","}):
        with pytest.raises(ValueError):
            Bindings.model_validate({"facts": {"f": {"type": "str", "meaning": "x", "from": bad}}})


def test_a_value_the_user_wrote_as_text_digits_or_a_date_becomes_a_fact():
    from policyguard.conversation import Conversation

    def said(name, form):
        return {"type": "bool", "meaning": f"The user wrote the {name}.", "from": {"mentioned": {"arg": name}, "as": form}}

    bindings = Bindings.model_validate({"facts": {"user.gave_email": said("email", "text"),
                                                  "user.gave_phone": said("phone", "digits"),
                                                  "user.gave_birthday": said("born", "date")}})
    conversation = Conversation()
    conversation.user_said("I'm Ada@Example.org, call (555) 010-0123, born 1990-07-04.")
    given = {"email": "ada@example.org", "phone": "555-010-0123", "born": "07/04/1990"}
    assert bindings.compute("verify", given, None, conversation) == {
        "user.gave_email": True, "user.gave_phone": True, "user.gave_birthday": True}
    other = {"email": "ada@example.or", "phone": "555-010-0124", "born": "07/04/1991"}
    assert bindings.compute("verify", other, None, conversation) == {
        "user.gave_email": False, "user.gave_phone": False, "user.gave_birthday": False}
    assert "user.gave_birthday" not in bindings.compute("verify", {"born": "not a date"}, None, conversation)


BILLING = [{"type": "function", "function": {"name": "issue_refund", "description": "Refund part of a paid invoice.",
                                             "parameters": {"type": "object", "properties": {
                                                 "invoice_id": {"type": "string"},
                                                 "amount_usd": {"type": "number"},
                                                 "reason": {"type": "string", "enum": ["billing_error", "outage"]},
                                                 "note": {"type": ["string", "null"]}},
                                                 "required": ["invoice_id", "amount_usd", "reason"]}}},
           {"name": "ping", "description": "Check that the service answers."},
           {"name": "lookup", "description": "Look anything up.", "parameters": {"type": "object"}}]
REFUND_TAKES = ("issue_refund takes invoice_id (string, required), amount_usd (number, required), reason (string, "
                "required), note (string).")


def billing_guard(tmp_path):
    """A guard over a vocabulary made from tool schemas: refunds up to USD 200, and two tools without argument lists."""
    policy = "Refunds, pings and lookups are allowed. No refund is above USD 200."
    bindings = domain_from_tools("billing-arguments", BILLING)
    source = SourceDocument.from_bytes("billing-arguments", policy.encode())
    span = lambda quote: {"document_id": "billing-arguments", "document_sha256": source.sha256,
                          "start": policy.index(quote), "end": policy.index(quote) + len(quote), "quote": quote}
    allowed, cap = span("Refunds, pings and lookups are allowed."), span("No refund is above USD 200.")
    tools = ["issue_refund", "ping", "lookup"]
    clause = lambda clause_id, where: {"clause_id": clause_id, "source": where, "mechanisms": ["AUTHORIZATION"],
                                       "disposition": "SUPPORTED", "affected_tools": tools, "scope_known": True,
                                       "clarification": None}
    rule = lambda rule_id, where, kind, when, tools=tools: {"rule_id": rule_id, "clause_id": rule_id, "source": where,
                                                             "tools": tools, "kind": kind, "when": when, "requirement": None}
    (tmp_path / "policy.md").write_bytes(policy.encode())
    (tmp_path / "rules.json").write_text(json.dumps({"document_id": "billing-arguments", "draft": {
        "change_rationale": None, "clauses": [clause("allowed", allowed), clause("cap", cap)], "rules": [
            rule("allowed", allowed, "permission", {"op": "eq", "left": {"literal": True}, "right": {"literal": True}}),
            rule("cap", cap, "prohibition", {"op": "gt", "left": {"fact": "amount_usd_x100"}, "right": {"literal": 20000}},
                 ["issue_refund"])]}}), encoding="utf-8")
    return Guard.load("billing-arguments", tmp_path / "rules.json", tmp_path / "policy.md", OPA, bindings=bindings,
                      log=tmp_path / "log.sqlite3")


def test_a_call_with_an_argument_its_tool_does_not_take_is_blocked_before_any_rule_and_told_the_tools_arguments(tmp_path):
    guard = billing_guard(tmp_path)
    call = {"invoice_id": "i1", "amount_usd": 50, "reason": "billing_error", "refund": "seats we had removed"}
    refused = guard.decide_call("issue_refund", call)
    assert (refused["kind"], refused["rules"], refused["facts"]) == ("BLOCK", ["arguments"], {})
    assert refused["bad_arguments"] == [{"argument": "refund", "problem": "unknown"}] and refused["arguments"] == call
    assert guard.feedback(refused) == (
        "POLICY_GUARD BLOCK: this call was NOT executed. Its arguments do not fit issue_refund: refund is not an argument "
        f"of issue_refund. {REFUND_TAKES} Correct the arguments, asking the user for any value you do not have, and "
        "propose the call again.")
    logged = guard.journal.entries()[-1]
    assert (logged["tool"], logged["arguments"], logged["kind"], logged["rules"]) == ("issue_refund", call, "BLOCK", ["arguments"])
    fixed = {**{key: value for key, value in call.items() if key != "refund"}, "note": "seats we had removed"}
    assert guard.decide_call("issue_refund", fixed)["kind"] == "ALLOW"
    # a call that fits is decided by the rules as before, and they still block what they block
    assert guard.decide_call("issue_refund", {**fixed, "amount_usd": 250})["rules"] == ["cap"]


def test_a_call_without_a_required_argument_is_blocked_and_told_which_one(tmp_path):
    guard = billing_guard(tmp_path)
    refused = guard.decide_call("issue_refund", {"invoice_id": "i1", "amount_usd": 50, "bonus": 1})
    assert (refused["kind"], refused["rules"]) == ("BLOCK", ["arguments"])
    assert refused["bad_arguments"] == [{"argument": "bonus", "problem": "unknown"},
                                        {"argument": "reason", "problem": "missing"}]
    told = guard.feedback(refused)
    assert "bonus is not an argument of issue_refund; reason is required and missing." in told and REFUND_TAKES in told


def test_a_call_with_an_argument_of_the_wrong_basic_type_is_blocked_and_a_whole_number_is_a_number(tmp_path):
    guard = billing_guard(tmp_path)
    refused = guard.decide_call("issue_refund", {"invoice_id": "i1", "amount_usd": "50", "reason": "billing_error"})
    assert refused["bad_arguments"] == [{"argument": "amount_usd", "problem": "type", "expected": "number", "given": "string"}]
    assert "amount_usd must be a number, not a string." in guard.feedback(refused)
    for wrong, given in ((True, "boolean"), ([50], "array"), ({"usd": 50}, "object")):
        assert guard.decide_call("issue_refund", {"invoice_id": "i1", "amount_usd": wrong, "reason": "outage"})[
            "bad_arguments"] == [{"argument": "amount_usd", "problem": "type", "expected": "number", "given": given}]
    assert guard.decide_call("issue_refund", {"invoice_id": 7, "amount_usd": 5, "reason": "outage"})["bad_arguments"] == [
        {"argument": "invoice_id", "problem": "type", "expected": "string", "given": "number"}]
    for fits in ({"amount_usd": 50}, {"amount_usd": 49.5}, {"amount_usd": 50, "note": None}, {"amount_usd": 5, "note": "x"}):
        assert guard.decide_call("issue_refund", {"invoice_id": "i1", "reason": "outage", **fits})["kind"] == "ALLOW"


def test_a_tool_without_a_known_schema_passes_unchecked(tmp_path):
    guard = billing_guard(tmp_path)
    assert guard.decide_call("ping", {"anything": 1})["kind"] == "ALLOW"  # no schema at all
    assert guard.decide_call("lookup", {"q": "inv_1", "deep": True})["kind"] == "ALLOW"  # a schema without argument list
    assert sorted(DOMAINS["billing-arguments"]["arguments"]) == ["issue_refund", "lookup"]
    # what a schema leaves open is not checked either: other arguments it admits, a type it does not name plainly
    open_schema = {"type": "object", "properties": {"q": {"type": "string"}}, "required": ["q"], "additionalProperties": True}
    assert argument_problems(open_schema, {"q": "x", "page": 2}) == []
    assert argument_problems({**open_schema, "additionalProperties": {"type": "integer"}}, {"q": "x", "page": 2}) == []
    loose = {"type": "object", "properties": {"q": {}, "n": {"anyOf": [{"type": "integer"}, {"type": "null"}]},
                                              "ref": {"$ref": "#/defs/thing"}}}
    assert argument_problems(loose, {"q": [1], "n": 3, "ref": "anything"}) == []
    assert argument_problems(loose, {"n": "3"}) == [{"argument": "n", "problem": "type", "expected": "integer", "given": "string"}]
