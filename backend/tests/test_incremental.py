import hashlib
import json
from pathlib import Path

import pytest

from policyguard import register_domain
from policyguard.compile import compile_policy
from policyguard.incremental import segments, words
from policyguard.models import DOMAINS, EXTERNAL_DOMAINS, use_domain

CONFIG = {"base_url": "https://example.invalid", "model": "offline-fixture",
          "rates": {"label": "test", "input_microusd_per_million": 1, "output_microusd_per_million": 1},
          "reservation": {"tokens": 100000, "cost_microusd": 10000}, "contract_retries": 0, "follow_ups": 0,
          "concurrency": 1}
TRUE = {"op": "eq", "left": {"literal": True}, "right": {"literal": True}}
is_ = lambda fact, value, op="eq": {"op": op, "left": {"fact": fact}, "right": {"literal": value}}
FACTS = {"order.units": ("int", "Units in the order."), "manager.signed": ("bool", "A manager signed off."),
         "order.status": ("str", "Order status.", ["open", "cancelled", "lost"]),
         "customer.confirmed": ("bool", "The customer confirmed the exact call."),
         "refund.cents": ("int", "The refund amount in cents."), "pickup.id_checked": ("bool", "The clerk checked an ID.")}
TOOLS = {"ship": "Ship an order.", "refund": "Refund an order.", "hand_over": "Hand an order over at the desk."}

INTRO = "Clerks help customers with shipping, refunds and pickups."
SHIP = "A clerk can ship an order."
BIG = "It can ship an order above 500 units only when a manager signed off."
GONE = "A cancelled order cannot be shipped."
LOST = "A cancelled or lost order cannot be shipped."
CONFIRM = "A refund needs the customer's confirmation."
LARGE = "A refund above 100 dollars needs a manager."
DESK = "Customers can pick up orders at the desk."
PAID = "Customers can pick up paid orders at the front desk."
ID = "They must show a valid ID."
NICE = "Clerks should be friendly."
POLICY = (f"# Desk policy\n\n{INTRO}\n\n## Shipping\n\n{SHIP} {BIG}\n\n{GONE}\n\n## Refunds\n\n{CONFIRM}\n\n"
          f"## Pickups\n\n{DESK} {ID}\n\n{NICE}\n")


def clause(name, quote, rules, tools=(), disposition="SUPPORTED", why=None):
    """A book entry: what the model writes for the sentence `quote`, a clause and its rules (kind, when, requirement)."""
    return {"clause": {"clause_id": name, "source": {"quote": quote}, "mechanisms": ["AUTHORIZATION"],
                       "disposition": disposition, "affected_tools": list(tools), "scope_known": True,
                       "clarification": why},
            "rules": [{"rule_id": f"{name}.{number}", "clause_id": name, "tools": list(tools), "kind": kind, "when": when,
                       "requirement": requirement} for number, (kind, when, requirement) in enumerate(rules)]}


BOOK = [clause("intro", INTRO, [("permission", TRUE, None)], ["ship", "refund", "hand_over"]),
        clause("ship", SHIP, [("permission", TRUE, None)], ["ship"]),
        clause("big", BIG, [("prohibition", {"op": "all", "operands": [is_("order.units", 500, "gt"),
                                                                        is_("manager.signed", False)]}, None)], ["ship"]),
        clause("gone", GONE, [("prohibition", is_("order.status", "cancelled"), None)], ["ship"]),
        clause("gone", LOST, [("prohibition", {"op": "any", "operands": [is_("order.status", "cancelled"),
                                                                         is_("order.status", "lost")]}, None)], ["ship"]),
        clause("confirm", CONFIRM, [("requirement", TRUE, is_("customer.confirmed", True))], ["refund"]),
        clause("large", LARGE, [("prohibition", {"op": "all", "operands": [is_("refund.cents", 10000, "gt"),
                                                                           is_("manager.signed", False)]}, None)], ["refund"]),
        clause("desk", DESK, [("permission", TRUE, None)], ["hand_over"]),
        clause("desk", PAID, [("permission", TRUE, None)], ["hand_over"]),
        clause("id", ID, [], ["hand_over"], "UNSUPPORTED", "No fact says which ID is valid."),
        clause("id", "They must show a valid photo ID.", [("requirement", TRUE, is_("pickup.id_checked", True))],
               ["hand_over"]),
        {**clause("nice", NICE, []), "clause": {**clause("nice", NICE, [])["clause"], "disposition": "NON_NORMATIVE",
                                                "mechanisms": ["NON_NORMATIVE"]}}]


class Book:
    """A model that writes, for every sentence of the passages it is asked for (the whole policy when no part is
    named), the clause and rules the book has for it."""
    name = "fixture"

    def __init__(self):
        self.packets = []

    def send(self, packet, max_tokens):
        self.packets.append(packet)
        part = packet["context"].get("part")
        texts = part["passages"] if part else [packet["context"]["input"]["text"]]
        entries = [entry for entry in BOOK if any(entry["clause"]["source"]["quote"] in text for text in texts)]
        return json.dumps({"change_rationale": None, "clauses": [entry["clause"] for entry in entries],
                           "rules": [rule for entry in entries for rule in entry["rules"]]}), {"tokens": 10, "cost_microusd": 1}


def vocabulary(facts=FACTS, tools=TOOLS):
    """Register the desk's vocabulary, in place of the one registered before."""
    DOMAINS.pop("desk", None)
    EXTERNAL_DOMAINS.pop("desk", None)
    register_domain("desk", facts, tools, prerequisites=["customer.confirmed", "pickup.id_checked"])


@pytest.fixture(autouse=True)
def desk():
    vocabulary()
    yield
    vocabulary()


def compiled(tmp_path, text, name, previous=None, samples=1, config=None, domain="desk"):
    """The result of compiling `text` into tmp_path/name, the model's packets and the lines said."""
    model, said = Book(), []
    result = compile_policy(text.encode(), "desk", config or CONFIG, tmp_path / f"{name}.sqlite3", tmp_path / name, model,
                            domain=domain, samples=samples, progress=said.append, previous=previous)
    return result, model.packets, said


def drafted(folder):
    return json.loads((Path(folder) / "draft.json").read_text(encoding="utf-8"))


def rules_of(folder):
    return {rule["rule_id"]: rule for rule in drafted(folder)["rules"]}


@pytest.fixture
def first(tmp_path):
    """The bundle of the whole policy, compiled twice and settled."""
    result, packets, _ = compiled(tmp_path, POLICY, "first", samples=2)
    assert len(packets) == 2 and all("part" not in packet["context"] for packet in packets)
    assert result["open_clauses"] == ["id"] and result["model_calls"] == 2
    return tmp_path / "first"


def same_rule(before, after):
    """Whether a rule is the same apart from where its sentence stands and the document's hash."""
    strip = lambda rule: {**rule, "source": {key: value for key, value in rule["source"].items()
                                             if key not in {"start", "end", "document_sha256"}}}
    return json.dumps(strip(before), sort_keys=True) == json.dumps(strip(after), sort_keys=True)


def test_a_policy_is_cut_into_headings_list_items_and_sentences_whatever_the_line_wrapping():
    text = "# Title\n\nOne sentence. Two\nsentences here.\n- An item.\n- Another item!\n\nLast one"
    assert [text[start:end] for start, end, _ in segments(text)] == [
        "# Title", "One sentence.", "Two\nsentences here.", "- An item.", "- Another item!", "Last one"]
    assert [paragraph for _, _, paragraph in segments(text)] == [0, 1, 1, 1, 1, 2]
    assert words("- **Never**  ship `lost`\n orders.") == words("Never ship lost orders.") == "Never ship lost orders."
    assert words("Ship snake_case facts.") == "Ship snake_case facts."


def test_one_sentence_changed_in_the_middle_is_compiled_alone_and_the_other_rules_stay_byte_for_byte(first, tmp_path):
    result, packets, said = compiled(tmp_path, POLICY.replace(GONE, LOST), "changed", previous=first)
    assert len(packets) == 1 and result["incremental"]["model_calls"] == 1
    part = packets[0]["context"]["part"]
    assert part["passages"] == [LOST] and packets[0]["context"]["input"]["text"] == POLICY.replace(GONE, LOST)
    assert "gone" not in {item["clause_id"] for item in part["compiled"]} and len(part["compiled"]) == 7
    assert [item["clause_id"] for item in part["before"]] == ["gone"] and part["before"][0]["sentence"] == GONE
    report = result["incremental"]
    assert report["sentences"] == {"reused": 11, "compiled": 1, "removed": 0}
    assert report["rules"] == {"kept": 5, "changed": ["gone.0"], "added": [], "removed": []}
    assert report["clauses"]["changed"] == ["gone"] and report["clauses"]["kept"] == 7
    before, after = rules_of(first), rules_of(tmp_path / "changed")
    shift = len(LOST) - len(GONE)
    for rule_id in ("intro.0", "ship.0", "big.0"):  # before the change: same offsets, the new document's hash
        assert {**before[rule_id], "source": {**before[rule_id]["source"], "document_sha256": "-"}} == {
            **after[rule_id], "source": {**after[rule_id]["source"], "document_sha256": "-"}}
        assert after[rule_id]["source"]["document_sha256"] == hashlib.sha256(
            POLICY.replace(GONE, LOST).encode()).hexdigest() != before[rule_id]["source"]["document_sha256"]
    for rule_id in ("confirm.0", "desk.0"):  # after it: moved by the length of the change
        assert same_rule(before[rule_id], after[rule_id])
        assert after[rule_id]["source"]["start"] == before[rule_id]["source"]["start"] + shift
    assert after["gone.0"]["when"]["op"] == "any" and before["gone.0"]["when"]["op"] == "eq"
    assert json.loads((tmp_path / "changed/changes.json").read_text())["rules"]["changed"] == ["gone.0"]
    assert any(line.startswith("rules: 5 kept, 1 changed (gone.0)") for line in said)
    # The same change with three samples compiles the passage three times and settles them as a whole compile does.
    result, packets, _ = compiled(tmp_path, POLICY.replace(GONE, LOST), "settled", previous=first, samples=3)
    assert len(packets) == 3 and all(packet["context"]["part"]["passages"] == [LOST] for packet in packets)
    assert json.loads((tmp_path / "settled/consensus.json").read_text())["completed"] == 3
    assert rules_of(tmp_path / "settled") == after


def test_a_sentence_added_is_the_only_one_compiled_and_adds_its_clause(first, tmp_path):
    text = POLICY.replace(f"{CONFIRM}\n", f"{CONFIRM}\n\n{LARGE}\n")
    result, packets, _ = compiled(tmp_path, text, "added", previous=first)
    assert len(packets) == 1 and packets[0]["context"]["part"]["passages"] == [LARGE]
    assert packets[0]["context"]["part"]["before"] == []
    assert result["incremental"]["rules"] == {"kept": 6, "changed": [], "added": ["large.0"], "removed": []}
    assert result["incremental"]["sentences"] == {"reused": 12, "compiled": 1, "removed": 0}


def test_a_sentence_removed_takes_its_clause_and_rules_with_it_without_a_model_call(first, tmp_path):
    result, packets, said = compiled(tmp_path, POLICY.replace(f"{GONE}\n\n", ""), "removed", previous=first)
    assert packets == [] and result["incremental"]["model_calls"] == 0 and said[-1].endswith("no model call")
    assert result["incremental"]["rules"] == {"kept": 5, "changed": [], "added": [], "removed": ["gone.0"]}
    assert result["incremental"]["clauses"]["removed"] == ["gone"]
    assert result["incremental"]["sentences"] == {"reused": 11, "compiled": 0, "removed": 1}


def test_sections_moved_keep_every_rule_where_their_sentences_now_stand(first, tmp_path):
    shipping = f"## Shipping\n\n{SHIP} {BIG}\n\n{GONE}\n\n"
    refunds = f"## Refunds\n\n{CONFIRM}\n\n"
    text = POLICY.replace(shipping + refunds, refunds + shipping)
    assert text != POLICY
    result, packets, _ = compiled(tmp_path, text, "moved", previous=first)
    assert packets == [] and result["incremental"]["rules"]["kept"] == 6
    before, after = rules_of(first), rules_of(tmp_path / "moved")
    assert all(same_rule(before[rule_id], after[rule_id]) for rule_id in before)
    assert after["confirm.0"]["source"]["start"] < after["ship.0"]["source"]["start"]
    assert all(text[rule["source"]["start"]:rule["source"]["end"]] == rule["source"]["quote"] for rule in after.values())


def test_whitespace_and_formatting_edits_make_no_model_call_and_keep_the_rules(first, tmp_path):
    text = (POLICY.replace(f"{SHIP} {BIG}", f"{SHIP}\n{BIG.replace('only when', 'only  when')}")
            .replace(GONE, GONE.replace("cannot", "**cannot**")).replace("\n\n## Refunds", "\n\n\n## Refunds")
            .replace(f"{CONFIRM}", f"- {CONFIRM}").replace("# Desk policy", "#  Desk policy"))
    result, packets, _ = compiled(tmp_path, text, "formatted", previous=first)
    assert packets == [] and result["incremental"]["sentences"]["compiled"] == 0
    before, after = rules_of(first), rules_of(tmp_path / "formatted")
    assert all(after[rule_id][key] == before[rule_id][key] for rule_id in before for key in ("when", "kind", "tools"))
    assert after["gone.0"]["source"]["quote"] == "A cancelled order **cannot** be shipped"
    assert after["big.0"]["source"]["quote"] == BIG.replace("only when", "only  when")
    assert result["incremental"]["rules"]["kept"] == 6 and result["incremental"]["clauses"]["kept"] == 8


def test_an_unchanged_policy_makes_no_model_call_and_writes_the_same_rules(first, tmp_path):
    result, packets, _ = compiled(tmp_path, POLICY, "again", previous=first)
    assert packets == [] and result["incremental"]["model_calls"] == 0
    assert (tmp_path / "again/draft.json").read_bytes() == (first / "draft.json").read_bytes()
    assert result["draft_hash"] == json.loads((first / "manifest.json").read_text())["draft_hash"]


def test_a_sentence_that_points_back_at_a_changed_one_is_compiled_with_it(first, tmp_path):
    text = POLICY.replace(SHIP, "A clerk can ship an order today.")
    result, packets, _ = compiled(tmp_path, text, "leans", previous=first)
    assert packets[0]["context"]["part"]["passages"] == [f"A clerk can ship an order today. {BIG}"]
    assert result["incremental"]["sentences"]["compiled"] == 2
    assert result["incremental"]["rules"]["removed"] == ["ship.0"] and result["incremental"]["rules"]["kept"] == 5
    # The sentence a changed one points back at means what it meant: it keeps its rules and is given as context.
    result, packets, _ = compiled(tmp_path, POLICY.replace(BIG, BIG.replace("500", "800")), "alone", previous=first)
    assert packets[0]["context"]["part"]["passages"] == [BIG.replace("500", "800")]
    assert "ship" in {item["clause_id"] for item in packets[0]["context"]["part"]["compiled"]}


def test_a_change_next_to_a_clause_a_person_resolved_keeps_the_decision_and_the_review_log(first, tmp_path):
    from policyguard.resolve import resolve_clause

    # Before the person answers, a change elsewhere neither sends the answer back nor asks again about the open
    # clause it keeps: that clause is the person's to settle.
    result, packets, _ = compiled(tmp_path, POLICY.replace(GONE, LOST), "open", previous=first,
                                  config={**CONFIG, "follow_ups": 4, "contract_retries": 2})
    assert len(packets) == 1 and result["open_clauses"] == ["id"]
    with use_domain("desk"):
        resolve_clause("desk", first, "id", why="The desk checks a photo ID.",
                       rules=[{"kind": "requirement", "tools": ["hand_over"], "when": TRUE,
                               "requirement": is_("pickup.id_checked", True)}])
    resolved = rules_of(first)["id.1"]
    text = POLICY.replace(DESK, PAID)
    result, packets, said = compiled(tmp_path, text, "beside", previous=first)
    assert packets[0]["context"]["part"]["passages"] == [PAID], "the resolved sentence that points back is not compiled"
    assert result["incremental"]["check"] == ["id"] and any("check it" in line for line in said)
    assert same_rule(resolved, rules_of(tmp_path / "beside")["id.1"]) and result["open_clauses"] == []
    clauses = {item["clause_id"]: item for item in drafted(tmp_path / "beside")["clauses"]}
    assert clauses["id"]["clarification"].startswith("Reviewer: The desk checks a photo ID.")
    log = json.loads((tmp_path / "beside/review_log.json").read_text())
    assert [(entry["clause_id"], entry["action"], entry.get("superseded")) for entry in log] == [("id", "rules", None)]
    # When the resolved sentence itself changes it is compiled again, and the log says the decision was superseded.
    result, packets, _ = compiled(tmp_path, text.replace(ID, "They must show a valid photo ID."), "superseded",
                                  previous=tmp_path / "beside")
    assert packets[0]["context"]["part"]["passages"] == ["They must show a valid photo ID."]
    log = json.loads((tmp_path / "superseded/review_log.json").read_text())
    assert log[0]["superseded"].startswith("its sentence changed") and result["open_clauses"] == []
    assert result["incremental"]["superseded"] == ["id"]


def test_another_vocabulary_or_document_is_compiled_in_full_and_says_why(first, tmp_path):
    vocabulary({**FACTS, "order.weight": ("int", "Weight in grams.")})
    result, packets, said = compiled(tmp_path, POLICY.replace(GONE, LOST), "full", previous=first, samples=2)
    assert len(packets) == 2 and all("part" not in packet["context"] for packet in packets)
    assert result["compiled_in_full"] == "the vocabulary changed: fact order.weight added" and said[0].startswith("compiled in full")
    vocabulary(tools={**TOOLS, "ship": "Ship an order by courier."})
    result, _, _ = compiled(tmp_path, POLICY, "tool", previous=first, samples=2)
    assert result["compiled_in_full"] == "the vocabulary changed: tool ship redefined"
    vocabulary()
    model, said = Book(), []
    result = compile_policy(POLICY.encode(), "other-desk", CONFIG, tmp_path / "o.sqlite3", tmp_path / "other", model,
                            domain="desk", samples=2, progress=said.append, previous=first)
    assert result["compiled_in_full"] == "the previous bundle is of document 'desk', not 'other-desk'" and len(model.packets) == 2
    # A bundle that does not record its vocabulary is reused when its rules fit the current one.
    (first / "vocabulary.json").unlink()
    result, packets, said = compiled(tmp_path, POLICY, "legacy", previous=first)
    assert packets == [] and "does not record its vocabulary" in said[0]
    assert json.loads((tmp_path / "legacy/vocabulary.json").read_text())["facts"].keys() == {*FACTS}
    with pytest.raises(ValueError, match="not a bundle"):
        compiled(tmp_path, POLICY, "nothing", previous=tmp_path / "missing")
