import json
from pathlib import Path

import pytest

from policyguard import register_domain
from policyguard.analysis import ask_steps, procedures, unasked_steps
from policyguard.authoring import draft_checker
from policyguard.compile import compile_policy
from policyguard.guard import Guard
from policyguard.models import DOMAINS, EXTERNAL_DOMAINS, PolicyDraft, SourceDocument, use_domain
from policyguard.paths import ROOT
from policyguard.reference import evaluate_reference

CONFIG = {"base_url": "https://example.invalid", "model": "offline-fixture",
          "rates": {"label": "test", "input_microusd_per_million": 1, "output_microusd_per_million": 1},
          "reservation": {"tokens": 100000, "cost_microusd": 10000}, "contract_retries": 0, "follow_ups": 4,
          "concurrency": 1}
TRUE = {"op": "eq", "left": {"literal": True}, "right": {"literal": True}}
is_ = lambda fact, value, op="eq": {"op": op, "left": {"fact": fact}, "right": {"literal": value}}
GRANT = "The agent can add data to a line."
MOST = "The maximum amount of data that can be refueled is 2GB."
STEPS = ("To refuel data you should:\n- Ask them how much data they want to refuel\n- Confirm the price\n"
         "- Apply the refueled data to the line the user named.")
POLICY = f"# Data desk\n\n## Refueling\n{GRANT}\n{MOST}\n{STEPS}\n\nThe agent should be polite.\n"
STEP = "step:refuel_data:confirmation.explicit_yes"
CONFIRMED = {"kind": "requirement", "tools": ["refuel_data"], "when": TRUE,
             "requirement": is_("confirmation.explicit_yes", True)}


@pytest.fixture(autouse=True)
def desk():
    DOMAINS.pop("data-desk", None)
    EXTERNAL_DOMAINS.pop("data-desk", None)
    register_domain("data-desk", {"refuel.centi_gb": ("int", "Data in the call, in hundredths of a GB."),
                                  "confirmation.explicit_yes": ("bool", "The user said yes to this exact action.")},
                    {"refuel_data": "Add data to a line.", "send_receipt": "Send the user a receipt."},
                    fact_tools={"refuel.centi_gb": ["refuel_data"]}, prerequisites=["confirmation.explicit_yes"])
    with use_domain("data-desk"):
        yield


def clause(name, quote, rules, tools, disposition="SUPPORTED"):
    return ({"clause_id": name, "source": {"quote": quote}, "mechanisms": ["AUTHORIZATION"], "disposition": disposition,
             "affected_tools": tools, "scope_known": True, "clarification": None},
            [{"rule_id": f"{name}.{number}", "clause_id": name, "tools": tools, **rule}
             for number, rule in enumerate(rules)])


def answer(*entries):
    return json.dumps({"change_rationale": None, "clauses": [entry[0] for entry in entries],
                       "rules": [rule for entry in entries for rule in entry[1]]})


GRANTED = clause("grant", GRANT, [{"kind": "permission", "when": TRUE, "requirement": None}],
                 ["refuel_data", "send_receipt"])
LIMITED = clause("most", MOST, [{"kind": "prohibition", "when": is_("refuel.centi_gb", 200, "gt"),
                                 "requirement": None}], ["refuel_data"])


class Model:
    """Compiles the policy without the steps, and answers a clause's own call with `follow_up` (None: no answer)."""
    name = "fixture"

    def __init__(self, follow_up=None):
        self.follow_up, self.asked = follow_up, []

    def send(self, packet, max_tokens):
        usage = {"tokens": 10, "cost_microusd": 1}
        if packet.get("stage") == "clause-follow-up":
            self.asked.append(packet["context"]["clause"])
            if self.follow_up is None:
                from policyguard.transport import ProviderRefusal
                raise ProviderRefusal("PROVIDER_EMPTY_OUTPUT: no answer")
            return json.dumps(self.follow_up), usage
        return answer(GRANTED, LIMITED), usage


def compiled(tmp_path, model, samples):
    return compile_policy(POLICY.encode(), "data-desk", CONFIG, tmp_path / "runs.sqlite3", tmp_path / "bundle", model,
                          domain="data-desk", samples=samples)


def refuels(folder, **facts):
    guard = Guard.from_bundle("data-desk", folder, server=False, engine="python")
    return guard.decide("refuel_data", facts)


def test_a_sentence_that_introduces_steps_is_found_with_each_of_its_items():
    text = "Intro.\nTo refuel data you should:\n- Ask\n- Confirm the price\n  - twice\nAfter the list.\n- not a step\n"
    [(start, end, items)] = list(procedures(text))
    assert text[start:end] == "To refuel data you should:"
    assert [text[a:b] for a, b in items] == ["Ask", "Confirm the price", "twice"]
    nested = "Change:\n- If the user is gold:\n  - Confirm first\n- Other\n"
    assert [[nested[a:b] for a, b in items] for _, _, items in procedures(nested)] == [
        ["If the user is gold:", "Confirm first", "Other"], ["Confirm first"]]


def test_a_step_that_asks_for_a_prerequisite_no_rule_asks_for_holds_its_tool_open_with_a_question():
    source = SourceDocument.from_bytes("data-desk", POLICY.encode())
    draft = draft_checker(source)(json.loads(answer(GRANTED, LIMITED)))
    assert ask_steps(draft, source) is draft, "the checked draft already holds the step open"
    opened = next(item for item in draft.clauses if item.clause_id == STEP)
    assert (opened.disposition, opened.affected_tools) == ("NEEDS_CLARIFICATION", ["refuel_data"])
    assert opened.source.quote == STEPS[:STEPS.index("Confirm the price") + len("Confirm the price")]
    assert '"Confirm the price"' in opened.clarification and "confirmation.explicit_yes" in opened.clarification
    decide = lambda **facts: evaluate_reference(draft, source, "refuel_data", facts)["kind"]
    assert decide(**{"refuel.centi_gb": 100, "confirmation.explicit_yes": False}) == "ESCALATE"
    assert decide(**{"refuel.centi_gb": 300, "confirmation.explicit_yes": True}) == "BLOCK", "the rules still decide"
    assert evaluate_reference(draft, source, "send_receipt", {})["kind"] == "ALLOW", "a tool the steps are not for"


def test_a_draft_that_asks_for_the_prerequisite_or_a_step_already_decided_gets_no_new_question():
    source = SourceDocument.from_bytes("data-desk", POLICY.encode())
    asking = clause("steps", STEPS, [CONFIRMED], ["refuel_data"])
    draft = draft_checker(source)(json.loads(answer(GRANTED, LIMITED, asking)))
    assert STEP not in {item.clause_id for item in draft.clauses} and not unasked_steps(draft, source)
    opened = draft_checker(source)(json.loads(answer(GRANTED, LIMITED)))
    payload = opened.model_dump(mode="json")
    for item in payload["clauses"]:
        if item["clause_id"] == STEP:
            item.update(disposition="NON_NORMATIVE", affected_tools=[], mechanisms=["NON_NORMATIVE"],
                        clarification="Asked in its own call: the step restricts no call.")
    dismissed = PolicyDraft.model_validate(payload)
    assert ask_steps(dismissed, source) is dismissed, "a step asked about and settled stays settled"


def test_steps_without_a_prerequisite_or_for_a_tool_whose_calls_do_not_carry_it_add_nothing():
    for text in (POLICY.replace("Confirm the price", "Tell them the price"),
                 POLICY.replace("To refuel data you should:", "Do this:"),
                 POLICY.replace("To refuel data you should:", "To send a receipt you should:")):
        source = SourceDocument.from_bytes("data-desk", text.encode())
        draft = draft_checker(source)(json.loads(answer(GRANTED, LIMITED)))
        assert STEP not in {item.clause_id for item in draft.clauses}, text
    DOMAINS.pop("data-desk", None)
    EXTERNAL_DOMAINS.pop("data-desk", None)
    register_domain("data-desk", {"refuel.centi_gb": ("int", "Data in the call, in hundredths of a GB."),
                                  "confirmation.explicit_yes": ("bool", "The user said yes to this exact action.")},
                    {"refuel_data": "Add data to a line.", "send_receipt": "Send the user a receipt."},
                    fact_tools={"refuel.centi_gb": ["refuel_data"], "confirmation.explicit_yes": ["send_receipt"]},
                    prerequisites=["confirmation.explicit_yes"])
    source = SourceDocument.from_bytes("data-desk", POLICY.encode())
    assert STEP not in {item.clause_id for item in draft_checker(source)(json.loads(answer(GRANTED, LIMITED))).clauses}


def test_a_compile_that_leaves_a_step_out_asks_about_it_in_a_call_of_its_own_and_the_answer_makes_it_a_rule(tmp_path):
    model = Model({"disposition": "SUPPORTED", "affected_tools": ["refuel_data"], "clarification": None,
                   "rules": [{"rule_id": None, **CONFIRMED}]})
    result = compiled(tmp_path, model, samples=2)
    assert [asked["clause_id"] for asked in model.asked] == [STEP]
    asked = model.asked[0]
    assert "Confirm the price" in asked["sentence"] and "confirmation.explicit_yes" in asked["left_open_because"]
    assert result["open_clauses"] == [] and f"{STEP}: resolved" in result["asked_again"]
    folder = tmp_path / "bundle"
    assert refuels(folder, **{"refuel.centi_gb": 100, "confirmation.explicit_yes": False})["kind"] == "REQUIRE"
    assert refuels(folder, **{"refuel.centi_gb": 100, "confirmation.explicit_yes": True})["kind"] == "ALLOW"
    assert refuels(folder, **{"refuel.centi_gb": 300, "confirmation.explicit_yes": True})["kind"] == "BLOCK"


def test_a_step_whose_own_call_gets_no_answer_stays_open_and_no_call_skips_it(tmp_path):
    result = compiled(tmp_path, Model(), samples=2)
    assert STEP in result["open_clauses"] and "refuel_data" in result["held_tools"]
    listed = json.loads((tmp_path / "bundle" / "open_clauses.json").read_text(encoding="utf-8"))
    assert STEP in [item["clause_id"] for item in listed]
    decision = refuels(tmp_path / "bundle", **{"refuel.centi_gb": 100, "confirmation.explicit_yes": False})
    assert decision["kind"] == "ESCALATE" and decision["open_clauses"] == [STEP]


def test_the_telecom_policy_has_its_refuel_confirmation_asked_for_when_a_draft_leaves_it_out():
    recorded = json.loads((ROOT / "policies/external/tau2/c0-telecom-draft.json").read_text(encoding="utf-8"))["draft"]
    source = SourceDocument.from_bytes("tau2-telecom", (ROOT / "docs/tau2_compiled/telecom/source.md").read_bytes())
    with use_domain("tau2-telecom"):
        whole = PolicyDraft.model_validate(recorded)
        assert unasked_steps(whole, source) == []
        recorded["rules"] = [rule for rule in recorded["rules"] if rule["clause_id"] != "REFUEL_CONFIRM"]
        recorded["clauses"] = [item for item in recorded["clauses"] if item["clause_id"] != "REFUEL_CONFIRM"]
        [(tool, fact, start, end, step)] = unasked_steps(PolicyDraft.model_validate(recorded), source)
    assert (tool, fact, step) == ("refuel_data", "confirmation.explicit_yes", "Confirm the price")
    assert source.text[start:end].startswith("To refuel data you should:")


def test_the_shipped_airline_and_retail_bundles_have_no_step_left_out():
    for name in ("airline", "retail"):
        folder = ROOT / "docs/tau2_compiled" / name
        source = SourceDocument.model_validate_json((folder / "source.json").read_bytes())
        with use_domain(f"tau2-{name}"):
            draft = PolicyDraft.model_validate(json.loads(Path(folder / "draft.json").read_text(encoding="utf-8")))
            assert unasked_steps(draft, source) == [], name
