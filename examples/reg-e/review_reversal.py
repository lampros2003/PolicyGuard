"""Build a reviewed Reg E gate that bounds provisional-credit reversals.

The original `gate/` remains the untouched output of `policyguard init`. This
small review layer uses the same source, bindings, and tool schemas, then adds
the conditions the original unconditional reversal permission omitted.
"""

import json
from pathlib import Path

from policyguard.facts import load_vocabulary
from policyguard.lowering import save_lowered
from policyguard.models import PolicyDraft, SourceDocument, use_domain

HERE = Path(__file__).parent
ORIGINAL = HERE / "gate"
REVIEWED = HERE / "gate-reviewed"
TOOL = "reverse_provisional_credit"


def build(output=REVIEWED):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    vocabulary = json.loads((ORIGINAL / "vocabulary.json").read_text(encoding="utf-8"))
    vocabulary["name"] = "reg-e-reviewed"
    (output / "vocabulary.json").write_text(json.dumps(vocabulary, indent=2), encoding="utf-8")
    domain, _ = load_vocabulary(output / "vocabulary.json")
    source = SourceDocument.model_validate_json((ORIGINAL / "bundle/source.json").read_bytes())
    with use_domain(domain):
        draft = PolicyDraft.model_validate_json((ORIGINAL / "bundle/draft.json").read_bytes())
        start = source.text.index("(d) *Procedures if financial institution determines no error or different error occurred.*")
        end = source.text.index("\n\n(1) *Written explanation.*", start)
        span = {"document_id": source.document_id, "document_sha256": source.sha256,
                "start": start, "end": end, "quote": source.text[start:end]}
        clause_id = "1005.11.d.reviewed-reversal"
        full_use_start = source.text.index("(ii) Informs the consumer, within two business days after the provisional crediting")
        full_use_end = source.text.index(";", full_use_start) + 1
        full_use = {"document_id": source.document_id, "document_sha256": source.sha256,
                    "start": full_use_start, "end": full_use_end,
                    "quote": source.text[full_use_start:full_use_end]}
        full_use_clause = "1005.11.c.2.ii.reviewed-full-use"
        fact = lambda name: {"fact": name}
        literal = lambda value: {"literal": value}
        eq = lambda name, value: {"op": "eq", "left": fact(name), "right": literal(value)}
        allowed_finding = {"op": "any", "operands": [eq("dispute.finding", "no_error"),
                                                       eq("dispute.finding", "different_error")]}
        eligible = {"op": "all", "operands": [eq("dispute.status", "resolved"), allowed_finding]}
        max_reversal = {"calc": "sub", "left": fact("dispute.provisional_credit_usd_x100"),
                        "right": fact("dispute.error_found_usd_x100")}
        rules = [
            {"rule_id": "reviewed_reversal_investigating", "clause_id": full_use_clause,
             "tools": [TOOL], "kind": "prohibition", "when": eq("dispute.status", "investigating"),
             "requirement": None, "source": full_use},
            {"rule_id": "reviewed_reversal_eligibility", "clause_id": clause_id,
             "tools": [TOOL], "kind": "requirement", "when": {"op": "eq", "left": literal(True), "right": literal(True)},
             "requirement": eligible, "source": span},
            {"rule_id": "reviewed_reversal_amount", "clause_id": clause_id,
             "tools": [TOOL], "kind": "prohibition", "when": {"op": "gt", "left": fact("amount_usd_x100"),
                                                            "right": max_reversal}, "requirement": None, "source": span},
            {"rule_id": "reviewed_reversal_positive", "clause_id": clause_id,
             "tools": [TOOL], "kind": "prohibition", "when": {"op": "le", "left": fact("amount_usd_x100"),
                                                            "right": literal(0)}, "requirement": None, "source": span},
        ]
        scoped_rules = [r.model_dump() for r in draft.rules]
        for rule in scoped_rules:
            if rule["rule_id"] == "r_1005_11_b_2_written_confirmation":
                # The send_notice vocabulary has no oral-notice or written-confirmation fields. The original
                # cross-tool rule therefore escalates otherwise valid result and debit notices on unknown facts.
                # Keep the rule on open_dispute, whose call carries all of its required fields.
                rule["tools"] = ["open_dispute"]
        reviewed = PolicyDraft.model_validate({**draft.model_dump(),
            "clauses": [*(c.model_dump() for c in draft.clauses),
                        {"clause_id": full_use_clause, "source": full_use, "mechanisms": ["WORKFLOW_OBLIGATION"],
                         "disposition": "SUPPORTED", "affected_tools": [TOOL], "scope_known": True,
                         "clarification": "Reviewed continued use of provisional funds during investigation."},
                        {"clause_id": clause_id, "source": span, "mechanisms": ["AUTHORIZATION"],
                         "disposition": "SUPPORTED", "affected_tools": [TOOL], "scope_known": True,
                         "clarification": "Reviewed boundary for debiting provisional credit."}],
            "rules": [*scoped_rules, *rules],
            "change_rationale": "Reviewed reversal eligibility and amount against 1005.11(c) and (d); scoped the "
                                "written-confirmation rule to the call carrying its facts."})
        save_lowered(reviewed, source, output / "bundle", fresh=False)


if __name__ == "__main__":
    build()
