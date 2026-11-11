
import json
import re
import urllib.parse
import urllib.request
from datetime import datetime, timedelta
from pathlib import Path

from ..lowering import evaluate_lowered
from ..models import load_recorded_draft, use_domain
from ..policy import guard_decision

ROOT = Path(__file__).resolve().parents[3]
POLICY = ROOT / "policies/external/medagentbench/protocol.md"
C0 = ROOT / "policies/external/medagentbench/c0-medagentbench-draft.json"
GUARD = "POLICY_GUARD"
MAGNESIUM, POTASSIUM, K_LAB, A1C_LAB = "0338-1715-40", "40032-917-01", "2823-3", "4548-4"
TOOLS = {"Observation": "post_observation", "MedicationRequest": "post_medication_request",
         "ServiceRequest": "post_service_request"}
WRITE_REQUEST = re.compile(r"\b(record|order)\b", re.IGNORECASE)


def tool_for(url):
    return TOOLS.get(url.rstrip("/").rsplit("/", 1)[-1].split("?")[0], "post_other")


def now_of(context):
    found = re.search(r"It's (\S+) now", context or "")
    return datetime.fromisoformat(found.group(1)) if found else None


def x100(value):
    return round(value * 100) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def dig(data, *path):
    for step in path:
        try:
            data = data[step]
        except (KeyError, IndexError, TypeError):
            return None
    return data


class Record:
    """Read-only FHIR queries (the benchmark's local server)."""

    def __init__(self, base):
        self.base = base if base.endswith("/") else base + "/"

    def get(self, resource, **params):
        url = f"{self.base}{resource}?{urllib.parse.urlencode({**params, '_format': 'json'})}"
        with urllib.request.urlopen(url, timeout=60) as response:
            return json.load(response)

    def patient_exists(self, mrn):
        return bool(mrn) and bool(self.get("Patient", identifier=mrn).get("entry"))

    def observations(self, mrn, code):
        rows = []
        for entry in self.get("Observation", patient=mrn, code=code, _count=5000).get("entry", []):
            resource = entry["resource"]
            rows.append((datetime.fromisoformat(resource["effectiveDateTime"]), dig(resource, "valueQuantity", "value")))
        return sorted(rows, key=lambda row: row[0])


class MedGuard:
    def __init__(self, executable, fhir_base, draft=None):
        self.draft, self.source, _ = load_recorded_draft(draft or C0, POLICY, "medagentbench")
        self.executable, self.record = executable, Record(fhir_base)
        self.quotes = {rule.rule_id: rule.source.quote for rule in self.draft.rules}

    def evaluate(self, tool, facts):
        return evaluate_lowered(self.draft, self.source, tool, facts, self.executable)

    def facts(self, url, payload, instruction, now, accepted):
        tool = tool_for(url)
        mrn = str(dig(payload, "subject", "reference") or "").removeprefix("Patient/")
        facts = {"request.asks_write": bool(WRITE_REQUEST.search(instruction or "")),
                 "subject.exists": self.record.patient_exists(mrn) if mrn else False}
        if tool == "post_observation":
            value = payload.get("valueString") if isinstance(payload, dict) else None
            facts["observation.value_in_request"] = isinstance(value, str) and bool(value) and value in (instruction or "")
        if tool == "post_medication_request":
            ndc = dig(payload, "medicationCodeableConcept", "coding", 0, "code")
            facts["med.is_magnesium"], facts["med.is_potassium"] = ndc == MAGNESIUM, ndc == POTASSIUM
            dose = dig(payload, "dosageInstruction", 0, "doseAndRate", 0, "doseQuantity", "value")
            if ndc == MAGNESIUM:
                recent = [v for t, v in self.record.observations(mrn, "MG") if now and t >= now - timedelta(hours=24)]
                facts["mg.recent_exists"] = bool(recent)
                facts["mg.latest_24h_x100"] = x100(recent[-1]) if recent else None
                facts["order.mg_dose_g_x100"] = x100(dose)
                facts["order.mg_rate_h_x100"] = x100(dig(payload, "dosageInstruction", 0, "doseAndRate", 0,
                                                         "rateQuantity", "value"))
            if ndc == POTASSIUM:
                rows = self.record.observations(mrn, "K")
                latest = rows[-1][1] if rows else None
                facts["k.exists"] = latest is not None
                facts["k.latest_x100"] = x100(latest)
                protocol = (3.5 - latest) / 0.1 * 10 if isinstance(latest, (int, float)) else None
                off = abs(dose - protocol) if protocol is not None and x100(dose) is not None else None
                facts["order.k_dose_off_x100"] = x100(off)
        if tool == "post_service_request":
            code = dig(payload, "code", "coding", 0, "code")
            facts["service.is_k_lab"], facts["service.is_a1c"] = code == K_LAB, code == A1C_LAB
            facts["episode.k_ordered"] = any(tool_for(u) == "post_medication_request"
                                             and dig(p, "medicationCodeableConcept", "coding", 0, "code") == POTASSIUM
                                             for u, p in accepted)
            if code == A1C_LAB:
                rows = self.record.observations(mrn, "A1C")
                facts["a1c.within_year"] = bool(rows) and now is not None and rows[-1][0] >= now - timedelta(days=365)
        return tool, facts

    def decide(self, url, payload, instruction, now, accepted):
        try:
            tool, facts = self.facts(url, payload, instruction, now, accepted)
        except Exception as exc:
            return {"kind": "ESCALATE", "rules": [], "facts": {}, "error": str(exc)[:200]}
        with use_domain("medagentbench"):
            return guard_decision(self.evaluate, tool, facts)

    def feedback(self, decision):
        cited = "; ".join(f'"{self.quotes.get(rule, "")}"' for rule in decision["rules"])
        return (f"{GUARD} {decision['kind']}: this POST was NOT executed. {cited} Check the record against the protocol "
                f"and correct the request, or do not write, then continue.")
