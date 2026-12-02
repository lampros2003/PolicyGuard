"""Compile a written policy into a reviewable rule bundle with a live model (challenger, compiler, one repair)."""

import json
from pathlib import Path

from .authoring import AuthoringRuns
from .lowering import save_lowered
from .models import PolicyDraft, SourceDocument, use_domain
from .review import compatible
from .transport import CONFIG_KEYS, HttpTransport, live_attempt_from_config
from .witnesses import development_finding_texts


def compile_policy(source_bytes, document_id, config, database, output, transport=None, domain="refund"):
    """Run the authoring pipeline on one policy document and write the bundle to `output`.

    The bundle holds `draft.json`, `source.json`, `source.md`, the generated `policy.rego` and a manifest. It is
    unreviewed and activates nothing: a refund-domain bundle is imported and reviewed in the web application, any
    other domain's bundle is loaded with `Guard.from_bundle`.
    """
    if Path(database).exists() or Path(output).exists():
        raise ValueError("Choose fresh database and output paths")
    if not isinstance(config, dict) or not isinstance(config.get("model"), str):
        raise ValueError("Provider config needs a model and reservation")
    reservation = config.get("reservation")
    if (not isinstance(reservation, dict) or set(reservation) != {"tokens", "cost_microusd"}
            or any(type(value) is not int or value <= 0 for value in reservation.values())):
        raise ValueError("Reservation needs positive tokens and cost_microusd")
    if set(config) - CONFIG_KEYS:
        raise ValueError(f"Unknown provider config keys: {sorted(set(config) - CONFIG_KEYS)}")
    if transport is None:
        transport = HttpTransport(config["base_url"], config["model"], config["rates"],
                                  key_env=config.get("key_env", "POLICYGUARD_API_KEY"),
                                  path=config.get("path", "/chat/completions"),
                                  timeout=config.get("timeout", 60.0), extra_body=config.get("extra_body"),
                                  structured=config.get("structured"))
    source = SourceDocument.from_bytes(document_id, source_bytes)
    Path(database).parent.mkdir(parents=True, exist_ok=True)
    runs = AuthoringRuns(database)
    run_id = runs.create({"source": source.model_dump(), "model": config["model"], "domain": domain,
                          "max_calls": 3, "max_tokens": 3 * reservation["tokens"],
                          "max_cost_microusd": 3 * reservation["cost_microusd"],
                          "treatment": "C3_CHALLENGE"})
    for agent in ("challenger", "compiler"):
        result = live_attempt_from_config(runs, run_id, agent, config, transport=transport)
        if result["status"] != "CONTRACT_VALID":
            raise ValueError(f"{agent} {result['status']}: {result['error']}")
    attempts = runs.inspect(run_id)["attempts"]
    findings = development_finding_texts(json.loads(attempts[1]["regression_json"])["challenge_findings"])
    selected = attempts[1]
    if findings:
        result = live_attempt_from_config(runs, run_id, "repair", config, transport=transport, findings=findings)
        if result["status"] == "CONTRACT_VALID":
            selected = runs.inspect(run_id)["attempts"][-1]
    with use_domain(domain):
        draft = PolicyDraft.model_validate_json(selected["artifact_json"])
        if domain == "refund":
            compatible(draft)
        manifest = save_lowered(draft, source, Path(output))
    (Path(output) / "source.md").write_bytes(source_bytes)
    return {**manifest, "domain": domain, "run_id": run_id, "selected_attempt": selected["id"], "output": str(output)}
