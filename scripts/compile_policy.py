"""Compile a refund-domain policy into a reviewable Rego bundle."""

import argparse
import json
from pathlib import Path

from policyguard.authoring import AuthoringRuns
from policyguard.lowering import save_lowered
from policyguard.models import PolicyDraft, SourceDocument
from policyguard.review import compatible
from policyguard.transport import CONFIG_KEYS, HttpTransport, ProviderRefusal, live_attempt_from_config
from policyguard.witnesses import development_finding_texts


def compile_policy(source_bytes, document_id, config, database, output, transport=None):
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
    run_id = runs.create({"source": source.model_dump(), "model": config["model"], "domain": "refund",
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
    draft = PolicyDraft.model_validate_json(selected["artifact_json"])
    compatible(draft)
    manifest = save_lowered(draft, source, Path(output))
    (Path(output) / "source.md").write_bytes(source_bytes)
    return {**manifest, "run_id": run_id, "selected_attempt": selected["id"], "output": str(output)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "document-id", "config", "database", "output"):
        parser.add_argument(f"--{name}", required=True)
    args = parser.parse_args()
    try:
        result = compile_policy(Path(args.source).read_bytes(), args.document_id,
                                json.loads(Path(args.config).read_text(encoding="utf-8")),
                                Path(args.database), Path(args.output))
    except (ValueError, KeyError, OSError, ProviderRefusal) as exc:
        parser.exit(2, f"{exc}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
