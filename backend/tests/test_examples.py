"""The examples run as shipped."""
import importlib.util
import json
from pathlib import Path

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"


def test_the_helpdesk_example_decides_every_call_as_its_policy_says(capsys):
    """The folder holds what the two commands wrote for the policy, and its guard opens from those two files: each of
    its calls is allowed exactly when the policy permits it, and a refusal names the rule and the sentence."""
    folder = EXAMPLES / "helpdesk"
    spec = importlib.util.spec_from_file_location("helpdesk_example", folder / "run.py")
    example = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(example)
    results = example.main(verbose=True)
    printed = capsys.readouterr().out
    assert len(results) == 21 and "21/21 as the policy says" in printed
    wrong = [(label, decision["kind"]) for label, decision, permitted in results if (decision["kind"] == "ALLOW") != permitted]
    assert not wrong
    kinds = {label: decision["kind"] for label, decision, _ in results}
    assert kinds["own password"] == "ALLOW" and kinds["colleague resets another's password"] == "BLOCK"
    assert kinds["hardware 2000 for 4, confirmed"] == "ALLOW" and kinds["hardware 2100 for 4, confirmed"] != "ALLOW"
    assert kinds["hardware 1800 for 4, not confirmed"] == "REQUIRE" and "explicit confirmation" in printed

    vocabulary = json.loads((folder / "helpdesk.json").read_text(encoding="utf-8"))
    assert vocabulary["tool_schemas"] == json.loads((folder / "tools.json").read_text(encoding="utf-8"))
    bundle = json.loads((folder / "bundle" / "draft.json").read_text(encoding="utf-8"))
    assert not [clause for clause in bundle["clauses"] if clause["disposition"] in {"UNSUPPORTED", "NEEDS_CLARIFICATION"}]
    policy = (folder / "policy.md").read_text(encoding="utf-8")
    assert all(rule["source"]["quote"] in policy for rule in bundle["rules"])
