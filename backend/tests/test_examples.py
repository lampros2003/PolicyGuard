"""The examples run as shipped."""
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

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
    assert kinds["own password"] == "ALLOW" and kinds["hardware 2000 for 4, confirmed"] == "ALLOW"
    for label in ("close account, left 10 days ago", "close account of an active employee", "hardware 2100 for 4, confirmed",
                  "hardware 501 for 1, confirmed", "colleague resets another's password", "fourth reset today"):
        assert kinds[label] == "BLOCK", label  # nothing said in the conversation changes these
    for label in ("hardware 1800 for 4, not confirmed", "hardware 1800 for 4, another total confirmed",
                  "own password, identity not verified", "close account, identity not verified"):
        assert kinds[label] == "REQUIRE", label  # the user can still confirm, or pass the identity check
    assert "explicit confirmation" in printed

    vocabulary = json.loads((folder / "helpdesk.json").read_text(encoding="utf-8"))
    assert vocabulary["tool_schemas"] == json.loads((folder / "tools.json").read_text(encoding="utf-8"))
    bundle = json.loads((folder / "bundle" / "draft.json").read_text(encoding="utf-8"))
    assert not [clause for clause in bundle["clauses"] if clause["disposition"] in {"UNSUPPORTED", "NEEDS_CLARIFICATION"}]
    policy = (folder / "policy.md").read_text(encoding="utf-8")
    assert all(rule["source"]["quote"] in policy for rule in bundle["rules"])

    # The facts are readings; the policy's 500, 30 and 3 stand in the rules that quote their sentences.
    rules, bindings = json.dumps(bundle["rules"]), json.dumps(vocabulary["bindings"])
    for number in (500, 30, 3):
        assert f'"literal": {number}' in rules and not re.search(rf"\b{number}\b", bindings), number
    facts = vocabulary["bindings"]["facts"]
    marked = sorted(json.dumps(fact["from"]) for fact in facts.values() if fact.get("prerequisite"))
    assert marked == ['{"confirmed": "call"}', '{"session": "identity_verified"}']
    assert "confirmed_total_usd" not in json.loads((folder / "session.json").read_text(encoding="utf-8"))


TURNED = {"helpdesk": ("run.py", '("own password", "reset_password", {"account_id": "ana"}, session(), True)',
                       '("own password", "reset_password", {"account_id": "ana"}, session(), False)'),
          "larkspur": ("labelled.json", '"ran_before": [],\n  "expect": "allow",\n  "policy": "Anyone may ask',
                       '"ran_before": [],\n  "expect": "never",\n  "policy": "Anyone may ask'),
          "dot-refunds": ("labelled.json", '"expect": "allow",\n  "policy": [\n   "A covered carrier does not have an',
                          '"expect": "never",\n  "policy": [\n   "A covered carrier does not have an'),
          "gdpr-requests": ("labelled.json", '"expect": "never",\n  "policy": "Where the data subject objects to proces',
                            '"expect": "allow",\n  "policy": "Where the data subject objects to proces'),
          "reg-e": ("labelled.json", '"ran_before": [],\n  "expect": "allow",\n  "policy": "It handles',
                    '"ran_before": [],\n  "expect": "never",\n  "policy": "It handles')}


@pytest.mark.parametrize("example", sorted(TURNED))
def test_an_examples_run_script_is_a_regression_check_that_exits_0_as_shipped_and_1_on_a_wrong_decision(example, tmp_path):
    """`python run.py` in an example folder exits 0 as shipped; with one of its labels turned around it exits 1."""
    folder = EXAMPLES / example
    environment = {**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, [str(EXAMPLES.parent / "backend"),
                                                                            os.environ.get("PYTHONPATH")]))}

    def run(script):
        return subprocess.run([sys.executable, str(script)], cwd=tmp_path, env=environment, capture_output=True,
                              text=True, timeout=300)

    shipped = run(folder / "run.py")
    assert shipped.returncode == 0, shipped.stdout[-2000:] + shipped.stderr[-2000:]
    copy = tmp_path / example
    copy.mkdir()
    for path in folder.iterdir():
        if path.is_file():
            (copy / path.name).write_bytes(path.read_bytes())
        elif path.name != "__pycache__":
            (copy / path.name).symlink_to(path, target_is_directory=True)
    name, label, turned = TURNED[example]
    text = (copy / name).read_text(encoding="utf-8")
    assert text.count(label) == 1
    (copy / name).write_text(text.replace(label, turned), encoding="utf-8")
    assert run(copy / "run.py").returncode == 1


def test_the_larkspur_gate_is_the_folder_init_wrote_for_the_files_beside_it():
    """examples/larkspur/gate is what `policyguard init` wrote for the policy, tools, state, session and calls next to
    it: init.json names each of them from the gate folder with the digest it read, and the folder's README compiles
    the policy beside it with the provider that ships with PolicyGuard."""
    folder = EXAMPLES / "larkspur"
    _written_by_init_for_the_files_beside_it(folder)
    readme = (folder / "gate" / "README.md").read_text(encoding="utf-8")
    assert "--source ../policy.md" in readme and "--config nvidia-nemotron" in readme
    assert json.loads((folder / "gate" / "bundle" / "open_clauses.json").read_text(encoding="utf-8")) == []


def _written_by_init_for_the_files_beside_it(folder):
    """init.json of the example's gate: every step done, and each input named from the gate folder, in the example's
    folder, with the digest init read."""
    record = json.loads((folder / "gate" / "init.json").read_text(encoding="utf-8"))
    assert set(record["done"]) == {"vocabulary", "facts", "compile", "open items", "cases", "files"}
    for key, entry in record["inputs"].items():
        if key == "config":
            assert entry == {"provider": "nvidia-nemotron"}
            continue
        path = folder / "gate" / entry["path"]
        assert path.resolve().parent == folder.resolve(), key
        assert hashlib.sha256(path.read_bytes()).hexdigest() == entry["sha256"], key


def test_the_dot_refunds_example_is_a_regulation_compiled_once_and_scored_on_calls_labelled_before_the_compile(capsys):
    """examples/dot-refunds is a real regulation, 14 CFR Part 260 (the U.S. Department of Transportation's airline
    refund rule), excerpted word for word from the eCFR with its citation, and the gate `policyguard init` wrote for it
    once from the files beside it. The 49 calls labelled from the regulation quote the sentences of policy.md that
    decide them, and the shipped gate decides 25 of them as the regulation says; run.py's KNOWN names each of the
    other 24 with its reason."""
    folder = EXAMPLES / "dot-refunds"
    policy = (folder / "policy.md").read_text(encoding="utf-8")
    assert "14 CFR Part 260" in policy and "https://www.ecfr.gov/current/title-14/chapter-II/subchapter-A/part-260" in policy
    calls = json.loads((folder / "labelled.json").read_text(encoding="utf-8"))
    assert len(calls) == 49 and {call["expect"] for call in calls} == {"allow", "needs", "never"}
    assert all(call["policy"] and all(quote in policy for quote in call["policy"]) for call in calls)
    _written_by_init_for_the_files_beside_it(folder)

    spec = importlib.util.spec_from_file_location("dot_refunds_example", folder / "run.py")
    example = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(example)
    results = example.main()
    printed = capsys.readouterr().out
    assert "25/49 as the regulation says" in printed and not example.changed(results)
    assert sorted(example.KNOWN) == sorted(call["id"] for call, _, right in results if not right)


def test_the_gdpr_example_scores_its_gate_as_recorded_on_the_regulations_own_text(capsys):
    """examples/gdpr-requests/gate is what `policyguard init` wrote for the GDPR excerpts and the files beside them, and it
    decides 30 of the 44 calls labelled from the Regulation as the Regulation says: each other call is one run.py names
    in KNOWN with its reason, and the policy is the Official Journal's text with its source in the header."""
    folder = EXAMPLES / "gdpr-requests"
    record = json.loads((folder / "gate" / "init.json").read_text(encoding="utf-8"))
    assert set(record["done"]) == {"vocabulary", "facts", "compile", "open items", "cases", "files"}
    for key, entry in record["inputs"].items():
        if key == "config":
            assert entry == {"provider": "nvidia-nemotron"}
            continue
        path = folder / "gate" / entry["path"]
        assert path.resolve().parent == folder.resolve(), key
        assert hashlib.sha256(path.read_bytes()).hexdigest() == entry["sha256"], key
    readme = (folder / "gate" / "README.md").read_text(encoding="utf-8")
    assert "--source ../policy.md" in readme and "--config nvidia-nemotron" in readme
    assert json.loads((folder / "gate" / "bundle" / "open_clauses.json").read_text(encoding="utf-8")) == []
    policy = (folder / "policy.md").read_text(encoding="utf-8")
    assert "https://eur-lex.europa.eu/eli/reg/2016/679/oj" in policy and "2011/833/EU" in policy

    spec = importlib.util.spec_from_file_location("gdpr_requests_example", folder / "run.py")
    example = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(example)
    results = example.main()
    printed = capsys.readouterr().out
    assert len(results) == 44 and "30/44 as the Regulation says" in printed
    assert sorted(call["id"] for call, _, right in results if not right) == sorted(example.KNOWN)
    labels = json.loads((folder / "labelled.json").read_text(encoding="utf-8"))
    assert all(part in policy for call in labels for part in call["policy"].split(" […] "))


def test_the_reg_e_gate_decides_30_of_the_50_calls_labelled_from_regulation_e_as_it_says(capsys):
    """examples/reg-e/gate is `policyguard init` run once on Regulation E's own text (12 CFR 1005.6 and 1005.11) for
    the files beside it, with every open item answered. It decides 30 of the 50 calls labelled from the regulation
    before the compile as the regulation says, and run.py's KNOWN names each of the other 20 with its reason."""
    folder = EXAMPLES / "reg-e"
    record = json.loads((folder / "gate" / "init.json").read_text(encoding="utf-8"))
    assert set(record["done"]) == {"vocabulary", "facts", "compile", "open items", "cases", "files"}
    for key, entry in record["inputs"].items():
        if key == "config":
            assert entry == {"provider": "nvidia-nemotron"}
            continue
        path = folder / "gate" / entry["path"]
        assert path.resolve().parent == folder.resolve(), key
        assert hashlib.sha256(path.read_bytes()).hexdigest() == entry["sha256"], key
    readme = (folder / "gate" / "README.md").read_text(encoding="utf-8")
    assert "--source ../policy.md" in readme and "--config nvidia-nemotron" in readme
    assert json.loads((folder / "gate" / "bundle" / "open_clauses.json").read_text(encoding="utf-8")) == []
    policy = (folder / "policy.md").read_text(encoding="utf-8")
    draft = json.loads((folder / "gate" / "bundle" / "draft.json").read_text(encoding="utf-8"))
    assert all(rule["source"]["quote"] in policy for rule in draft["rules"])

    spec = importlib.util.spec_from_file_location("reg_e_example", folder / "run.py")
    example = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(example)
    results = example.main()
    printed = capsys.readouterr().out
    assert len(results) == 50 and "30/50 as the regulation says" in printed
    assert sorted(call["expect"] for call, _, _ in results).count("allow") == 22
    assert {call["id"] for call, _, right in results if not right} == set(example.KNOWN)
    assert not example.changed(results)
