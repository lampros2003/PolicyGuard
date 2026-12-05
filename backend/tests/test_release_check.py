"""A release gate catches unsafe allowances in outside-text examples."""

import json
import subprocess
import sys

from scripts.release_check import evaluate
from test_web import ROOT


def test_release_check_passes_a_clean_case_set_and_fails_unsafe_compiles():
    good = evaluate(ROOT / "examples/larkspur")
    dot = evaluate(ROOT / "examples/dot-refunds")
    gdpr = evaluate(ROOT / "examples/gdpr-requests")
    assert good["release_pass"] and good["cases"] == 35
    assert len(dot["unsafe_permissions"]) == 13 and not dot["release_pass"]
    assert len(gdpr["unsafe_permissions"]) == 7 and not gdpr["release_pass"]
    assert "deny-cancelled-rejected" in dot["unsafe_permissions"]
    assert "erase-invoices-kept-by-law" in gdpr["unsafe_permissions"]


def test_cli_exits_nonzero_for_unsafe_permissions():
    command = [sys.executable, "-m", "policyguard.cli", "release-check"]
    good = subprocess.run([*command, str(ROOT / "examples/larkspur")], capture_output=True, text=True, check=False)
    bad = subprocess.run([*command, str(ROOT / "examples/dot-refunds")], capture_output=True, text=True, check=False)
    assert good.returncode == 0 and json.loads(good.stdout)["release_pass"]
    assert bad.returncode == 1 and not json.loads(bad.stdout)["release_pass"]


def test_strict_refusal_kinds_expose_the_larkspur_escalation():
    example = ROOT / "examples/larkspur"
    report = evaluate(example, strict_kinds=True)
    assert report["wrong_refusal_kind"] == ["refund-other-workspace"]
    assert not report["release_pass"]
    command = [sys.executable, "-m", "policyguard.cli", "release-check", str(example), "--strict-kinds"]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    assert result.returncode == 1 and not json.loads(result.stdout)["release_pass"]
