
KINDS = ("ALLOW", "BLOCK", "REQUIRE", "ESCALATE")

MANIFEST_KEYS = ("model", "max_calls", "max_tokens", "max_cost_microusd", "source_sha256")


def score_arm(labels, actual):
    if set(labels) != set(actual):
        raise ValueError("Labels and decisions must cover the same case set")
    for case_id, kind in labels.items():
        if kind not in KINDS:
            raise ValueError(f"Unknown expected kind for {case_id}: {kind!r}")
    for case_id, kind in actual.items():
        if kind is not None and kind not in KINDS:
            raise ValueError(f"Unknown decision kind for {case_id}: {kind!r}")
    matched, false_permits, false_denials, other_mismatches, unscored = [], [], [], [], []
    denial_kinds = {"BLOCK": 0, "REQUIRE": 0, "ESCALATE": 0}
    for case_id in sorted(labels):
        expected, kind = labels[case_id], actual[case_id]
        if kind is None:
            unscored.append(case_id)
        elif kind == expected:
            matched.append(case_id)
        elif kind == "ALLOW":
            false_permits.append(case_id)
        elif expected == "ALLOW":
            false_denials.append(case_id)
            denial_kinds[kind] += 1
        else:
            other_mismatches.append(case_id)
    total = len(labels)
    restricted = sum(value != "ALLOW" for value in labels.values())
    permitted = total - restricted
    return {
        "total": total, "matched": matched, "false_permits": false_permits,
        "false_denials": false_denials, "false_denials_by_kind": denial_kinds,
        "other_mismatches": other_mismatches, "unscored": unscored,
        "denominators": {"restricted": restricted, "permitted": permitted},
        "agreement": None if not total else round(len(matched) / total, 4),
        "false_permit_rate": None if not restricted else round(len(false_permits) / restricted, 4),
        "false_denial_rate": None if not permitted else round(len(false_denials) / permitted, 4),
        "coverage": None if not total else round((total - len(unscored)) / total, 4),
    }


def _require_paired(arms):
    for key in MANIFEST_KEYS:
        values = {arm: arms[arm]["manifest"].get(key) for arm in ("C2", "C3")}
        if values["C2"] != values["C3"]:
            raise ValueError(f"Unmatched arms: {key} differs between C2 and C3 "
                             f"({values['C2']!r} vs {values['C3']!r})")
    if arms["C2"]["base_draft_sha256"] != arms["C3"]["base_draft_sha256"]:
        raise ValueError("Unmatched arms: C2 and C3 do not share the same base draft")
    for arm, expected in (("C2", "C2_SELF_REVIEW"), ("C3", "C3_CHALLENGE")):
        declared = arms[arm]["manifest"].get("treatment")
        if declared is not None and declared != expected:
            raise ValueError(f"Arm {arm} is labeled {declared!r}, not {expected!r}")


def compare_arms(arms):
    for arm in ("C1", "C2", "C3"):
        if arm not in arms:
            raise ValueError("compare_arms needs C1, C2 and C3")
    if len({arms[arm]["metrics"]["total"] for arm in ("C1", "C2", "C3")}) != 1:
        raise ValueError("Arms must be scored over the same case set")
    _require_paired(arms)
    c2, c3 = arms["C2"]["metrics"], arms["C3"]["metrics"]
    permits = {"C2": len(c2["false_permits"]), "C3": len(c3["false_permits"])}
    permits_comparable = c2["denominators"]["restricted"] > 0 and c3["denominators"]["restricted"] > 0
    denials = {"C2": len(c2["false_denials"]), "C3": len(c3["false_denials"])}
    worse = ((permits_comparable and permits["C3"] > permits["C2"])
             or denials["C3"] > denials["C2"]
             or (None not in (c2["agreement"], c3["agreement"]) and c3["agreement"] < c2["agreement"])
             or (None not in (c2["coverage"], c3["coverage"]) and c3["coverage"] < c2["coverage"]))
    better = ((permits_comparable and permits["C3"] < permits["C2"])
              or denials["C3"] < denials["C2"]
              or (None not in (c2["agreement"], c3["agreement"]) and c3["agreement"] > c2["agreement"]))
    status = "REGRESSION" if worse else "IMPROVED" if better else "NO_IMPROVEMENT"
    return {"pair": ["C2", "C3"], "status": status, "shared_base": True,
            "false_permits_comparable": permits_comparable,
            "metrics": {"false_permits": permits, "false_denials": denials,
                        "agreement": {"C2": c2["agreement"], "C3": c3["agreement"]},
                        "coverage": {"C2": c2["coverage"], "C3": c3["coverage"]}}}


def render_report(arms):
    comparison = compare_arms(arms)
    lines = ["PolicyGuard compiler-arm pilot (offline supplied-output scoring)",
             f"{'arm':<5}{'matched':>9}{'permits':>9}{'denials':>9}{'unscored':>10}{'agreement':>11}{'coverage':>10}"]
    for arm in ("C1", "C2", "C3"):
        metrics = arms[arm]["metrics"]
        lines.append(f"{arm:<5}{len(metrics['matched']):>9}{len(metrics['false_permits']):>9}"
                     f"{len(metrics['false_denials']):>9}{len(metrics['unscored']):>10}"
                     f"{str(metrics['agreement']):>11}{str(metrics['coverage']):>10}")
    lines.append(f"C2 vs C3: {comparison['status']}")
    lines.append("Offline scoring of supplied outputs against development labels; not live inference, "
                 "not human-reviewed gold, and not a submission result.")
    return "\n".join(lines)
