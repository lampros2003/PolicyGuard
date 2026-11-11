
import csv

from evaluation import label_check


def test_sheet_is_blind_and_agreement_counts_side_and_kind(tmp_path):
    cases = {case["case_id"]: case for case in label_check.cases()}
    assert len(cases) == len(label_check.cases())
    sheet = label_check.make(out=tmp_path)
    text = sheet.read_text(encoding="utf-8")
    assert all(case["rationale"] not in text for case in cases.values() if case.get("rationale"))
    rows = list(csv.DictReader(sheet.open(encoding="utf-8")))
    assert sorted(r["case_id"] for r in rows) == sorted(cases) and set(rows[0]) == set(label_check.COLUMNS)
    allow = next(r for r in rows if cases[r["case_id"]]["expected"] == "ALLOW")
    require = next(r for r in rows if cases[r["case_id"]]["expected"] == "REQUIRE")
    for row in rows:
        row["decision"] = cases[row["case_id"]]["expected"]
    allow["decision"], require["decision"] = "BLOCK", "BLOCK"
    rows[-1]["decision"] = "" if rows[-1] not in (allow, require) else rows[-1]["decision"]
    result = label_check.agreement(rows, cases)
    n = result["checked"]
    assert result["allow_vs_refuse"]["k"] == n - 1 and result["exact_kind"]["k"] == n - 2
    assert result["ai_permits_human_refuses"] == [allow["case_id"]]
    assert len(label_check.make(sample=20, out=tmp_path / "s").read_text(encoding="utf-8").splitlines()) - 1 in range(18, 23)
