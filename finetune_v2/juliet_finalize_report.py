"""Write the Juliet analyzer report and a stratified Gemini review queue."""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterator


PROJECT_ROOT = Path(__file__).resolve().parent.parent
ROOT = PROJECT_ROOT / "juliet_evaluation"
REVIEW_STATUSES = {
    "ground_truth_line_cwe_mismatch",
    "compatible_alert_in_bad_region_off_ground_truth",
}


def jsonl(path: Path) -> Iterator[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def context(path: str, start: Any, end: Any, radius: int = 8) -> dict[str, Any]:
    if not isinstance(start, int):
        return {"start_line": None, "text": ""}
    lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    end_line = end if isinstance(end, int) else start
    first = max(1, start - radius)
    last = min(len(lines), end_line + radius)
    numbered = "\n".join(f"{number:5d}: {lines[number - 1]}" for number in range(first, last + 1))
    return {"start_line": first, "end_line": last, "text": numbered}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metrics", type=Path, default=ROOT / "analyzer_metrics.json")
    parser.add_argument("--alerts", type=Path, default=ROOT / "semgrep_alerts.jsonl")
    parser.add_argument("--max-per-stratum", type=int, default=5)
    args = parser.parse_args()
    metrics = json.loads(args.metrics.read_text(encoding="utf-8"))
    alerts = list(jsonl(args.alerts))

    per_cwe_rows = []
    for cwe, values in metrics["per_cwe"].items():
        per_cwe_rows.append(
            f"| {cwe} | {values['ground_truth_locations']:,} | "
            f"{values['detected_locations']:,} | {values['missed_locations']:,} | "
            f"{values['location_recall']:.1%} |"
        )
    report = f"""# VulsDetector Juliet Semgrep Baseline

## Corpus

- NIST Juliet C/C++ 1.3.1 with extra support
- Selected testcases: {metrics['testcases']:,}
- NIST ground-truth locations: {metrics['ground_truth_locations']:,}
- Source paths scanned: {metrics['paths_scanned']:,}
- Semgrep alerts: {metrics['alerts']:,}
- Semgrep parse warnings/errors: {metrics['semgrep_errors']:,}

Four unscanned extracted paths are byte-identical duplicate archive artifacts;
all unique source contents are represented.

## Primary results

- Testcases with an exact compatible hit: {metrics['testcases_with_compatible_hit']:,}
- Testcase recall: {metrics['testcase_recall']:.2%}
- Exact detected ground-truth locations: {metrics['detected_ground_truth_locations']:,}
- Exact-location recall: {metrics['location_recall']:.2%}
- Exact matching alerts: {metrics['confirmed_matching_alerts']:,}
- Target-compatible alerts in validated good regions: {metrics['compatible_alerts_in_good_regions']:,}
- Precision on this automatically adjudicable subset: {metrics['conservative_alert_precision']:.2%}

The precision figure excludes cross-CWE alerts and off-ground-truth alerts in
bad regions. It is not a claim about all alerts. Exact NIST locations are used
as confirmed positives; compatible alerts in validated good regions are used
as confirmed false-positive candidates.

## Recall by exact NIST CWE

| CWE | Ground-truth locations | Detected | Missed | Recall |
|---|---:|---:|---:|---:|
{chr(10).join(per_cwe_rows)}

## Alert attribution

```json
{json.dumps(metrics['alert_attribution'], indent=2)}
```

## Interpretation

The current Semgrep rules are not an adequate standalone detector for the
selected Juliet scope. CWE-78, CWE-190, CWE-191, and CWE-476 have zero exact
recall. CWE-415 and CWE-416 are below 3% exact recall. The strongest selected
class is CWE-134 at roughly 23% exact recall.

The classifier cannot recover vulnerabilities for which the analyzer emits no
candidate alert. Analyzer coverage and false-positive behavior must therefore
be addressed before classifier retraining is treated as the primary solution.
"""
    (ROOT / "analyzer_metrics.md").write_text(report, encoding="utf-8")

    strata: Counter[tuple[str, str, str]] = Counter()
    selected = []
    for alert in sorted(alerts, key=lambda item: int(item["alert_id"])):
        status = str(alert.get("status"))
        if status not in REVIEW_STATUSES:
            continue
        expected = ",".join(alert.get("expected_testcase_cwes") or []) or "unknown"
        key = (status, str(alert.get("rule_id")), expected)
        if strata[key] >= args.max_per_stratum:
            continue
        strata[key] += 1
        source_context = context(
            str(alert["path"]), alert.get("start_line"), alert.get("end_line")
        )
        selected.append(
            {
                "review_id": f"juliet-{alert['alert_id']}",
                "status_from_pipeline": status,
                "rule_id": alert.get("rule_id"),
                "reported_cwes": alert.get("reported_cwes"),
                "expected_testcase_cwes": alert.get("expected_testcase_cwes"),
                "region_label": alert.get("region_label"),
                "alert_line": alert.get("start_line"),
                "message": alert.get("message"),
                "matched_code": alert.get("matched_code"),
                "source_context": source_context,
                "requested_output": {
                    "decision": "same_vulnerability | different_vulnerability | false_positive | uncertain",
                    "confidence": "number from 0 to 1",
                    "evidence_lines": "list of line numbers",
                    "reason": "short technical explanation",
                },
            }
        )
    with (ROOT / "ambiguous_alerts.jsonl").open(
        "w", encoding="utf-8", newline="\n"
    ) as handle:
        for item in selected:
            handle.write(json.dumps(item, ensure_ascii=False) + "\n")
    review_stats = {
        "records": len(selected),
        "max_per_stratum": args.max_per_stratum,
        "strata": len(strata),
        "statuses": dict(Counter(item["status_from_pipeline"] for item in selected)),
        "authoritative": False,
        "purpose": "Gemini silver-label review; never gold test labels",
    }
    (ROOT / "ambiguous_alerts_stats.json").write_text(
        json.dumps(review_stats, indent=2), encoding="utf-8"
    )
    print(json.dumps(review_stats, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
