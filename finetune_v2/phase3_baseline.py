"""Phase 3 step 1 — which alerts can a repair actually be verified against?

A repair is only verifiable if the originating alert can be reproduced on the
unmodified function first. If a rule does not fire on the pristine code, its
absence after a patch proves nothing, and counting such a case as "fixed" would
inflate the result with alerts that were never demonstrably present.

This re-scans every candidate with the same analyzer and rule that produced it
and emits the eligible population.

Candidates: alerts labelled `true_positive` — gold labels, plus the ones Phase 2
decided as true positives (recorded separately, since those rest on model
judgement rather than review).

Outputs:
    phase3/reproducible.jsonl   per alert: reproduces, parses, other alerts present
    phase3/baseline_report.json

Run:  python finetune_v2/phase3_baseline.py
"""

from __future__ import annotations

import collections
import json
import os
from typing import Any, Iterable

from phase3_rescan import parses_cleanly, scan

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS = os.path.join(ROOT, "corpus")
PHASE2 = os.path.join(ROOT, "phase2")
PHASE3 = os.path.join(ROOT, "phase3")

CPP_HINTS = (".cpp", ".cc", ".cxx", ".hpp", ".hh")


def read_jsonl(path: str) -> Iterable[dict[str, Any]]:
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                yield json.loads(line)


def rule_matches(found: str, wanted: str) -> bool:
    a, b = found.split(":")[-1].lower(), wanted.split(":")[-1].lower()
    return a == b or a.endswith(b) or b.endswith(a)


def main() -> None:
    os.makedirs(PHASE3, exist_ok=True)

    alerts = {a["record_id"]: a for a in read_jsonl(os.path.join(CORPUS, "alerts.jsonl"))}
    labels = {l["record_id"]: l for l in read_jsonl(os.path.join(CORPUS, "labels.jsonl"))}
    targets = {t["record_id"]: t for t in read_jsonl(os.path.join(ROOT, "phase0", "targets.jsonl"))}

    phase2: dict[str, dict[str, Any]] = {}
    p2_path = os.path.join(PHASE2, "results_gemini_primary.jsonl")
    if os.path.exists(p2_path):
        for row in read_jsonl(p2_path):
            if row["record_id"] not in phase2 or phase2[row["record_id"]]["verdict"] == "error":
                phase2[row["record_id"]] = row

    candidates: list[tuple[str, str]] = []
    for record_id, label in labels.items():
        if label["gate_status"] == "retracted":
            continue
        if label["tier"] == "gold_unanimous" and label["label"] == "true_positive":
            candidates.append((record_id, "gold"))
        elif (label["tier"] == "uncertain"
              and phase2.get(record_id, {}).get("verdict") == "true_positive"):
            candidates.append((record_id, "phase2_decided"))

    rows: list[dict[str, Any]] = []
    for index, (record_id, source) in enumerate(sorted(candidates), 1):
        alert = alerts[record_id]
        target = targets.get(record_id, {})
        path = (target.get("file_path") or "").lower()
        cpp = path.endswith(CPP_HINTS)

        found = scan(alert["context"], alert["engine"], cpp)
        reproduces = any(rule_matches(f["rule_id"], alert["rule_id"]) for f in found)
        other = [f["rule_id"] for f in found
                 if not rule_matches(f["rule_id"], alert["rule_id"])]

        rows.append({
            "record_id": record_id,
            "label_source": source,
            "engine": alert["engine"],
            "rule_id": alert["rule_id"],
            "reported_cwes": alert["reported_cwes"],
            "repo_name": target.get("repo_name"),
            "file_path": target.get("file_path"),
            "func_name": target.get("func_name"),
            "is_cpp": cpp,
            "reproduces": reproduces,
            "parses_cleanly": parses_cleanly(alert["context"], cpp),
            "baseline_other_alerts": sorted(set(other)),
            "baseline_alert_count": len(found),
            "has_real_patch": bool((alert.get("reviewer_evidence") or {}).get("patch")),
        })
        if index % 20 == 0:
            print(f"  scanned {index}/{len(candidates)}")

    eligible = [r for r in rows if r["reproduces"]]
    report = {
        "candidates": len(rows),
        "by_label_source": dict(collections.Counter(r["label_source"] for r in rows)),
        "reproduces": len(eligible),
        "reproduction_rate": round(len(eligible) / len(rows), 4) if rows else 0.0,
        "eligible_by_source": dict(collections.Counter(r["label_source"] for r in eligible)),
        "eligible_by_engine": dict(collections.Counter(r["engine"] for r in eligible)),
        "eligible_with_real_patch": sum(1 for r in eligible if r["has_real_patch"]),
        "parses_cleanly": sum(1 for r in rows if r["parses_cleanly"]),
        "non_reproducing_rules": dict(collections.Counter(
            r["rule_id"] for r in rows if not r["reproduces"]).most_common(10)),
        "mean_baseline_alerts": round(
            sum(r["baseline_alert_count"] for r in eligible) / len(eligible), 2) if eligible else 0,
    }

    with open(os.path.join(PHASE3, "reproducible.jsonl"), "w", encoding="utf-8", newline="\n") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    with open(os.path.join(PHASE3, "baseline_report.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False, sort_keys=True)

    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
