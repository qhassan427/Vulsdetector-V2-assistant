"""Phase 2 analysis — did agentic resolution beat the Phase 1 floor?

Phase 1 set the bar: on the 133 gold control alerts a fixed rule decided 2.3%
at 100% accuracy. Phase 2 must beat that on *coverage at equal or better
accuracy*; a high accuracy on a handful of easy alerts is not progress.

On the 110 abstentions there are no labels, so the measure is decidability
conversion: what fraction of alerts that defeated human reviewers now receive a
confident, evidence-cited verdict — and abstention remains a legitimate outcome,
not a failure.

Run:  python finetune_v2/phase2_analyze.py [results_file.jsonl ...]
"""

from __future__ import annotations

import collections
import glob
import json
import os
import sys
from typing import Any

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PHASE2 = os.path.join(ROOT, "phase2")

DECISIVE = {"true_positive", "false_positive"}
PHASE1_CONTROL = {"decided": 3, "alerts": 133, "coverage": 0.0226, "accuracy": 1.0}
PHASE1_TARGET = {"decided": 8, "alerts": 110, "coverage": 0.0727}


def read_jsonl(path: str):
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                yield json.loads(line)


def deduplicate(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep one row per alert.

    Results are appended, and a resume retries rows that errored, so a retried
    alert legitimately appears twice. Counting both would inflate every total
    and mix a failed attempt in with its successful replacement. The last
    non-error row wins; an error only survives if nothing better exists.
    """
    best: dict[str, dict[str, Any]] = {}
    for row in rows:
        record_id = row["record_id"]
        current = best.get(record_id)
        if current is None:
            best[record_id] = row
        elif current["verdict"] == "error" or row["verdict"] != "error":
            best[record_id] = row
    return list(best.values())


def analyse(rows: list[dict[str, Any]]) -> dict[str, Any]:
    report: dict[str, Any] = {}

    for role in ("control", "target"):
        subset = [r for r in rows if r["role"] == role]
        if not subset:
            continue
        decided = [r for r in subset if r["verdict"] in DECISIVE]
        abstained = [r for r in subset if r["verdict"] == "abstain"]
        errored = [r for r in subset if r["verdict"] == "error"]

        block: dict[str, Any] = {
            "alerts": len(subset),
            "decided": len(decided),
            "abstained": len(abstained),
            "errors": len(errored),
            "coverage": round(len(decided) / len(subset), 4) if subset else 0.0,
            "verdicts": dict(collections.Counter(r["verdict"] for r in subset)),
            "mean_rounds": round(sum(r.get("rounds", 0) for r in subset) / len(subset), 2),
            "mean_seconds": round(sum(r.get("seconds", 0) for r in subset) / len(subset), 1),
            "round_budget_exhausted": sum(1 for r in subset if r.get("exhausted")),
            "tool_usage": dict(collections.Counter(
                t for r in subset for t in (r.get("tools_used") or [])).most_common()),
            "alerts_using_no_tools": sum(1 for r in subset if not r.get("tools_used")),
        }

        if role == "control":
            scored = [r for r in decided if r.get("gold_label")]
            correct = [r for r in scored if r["verdict"] == r["gold_label"]]
            block["scored"] = len(scored)
            block["correct"] = len(correct)
            block["accuracy"] = round(len(correct) / len(scored), 4) if scored else None

            # A false positive wrongly called a true positive wastes developer
            # time; a true positive wrongly dismissed hides a real defect. They
            # are not symmetric and must be reported separately.
            missed = [r for r in scored
                      if r["gold_label"] == "true_positive" and r["verdict"] == "false_positive"]
            spurious = [r for r in scored
                        if r["gold_label"] == "false_positive" and r["verdict"] == "true_positive"]
            block["missed_true_positives"] = len(missed)
            block["spurious_true_positives"] = len(spurious)
            block["error_examples"] = [
                {"record_id": r["record_id"], "gold": r["gold_label"], "said": r["verdict"],
                 "rule": r["rule_id"], "confidence": r.get("confidence"),
                 "reasoning": (r.get("reasoning") or "")[:220]}
                for r in (missed + spurious)[:10]
            ]

            by_engine: dict[str, dict[str, int]] = collections.defaultdict(
                lambda: {"alerts": 0, "decided": 0, "correct": 0})
            for r in subset:
                cell = by_engine[r["engine"]]
                cell["alerts"] += 1
                if r["verdict"] in DECISIVE:
                    cell["decided"] += 1
                    if r["verdict"] == r.get("gold_label"):
                        cell["correct"] += 1
            block["per_engine"] = {
                engine: {**cell,
                         "coverage": round(cell["decided"] / cell["alerts"], 4) if cell["alerts"] else 0,
                         "accuracy": round(cell["correct"] / cell["decided"], 4) if cell["decided"] else None}
                for engine, cell in sorted(by_engine.items())
            }

            floor = PHASE1_CONTROL
            block["vs_phase1"] = {
                "phase1_coverage": floor["coverage"],
                "phase2_coverage": block["coverage"],
                "coverage_gain_x": (round(block["coverage"] / floor["coverage"], 1)
                                    if floor["coverage"] else None),
                "phase1_accuracy": floor["accuracy"],
                "phase2_accuracy": block["accuracy"],
                "phase1_decided": floor["decided"],
                "phase2_decided": block["decided"],
            }
        else:
            block["vs_phase1"] = {
                "phase1_coverage": PHASE1_TARGET["coverage"],
                "phase2_coverage": block["coverage"],
                "phase1_decided": PHASE1_TARGET["decided"],
                "phase2_decided": block["decided"],
            }
            block["abstain_reasons"] = dict(collections.Counter(
                (r.get("missing_fact") or "unstated")[:90] for r in abstained).most_common(10))
            block["confidence_mean"] = (
                round(sum(float(r.get("confidence") or 0) for r in decided) / len(decided), 3)
                if decided else None)

        report[role] = block

    return report


def main() -> None:
    paths = sys.argv[1:] or sorted(glob.glob(os.path.join(PHASE2, "results_*.jsonl")))
    paths = [p for p in paths if "smoke" not in p and "probe" not in p]
    summary: dict[str, Any] = {}

    for path in paths:
        rows = deduplicate(list(read_jsonl(path)))
        if not rows:
            continue
        name = os.path.basename(path).replace("results_", "").replace(".jsonl", "")
        summary[name] = {
            "rows": len(rows),
            "models": dict(collections.Counter(r.get("model", "?") for r in rows)),
            **analyse(rows),
        }

    out = os.path.join(PHASE2, "analysis.json")
    with open(out, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(summary, handle, indent=2, ensure_ascii=False, sort_keys=True)

    for name, block in summary.items():
        print(f"===== {name}  ({block['rows']} rows)")
        for role in ("control", "target"):
            if role not in block:
                continue
            cell = block[role]
            print(f"  -- {role}: {cell['alerts']} alerts, decided {cell['decided']} "
                  f"(coverage {cell['coverage']:.3f}), abstained {cell['abstained']}, "
                  f"errors {cell['errors']}")
            if role == "control":
                print(f"     accuracy {cell['accuracy']} ({cell['correct']}/{cell['scored']})"
                      f"   missed TP {cell['missed_true_positives']}"
                      f"   spurious TP {cell['spurious_true_positives']}")
                print(f"     vs phase1: coverage {PHASE1_CONTROL['coverage']:.3f} -> "
                      f"{cell['coverage']:.3f}  ({cell['vs_phase1']['coverage_gain_x']}x)")
                for engine, e in cell["per_engine"].items():
                    print(f"       {engine:9} cov {e['coverage']:.2f}  acc {e['accuracy']}")
            else:
                print(f"     vs phase1: coverage {PHASE1_TARGET['coverage']:.3f} -> "
                      f"{cell['coverage']:.3f}")
            print(f"     mean rounds {cell['mean_rounds']}, exhausted {cell['round_budget_exhausted']}, "
                  f"no-tool alerts {cell['alerts_using_no_tools']}")
            print(f"     tools: {json.dumps(cell['tool_usage'])[:150]}")
        print()
    print(f"written: {out}")


if __name__ == "__main__":
    main()
