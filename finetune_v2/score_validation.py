"""Score a completed human-validation batch against the Codex labels.

Reports raw agreement and Cohen's kappa, and lists every disagreement so it can
be examined individually rather than hidden inside a summary statistic.

Human `uncertain` verdicts are excluded from the agreement calculation and
reported separately: an abstention is not a disagreement, but a high abstention
rate is itself a finding about how decidable these alerts are from snippet
evidence alone.

Run:  python finetune_v2/score_validation.py [batch_dir]
"""

from __future__ import annotations

import collections
import csv
import json
import os
import sys
from typing import Any

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_BATCH = os.path.join(ROOT, "validation", "batch_v1")

DECISIVE = {"true_positive", "false_positive"}


def cohens_kappa(pairs: list[tuple[str, str]]) -> float | None:
    """Chance-corrected agreement over the decisive pairs."""
    if not pairs:
        return None
    n = len(pairs)
    observed = sum(1 for a, b in pairs if a == b) / n
    labels = {label for pair in pairs for label in pair}
    expected = 0.0
    for label in labels:
        p_a = sum(1 for a, _ in pairs if a == label) / n
        p_b = sum(1 for _, b in pairs if b == label) / n
        expected += p_a * p_b
    if expected >= 1.0:
        return 1.0 if observed >= 1.0 else 0.0
    return (observed - expected) / (1 - expected)


def main() -> None:
    batch = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_BATCH
    # A second argument scores an alternative answers file. Used for the
    # cross-model review, which must never be written into the human slot.
    answers_name = sys.argv[2] if len(sys.argv) > 2 else "answers.csv"
    key_path = os.path.join(batch, ".answer_key.json")
    answers_path = os.path.join(batch, answers_name)

    if not os.path.exists(key_path):
        raise SystemExit(f"no answer key at {key_path}")
    with open(key_path, encoding="utf-8") as handle:
        key = json.load(handle)

    with open(answers_path, encoding="utf-8", newline="") as handle:
        rows = [r for r in csv.DictReader(handle)]

    filled = [r for r in rows if (r.get("verdict") or "").strip()]
    if not filled:
        raise SystemExit(f"{answers_path} has no verdicts filled in yet")

    pairs: list[tuple[str, str]] = []
    disagreements: list[dict[str, Any]] = []
    human_counts: collections.Counter[str] = collections.Counter()
    uncertain: list[str] = []
    unknown_ids: list[str] = []

    for row in filled:
        rid = (row["id"] or "").strip()
        verdict = (row["verdict"] or "").strip().lower()
        human_counts[verdict] += 1
        if rid not in key:
            unknown_ids.append(rid)
            continue
        codex = key[rid]["codex_label"]
        if verdict not in DECISIVE:
            uncertain.append(rid)
            continue
        pairs.append((verdict, codex))
        if verdict != codex:
            disagreements.append({
                "id": rid,
                "record_id": key[rid]["record_id"],
                "human": verdict,
                "codex": codex,
                "engine": key[rid]["engine"],
                "rule_id": key[rid]["rule_id"],
                "note": (row.get("note") or "").strip(),
            })

    agreement = sum(1 for a, b in pairs if a == b) / len(pairs) if pairs else 0.0
    kappa = cohens_kappa(pairs)

    by_engine: dict[str, dict[str, int]] = collections.defaultdict(
        lambda: {"compared": 0, "agreed": 0})
    for row in filled:
        rid = (row["id"] or "").strip()
        verdict = (row["verdict"] or "").strip().lower()
        if rid in key and verdict in DECISIVE:
            cell = by_engine[key[rid]["engine"]]
            cell["compared"] += 1
            cell["agreed"] += int(verdict == key[rid]["codex_label"])

    passes = bool(pairs) and agreement >= 0.80 and kappa is not None and kappa >= 0.60
    report = {
        "batch": os.path.basename(batch),
        "answers_file": answers_name,
        "is_human_review": answers_name == "answers.csv",
        "reviewed": len(filled),
        "of_total": len(key),
        "compared": len(pairs),
        "human_uncertain": len(uncertain),
        "human_verdicts": dict(human_counts),
        "raw_agreement": round(agreement, 4),
        "cohens_kappa": round(kappa, 4) if kappa is not None else None,
        "gate_agreement_80": bool(pairs) and agreement >= 0.80,
        "gate_kappa_60": kappa is not None and kappa >= 0.60,
        "gate_passed": passes,
        "per_engine": {
            engine: {**cell,
                     "agreement": round(cell["agreed"] / cell["compared"], 4) if cell["compared"] else None}
            for engine, cell in sorted(by_engine.items())
        },
        "disagreements": disagreements,
        "unknown_ids": unknown_ids,
    }

    out = os.path.join(batch, "validation_report.json"
                       if answers_name == "answers.csv"
                       else "cross_model_report.json")
    with open(out, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(report, handle, indent=2, ensure_ascii=False, sort_keys=True)

    print(f"reviewed {len(filled)}/{len(key)}   compared {len(pairs)}   "
          f"human uncertain {len(uncertain)}")
    print(f"raw agreement {agreement:.3f}   cohen's kappa "
          f"{kappa if kappa is None else round(kappa, 3)}")
    print(f"gate (>=80% and >=0.60): {'PASSED' if passes else 'NOT PASSED'}")
    for engine, cell in report["per_engine"].items():
        print(f"  {engine:9} {cell['agreed']}/{cell['compared']}  {cell['agreement']}")
    if disagreements:
        print(f"\n{len(disagreements)} disagreement(s):")
        for d in disagreements:
            print(f"  {d['id']}  human={d['human']:15} codex={d['codex']:15} "
                  f"{d['engine']}/{d['rule_id'][:28]}")
            if d["note"]:
                print(f"        note: {d['note'][:100]}")
    if unknown_ids:
        print(f"\nignored unknown ids: {unknown_ids}")
    print(f"\nwritten: {out}")


if __name__ == "__main__":
    main()
