"""Promote calibrated reviews into gold, silver, and uncertain output tiers."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any


DECISIVE = {"true_positive", "false_positive"}


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8-sig") as source:
        return [json.loads(line) for line in source if line.strip()]


def write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as output:
        for record in records:
            output.write(json.dumps(record, ensure_ascii=False) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--batch", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--primary", type=Path, required=True)
    parser.add_argument("--audit", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--round-name", default="calibration_round_2")
    args = parser.parse_args()

    batch = read_jsonl(args.batch.resolve())
    manifest = {record["record_id"]: record for record in read_jsonl(args.manifest.resolve())}
    primary = {record["review_id"]: record for record in read_jsonl(args.primary.resolve())}
    audit = {record["review_id"]: record for record in read_jsonl(args.audit.resolve())}
    record_by_review = {record["review_id"]: record["record_id"] for record in batch}

    gold: list[dict[str, Any]] = []
    silver: list[dict[str, Any]] = []
    uncertain: list[dict[str, Any]] = []
    disputed: list[dict[str, Any]] = []
    for review_id, review in primary.items():
        record = dict(manifest[record_by_review[review_id]])
        # Review-targeting scores are allocation metadata, not admissible model
        # features. Keep them only in the private audit manifest.
        record.pop("targeting", None)
        decision = review["review_decision"]
        second = audit.get(review_id)
        agreement = second is not None and second["review_decision"] == decision
        record["intrinsic_validity"] = decision
        record["label_source"] = "manual_contextual_review"
        record["review_provenance"] = {
            "round": args.round_name,
            "primary_confidence": review["review_confidence"],
            "primary_reason": review["review_reason"],
            "evidence_lines": review["evidence_lines"],
            "double_reviewed": second is not None,
            "reviewer_agreement": agreement if second is not None else None,
        }
        if second is not None and not agreement:
            record["label_tier"] = "disputed"
            disputed.append(record)
        elif decision not in DECISIVE:
            record["label_tier"] = "uncertain"
            uncertain.append(record)
        elif agreement:
            record["label_tier"] = "gold_double_reviewed"
            gold.append(record)
        else:
            record["label_tier"] = "silver_single_reviewed"
            silver.append(record)

    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    write_jsonl(output / "gold_double_reviewed.jsonl", gold)
    write_jsonl(output / "silver_single_reviewed.jsonl", silver)
    write_jsonl(output / "uncertain.jsonl", uncertain)
    write_jsonl(output / "disputed.jsonl", disputed)
    report = {
        "gold_double_reviewed": len(gold),
        "silver_single_reviewed": len(silver),
        "uncertain": len(uncertain),
        "disputed": len(disputed),
        "gold_labels": dict(Counter(record["intrinsic_validity"] for record in gold)),
        "silver_labels": dict(Counter(record["intrinsic_validity"] for record in silver)),
        "training_policy": "Gold is training/evaluation eligible after split checks. Silver may be used only with lower weight. Uncertain and disputed records are excluded from binary training.",
    }
    (output / "promotion_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
