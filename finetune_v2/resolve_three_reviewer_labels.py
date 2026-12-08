"""Resolve two-review disagreements with a blind third vote and promote labels."""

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
    with path.open("w", encoding="utf-8", newline="\n") as destination:
        for record in records:
            destination.write(json.dumps(record, ensure_ascii=False) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--batch", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--primary", type=Path, required=True)
    parser.add_argument("--audit", type=Path, required=True)
    parser.add_argument("--third", type=Path, action="append", default=[])
    parser.add_argument("--round-name", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    batch = {record["review_id"]: record for record in read_jsonl(args.batch.resolve())}
    manifest = {record["record_id"]: record for record in read_jsonl(args.manifest.resolve())}
    primary = {record["review_id"]: record for record in read_jsonl(args.primary.resolve())}
    audit = {record["review_id"]: record for record in read_jsonl(args.audit.resolve())}
    third: dict[str, dict[str, Any]] = {}
    for path in args.third:
        for record in read_jsonl(path.resolve()):
            if record["review_id"] in third:
                raise SystemExit(f"Duplicate third review: {record['review_id']}")
            third[record["review_id"]] = record

    gold: list[dict[str, Any]] = []
    uncertain: list[dict[str, Any]] = []
    disputed: list[dict[str, Any]] = []
    for review_id, first in primary.items():
        second = audit[review_id]
        third_vote = third.get(review_id)
        votes = [first["review_decision"], second["review_decision"]]
        if third_vote is not None:
            votes.append(third_vote["review_decision"])
        counts = Counter(votes)
        majority, majority_count = counts.most_common(1)[0]
        opposing_decisive = DECISIVE.issubset(set(votes))
        record_id = batch[review_id]["record_id"]
        record = dict(manifest[record_id])
        record["review_provenance"] = {
            "round": args.round_name,
            "votes": votes,
            "vote_counts": dict(counts),
            "third_reviewed": third_vote is not None,
            "opposing_decisive_votes": opposing_decisive,
        }
        if opposing_decisive or majority_count < 2:
            record["intrinsic_validity"] = "disputed"
            record["label_tier"] = "disputed"
            disputed.append(record)
        elif majority == "uncertain":
            record["intrinsic_validity"] = "uncertain"
            record["label_tier"] = "uncertain"
            uncertain.append(record)
        elif majority in DECISIVE:
            record["intrinsic_validity"] = majority
            record["label_source"] = "manual_contextual_review"
            record["label_tier"] = (
                "gold_unanimous_double_reviewed"
                if len(votes) == 2
                else "gold_majority_third_adjudicated"
            )
            gold.append(record)
        else:
            raise SystemExit(f"Unexpected vote {majority!r} for {review_id}")

    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    write_jsonl(output / "gold.jsonl", gold)
    write_jsonl(output / "uncertain.jsonl", uncertain)
    write_jsonl(output / "disputed.jsonl", disputed)
    report = {
        "gold": len(gold),
        "gold_labels": dict(Counter(record["intrinsic_validity"] for record in gold)),
        "gold_tiers": dict(Counter(record["label_tier"] for record in gold)),
        "uncertain": len(uncertain),
        "disputed": len(disputed),
        "third_reviews_supplied": len(third),
        "policy": "A decisive label requires at least two agreeing votes and no opposing decisive vote. Two uncertain votes exclude the record. TP-versus-FP votes remain disputed.",
    }
    (output / "resolution_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
