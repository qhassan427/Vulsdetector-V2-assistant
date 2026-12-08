"""Validate calibration-review JSONL structure and coverage."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any


VALID_DECISIONS = {"true_positive", "false_positive", "uncertain"}


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8-sig") as source:
        return [json.loads(line) for line in source if line.strip()]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--batch", type=Path, required=True)
    parser.add_argument("--reviews", type=Path, required=True)
    parser.add_argument("--allow-partial", action="store_true")
    args = parser.parse_args()
    batch = read_jsonl(args.batch.resolve())
    reviews = read_jsonl(args.reviews.resolve())
    expected = {record["review_id"]: record for record in batch}
    seen: set[str] = set()
    errors: list[str] = []

    for line_number, review in enumerate(reviews, 1):
        review_id = str(review.get("review_id") or "")
        if review_id not in expected:
            errors.append(f"line {line_number}: unknown review_id {review_id!r}")
            continue
        if review_id in seen:
            errors.append(f"line {line_number}: duplicate review_id {review_id}")
        seen.add(review_id)
        if review.get("record_id") != expected[review_id].get("record_id"):
            errors.append(f"line {line_number}: record_id changed for {review_id}")
        decision = review.get("review_decision")
        if decision not in VALID_DECISIONS:
            errors.append(f"line {line_number}: invalid decision {decision!r}")
        confidence = review.get("review_confidence")
        if not isinstance(confidence, (int, float)) or isinstance(confidence, bool) or not 0 <= confidence <= 1:
            errors.append(f"line {line_number}: confidence must be numeric in [0,1]")
        reason = str(review.get("review_reason") or "").strip()
        if len(reason) < 40:
            errors.append(f"line {line_number}: review_reason is too short")
        evidence = review.get("evidence_lines")
        if not isinstance(evidence, list) or not evidence or not all(str(line).strip() for line in evidence):
            errors.append(f"line {line_number}: evidence_lines must be a non-empty string array")

    missing = sorted(set(expected) - seen)
    if missing and not args.allow_partial:
        errors.append(f"missing {len(missing)} review IDs: {', '.join(missing[:8])}")

    summary = {
        "expected": len(batch),
        "received": len(reviews),
        "allow_partial": args.allow_partial,
        "missing": len(missing),
        "unique_valid_ids": len(seen & set(expected)),
        "decisions": dict(Counter(record.get("review_decision") for record in reviews)),
        "errors": errors,
        "valid": not errors,
    }
    print(json.dumps(summary, indent=2))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
