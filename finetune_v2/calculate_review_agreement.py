"""Calculate raw three-way agreement and Cohen's kappa for overlapping reviews."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any


LABELS = ("true_positive", "false_positive", "uncertain")


def read_jsonl(path: Path) -> dict[str, dict[str, Any]]:
    with path.open("r", encoding="utf-8-sig") as source:
        records = [json.loads(line) for line in source if line.strip()]
    return {record["review_id"]: record for record in records}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--primary", type=Path, required=True)
    parser.add_argument("--audit", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    primary = read_jsonl(args.primary.resolve())
    audit = read_jsonl(args.audit.resolve())
    shared = sorted(set(primary) & set(audit))
    if not shared:
        raise ValueError("No overlapping review IDs")

    pairs = [
        (primary[review_id]["review_decision"], audit[review_id]["review_decision"])
        for review_id in shared
    ]
    agreement_count = sum(left == right for left, right in pairs)
    observed = agreement_count / len(pairs)
    primary_counts = Counter(left for left, _ in pairs)
    audit_counts = Counter(right for _, right in pairs)
    expected = sum(
        (primary_counts[label] / len(pairs)) * (audit_counts[label] / len(pairs))
        for label in LABELS
    )
    kappa = (observed - expected) / (1 - expected) if expected < 1 else 1.0
    disagreements = [
        {
            "review_id": review_id,
            "primary": primary[review_id]["review_decision"],
            "audit": audit[review_id]["review_decision"],
            "primary_reason": primary[review_id].get("review_reason"),
            "audit_reason": audit[review_id].get("review_reason"),
        }
        for review_id in shared
        if primary[review_id]["review_decision"] != audit[review_id]["review_decision"]
    ]
    report = {
        "overlap": len(shared),
        "agreements": agreement_count,
        "raw_agreement": observed,
        "expected_agreement": expected,
        "cohens_kappa": kappa,
        "primary_counts": dict(primary_counts),
        "audit_counts": dict(audit_counts),
        "passes_raw_80_percent": observed >= 0.80,
        "passes_kappa_0_60": kappa >= 0.60,
        "calibration_gate_passed": observed >= 0.80 and kappa >= 0.60,
        "disagreements": disagreements,
    }
    rendered = json.dumps(report, indent=2)
    if args.output:
        args.output.resolve().write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
