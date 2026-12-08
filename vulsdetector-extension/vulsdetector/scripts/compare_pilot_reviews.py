#!/usr/bin/env python3
"""Compare independent validation reviews without resolving disagreements."""

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
REVIEW_DIR = ROOT / "evaluation" / "pilot" / "review"
RESULTS_DIR = ROOT / "evaluation" / "pilot" / "results"
PRIMARY_PATH = REVIEW_DIR / "codex-primary-decisions.json"
SECONDARY_PATH = REVIEW_DIR / "gemini-validation-decisions.json"
ADJUDICATION_PATH = REVIEW_DIR / "claude-libwebsockets-010-adjudication.json"
FROZEN_PATH = REVIEW_DIR / "frozen-validation-labels.json"
EXPECTED_PREFIX = "LIBWEBSOCKETS-"
EXPECTED_RECORDS = 10
LABELS = ("true_positive", "false_positive", "uncertain")


def load(path: Path):
    records = json.loads(path.read_text(encoding="utf-8"))
    mapped = {}
    for record in records:
        review_id = record.get("anonymous_review_id")
        if not str(review_id).startswith(EXPECTED_PREFIX):
            continue
        if review_id in mapped:
            raise SystemExit(f"Duplicate review ID in {path.name}: {review_id}")
        if record.get("reviewer_decision") not in LABELS:
            raise SystemExit(f"Invalid decision in {path.name}: {review_id}")
        if not record.get("reviewer_rationale") or not record.get("evidence_checked"):
            raise SystemExit(f"Incomplete review evidence in {path.name}: {review_id}")
        mapped[review_id] = record
    if len(mapped) != EXPECTED_RECORDS:
        raise SystemExit(
            f"{path.name}: expected {EXPECTED_RECORDS} validation records, found {len(mapped)}"
        )
    return mapped


def main():
    primary = load(PRIMARY_PATH)
    secondary = load(SECONDARY_PATH)
    adjudication = (
        json.loads(ADJUDICATION_PATH.read_text(encoding="utf-8"))
        if ADJUDICATION_PATH.exists()
        else None
    )
    if set(primary) != set(secondary):
        raise SystemExit("Independent reviews do not contain identical validation alert IDs")

    rows = []
    agreement_count = 0
    primary_counts = Counter()
    secondary_counts = Counter()
    for review_id in sorted(primary):
        first = primary[review_id]
        second = secondary[review_id]
        first_label = first["reviewer_decision"]
        second_label = second["reviewer_decision"]
        agrees = first_label == second_label
        agreement_count += int(agrees)
        primary_counts[first_label] += 1
        secondary_counts[second_label] += 1
        status = "agreed" if agrees else "requires_adjudication"
        final_decision = first_label if agrees else None
        if (
            not agrees
            and adjudication
            and adjudication.get("anonymous_review_id") == review_id
            and adjudication.get("reviewer_decision") in LABELS
        ):
            status = "third_reviewer_adjudication"
            final_decision = adjudication["reviewer_decision"]
        rows.append(
            {
                "anonymous_review_id": review_id,
                "primary_decision": first_label,
                "secondary_decision": second_label,
                "agrees": agrees,
                "primary_rationale": first["reviewer_rationale"],
                "secondary_rationale": second["reviewer_rationale"],
                "status": status,
                "final_decision": final_decision,
            }
        )

    total = len(rows)
    observed = agreement_count / total
    expected = sum(
        (primary_counts[label] / total) * (secondary_counts[label] / total)
        for label in LABELS
    )
    kappa = (observed - expected) / (1 - expected) if expected < 1 else 1.0
    reviewer_disagreements = total - agreement_count
    adjudicated_disagreements = sum(
        row["status"] == "third_reviewer_adjudication" for row in rows
    )
    unresolved_disagreements = sum(
        row["status"] == "requires_adjudication" for row in rows
    )
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scope": "Independent libwebsockets validation review; sealed test excluded.",
        "records": total,
        "agreements": agreement_count,
        "reviewer_disagreements": reviewer_disagreements,
        "adjudicated_disagreements": adjudicated_disagreements,
        "unresolved_disagreements": unresolved_disagreements,
        "raw_agreement": round(observed, 4),
        "cohens_kappa": round(kappa, 4),
        "primary_distribution": dict(primary_counts),
        "secondary_distribution": dict(secondary_counts),
        "labels_frozen": FROZEN_PATH.exists() and unresolved_disagreements == 0,
        "rows": rows,
    }

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    json_path = RESULTS_DIR / "validation-review-agreement.json"
    md_path = RESULTS_DIR / "validation-review-agreement.md"
    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    table = "\n".join(
        f"| {row['anonymous_review_id']} | {row['primary_decision']} | "
        f"{row['secondary_decision']} | {row['status']} |"
        for row in rows
    )
    markdown = f"""# Validation Review Agreement

Scope: independent review of 10 `libwebsockets` alerts. The sealed test split was excluded.

- Raw agreement: {agreement_count}/{total} ({observed:.1%})
- Cohen's kappa: {kappa:.3f}
- Reviewer disagreements: {reviewer_disagreements}
- Adjudicated disagreements: {adjudicated_disagreements}
- Unresolved disagreements: {unresolved_disagreements}
- Labels frozen: {"yes" if report["labels_frozen"] else "no"}

| Alert | Primary | Independent | Status |
|---|---|---|---|
{table}

Reviewer disagreement is retained in the agreement statistic even after adjudication. No ranking rule or threshold may be tuned from this comparison.
"""
    md_path.write_text(markdown, encoding="utf-8")
    print(
        f"[PASS] Compared {total} alerts: agreement={agreement_count}/{total}, "
        f"kappa={kappa:.3f}, adjudicated={adjudicated_disagreements}, "
        f"unresolved={unresolved_disagreements}"
    )


if __name__ == "__main__":
    main()
