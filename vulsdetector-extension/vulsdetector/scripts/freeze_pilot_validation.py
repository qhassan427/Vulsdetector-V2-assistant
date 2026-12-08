#!/usr/bin/env python3
"""Freeze independently reviewed libwebsockets validation labels.

The sealed test split is intentionally outside this script's inputs.
"""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
REVIEW_DIR = ROOT / "evaluation" / "pilot" / "review"
PRIMARY = REVIEW_DIR / "codex-primary-decisions.json"
SECONDARY = REVIEW_DIR / "gemini-validation-decisions.json"
ADJUDICATION = REVIEW_DIR / "claude-libwebsockets-010-adjudication.json"
OUTPUT = REVIEW_DIR / "frozen-validation-labels.json"
PROJECT = "libwebsockets"
COMMIT = "fb9ca7dd28f15a836853964a4e4497c048d22a4c"
PREFIX = "LIBWEBSOCKETS-"
LABELS = {"true_positive", "false_positive", "uncertain"}
EXPECTED = 10


def sha256(path: Path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_reviews(path: Path):
    records = json.loads(path.read_text(encoding="utf-8"))
    selected = {
        record["anonymous_review_id"]: record
        for record in records
        if record.get("anonymous_review_id", "").startswith(PREFIX)
    }
    if len(selected) != EXPECTED:
        raise SystemExit(f"{path.name}: expected {EXPECTED} validation decisions")
    return selected


def main():
    primary = load_reviews(PRIMARY)
    secondary = load_reviews(SECONDARY)
    adjudication = json.loads(ADJUDICATION.read_text(encoding="utf-8"))
    if set(primary) != set(secondary):
        raise SystemExit("Primary and independent review IDs differ")

    adjudicated_id = adjudication.get("anonymous_review_id")
    if adjudicated_id not in primary:
        raise SystemExit("Adjudication ID is not in the validation review")
    if adjudication.get("reviewer_decision") not in LABELS:
        raise SystemExit("Adjudication has an invalid decision")
    if not adjudication.get("reviewer_rationale") or not adjudication.get("evidence_checked"):
        raise SystemExit("Adjudication is missing rationale or evidence")

    labels = []
    disagreements = 0
    for review_id in sorted(primary):
        first = primary[review_id]["reviewer_decision"]
        second = secondary[review_id]["reviewer_decision"]
        if first == second:
            final = first
            resolution = "independent_agreement"
            provenance = [
                "codex-ai-primary-2026-07-26",
                secondary[review_id].get("reviewer_id", "gemini-independent-validation-2026-07-26"),
            ]
        else:
            disagreements += 1
            if review_id != adjudicated_id:
                raise SystemExit(f"Unadjudicated disagreement: {review_id}")
            final = adjudication["reviewer_decision"]
            resolution = "third_reviewer_adjudication"
            provenance = [
                "codex-ai-primary-2026-07-26",
                secondary[review_id].get("reviewer_id", "gemini-independent-validation-2026-07-26"),
                adjudication.get("reviewer_id", "claude-independent-adjudicator-2026-07-26"),
            ]
        labels.append(
            {
                "anonymous_review_id": review_id,
                "ground_truth_label": final,
                "resolution": resolution,
                "reviewer_provenance": provenance,
            }
        )

    if disagreements != 1:
        raise SystemExit(f"Expected exactly one adjudicated disagreement, found {disagreements}")

    document = {
        "schema_version": 1,
        "status": "FROZEN",
        "project": PROJECT,
        "commit": COMMIT,
        "split": "validation",
        "frozen_at": datetime.now(timezone.utc).isoformat(),
        "records": len(labels),
        "source_sha256": {
            PRIMARY.name: sha256(PRIMARY),
            SECONDARY.name: sha256(SECONDARY),
            ADJUDICATION.name: sha256(ADJUDICATION),
        },
        "labels": labels,
    }
    rendered = json.dumps(document, indent=2) + "\n"
    if OUTPUT.exists():
        existing = json.loads(OUTPUT.read_text(encoding="utf-8"))
        # Timestamp is metadata; all evidence-bearing fields must be identical.
        existing.pop("frozen_at", None)
        comparison = dict(document)
        comparison.pop("frozen_at", None)
        if existing != comparison:
            raise SystemExit(f"Refusing to replace different frozen labels: {OUTPUT}")
        print(f"[PASS] Frozen validation labels already match current evidence: {OUTPUT}")
        return
    OUTPUT.write_text(rendered, encoding="utf-8")
    print(f"[PASS] Froze {len(labels)} validation labels with one adjudicated disagreement: {OUTPUT}")


if __name__ == "__main__":
    main()
