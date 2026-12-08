#!/usr/bin/env python3
"""Create and validate the non-sealed pilot human-review packet.

This script never reads the sealed-label directory and never computes ranking
scores. Existing review work is not overwritten unless --force is explicit.
"""

import argparse
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
SAMPLED_DIR = ROOT / "evaluation" / "pilot" / "sampled"
REVIEW_DIR = ROOT / "evaluation" / "pilot" / "review"
OUTPUT = REVIEW_DIR / "nonsealed-review.jsonl"
ALLOWED_DECISIONS = {"true_positive", "false_positive", "uncertain"}
ALLOWED_CONFIDENCE = {"high", "medium", "low"}
EXPECTED_PROJECTS = {"assimp", "memcached", "libwebsockets"}
EXPECTED_ALERTS = 30
REVIEW_FIELDS = {
    "reviewer_decision",
    "reviewer_confidence",
    "reviewer_rationale",
    "evidence_checked",
    "reviewer_id",
}


def read_jsonl(path: Path):
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def generate(force: bool):
    if OUTPUT.exists() and not force:
        raise SystemExit(
            f"Refusing to overwrite existing review packet: {OUTPUT}\n"
            "Use validate after editing it, or pass --force only to discard all review work."
        )

    rows = []
    for project in sorted(EXPECTED_PROJECTS):
        sample_path = SAMPLED_DIR / f"{project}-sample.json"
        if not sample_path.exists():
            raise SystemExit(f"Missing non-sealed sample: {sample_path}")
        packet = json.loads(sample_path.read_text(encoding="utf-8"))
        if packet.get("split") == "sealed_test":
            raise SystemExit(f"Refusing to export sealed project: {project}")
        for alert in packet.get("alerts", []):
            code_slice = str(alert.get("code_slice") or "").strip()
            if not code_slice or code_slice.lower() == "requires login":
                raise SystemExit(
                    f"Invalid source context for {alert.get('anonymous_review_id')} in {project}"
                )
            rows.append(
                {
                    "anonymous_review_id": alert["anonymous_review_id"],
                    "project": alert["project"],
                    "commit": alert["commit"],
                    "engine": alert["engine"],
                    "rule_id": alert["rule_id"],
                    "cwe": alert["cwe"],
                    "file": alert["file"],
                    "start_line": alert["start_line"],
                    "end_line": alert["end_line"],
                    "message": alert["message"],
                    "code_slice": code_slice,
                    "reviewer_decision": None,
                    "reviewer_confidence": None,
                    "reviewer_rationale": None,
                    "evidence_checked": [],
                    "reviewer_id": None,
                }
            )

    if len(rows) != EXPECTED_ALERTS:
        raise SystemExit(f"Expected {EXPECTED_ALERTS} non-sealed alerts, found {len(rows)}")
    ids = [row["anonymous_review_id"] for row in rows]
    if len(ids) != len(set(ids)):
        raise SystemExit("Duplicate anonymous review IDs in non-sealed samples")

    REVIEW_DIR.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(
        "\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n",
        encoding="utf-8",
    )
    print(f"[PASS] Created ranking-neutral review template with {len(rows)} alerts: {OUTPUT}")


def validate():
    if not OUTPUT.exists():
        raise SystemExit(f"Review packet does not exist: {OUTPUT}")
    rows = read_jsonl(OUTPUT)
    errors = []
    ids = set()
    projects = set()
    completed_reviews = 0

    if len(rows) != EXPECTED_ALERTS:
        errors.append(f"Expected {EXPECTED_ALERTS} rows, found {len(rows)}")
    for row_number, row in enumerate(rows, 1):
        review_id = row.get("anonymous_review_id")
        missing_review_fields = []
        if not review_id:
            errors.append(f"Row {row_number}: missing anonymous_review_id")
        elif review_id in ids:
            errors.append(f"Row {row_number}: duplicate ID {review_id}")
        ids.add(review_id)

        project = row.get("project")
        projects.add(project)
        if project not in EXPECTED_PROJECTS:
            errors.append(f"Row {row_number}: unexpected or sealed project {project}")
        if row.get("reviewer_decision") not in ALLOWED_DECISIONS:
            missing_review_fields.append("reviewer_decision")
        if row.get("reviewer_confidence") not in ALLOWED_CONFIDENCE:
            missing_review_fields.append("reviewer_confidence")
        if not str(row.get("reviewer_rationale") or "").strip():
            missing_review_fields.append("reviewer_rationale")
        if not isinstance(row.get("evidence_checked"), list) or not row.get("evidence_checked"):
            missing_review_fields.append("evidence_checked")
        if not str(row.get("reviewer_id") or "").strip():
            missing_review_fields.append("reviewer_id")
        if missing_review_fields:
            errors.append(
                f"Row {row_number} ({review_id}): incomplete or invalid "
                + ", ".join(missing_review_fields)
            )
        else:
            completed_reviews += 1

    if projects != EXPECTED_PROJECTS:
        errors.append(f"Expected projects {sorted(EXPECTED_PROJECTS)}, found {sorted(projects)}")
    if errors:
        print("=== PILOT REVIEW VALIDATION FAILED ===")
        print(f"[STATUS] Completed reviews: {completed_reviews}/{EXPECTED_ALERTS}")
        if completed_reviews == 0 and len(rows) == EXPECTED_ALERTS:
            print(
                f"[NEXT] Fill the reviewer fields in {OUTPUT}, then run "
                "'npm run pilot:review:validate' again."
            )
        else:
            for error in errors[:10]:
                print(f"[FAIL] {error}")
            if len(errors) > 10:
                print(f"[FAIL] ...and {len(errors) - 10} more validation errors.")
        raise SystemExit(1)
    print(f"[PASS] Validated {len(rows)} completed non-sealed review decisions.")


def import_decisions(decisions_path: Path, reviewer_id: str):
    if not OUTPUT.exists():
        raise SystemExit(f"Review packet does not exist: {OUTPUT}")
    rows = read_jsonl(OUTPUT)
    decisions = json.loads(decisions_path.read_text(encoding="utf-8"))
    by_id = {item.get("anonymous_review_id"): item for item in decisions}
    row_ids = {row.get("anonymous_review_id") for row in rows}
    if len(decisions) != EXPECTED_ALERTS or set(by_id) != row_ids:
        missing = sorted(row_ids - set(by_id))
        extra = sorted(set(by_id) - row_ids)
        raise SystemExit(
            f"Decision IDs do not exactly match the review packet. Missing={missing}; extra={extra}"
        )

    for row in rows:
        decision = by_id[row["anonymous_review_id"]]
        if any(row.get(field) not in (None, [], "") for field in REVIEW_FIELDS):
            raise SystemExit(
                f"Refusing to replace existing review fields for {row['anonymous_review_id']}"
            )
        for field in REVIEW_FIELDS - {"reviewer_id"}:
            row[field] = decision.get(field)
        row["reviewer_id"] = reviewer_id

    OUTPUT.write_text(
        "\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n",
        encoding="utf-8",
    )
    print(f"[PASS] Imported {len(rows)} primary decisions from {decisions_path}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["generate", "validate", "import-decisions"])
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--decisions", type=Path)
    parser.add_argument("--reviewer-id")
    args = parser.parse_args()
    if args.command == "generate":
        generate(args.force)
    elif args.command == "validate":
        validate()
    else:
        if not args.decisions or not args.reviewer_id:
            parser.error("import-decisions requires --decisions and --reviewer-id")
        import_decisions(args.decisions, args.reviewer_id)


if __name__ == "__main__":
    main()
