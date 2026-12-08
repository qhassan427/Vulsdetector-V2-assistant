"""Build a frozen, deduplicated alert-ranking evaluation set."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8-sig") as source:
        return [json.loads(line) for line in source if line.strip()]


def normalized(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip().lower()


def fingerprint(record: dict[str, Any]) -> str:
    model_input = record.get("model_input") or {}
    material = "\x1f".join(
        [
            normalized(record.get("engine")),
            normalized(record.get("rule_id")),
            normalized(model_input.get("flagged_line")),
            normalized(model_input.get("context")),
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def group_id(record: dict[str, Any]) -> str:
    provenance = record.get("provenance") or {}
    return str(provenance.get("group_id") or provenance.get("source_path") or record["record_id"])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--manual-gold", type=Path, action="append", default=[])
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--minimum-size", type=int, default=50)
    parser.add_argument("--exclude-benchmark-positives", action="store_true")
    parser.add_argument("--source-kind", action="append", default=[])
    args = parser.parse_args()

    manifest_records = read_jsonl(args.manifest.resolve())
    selected: list[dict[str, Any]] = []
    if not args.exclude_benchmark_positives:
        for original in manifest_records:
            if (
                original.get("candidate_label") == "true_positive"
                and original.get("label_source") == "juliet_exact_target_match"
            ):
                record = dict(original)
                record["intrinsic_validity"] = "true_positive"
                record["label_tier"] = "benchmark_exact_target"
                selected.append(record)

    for path in args.manual_gold:
        selected.extend(read_jsonl(path.resolve()))

    unique_ids: dict[str, dict[str, Any]] = {}
    duplicate_ids = 0
    for record in selected:
        record_id = record["record_id"]
        if record_id in unique_ids:
            duplicate_ids += 1
            continue
        unique_ids[record_id] = record

    unique_fingerprints: dict[str, dict[str, Any]] = {}
    content_duplicates = 0
    conflicting_duplicates: list[list[str]] = []
    for record in unique_ids.values():
        digest = fingerprint(record)
        previous = unique_fingerprints.get(digest)
        if previous is None:
            unique_fingerprints[digest] = record
            continue
        content_duplicates += 1
        if previous.get("intrinsic_validity") != record.get("intrinsic_validity"):
            conflicting_duplicates.append([previous["record_id"], record["record_id"]])

    if conflicting_duplicates:
        raise SystemExit(f"Conflicting duplicate labels: {conflicting_duplicates}")

    records = sorted(unique_fingerprints.values(), key=lambda item: item["record_id"])
    if args.source_kind:
        allowed_sources = set(args.source_kind)
        records = [
            record for record in records
            if (record.get("provenance") or {}).get("source_kind") in allowed_sources
        ]
    for record in records:
        group = group_id(record)
        record["evaluation_group"] = group
        record["evaluation_fold"] = int(hashlib.sha256(group.encode("utf-8")).hexdigest()[:8], 16) % 5

    if len(records) < args.minimum_size:
        raise SystemExit(f"Only {len(records)} records remain; minimum is {args.minimum_size}")

    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    with (output / "records.jsonl").open("w", encoding="utf-8", newline="\n") as destination:
        for record in records:
            destination.write(json.dumps(record, ensure_ascii=False) + "\n")

    report = {
        "status": "frozen",
        "records": len(records),
        "labels": dict(Counter(record["intrinsic_validity"] for record in records)),
        "label_tiers": dict(Counter(record.get("label_tier", "unknown") for record in records)),
        "engines": dict(Counter(record.get("engine", "unknown") for record in records)),
        "source_kinds": dict(Counter((record.get("provenance") or {}).get("source_kind", "unknown") for record in records)),
        "groups": len({record["evaluation_group"] for record in records}),
        "folds": dict(Counter(str(record["evaluation_fold"]) for record in records)),
        "duplicate_record_ids_removed": duplicate_ids,
        "content_duplicates_removed": content_duplicates,
        "conflicting_duplicates": 0,
        "policy": (
            "Only independently agreed manual labels are included."
            if args.exclude_benchmark_positives
            else "Only exact Juliet target-location positives and independently agreed manual labels are included."
        ) + " Uncertain, disputed, and single-reviewed records are excluded.",
    }
    (output / "freeze_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
