"""Select a diverse, capped batch for contextual alert adjudication."""

from __future__ import annotations

import argparse
import json
import random
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INPUT = PROJECT_ROOT / "alert_level_stratified_pilot_v2" / "review_queue.jsonl"
DEFAULT_OUTPUT = PROJECT_ROOT / "alert_calibration_round1"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--size", type=int, default=40)
    parser.add_argument("--max-per-rule", type=int, default=4)
    parser.add_argument("--max-per-group", type=int, default=2)
    parser.add_argument("--seed", type=int, default=140726)
    parser.add_argument("--round-prefix", default="cal-r1")
    parser.add_argument("--exclude-batch", type=Path, action="append", default=[])
    parser.add_argument("--exclude-group-manifest", type=Path, action="append", default=[])
    parser.add_argument("--require-complete-context", action="store_true")
    parser.add_argument("--force", action="store_true")
    return parser.parse_args()


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8-sig") as source:
        return [json.loads(line) for line in source if line.strip()]


def write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as output:
        for record in records:
            output.write(json.dumps(record, ensure_ascii=False) + "\n")


def deduplicate(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    unique: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    for record in records:
        fingerprint = (
            str(record.get("engine") or ""),
            str(record.get("rule_id") or ""),
            str((record.get("model_input") or {}).get("flagged_line") or "").strip(),
            str((record.get("model_input") or {}).get("context") or "").strip(),
        )
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        unique.append(record)
    return unique


def select(records: list[dict[str, Any]], size: int, rule_cap: int, group_cap: int, seed: int) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    strata: dict[tuple[str, str, bool], list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        key = (
            record["engine"],
            record["provenance"]["source_kind"],
            bool(record["reviewer_evidence"]["scanner_parse_warning"]),
        )
        strata[key].append(record)
    for bucket in strata.values():
        rng.shuffle(bucket)

    selected: list[dict[str, Any]] = []
    rule_counts: Counter[tuple[str, str]] = Counter()
    group_counts: Counter[str] = Counter()
    keys = sorted(strata)
    while len(selected) < size:
        progressed = False
        rng.shuffle(keys)
        for key in keys:
            bucket = strata[key]
            chosen_index = next(
                (
                    index
                    for index, record in enumerate(bucket)
                    if rule_counts[(record["engine"], record["rule_id"])] < rule_cap
                    and group_counts[record["provenance"]["group_id"]] < group_cap
                ),
                None,
            )
            if chosen_index is None:
                continue
            record = bucket.pop(chosen_index)
            selected.append(record)
            rule_counts[(record["engine"], record["rule_id"])] += 1
            group_counts[record["provenance"]["group_id"]] += 1
            progressed = True
            if len(selected) >= size:
                break
        if not progressed:
            break
    return selected


def blinded_record(record: dict[str, Any], number: int, round_prefix: str) -> dict[str, Any]:
    evidence = record["reviewer_evidence"]
    return {
        "review_id": f"{round_prefix}-{number:03d}",
        "record_id": record["record_id"],
        "engine": record["engine"],
        "rule_id": record["rule_id"],
        "reported_cwes": record["reported_cwes"],
        "severity": record["severity"],
        "message": record["message"],
        "flagged_line": record["model_input"]["flagged_line"],
        "context": record["model_input"]["context"],
        "reviewer_evidence": {
            "vulnerable_context": evidence.get("vulnerable_context"),
            "fixed_context": evidence.get("fixed_context"),
            "patch": evidence.get("patch"),
            "trace_locations": evidence.get("trace_locations"),
            "expanded_context": evidence.get("expanded_context"),
            "scanner_parse_warning": evidence.get("scanner_parse_warning"),
        },
        "review_decision": None,
        "review_confidence": None,
        "review_reason": None,
        "evidence_lines": [],
    }


def main() -> int:
    args = parse_args()
    source = args.input.resolve()
    output = args.output.resolve()
    if not source.is_file():
        raise FileNotFoundError(source)
    if output.exists() and any(output.iterdir()) and not args.force:
        raise FileExistsError(f"{output} is not empty; use --force")
    output.mkdir(parents=True, exist_ok=True)

    excluded_record_ids: set[str] = set()
    for excluded_path in args.exclude_batch:
        excluded_record_ids.update(
            record["record_id"] for record in read_jsonl(excluded_path.resolve())
        )
    excluded_groups: set[str] = set()
    for manifest_path in args.exclude_group_manifest:
        excluded_groups.update(
            str((record.get("provenance") or {}).get("group_id") or "")
            for record in read_jsonl(manifest_path.resolve())
        )
    excluded_groups.discard("")
    raw_records = [
        record for record in read_jsonl(source)
        if record.get("record_id") not in excluded_record_ids
        and str((record.get("provenance") or {}).get("group_id") or "") not in excluded_groups
    ]
    if args.require_complete_context:
        raw_records = [
            record for record in raw_records
            if not record["reviewer_evidence"].get("scanner_parse_warning")
            and str(record["model_input"].get("flagged_line") or "").strip()
            and str(record["model_input"].get("flagged_line") or "").strip().lower() != "requires login"
            and str(record["reviewer_evidence"].get("expanded_context") or record["model_input"].get("context") or "").strip()
            and (
                record["provenance"].get("source_kind") != "real_patch"
                or (
                    str(record["reviewer_evidence"].get("fixed_context") or "").strip()
                    and str(record["reviewer_evidence"].get("patch") or "").strip()
                )
            )
        ]
    records = deduplicate(raw_records)
    selected = select(records, args.size, args.max_per_rule, args.max_per_group, args.seed)
    if len(selected) != args.size:
        raise RuntimeError(f"Only {len(selected)} records satisfied the diversity caps; requested {args.size}")
    blinded = [blinded_record(record, index, args.round_prefix) for index, record in enumerate(selected, 1)]
    write_jsonl(output / "gemini_review_batch.jsonl", blinded)
    write_jsonl(output / "audit_manifest.jsonl", selected)

    stats = {
        "selected": len(selected),
        "input_records": len(raw_records),
        "excluded_prior_record_ids": len(excluded_record_ids),
        "excluded_groups": len(excluded_groups),
        "require_complete_context": args.require_complete_context,
        "deduplicated_candidates": len(records),
        "exact_duplicates_removed": len(raw_records) - len(records),
        "engines": dict(Counter(record["engine"] for record in selected)),
        "sources": dict(Counter(record["provenance"]["source_kind"] for record in selected)),
        "parse_warning": dict(Counter(str(bool(record["reviewer_evidence"]["scanner_parse_warning"])).lower() for record in selected)),
        "rules": dict(Counter(f'{record["engine"]}:{record["rule_id"]}' for record in selected)),
        "cwes": dict(Counter(cwe for record in selected for cwe in (record["reported_cwes"] or ["CWE-unknown"]))),
        "groups": len({record["provenance"]["group_id"] for record in selected}),
        "max_per_rule": args.max_per_rule,
        "max_per_group": args.max_per_group,
    }
    (output / "stats.json").write_text(json.dumps(stats, indent=2), encoding="utf-8")
    print(json.dumps(stats, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (FileNotFoundError, FileExistsError, RuntimeError, ValueError, json.JSONDecodeError) as error:
        print(f"ERROR: {error}")
        raise SystemExit(1)
