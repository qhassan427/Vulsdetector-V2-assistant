"""Assess whether gold development alerts support within-engine model training."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8-sig") as source:
        return [json.loads(line) for line in source if line.strip()]


def label(record: dict[str, Any]) -> str | None:
    value = record.get("intrinsic_validity") or record.get("label") or record.get("candidate_label")
    return str(value) if value in {"true_positive", "false_positive"} else None


def group(record: dict[str, Any]) -> str:
    provenance = record.get("provenance") or {}
    return str(provenance.get("group_id") or provenance.get("source_path") or record.get("record_id"))


def fingerprint(record: dict[str, Any]) -> str:
    model = record.get("model_input") or {}
    payload = "\0".join(
        (
            str(record.get("engine") or ""),
            str(record.get("rule_id") or ""),
            str(model.get("flagged_line") or record.get("flagged_line") or "").strip(),
            str(model.get("context") or record.get("context") or "").strip(),
        )
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--development", type=Path, action="append", default=[])
    parser.add_argument("--new-gold", type=Path, action="append", default=[])
    parser.add_argument("--held-out", type=Path, action="append", default=[])
    parser.add_argument("--minimum-per-engine-label", type=int, default=30)
    parser.add_argument("--minimum-groups-per-engine-label", type=int, default=8)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    heldout_records = [record for path in args.held_out for record in read_jsonl(path.resolve())]
    heldout_groups = {group(record) for record in heldout_records}
    heldout_fingerprints = {fingerprint(record) for record in heldout_records}

    records = [record for path in (args.development + args.new_gold) for record in read_jsonl(path.resolve())]
    unique: dict[str, dict[str, Any]] = {}
    duplicate_count = 0
    for record in records:
        fp = fingerprint(record)
        if fp in unique:
            duplicate_count += 1
            continue
        unique[fp] = record
    decisive = [record for record in unique.values() if label(record)]

    counts: Counter[tuple[str, str]] = Counter()
    groups: dict[tuple[str, str], set[str]] = defaultdict(set)
    rules: dict[tuple[str, str], set[str]] = defaultdict(set)
    for record in decisive:
        key = (str(record.get("engine")), str(label(record)))
        counts[key] += 1
        groups[key].add(group(record))
        rules[key].add(str(record.get("rule_id") or "unknown"))

    strata: dict[str, Any] = {}
    failures: list[str] = []
    for engine in ("semgrep", "cppcheck"):
        for decision in ("true_positive", "false_positive"):
            key = (engine, decision)
            name = f"{engine}:{decision}"
            count_ok = counts[key] >= args.minimum_per_engine_label
            groups_ok = len(groups[key]) >= args.minimum_groups_per_engine_label
            strata[name] = {
                "records": counts[key],
                "repository_groups": len(groups[key]),
                "rules": len(rules[key]),
                "count_gate_passed": count_ok,
                "group_gate_passed": groups_ok,
            }
            if not count_ok or not groups_ok:
                failures.append(name)

    group_overlap = sorted({group(record) for record in decisive} & heldout_groups)
    content_overlap = sum(fingerprint(record) in heldout_fingerprints for record in decisive)
    leakage_free = not group_overlap and content_overlap == 0
    training_ready = not failures and leakage_free
    report = {
        "unique_decisive_development_records": len(decisive),
        "exact_duplicates_removed": duplicate_count,
        "minimum_per_engine_label": args.minimum_per_engine_label,
        "minimum_groups_per_engine_label": args.minimum_groups_per_engine_label,
        "strata": strata,
        "held_out_group_overlap": group_overlap,
        "held_out_content_overlap": content_overlap,
        "failed_strata": failures,
        "training_ready": training_ready,
        "decision": (
            "Proceed to alert-level training with repository-grouped splits."
            if training_ready
            else "Do not train yet; collect more gold records in the failed within-engine strata."
        ),
    }
    args.output.resolve().write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if training_ready else 2


if __name__ == "__main__":
    raise SystemExit(main())
