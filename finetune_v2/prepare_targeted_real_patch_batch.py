"""Prepare a blind review batch enriched for plausible real-patch true alerts."""

from __future__ import annotations

import argparse
import json
import random
import re
from collections import Counter
from pathlib import Path
from typing import Any

from prepare_alert_calibration_batch import blinded_record, deduplicate, read_jsonl, write_jsonl


def complete_real_context(record: dict[str, Any]) -> bool:
    evidence = record.get("reviewer_evidence") or {}
    model_input = record.get("model_input") or {}
    return bool(
        (record.get("provenance") or {}).get("source_kind") == "real_patch"
        and not evidence.get("scanner_parse_warning")
        and str(model_input.get("flagged_line") or "").strip()
        and str(evidence.get("expanded_context") or model_input.get("context") or "").strip()
        and str(evidence.get("fixed_context") or "").strip()
        and str(evidence.get("patch") or "").strip()
    )


def hunk_distance(record: dict[str, Any]) -> int | None:
    """Approximate distance to an old-file diff hunk; exact overlap remains a separate signal."""
    patch = str((record.get("reviewer_evidence") or {}).get("patch") or "")
    alert_line = (record.get("provenance") or {}).get("start_line")
    if not isinstance(alert_line, int):
        return None
    distances: list[int] = []
    for match in re.finditer(r"^@@ -(\d+)(?:,(\d+))? \+", patch, flags=re.MULTILINE):
        start = int(match.group(1))
        count = int(match.group(2) or "1")
        end = start + max(count, 1) - 1
        if start <= alert_line <= end:
            return 0
        distances.append(min(abs(alert_line - start), abs(alert_line - end)))
    return min(distances) if distances else None


def targeting_band(record: dict[str, Any]) -> tuple[str, int]:
    signals = (record.get("reviewer_evidence") or {}).get("signals") or {}
    cwe = bool(signals.get("cwe_match"))
    overlap = bool(signals.get("patch_overlap"))
    gone = bool(signals.get("rule_disappears_after_fix"))
    if record.get("label_source") == "patch_differential":
        return "patch_differential", 100
    if cwe and overlap:
        return "cwe_patch_overlap", 90 if gone else 85
    if overlap and gone:
        return "patch_overlap_related_cwe", 75
    distance = hunk_distance(record)
    proximity = max(0, 20 - min(distance, 20)) if distance is not None else 0
    if cwe and gone:
        return "same_cwe_rule_disappears", 55 + proximity
    if cwe:
        return "same_cwe_persistent", 40 + proximity
    if gone:
        return "disappearing_negative_control", 15 + proximity
    return "persistent_negative_control", 5 + proximity


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--size", type=int, default=30)
    parser.add_argument("--round-prefix", default="cal-real-r1")
    parser.add_argument("--exclude-batch", type=Path, action="append", default=[])
    parser.add_argument("--max-per-group", type=int, default=6)
    parser.add_argument("--max-per-rule", type=int, default=8)
    parser.add_argument("--seed", type=int, default=20260714)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()

    output = args.output.resolve()
    if output.exists() and any(output.iterdir()) and not args.force:
        raise SystemExit(f"{output} is not empty; use --force")
    output.mkdir(parents=True, exist_ok=True)

    excluded_ids: set[str] = set()
    for path in args.exclude_batch:
        excluded_ids.update(record["record_id"] for record in read_jsonl(path.resolve()))
    candidates = deduplicate(
        [
            record for record in read_jsonl(args.input.resolve())
            if record.get("record_id") not in excluded_ids and complete_real_context(record)
        ]
    )
    rng = random.Random(args.seed)
    rng.shuffle(candidates)
    candidates.sort(key=lambda record: targeting_band(record)[1], reverse=True)

    selected: list[dict[str, Any]] = []
    group_counts: Counter[str] = Counter()
    rule_counts: Counter[tuple[str, str]] = Counter()
    for record in candidates:
        group = str((record.get("provenance") or {}).get("group_id") or record["record_id"])
        rule = (str(record.get("engine")), str(record.get("rule_id")))
        if group_counts[group] >= args.max_per_group or rule_counts[rule] >= args.max_per_rule:
            continue
        band, score = targeting_band(record)
        enriched = dict(record)
        enriched["targeting"] = {
            "band": band,
            "score": score,
            "approximate_hunk_distance": hunk_distance(record),
            "selection_only_not_a_label": True,
        }
        selected.append(enriched)
        group_counts[group] += 1
        rule_counts[rule] += 1
        if len(selected) == args.size:
            break
    if len(selected) != args.size:
        raise SystemExit(f"Only {len(selected)} candidates satisfied caps; requested {args.size}")

    blinded = [blinded_record(record, index, args.round_prefix) for index, record in enumerate(selected, 1)]
    write_jsonl(output / "review_batch.jsonl", blinded)
    write_jsonl(output / "audit_manifest.jsonl", selected)
    stats = {
        "selected": len(selected),
        "eligible_candidates": len(candidates),
        "excluded_prior_record_ids": len(excluded_ids),
        "groups": len({record["provenance"]["group_id"] for record in selected}),
        "engines": dict(Counter(record["engine"] for record in selected)),
        "targeting_bands": dict(Counter(record["targeting"]["band"] for record in selected)),
        "candidate_label_sources": dict(Counter(record.get("label_source", "unknown") for record in selected)),
        "warning": "Targeting bands only prioritize human review and are never evaluation labels or model inputs.",
    }
    (output / "stats.json").write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(stats, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
