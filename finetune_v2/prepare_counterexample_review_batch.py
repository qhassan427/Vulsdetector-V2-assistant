"""Build blind review batches for missing within-engine counterexamples.

Selection scores are review-allocation aids only. They are written to the audit
manifest, never to the blind packet or future model input, and never become
labels without two independent semantic reviews.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

from prepare_alert_calibration_batch import blinded_record, read_jsonl, write_jsonl


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INPUT = PROJECT_ROOT / "real_patch_stratified_expansion_v1" / "review_queue.jsonl"
DEFAULT_OUTPUT = PROJECT_ROOT / "counterexample_calibration_round1"


def fingerprint(record: dict[str, Any]) -> str:
    model = record.get("model_input") or {}
    payload = "\0".join(
        (
            str(record.get("engine") or "").lower(),
            str(record.get("rule_id") or "").lower(),
            str(model.get("flagged_line") or "").strip(),
            str(model.get("context") or "").strip(),
        )
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def group_id(record: dict[str, Any]) -> str:
    provenance = record.get("provenance") or {}
    return str(provenance.get("group_id") or provenance.get("source_path") or record["record_id"])


def complete_context(record: dict[str, Any]) -> bool:
    model = record.get("model_input") or {}
    evidence = record.get("reviewer_evidence") or {}
    flagged = str(model.get("flagged_line") or "").strip()
    return bool(
        (record.get("provenance") or {}).get("source_kind") == "real_patch"
        and not evidence.get("scanner_parse_warning")
        and flagged
        and flagged.lower() != "requires login"
        and str(evidence.get("expanded_context") or model.get("context") or "").strip()
        and str(evidence.get("fixed_context") or "").strip()
        and str(evidence.get("patch") or "").strip()
    )


def signal_values(record: dict[str, Any]) -> tuple[bool, bool, bool]:
    signals = (record.get("reviewer_evidence") or {}).get("signals") or {}
    return (
        bool(signals.get("cwe_match")),
        bool(signals.get("patch_overlap")),
        bool(signals.get("rule_disappears_after_fix")),
    )


def semgrep_tp_score(record: dict[str, Any]) -> tuple[int, list[str]]:
    """Prioritize concrete, patch-correlated Semgrep alerts for human review."""
    cwe_match, patch_overlap, disappears = signal_values(record)
    score = 0
    reasons: list[str] = []
    for condition, points, name in (
        (cwe_match, 30, "dataset_cwe_compatible"),
        (patch_overlap, 30, "alert_overlaps_patch"),
        (disappears, 22, "rule_disappears_after_fix"),
    ):
        if condition:
            score += points
            reasons.append(name)
    text = " ".join(
        (
            str(record.get("rule_id") or ""),
            str(record.get("message") or ""),
            str((record.get("model_input") or {}).get("flagged_line") or ""),
        )
    ).lower()
    concrete = r"\b(strcpy|strcat|memcpy|memmove|system|popen|free|delete|sprintf|scanf|read|write)\s*\("
    if re.search(concrete, text):
        score += 8
        reasons.append("concrete_security_operation")
    if str(record.get("severity") or "").upper() in {"ERROR", "HIGH"}:
        score += 3
        reasons.append("high_scanner_severity")
    return score, reasons


def cppcheck_fp_score(record: dict[str, Any]) -> tuple[int, list[str]]:
    """Prioritize Cppcheck alerts with locally checkable safe-counterevidence."""
    cwe_match, patch_overlap, disappears = signal_values(record)
    score = 0
    reasons: list[str] = []
    for condition, points, name in (
        (not disappears, 24, "persists_after_fix"),
        (not cwe_match, 15, "dataset_cwe_mismatch"),
        (not patch_overlap, 10, "outside_security_patch"),
    ):
        if condition:
            score += points
            reasons.append(name)
    model = record.get("model_input") or {}
    context = str(model.get("context") or "").lower()
    flagged = str(model.get("flagged_line") or "").lower()
    guard_patterns = (
        r"\bif\s*\(", r"\bassert\s*\(", r"\bstatic_assert\s*\(",
        r"\bsizeof\s*\(", r"\bnullptr\b", r"\bnull\b", r"\breturn\b",
        r"\bmin\s*\(", r"\bmax\s*\(", r"\barray_size\s*\(",
    )
    guard_hits = sum(bool(re.search(pattern, context)) for pattern in guard_patterns)
    if guard_hits:
        score += min(18, guard_hits * 3)
        reasons.append(f"visible_guard_indicators:{guard_hits}")
    if re.search(r"\b(sizeof|array_size|assert|null|nullptr)\b", flagged):
        score += 8
        reasons.append("guard_on_flagged_statement")
    return score, reasons


def load_exclusions(paths: Iterable[Path]) -> tuple[set[str], set[str]]:
    ids: set[str] = set()
    fingerprints: set[str] = set()
    for path in paths:
        for record in read_jsonl(path.resolve()):
            record_id = record.get("record_id")
            if record_id:
                ids.add(str(record_id))
            if record.get("engine") and record.get("model_input"):
                fingerprints.add(fingerprint(record))
    return ids, fingerprints


def select_target(
    records: list[dict[str, Any]],
    engine: str,
    quota: int,
    max_per_group: int,
    max_per_rule: int,
    rng: random.Random,
) -> list[dict[str, Any]]:
    scorer = semgrep_tp_score if engine == "semgrep" else cppcheck_fp_score
    candidates = [record for record in records if str(record.get("engine")).lower() == engine]
    rng.shuffle(candidates)
    candidates.sort(key=lambda record: scorer(record)[0], reverse=True)
    selected: list[dict[str, Any]] = []
    groups: Counter[str] = Counter()
    rules: Counter[str] = Counter()
    for record in candidates:
        group = group_id(record)
        rule = str(record.get("rule_id") or "unknown")
        if groups[group] >= max_per_group or rules[rule] >= max_per_rule:
            continue
        score, reasons = scorer(record)
        enriched = dict(record)
        enriched["targeting"] = {
            "target": "semgrep_true_positive" if engine == "semgrep" else "cppcheck_false_positive",
            "score": score,
            "reasons": reasons,
            "selection_only_not_a_label": True,
        }
        selected.append(enriched)
        groups[group] += 1
        rules[rule] += 1
        if len(selected) == quota:
            break
    return selected


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--semgrep-quota", type=int, default=30)
    parser.add_argument("--cppcheck-quota", type=int, default=30)
    parser.add_argument("--max-per-group", type=int, default=2)
    parser.add_argument("--max-per-rule", type=int, default=5)
    parser.add_argument("--exclude-batch", type=Path, action="append", default=[])
    parser.add_argument("--exclude-group-manifest", type=Path, action="append", default=[])
    parser.add_argument("--round-prefix", default="counter-r1")
    parser.add_argument("--seed", type=int, default=20260715)
    parser.add_argument("--force", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    output = args.output.resolve()
    if output.exists() and any(output.iterdir()) and not args.force:
        raise SystemExit(f"{output} is not empty; use --force")
    output.mkdir(parents=True, exist_ok=True)

    excluded_ids, excluded_fingerprints = load_exclusions(args.exclude_batch)
    excluded_groups: set[str] = set()
    for path in args.exclude_group_manifest:
        excluded_groups.update(group_id(record) for record in read_jsonl(path.resolve()))

    raw = read_jsonl(args.input.resolve())
    seen: set[str] = set()
    eligible: list[dict[str, Any]] = []
    exclusion_counts: Counter[str] = Counter()
    for record in raw:
        fp = fingerprint(record)
        if str(record.get("record_id")) in excluded_ids:
            exclusion_counts["prior_record_id"] += 1
        elif fp in excluded_fingerprints:
            exclusion_counts["prior_content_fingerprint"] += 1
        elif group_id(record) in excluded_groups:
            exclusion_counts["held_out_repository_group"] += 1
        elif not complete_context(record):
            exclusion_counts["incomplete_context_or_parse_warning"] += 1
        elif fp in seen:
            exclusion_counts["duplicate_content"] += 1
        else:
            seen.add(fp)
            eligible.append(record)

    rng = random.Random(args.seed)
    semgrep = select_target(eligible, "semgrep", args.semgrep_quota, args.max_per_group, args.max_per_rule, rng)
    cppcheck = select_target(eligible, "cppcheck", args.cppcheck_quota, args.max_per_group, args.max_per_rule, rng)
    if len(semgrep) != args.semgrep_quota or len(cppcheck) != args.cppcheck_quota:
        raise SystemExit(
            f"Diversity caps yielded Semgrep={len(semgrep)}/{args.semgrep_quota}, "
            f"Cppcheck={len(cppcheck)}/{args.cppcheck_quota}"
        )

    selected = semgrep + cppcheck
    rng.shuffle(selected)
    blind = [blinded_record(record, index, args.round_prefix) for index, record in enumerate(selected, 1)]
    write_jsonl(output / "review_batch.jsonl", blind)
    write_jsonl(output / "audit_manifest.jsonl", selected)

    inventory = {
        "input_records": len(raw),
        "eligible_unused_records": len(eligible),
        "eligible_by_engine": dict(Counter(str(record.get("engine")) for record in eligible)),
        "eligible_groups_by_engine": {
            engine: len({group_id(record) for record in eligible if record.get("engine") == engine})
            for engine in ("semgrep", "cppcheck")
        },
        "excluded_record_ids_loaded": len(excluded_ids),
        "excluded_content_fingerprints_loaded": len(excluded_fingerprints),
        "excluded_repository_groups_loaded": len(excluded_groups),
        "exclusion_counts": dict(exclusion_counts),
    }
    stats = {
        **inventory,
        "selected": len(selected),
        "selected_by_target": {
            "semgrep_true_positive": len(semgrep),
            "cppcheck_false_positive": len(cppcheck),
        },
        "selected_groups": len({group_id(record) for record in selected}),
        "selected_groups_by_engine": {
            engine: len({group_id(record) for record in selected if record.get("engine") == engine})
            for engine in ("semgrep", "cppcheck")
        },
        "selected_rules": dict(Counter(f"{record['engine']}:{record['rule_id']}" for record in selected)),
        "selection_score_ranges": {
            engine: {
                "min": min(record["targeting"]["score"] for record in selected if record["engine"] == engine),
                "max": max(record["targeting"]["score"] for record in selected if record["engine"] == engine),
            }
            for engine in ("semgrep", "cppcheck")
            if any(record["engine"] == engine for record in selected)
        },
        "safeguards": [
            "held-out evaluation repository groups excluded",
            "prior record IDs and content fingerprints excluded",
            "selection scores present only in audit_manifest.jsonl",
            "blind review fields contain no target or proxy label",
            "two agreeing semantic reviews required before promotion",
        ],
    }
    (output / "inventory.json").write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    (output / "stats.json").write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(stats, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
