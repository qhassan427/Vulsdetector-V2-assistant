"""Build contextual review records from Cppcheck alerts on fixed revisions."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8-sig") as source:
        return [json.loads(line) for line in source if line.strip()]


def write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as output:
        for record in records:
            output.write(json.dumps(record, ensure_ascii=False) + "\n")


def flagged_text(code: str, start: Any, end: Any) -> str:
    if not isinstance(start, int):
        return ""
    lines = code.splitlines()
    first = max(0, start - 1)
    last = min(len(lines), int(end if isinstance(end, int) else start))
    return "\n".join(lines[first:last])


def stable_id(parts: list[str]) -> str:
    payload = "\0".join(parts).encode("utf-8")
    return "fixed-alert-" + hashlib.sha256(payload).hexdigest()[:12]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--after-alerts", type=Path, required=True)
    parser.add_argument("--before-alerts", type=Path, required=True)
    parser.add_argument("--pairs", type=Path, required=True)
    parser.add_argument("--patch-proxies", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()

    output = args.output.resolve()
    if output.exists() and any(output.iterdir()) and not args.force:
        raise SystemExit(f"{output} is not empty; use --force")
    output.mkdir(parents=True, exist_ok=True)

    pair_meta = {record["pair_id"]: record for record in read_jsonl(args.pairs.resolve())}
    proxies = {
        record["pair_id"]: record
        for record in read_jsonl(args.patch_proxies.resolve())
        if record.get("revision") == "vulnerable"
    }
    before_keys = {
        (record["pair_id"], str(record.get("engine")), str(record.get("rule_id")))
        for record in read_jsonl(args.before_alerts.resolve())
    }

    raw_after = [
        record for record in read_jsonl(args.after_alerts.resolve())
        if str(record.get("engine")).lower() == "cppcheck"
    ]
    records: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    exclusion_counts: Counter[str] = Counter()
    for alert in raw_after:
        pair_id = str(alert.get("pair_id"))
        meta = pair_meta.get(pair_id)
        proxy = proxies.get(pair_id)
        if not meta or not proxy:
            exclusion_counts["missing_pair_context"] += 1
            continue
        if alert.get("scanner_parse_warning"):
            exclusion_counts["parse_warning"] += 1
            continue
        vulnerable = str(proxy.get("code") or "")
        fixed = str(proxy.get("paired_code") or "")
        flagged = flagged_text(fixed, alert.get("start_line"), alert.get("end_line"))
        if not fixed.strip() or not vulnerable.strip() or not flagged.strip():
            exclusion_counts["incomplete_context"] += 1
            continue
        fingerprint = (
            str(alert.get("rule_id")), flagged.strip(), fixed.strip(), str(meta.get("repo_name"))
        )
        if fingerprint in seen:
            exclusion_counts["exact_duplicate"] += 1
            continue
        seen.add(fingerprint)

        dataset_cwes = sorted(str(cwe) for cwe in (meta.get("dataset_cwes") or []))
        scanner_cwes = sorted(str(cwe) for cwe in (alert.get("scanner_cwes") or []))
        start = alert.get("start_line")
        end = alert.get("end_line") if isinstance(alert.get("end_line"), int) else start
        changed_after = set(meta.get("changed_after_lines") or [])
        patch_overlap = isinstance(start, int) and any(line in changed_after for line in range(start, int(end) + 1))
        existed_before = (pair_id, "cppcheck", str(alert.get("rule_id"))) in before_keys
        repo = str(meta.get("repo_name") or "unknown")
        rule = str(alert.get("rule_id") or "unknown")
        record_id = stable_id([pair_id, rule, str(start), flagged])
        records.append(
            {
                "record_id": record_id,
                "engine": "cppcheck",
                "rule_id": rule,
                "reported_cwes": scanner_cwes,
                "severity": alert.get("severity"),
                "message": alert.get("message"),
                "model_input": {"flagged_line": flagged, "context": fixed},
                "candidate_label": "needs_review",
                "label_source": "fixed_revision_intrinsic_review_required",
                "review": {"decision": None, "confidence": None, "reason": None},
                "reviewer_evidence": {
                    "dataset_cwes": dataset_cwes,
                    "vulnerable_context": vulnerable,
                    "fixed_context": fixed,
                    "patch": proxy.get("patch"),
                    "signals": {
                        "cwe_match": bool(set(dataset_cwes) & set(scanner_cwes)),
                        "patch_overlap": patch_overlap,
                        "rule_disappears_after_fix": False,
                        "alert_on_fixed_revision": True,
                        "same_rule_existed_before_fix": existed_before,
                    },
                    "trace_locations": None,
                    "expanded_context": fixed,
                    "scanner_parse_warning": False,
                },
                "provenance": {
                    "source_kind": "real_patch",
                    "group_id": f"repo:{repo.lower()}",
                    "input_file": str(args.after_alerts.resolve()),
                    "source_path": meta.get("file_path"),
                    "start_line": start,
                    "revision": "fixed",
                    "pair_id": pair_id,
                },
                "split": "calibration",
            }
        )

    write_jsonl(output / "review_queue.jsonl", records)
    stats = {
        "raw_fixed_cppcheck_alerts": len(raw_after),
        "eligible_unique_records": len(records),
        "repository_groups": len({record["provenance"]["group_id"] for record in records}),
        "rules": dict(Counter(record["rule_id"] for record in records)),
        "exclusion_counts": dict(exclusion_counts),
        "label_policy": "All fixed-revision alerts require independent intrinsic review; persistence is not a label.",
    }
    (output / "stats.json").write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(stats, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
