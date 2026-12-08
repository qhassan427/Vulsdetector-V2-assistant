"""Build a leakage-safe, grouped alert-review pilot from normalized JSONL files.

The input may be the Juliet Semgrep/Cppcheck pilot, MegaVul alert outputs, or a
mixture. Labels remain conservative: benchmark target matches can seed positive
records, while nonmatches remain review items unless intrinsic validity was
explicitly adjudicated.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INPUT = PROJECT_ROOT / "juliet_analyzer_pilot" / "normalized_alerts.jsonl"
DEFAULT_OUTPUT = PROJECT_ROOT / "alert_level_stratified_pilot"
IDENTIFIER_RE = re.compile(r"\b[A-Za-z_]\w*\b")
BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
LINE_COMMENT_RE = re.compile(r"//[^\r\n]*")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, action="append", default=[])
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--target", type=int, default=200)
    parser.add_argument("--max-per-stratum", type=int, default=20)
    parser.add_argument("--seed", type=int, default=7331)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    args.input = args.input or [DEFAULT_INPUT]
    if args.target <= 0 or args.max_per_stratum <= 0:
        parser.error("--target and --max-per-stratum must be positive")
    return args


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    warning_pairs: set[str] = set()
    errors_path = path.parent / "semgrep_errors.json"
    if errors_path.is_file():
        errors = json.loads(errors_path.read_text(encoding="utf-8-sig"))
        for error in errors.get("before") or []:
            paths = [error.get("path")]
            paths.extend(span.get("file") for span in error.get("spans") or [])
            warning_pairs.update(
                Path(str(value).replace("\\", "/")).stem for value in paths if value
            )
    with path.open("r", encoding="utf-8-sig") as source:
        for line_number, line in enumerate(source, 1):
            if not line.strip():
                continue
            value = json.loads(line)
            if not isinstance(value, dict):
                raise ValueError(f"{path}:{line_number} is not a JSON object")
            value["_input_path"] = str(path)
            value["_scanner_parse_warning"] = value.get("pair_id") in warning_pairs
            records.append(value)
    return records


def stable_hash(value: str, length: int = 12) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:length]


def sanitize_code(code: str, source_kind: str) -> str:
    normalized = code.replace("\r\n", "\n")
    if source_kind == "juliet":
        normalized = BLOCK_COMMENT_RE.sub("", normalized)
        normalized = re.sub(r"/\*.*\Z", "", normalized, flags=re.DOTALL)
        normalized = re.sub(r"\A.*?\*/", "", normalized, flags=re.DOTALL)
        normalized = LINE_COMMENT_RE.sub("", normalized)
        replacements: dict[str, str] = {}

        def replace_label_token(match: re.Match[str]) -> str:
            token = match.group(0)
            if "good" not in token.lower() and "bad" not in token.lower():
                return token
            return replacements.setdefault(token, f"neutral_{stable_hash(token, 8)}")

        normalized = IDENTIFIER_RE.sub(replace_label_token, normalized)
    return "\n".join(line.rstrip() for line in normalized.splitlines()).strip()


def source_kind(record: dict[str, Any]) -> str:
    if record.get("testcase_root") or "juliet" in str(record.get("_input_path", "")).lower():
        return "juliet"
    if record.get("repo_name") or record.get("cve_id"):
        return "real_patch"
    return "unknown"


def group_id(record: dict[str, Any], kind: str) -> str:
    if kind == "juliet":
        artifact = str(record.get("artifact_path") or record.get("path") or "unknown")
        match = re.search(r"(?:^|[/\\])(CWE\d+_[^/\\]+)(?:[/\\]|$)", artifact, re.IGNORECASE)
        family = match.group(1) if match else Path(artifact).parent.name
        return f"juliet:{family or 'unknown'}"
    repo = str(record.get("repo_name") or "").strip()
    if repo:
        return f"repo:{repo.lower()}"
    path_value = str(record.get("file_path") or record.get("path") or "unknown")
    return f"source:{Path(path_value).parts[0] if Path(path_value).parts else 'unknown'}"


def candidate_label(record: dict[str, Any]) -> tuple[str, str]:
    intrinsic = str(record.get("intrinsic_validity") or "").lower()
    if intrinsic in {"true_positive", "valid", "true"}:
        return "true_positive", "manual_intrinsic_review"
    if intrinsic in {"false_positive", "invalid", "false"}:
        return "false_positive", "manual_intrinsic_review"
    if str(record.get("label") or "") == "true_positive":
        return "true_positive", str(record.get("label_source") or "patch_differential")
    if str(record.get("candidate_label") or "") == "target_positive":
        return "true_positive", "juliet_exact_target_match"
    return "needs_review", "unresolved_intrinsic_validity"


def canonical_rule_id(value: Any) -> str:
    rule_id = str(value or "unknown")
    match = re.search(r"cwe-\d+-[A-Za-z0-9_.-]+$", rule_id, re.IGNORECASE)
    return match.group(0) if match else rule_id


def source_lines(record: dict[str, Any]) -> list[str]:
    path_value = record.get("path")
    if path_value:
        source_path = Path(str(path_value))
        if source_path.is_file():
            return source_path.read_text(encoding="utf-8", errors="replace").splitlines()
    return str(record.get("code") or "").splitlines()


def reconstruct_flagged_text(record: dict[str, Any], original: str) -> str:
    if original.strip() and original.strip().lower() != "requires login":
        return original
    lines = source_lines(record)
    start = record.get("start_line")
    end = record.get("end_line") or start
    if not isinstance(start, int) or not lines:
        return ""
    first = max(0, start - 1)
    last = min(len(lines), int(end or start))
    return "\n".join(lines[first:last])


def expanded_review_context(record: dict[str, Any], kind: str, fallback: str) -> str:
    if kind != "juliet":
        return fallback
    lines = source_lines(record)
    start = record.get("start_line")
    if not isinstance(start, int) or not lines:
        return fallback
    first = max(0, start - 61)
    last = min(len(lines), start + 60)
    return "\n".join(lines[first:last])


def normalize_record(record: dict[str, Any], ordinal: int) -> dict[str, Any]:
    kind = source_kind(record)
    group = group_id(record, kind)
    engine = str(record.get("engine") or "unknown")
    rule_id = canonical_rule_id(record.get("rule_id"))
    cwes = record.get("reported_cwes") or record.get("scanner_cwes") or []
    if isinstance(cwes, str):
        cwes = [cwes]
    code = str(record.get("code_window") or record.get("code") or "")
    flagged = reconstruct_flagged_text(
        record, str(record.get("flagged_text") or record.get("matched_code") or "")
    )
    expanded_context = expanded_review_context(record, kind, code)
    label, label_source = candidate_label(record)
    identity = "\0".join(
        [engine, rule_id, group, str(record.get("alert_id") or ordinal), str(record.get("start_line") or "")]
    )
    return {
        "record_id": f"alert-{stable_hash(identity)}",
        "engine": engine,
        "rule_id": rule_id,
        "reported_cwes": sorted({str(cwe) for cwe in cwes if cwe}),
        "severity": record.get("severity"),
        "message": record.get("message"),
        "model_input": {
            "flagged_line": sanitize_code(flagged, kind),
            "context": sanitize_code(code, kind),
        },
        "candidate_label": label,
        "label_source": label_source,
        "review": {
            "decision": None,
            "confidence": None,
            "reason": None,
            "second_reviewer_decision": None,
        },
        "reviewer_evidence": {
            "dataset_cwes": record.get("dataset_cwes") or record.get("expected_testcase_cwes"),
            "fixed_context": sanitize_code(str(record.get("fixed_code") or ""), kind),
            "patch": sanitize_code(str(record.get("patch") or ""), kind),
            "signals": record.get("signals"),
            "trace_locations": record.get("trace_locations"),
            "expanded_context": sanitize_code(expanded_context, kind),
            "scanner_parse_warning": bool(
                record.get("scanner_parse_warning") or record.get("_scanner_parse_warning")
            ),
        },
        "provenance": {
            "source_kind": kind,
            "group_id": group,
            "input_file": record.get("_input_path"),
            "source_path": record.get("artifact_path") or record.get("file_path") or record.get("path"),
            "start_line": record.get("start_line"),
            "source_sha256": record.get("source_sha256"),
            "benchmark_match": record.get("benchmark_match"),
            "target_region": record.get("target_region"),
        },
    }


def stratum(record: dict[str, Any]) -> tuple[str, str, str]:
    cwe = record["reported_cwes"][0] if record["reported_cwes"] else "CWE-unknown"
    return record["engine"], cwe, record["candidate_label"]


def deduplicate_alert_contexts(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    unique: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    for record in records:
        fingerprint = (
            record["engine"],
            record["rule_id"],
            record["model_input"]["flagged_line"].strip(),
            record["model_input"]["context"].strip(),
        )
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        unique.append(record)
    return unique


def select_stratified(records: list[dict[str, Any]], target: int, cap: int, seed: int) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    buckets: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        buckets[stratum(record)].append(record)
    for bucket in buckets.values():
        rng.shuffle(bucket)

    selected: list[dict[str, Any]] = []
    keys = sorted(buckets)
    while len(selected) < target:
        progressed = False
        rng.shuffle(keys)
        for key in keys:
            already = sum(1 for item in selected if stratum(item) == key)
            if buckets[key] and already < cap:
                selected.append(buckets[key].pop())
                progressed = True
                if len(selected) >= target:
                    break
        if not progressed:
            break
    return selected


def assign_grouped_splits(records: list[dict[str, Any]], seed: int) -> None:
    group_sizes = Counter(record["provenance"]["group_id"] for record in records)
    groups = list(group_sizes)
    random.Random(seed).shuffle(groups)
    groups.sort(key=lambda group: group_sizes[group], reverse=True)
    split_names = ["train", "dev", "test"]
    ratios = {"train": 0.70, "dev": 0.15, "test": 0.15}
    targets = {name: max(1.0, len(records) * ratio) for name, ratio in ratios.items()}
    totals = Counter()
    split_by_group: dict[str, str] = {}
    for index, group in enumerate(groups):
        if index < len(split_names):
            split = split_names[index]
        else:
            split = min(split_names, key=lambda name: totals[name] / targets[name])
        split_by_group[group] = split
        totals[split] += group_sizes[group]
    for record in records:
        record["split"] = split_by_group[record["provenance"]["group_id"]]


def write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as output:
        for record in records:
            output.write(json.dumps(record, ensure_ascii=False) + "\n")


def main() -> int:
    args = parse_args()
    inputs = [path.resolve() for path in args.input]
    for path in inputs:
        if not path.is_file():
            raise FileNotFoundError(path)
    output = args.output.resolve()
    if output.exists() and any(output.iterdir()) and not args.force:
        raise FileExistsError(f"{output} is not empty; use --force or choose another output")
    output.mkdir(parents=True, exist_ok=True)

    raw = [record for path in inputs for record in read_jsonl(path)]
    normalized = [normalize_record(record, index) for index, record in enumerate(raw)]
    deduplicated = deduplicate_alert_contexts(normalized)
    selected = select_stratified(deduplicated, args.target, args.max_per_stratum, args.seed)
    assign_grouped_splits(selected, args.seed)

    write_jsonl(output / "records.jsonl", selected)
    write_jsonl(output / "review_queue.jsonl", [r for r in selected if r["candidate_label"] == "needs_review"])
    for split in ("train", "dev", "test"):
        write_jsonl(output / f"{split}.jsonl", [r for r in selected if r["split"] == split])

    stats = {
        "status": "complete",
        "inputs": [str(path) for path in inputs],
        "raw_records": len(raw),
        "normalized_unique_records": len(deduplicated),
        "exact_duplicates_removed": len(normalized) - len(deduplicated),
        "selected_records": len(selected),
        "requested_target": args.target,
        "labels": dict(Counter(r["candidate_label"] for r in selected)),
        "engines": dict(Counter(r["engine"] for r in selected)),
        "cwes": dict(Counter(cwe for r in selected for cwe in (r["reported_cwes"] or ["CWE-unknown"]))),
        "splits": dict(Counter(r["split"] for r in selected)),
        "groups": len({r["provenance"]["group_id"] for r in selected}),
        "review_queue": sum(r["candidate_label"] == "needs_review" for r in selected),
        "records_with_scanner_parse_warning": sum(
            bool(r["reviewer_evidence"]["scanner_parse_warning"]) for r in selected
        ),
        "leakage_policy": "Juliet comments and identifiers containing good/bad are removed from model_input; provenance is excluded from model input.",
        "training_ready": False,
        "next_gate": "Complete intrinsic review, double-review at least 20%, and measure agreement before training.",
    }
    (output / "stats.json").write_text(json.dumps(stats, indent=2), encoding="utf-8")
    print(json.dumps(stats, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (FileNotFoundError, FileExistsError, ValueError, json.JSONDecodeError) as error:
        print(f"ERROR: {error}")
        raise SystemExit(1)
