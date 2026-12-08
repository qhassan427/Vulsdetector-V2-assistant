"""Match Semgrep findings to exact NIST Juliet ground-truth locations."""

from __future__ import annotations

import argparse
import json
import os
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterator


PROJECT_ROOT = Path(__file__).resolve().parent.parent
EVALUATION_ROOT = PROJECT_ROOT / "juliet_evaluation"
DEFAULT_GROUND_TRUTH = EVALUATION_ROOT / "ground_truth_locations.jsonl"
DEFAULT_SEMGREP = EVALUATION_ROOT / "semgrep_raw_v2.json"
DEFAULT_REGIONS = EVALUATION_ROOT / "line_regions.jsonl"
DEFAULT_MANIFEST = EVALUATION_ROOT / "manifest.jsonl"
CWE_RE = re.compile(r"CWE[-_ ]?0*(\d+)", re.IGNORECASE)
COMPATIBLE_REPORTED_CWES = {
    "CWE-121": {"CWE-121", "CWE-119", "CWE-120", "CWE-787", "CWE-788"},
    "CWE-122": {"CWE-122", "CWE-119", "CWE-120", "CWE-787", "CWE-788"},
    # CWE-126 (Buffer Over-read) is a child/specialization of CWE-125
    # (Out-of-bounds Read). The project rules report the parent identifier.
    "CWE-126": {"CWE-126", "CWE-125"},
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ground-truth", type=Path, default=DEFAULT_GROUND_TRUTH)
    parser.add_argument("--semgrep", type=Path, default=DEFAULT_SEMGREP)
    parser.add_argument("--regions", type=Path, default=DEFAULT_REGIONS)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--output", type=Path, default=EVALUATION_ROOT)
    return parser.parse_args()


def jsonl(path: Path) -> Iterator[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def normalize_path(value: str) -> str:
    return os.path.normcase(os.path.abspath(value)).replace("\\", "/")


def normalize_cwes(value: Any) -> list[str]:
    if not isinstance(value, (list, tuple, set)):
        value = [value]
    result = []
    for item in value:
        for match in CWE_RE.finditer(str(item or "")):
            cwe = f"CWE-{int(match.group(1))}"
            if cwe not in result:
                result.append(cwe)
    return result


def compatible(expected: str, reported: list[str]) -> bool:
    allowed = COMPATIBLE_REPORTED_CWES.get(expected, {expected})
    return bool(allowed & set(reported))


def main() -> int:
    args = parse_args()
    ground_truth_path = args.ground_truth.resolve()
    semgrep_path = args.semgrep.resolve()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)

    manifest_by_root = {
        str(item["testcase_root"]): item for item in jsonl(args.manifest.resolve())
    }
    regions_by_path = {
        normalize_path(str(item["extracted_path"])): item
        for item in jsonl(args.regions.resolve())
    }

    ground_truth = list(jsonl(ground_truth_path))
    by_path: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for index, item in enumerate(ground_truth):
        item["ground_truth_id"] = index
        item["matched_compatible_alerts"] = []
        item["matched_incompatible_alerts"] = []
        by_path[normalize_path(str(item["extracted_path"]))].append(item)

    raw = json.loads(semgrep_path.read_text(encoding="utf-8-sig"))
    enriched_alerts = []
    matched_ground_truth_ids: set[int] = set()
    testcase_hits: set[str] = set()
    rule_counts: Counter[str] = Counter()
    status_counts: Counter[str] = Counter()

    for alert_index, result in enumerate(raw.get("results") or []):
        extra = result.get("extra") or {}
        metadata = extra.get("metadata") or {}
        start = (result.get("start") or {}).get("line")
        end = (result.get("end") or {}).get("line") or start
        reported_cwes = normalize_cwes(metadata.get("cwe"))
        candidates = []
        for truth in by_path.get(normalize_path(str(result.get("path") or "")), []):
            truth_line = truth.get("start_line")
            if isinstance(start, int) and isinstance(end, int) and isinstance(truth_line, int):
                if start <= truth_line <= end:
                    candidates.append(truth)

        compatible_matches = []
        incompatible_matches = []
        for truth in candidates:
            expected = [str(truth.get("cwe"))] if truth.get("cwe") else []
            if any(compatible(cwe, reported_cwes) for cwe in expected):
                compatible_matches.append(truth)
                truth["matched_compatible_alerts"].append(alert_index)
                matched_ground_truth_ids.add(int(truth["ground_truth_id"]))
                testcase_hits.add(str(truth["testcase_root"]))
            else:
                incompatible_matches.append(truth)
                truth["matched_incompatible_alerts"].append(alert_index)

        region_record = regions_by_path.get(normalize_path(str(result.get("path") or "")))
        region_label = None
        testcase_root = None
        expected_testcase_cwes: list[str] = []
        if region_record and isinstance(start, int):
            archive_path = str(region_record.get("archive_path") or "")
            testcase_root = archive_path.replace("\\", "/").split("/", 1)[0]
            expected_testcase_cwes = [
                str(value) for value in (manifest_by_root.get(testcase_root, {}).get("cwes") or [])
            ]
            for span in region_record.get("spans") or []:
                if int(span["start_line"]) <= start <= int(span["end_line"]):
                    region_label = str(span["label"])
                    break

        testcase_cwe_compatible = any(
            compatible(expected_cwe, reported_cwes) for expected_cwe in expected_testcase_cwes
        )
        if compatible_matches:
            status = "ground_truth_match"
        elif incompatible_matches:
            status = "ground_truth_line_cwe_mismatch"
        elif region_label == "good" and testcase_cwe_compatible:
            status = "compatible_alert_in_good_region"
        elif region_label == "bad" and testcase_cwe_compatible:
            status = "compatible_alert_in_bad_region_off_ground_truth"
        elif region_label in {"good", "bad"}:
            status = "cross_cwe_alert_in_labelled_region"
        else:
            status = "unattributed_alert"
        status_counts[status] += 1
        rule_id = str(result.get("check_id") or "unknown")
        rule_counts[rule_id] += 1
        enriched_alerts.append(
            {
                "alert_id": alert_index,
                "status": status,
                "engine": "semgrep",
                "rule_id": rule_id,
                "reported_cwes": reported_cwes,
                "path": result.get("path"),
                "start_line": start,
                "end_line": end,
                "message": extra.get("message"),
                "severity": extra.get("severity"),
                "matched_code": extra.get("lines"),
                "ground_truth_ids": [item["ground_truth_id"] for item in compatible_matches],
                "incompatible_ground_truth_ids": [
                    item["ground_truth_id"] for item in incompatible_matches
                ],
                "region_label": region_label,
                "testcase_root": testcase_root,
                "expected_testcase_cwes": expected_testcase_cwes,
                "testcase_cwe_compatible": testcase_cwe_compatible,
            }
        )

    with (output / "semgrep_alerts.jsonl").open("w", encoding="utf-8", newline="\n") as handle:
        for item in enriched_alerts:
            handle.write(json.dumps(item, ensure_ascii=False) + "\n")
    with (output / "ground_truth_evaluation.jsonl").open(
        "w", encoding="utf-8", newline="\n"
    ) as handle:
        for item in ground_truth:
            handle.write(json.dumps(item, ensure_ascii=False) + "\n")

    per_cwe: dict[str, dict[str, int | float]] = {}
    expected_by_cwe: Counter[str] = Counter()
    detected_by_cwe: Counter[str] = Counter()
    for item in ground_truth:
        cwe = str(item.get("cwe") or "unknown")
        expected_by_cwe[cwe] += 1
        if item["matched_compatible_alerts"]:
            detected_by_cwe[cwe] += 1
    for cwe, expected in expected_by_cwe.items():
        detected = detected_by_cwe[cwe]
        per_cwe[cwe] = {
            "ground_truth_locations": expected,
            "detected_locations": detected,
            "missed_locations": expected - detected,
            "location_recall": detected / expected if expected else 0.0,
        }

    selected_testcases = {str(item["testcase_root"]) for item in ground_truth}
    metrics = {
        "semgrep_input": str(semgrep_path),
        "paths_scanned": len((raw.get("paths") or {}).get("scanned") or []),
        "semgrep_errors": len(raw.get("errors") or []),
        "alerts": len(enriched_alerts),
        "alert_attribution": dict(status_counts),
        "ground_truth_locations": len(ground_truth),
        "detected_ground_truth_locations": len(matched_ground_truth_ids),
        "location_recall": (
            len(matched_ground_truth_ids) / len(ground_truth) if ground_truth else 0.0
        ),
        "testcases": len(selected_testcases),
        "testcases_with_compatible_hit": len(testcase_hits),
        "testcase_recall": len(testcase_hits) / len(selected_testcases) if selected_testcases else 0.0,
        "per_cwe": dict(sorted(per_cwe.items())),
        "rule_alert_counts": dict(rule_counts.most_common()),
        "confirmed_matching_alerts": status_counts["ground_truth_match"],
        "compatible_alerts_in_good_regions": status_counts[
            "compatible_alert_in_good_region"
        ],
        "conservative_alert_precision": (
            status_counts["ground_truth_match"]
            / (
                status_counts["ground_truth_match"]
                + status_counts["compatible_alert_in_good_region"]
            )
            if (
                status_counts["ground_truth_match"]
                + status_counts["compatible_alert_in_good_region"]
            )
            else 0.0
        ),
        "precision_note": (
            "Conservative precision uses exact NIST-line matches as TP and "
            "target-CWE-compatible alerts in validated good regions as FP. "
            "Off-ground-truth bad-region alerts remain separate."
        ),
    }
    (output / "analyzer_metrics.json").write_text(
        json.dumps(metrics, indent=2), encoding="utf-8"
    )
    print(json.dumps(metrics, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
