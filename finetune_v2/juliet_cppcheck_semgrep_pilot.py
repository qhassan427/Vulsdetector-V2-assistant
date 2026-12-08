"""Run a controlled Cppcheck/Semgrep comparison on the frozen Juliet pilot.

Semgrep findings are selected from the already completed full Juliet baseline.
Cppcheck is executed per testcase so multi-file cases and testcase-local include
directories remain together. Outputs keep benchmark matching separate from
intrinsic alert validity; target nonmatches are never forced to false positives.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Iterable, Iterator
from urllib.parse import unquote, urlparse


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PILOT_ROOT = PROJECT_ROOT / "juliet_codeql_pilot_small"
DEFAULT_OUTPUT = PROJECT_ROOT / "juliet_analyzer_pilot"
DEFAULT_CPPCHECK = Path(r"C:\msys64\ucrt64\bin\cppcheck.exe")
DEFAULT_SEMGREP_ALERTS = PROJECT_ROOT / "juliet_evaluation" / "semgrep_alerts.jsonl"
DEFAULT_REGIONS = PROJECT_ROOT / "juliet_evaluation" / "line_regions.jsonl"
SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx"}
CWE_RE = re.compile(r"cwe[-_/ ]?0*(\d+)", re.IGNORECASE)
COMPATIBLE_REPORTED_CWES = {
    # CWE-788 (access after end of buffer) is Cppcheck's operation-focused
    # label for exact stack/heap overflow sites that Juliet labels by storage.
    "CWE-121": {"CWE-121", "CWE-119", "CWE-120", "CWE-787", "CWE-788"},
    "CWE-122": {"CWE-122", "CWE-119", "CWE-120", "CWE-787", "CWE-788"},
    "CWE-126": {"CWE-126", "CWE-125"},
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pilot-root", type=Path, default=DEFAULT_PILOT_ROOT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--cppcheck", type=Path, default=DEFAULT_CPPCHECK)
    parser.add_argument("--semgrep-alerts", type=Path, default=DEFAULT_SEMGREP_ALERTS)
    parser.add_argument("--regions", type=Path, default=DEFAULT_REGIONS)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--timeout", type=int, default=90)
    return parser.parse_args()


def jsonl(path: Path) -> Iterator[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def write_jsonl(path: Path, records: Iterable[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def normalize_cwes(value: Any) -> list[str]:
    if not isinstance(value, (list, tuple, set)):
        value = [value]
    result: list[str] = []
    for item in value:
        for match in CWE_RE.finditer(str(item or "")):
            cwe = f"CWE-{int(match.group(1))}"
            if cwe not in result:
                result.append(cwe)
    return result


def compatible(expected: str, reported: Iterable[str]) -> bool:
    allowed = COMPATIBLE_REPORTED_CWES.get(expected, {expected})
    return bool(allowed & set(reported))


def normalize_artifact_path(value: str) -> str:
    return value.replace("\\", "/").lstrip("/")


def artifact_from_alert_path(value: str, testcase_root: str) -> str | None:
    normalized = normalize_artifact_path(value)
    marker = f"/{testcase_root}/"
    index = normalized.lower().find(marker.lower())
    if index >= 0:
        return normalized[index + len(marker) :]
    prefix = f"{testcase_root}/"
    if normalized.lower().startswith(prefix.lower()):
        return normalized[len(prefix) :]
    return None


def path_from_sarif_uri(uri: str) -> str:
    decoded = unquote(str(uri or ""))
    parsed = urlparse(decoded)
    if parsed.scheme == "file":
        decoded = parsed.path
        if re.match(r"^/[A-Za-z]:/", decoded):
            decoded = decoded[1:]
    return os.path.normpath(decoded.replace("/", os.sep))


def rule_cwes(run: dict[str, Any]) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    rules = ((run.get("tool") or {}).get("driver") or {}).get("rules") or []
    for rule in rules:
        properties = rule.get("properties") or {}
        searchable = [rule.get("id"), properties.get("tags"), properties.get("cwe")]
        result[str(rule.get("id") or "unknown")] = normalize_cwes(searchable)
    return result


def run_cppcheck_case(
    case: dict[str, Any],
    source_root: Path,
    cppcheck: Path,
    timeout: int,
) -> tuple[str, list[dict[str, Any]], dict[str, Any]]:
    root = str(case["testcase_root"])
    case_root = source_root / root
    sources = [
        case_root / normalize_artifact_path(str(artifact["path"]))
        for artifact in case.get("artifacts") or []
        if Path(str(artifact.get("path") or "")).suffix.lower() in SOURCE_SUFFIXES
        and "/testcases/" in f"/{normalize_artifact_path(str(artifact.get('path') or ''))}"
    ]
    sources = [path for path in sources if path.is_file()]
    include_dir = case_root / "src" / "testcasesupport"
    args = [
        str(cppcheck),
        "--output-format=sarif",
        "--enable=warning",
        "--inconclusive",
        "--check-level=normal",
        "--inline-suppr",
        "--quiet",
    ]
    if include_dir.is_dir():
        args.append(f"-I{include_dir}")
    args.extend(str(path) for path in sources)
    started = time.perf_counter()
    try:
        completed = subprocess.run(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired:
        return root, [], {
            "testcase_root": root,
            "status": "timeout",
            "duration_seconds": timeout,
            "source_files": len(sources),
            "alerts": 0,
        }
    duration = time.perf_counter() - started
    raw = completed.stderr.strip() or completed.stdout.strip()
    try:
        sarif = json.loads(raw) if raw else {"runs": []}
    except json.JSONDecodeError as error:
        return root, [], {
            "testcase_root": root,
            "status": "invalid_sarif",
            "duration_seconds": round(duration, 4),
            "source_files": len(sources),
            "alerts": 0,
            "exit_code": completed.returncode,
            "error": str(error),
            "output_preview": raw[:500],
        }

    alerts: list[dict[str, Any]] = []
    for run in sarif.get("runs") or []:
        cwes_by_rule = rule_cwes(run)
        for result in run.get("results") or []:
            locations = result.get("locations") or []
            parsed_locations: list[dict[str, Any]] = []
            for location in locations:
                physical = location.get("physicalLocation") or {}
                artifact = physical.get("artifactLocation") or {}
                region = physical.get("region") or {}
                local_path = path_from_sarif_uri(str(artifact.get("uri") or ""))
                artifact_path = artifact_from_alert_path(local_path, root)
                if not artifact_path:
                    continue
                parsed_locations.append(
                    {
                        "artifact_path": artifact_path,
                        "path": local_path,
                        "start_line": int(region.get("startLine") or 1),
                        "end_line": int(region.get("endLine") or region.get("startLine") or 1),
                        "start_column": region.get("startColumn"),
                        "end_column": region.get("endColumn"),
                    }
                )
            if not parsed_locations:
                continue
            primary = parsed_locations[-1]
            rule_id = str(result.get("ruleId") or "unknown")
            reported_cwes = cwes_by_rule.get(rule_id) or normalize_cwes(rule_id)
            message = str((result.get("message") or {}).get("text") or "")
            alerts.append(
                {
                    "engine": "cppcheck",
                    "rule_id": rule_id,
                    "reported_cwes": reported_cwes,
                    "severity": result.get("level"),
                    "message": message,
                    "testcase_root": root,
                    "artifact_path": primary["artifact_path"],
                    "path": primary["path"],
                    "start_line": primary["start_line"],
                    "end_line": primary["end_line"],
                    "trace_locations": parsed_locations,
                }
            )
    return root, alerts, {
        "testcase_root": root,
        "status": "ok" if completed.returncode == 0 else "nonzero_exit",
        "duration_seconds": round(duration, 4),
        "source_files": len(sources),
        "alerts": len(alerts),
        "exit_code": completed.returncode,
    }


def load_region_map(path: Path, selected_roots: set[str]) -> dict[tuple[str, str], list[dict[str, Any]]]:
    result: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for record in jsonl(path):
        archive_path = normalize_artifact_path(str(record.get("archive_path") or ""))
        root, separator, artifact = archive_path.partition("/")
        if separator and root in selected_roots:
            result[(root, artifact)] = list(record.get("spans") or [])
    return result


def region_at(spans: Iterable[dict[str, Any]], line: int) -> str | None:
    for span in spans:
        if int(span["start_line"]) <= line <= int(span["end_line"]):
            return str(span["label"])
    return None


def enrich_alerts(
    alerts: list[dict[str, Any]],
    cases_by_root: dict[str, dict[str, Any]],
    regions: dict[tuple[str, str], list[dict[str, Any]]],
) -> list[dict[str, Any]]:
    enriched: list[dict[str, Any]] = []
    for index, alert in enumerate(alerts):
        root = str(alert["testcase_root"])
        artifact = normalize_artifact_path(str(alert.get("artifact_path") or ""))
        start = int(alert.get("start_line") or 1)
        end = int(alert.get("end_line") or start)
        reported = normalize_cwes(alert.get("reported_cwes"))
        case = cases_by_root[root]
        truths = [
            truth
            for truth in case.get("ground_truth_locations") or []
            if normalize_artifact_path(str(truth.get("path") or "")) == artifact
            and start <= int(truth.get("start_line") or -1) <= end
        ]
        exact = [truth for truth in truths if compatible(str(truth.get("cwe") or ""), reported)]
        region_label = region_at(regions.get((root, artifact), []), start)
        expected_cwes = [str(value) for value in case.get("cwes") or []]
        testcase_compatible = any(compatible(expected, reported) for expected in expected_cwes)
        if exact:
            benchmark_match = "target_match"
            candidate_label = "target_positive"
        elif truths:
            benchmark_match = "target_line_cwe_mismatch"
            candidate_label = "unlabeled"
        else:
            benchmark_match = "target_nonmatch"
            candidate_label = (
                "false_positive_candidate"
                if region_label == "good" and testcase_compatible
                else "unlabeled"
            )
        enriched.append(
            {
                **alert,
                "alert_id": f"{alert['engine']}:{index}",
                "reported_cwes": reported,
                "expected_testcase_cwes": expected_cwes,
                "benchmark_match": benchmark_match,
                "target_region": region_label,
                "candidate_label": candidate_label,
                "intrinsic_validity": "not_reviewed",
                "matched_ground_truth": [
                    {
                        "cwe": truth.get("cwe"),
                        "artifact_path": truth.get("path"),
                        "start_line": truth.get("start_line"),
                    }
                    for truth in exact
                ],
            }
        )
    return enriched


def attach_source_context(alerts: list[dict[str, Any]], source_root: Path, radius: int = 10) -> None:
    cache: dict[Path, tuple[list[str], str]] = {}
    for alert in alerts:
        source_path = source_root / str(alert["testcase_root"]) / normalize_artifact_path(
            str(alert.get("artifact_path") or "")
        )
        if source_path not in cache:
            try:
                raw = source_path.read_bytes()
                cache[source_path] = (
                    raw.decode("utf-8", errors="replace").splitlines(),
                    hashlib.sha256(raw).hexdigest(),
                )
            except OSError:
                cache[source_path] = ([], "")
        lines, digest = cache[source_path]
        start = max(1, int(alert.get("start_line") or 1))
        end = max(start, int(alert.get("end_line") or start))
        window_start = max(1, start - radius)
        window_end = min(len(lines), end + radius)
        alert["source_sha256"] = digest
        alert["code_window_start_line"] = window_start
        alert["code_window_end_line"] = window_end
        alert["code_window"] = "\n".join(lines[window_start - 1 : window_end])
        alert["flagged_text"] = "\n".join(lines[start - 1 : min(end, len(lines))])
        alert["raw_label_leakage_warning"] = (
            "Raw Juliet paths, identifiers, and comments may reveal good/bad or CWE labels; sanitize before model input."
        )


def normalize_semgrep_alerts(
    path: Path,
    selected_roots: set[str],
) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for alert in jsonl(path):
        root = str(alert.get("testcase_root") or "")
        if root not in selected_roots:
            continue
        artifact = artifact_from_alert_path(str(alert.get("path") or ""), root)
        if not artifact:
            continue
        result.append(
            {
                "engine": "semgrep",
                "rule_id": str(alert.get("rule_id") or "unknown"),
                "reported_cwes": normalize_cwes(alert.get("reported_cwes")),
                "severity": alert.get("severity"),
                "message": alert.get("message"),
                "testcase_root": root,
                "artifact_path": artifact,
                "path": alert.get("path"),
                "start_line": alert.get("start_line"),
                "end_line": alert.get("end_line"),
                "trace_locations": [],
            }
        )
    return result


def ground_truth_id(root: str, truth: dict[str, Any]) -> str:
    return "|".join(
        [
            root,
            normalize_artifact_path(str(truth.get("path") or "")),
            str(truth.get("start_line") or ""),
            str(truth.get("cwe") or ""),
        ]
    )


def analyzer_metrics(
    alerts: list[dict[str, Any]],
    cases: list[dict[str, Any]],
) -> tuple[dict[str, Any], set[str]]:
    all_truth: dict[str, tuple[str, str]] = {}
    for case in cases:
        root = str(case["testcase_root"])
        for truth in case.get("ground_truth_locations") or []:
            all_truth[ground_truth_id(root, truth)] = (root, str(truth.get("cwe") or "unknown"))
    detected: set[str] = set()
    testcase_hits: set[str] = set()
    for alert in alerts:
        if alert.get("benchmark_match") != "target_match":
            continue
        root = str(alert["testcase_root"])
        testcase_hits.add(root)
        for truth in alert.get("matched_ground_truth") or []:
            detected.add(ground_truth_id(root, {"path": truth["artifact_path"], **truth}))
    expected_by_cwe: Counter[str] = Counter(cwe for _, cwe in all_truth.values())
    detected_by_cwe: Counter[str] = Counter(all_truth[item][1] for item in detected if item in all_truth)
    per_cwe = {
        cwe: {
            "ground_truth": count,
            "detected": detected_by_cwe[cwe],
            "recall": detected_by_cwe[cwe] / count if count else 0.0,
        }
        for cwe, count in sorted(expected_by_cwe.items())
    }
    candidates = Counter(str(alert.get("candidate_label") or "unknown") for alert in alerts)
    return {
        "alerts": len(alerts),
        "alerts_with_cwe": sum(bool(alert.get("reported_cwes")) for alert in alerts),
        "target_matching_alerts": sum(alert.get("benchmark_match") == "target_match" for alert in alerts),
        "detected_ground_truth_locations": len(detected),
        "ground_truth_locations": len(all_truth),
        "location_recall": len(detected) / len(all_truth) if all_truth else 0.0,
        "testcases_with_hit": len(testcase_hits),
        "testcases": len(cases),
        "testcase_recall": len(testcase_hits) / len(cases) if cases else 0.0,
        "candidate_labels": dict(candidates),
        "per_cwe": per_cwe,
    }, detected


def build_review_queue(alerts: list[dict[str, Any]], limit_per_group: int = 40) -> list[dict[str, Any]]:
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for alert in alerts:
        groups[str(alert.get("candidate_label") or "unlabeled")].append(alert)
    selected: list[dict[str, Any]] = []
    for label in ("target_positive", "false_positive_candidate", "unlabeled"):
        ordered = sorted(
            groups.get(label, []),
            key=lambda item: (
                not bool(item.get("reported_cwes")),
                str(item.get("engine")),
                str(item.get("testcase_root")),
                str(item.get("artifact_path")),
                int(item.get("start_line") or 0),
            ),
        )
        selected.extend(ordered[:limit_per_group])
    return [
        {
            "review_id": f"pilot-review-{index:04d}",
            **alert,
            "review_decision": None,
            "review_confidence": None,
            "review_reason": None,
        }
        for index, alert in enumerate(selected, start=1)
    ]


def render_report(metrics: dict[str, Any], viability: dict[str, Any]) -> str:
    semgrep = metrics["analyzers"]["semgrep"]
    cppcheck = metrics["analyzers"]["cppcheck"]
    union = metrics["union"]
    lines = [
        "# Juliet Semgrep vs Cppcheck Controlled Pilot",
        "",
        "## Scope",
        "",
        f"- Testcases: {metrics['corpus']['testcases']}",
        f"- Ground-truth locations: {metrics['corpus']['ground_truth_locations']}",
        f"- C: {metrics['corpus']['languages'].get('c', 0)}",
        f"- C++: {metrics['corpus']['languages'].get('cplusplus', 0)}",
        "- Semgrep input: frozen findings from the completed full Juliet scan",
        f"- Cppcheck: {metrics['tools']['cppcheck_version']}",
        "- Cppcheck settings: warning checks, inconclusive findings, normal check level",
        "",
        "## Candidate-generation comparison",
        "",
        "| Analyzer | Raw alerts | CWE/security alerts | Target matches | Location recall | Testcase recall | FP candidates* |",
        "|---|---:|---:|---:|---:|---:|---:|",
        f"| Semgrep | {semgrep['alerts']} | {semgrep['alerts_with_cwe']} | {semgrep['target_matching_alerts']} | {semgrep['location_recall']:.1%} | {semgrep['testcase_recall']:.1%} | {semgrep['candidate_labels'].get('false_positive_candidate', 0)} |",
        f"| Cppcheck | {cppcheck['alerts']} | {cppcheck['alerts_with_cwe']} | {cppcheck['target_matching_alerts']} | {cppcheck['location_recall']:.1%} | {cppcheck['testcase_recall']:.1%} | {cppcheck['candidate_labels'].get('false_positive_candidate', 0)} |",
        f"| Union | - | - | - | {union['location_recall']:.1%} | {union['testcase_recall']:.1%} | - |",
        "",
        "`*` These are target-CWE-compatible alerts in validated Juliet good regions. They are review candidates, not automatically proven intrinsic false positives.",
        "",
        "## Recall by CWE",
        "",
        "| CWE | Ground truth | Semgrep | Cppcheck | Union |",
        "|---|---:|---:|---:|---:|",
    ]
    all_cwes = sorted(set(semgrep["per_cwe"]) | set(cppcheck["per_cwe"]) | set(union["per_cwe"]))
    for cwe in all_cwes:
        gt = union["per_cwe"].get(cwe, {}).get("ground_truth", 0)
        sem = semgrep["per_cwe"].get(cwe, {}).get("detected", 0)
        cpp = cppcheck["per_cwe"].get(cwe, {}).get("detected", 0)
        both = union["per_cwe"].get(cwe, {}).get("detected", 0)
        lines.append(f"| {cwe} | {gt} | {sem} | {cpp} | {both} |")
    lines.extend(
        [
            "",
            "## Alert-level dataset viability",
            "",
            f"- Automatically supported positive alert records: {viability['counts']['target_positive']}",
            f"- False-positive candidates requiring review: {viability['counts']['false_positive_candidate']}",
            f"- Unlabeled/ambiguous alerts: {viability['counts']['unlabeled']}",
            f"- CWE families with target-positive alerts: {viability['counts']['positive_cwe_families']}",
            f"- Generated review queue: {viability['counts']['review_queue']}",
            f"- Pilot verdict: **{viability['verdict']}**",
            "",
            "The pilot can establish benchmark target matches automatically, but intrinsic false-positive labels still require contextual review. The next gate is therefore label audit quality and review throughput, not raw alert volume.",
            "",
            "## Interpretation",
            "",
            *[f"- {item}" for item in viability["recommendations"]],
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    args = parse_args()
    pilot_root = args.pilot_root.resolve()
    source_root = pilot_root / "source"
    manifest_path = pilot_root / "pilot_manifest.jsonl"
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    cppcheck = args.cppcheck.resolve()
    if not cppcheck.is_file():
        raise FileNotFoundError(f"Cppcheck executable not found: {cppcheck}")
    cases = list(jsonl(manifest_path))
    cases_by_root = {str(case["testcase_root"]): case for case in cases}
    selected_roots = set(cases_by_root)
    regions = load_region_map(args.regions.resolve(), selected_roots)

    cppcheck_alerts_raw: list[dict[str, Any]] = []
    run_stats: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as executor:
        futures = {
            executor.submit(run_cppcheck_case, case, source_root, cppcheck, args.timeout): case
            for case in cases
        }
        for future in as_completed(futures):
            _, alerts, stats = future.result()
            cppcheck_alerts_raw.extend(alerts)
            run_stats.append(stats)

    semgrep_raw = normalize_semgrep_alerts(args.semgrep_alerts.resolve(), selected_roots)
    semgrep_alerts = enrich_alerts(semgrep_raw, cases_by_root, regions)
    cppcheck_alerts = enrich_alerts(cppcheck_alerts_raw, cases_by_root, regions)
    attach_source_context(semgrep_alerts, source_root)
    attach_source_context(cppcheck_alerts, source_root)
    semgrep_alerts.sort(key=lambda item: item["alert_id"])
    cppcheck_alerts.sort(key=lambda item: item["alert_id"])

    semgrep_metrics, semgrep_detected = analyzer_metrics(semgrep_alerts, cases)
    cppcheck_metrics, cppcheck_detected = analyzer_metrics(cppcheck_alerts, cases)
    all_truth: dict[str, tuple[str, str]] = {}
    for case in cases:
        root = str(case["testcase_root"])
        for truth in case.get("ground_truth_locations") or []:
            all_truth[ground_truth_id(root, truth)] = (root, str(truth.get("cwe") or "unknown"))
    union_detected = semgrep_detected | cppcheck_detected
    union_testcase_hits = {all_truth[item][0] for item in union_detected if item in all_truth}
    union_per_cwe: dict[str, dict[str, Any]] = {}
    expected_by_cwe = Counter(cwe for _, cwe in all_truth.values())
    detected_by_cwe = Counter(all_truth[item][1] for item in union_detected if item in all_truth)
    for cwe, count in sorted(expected_by_cwe.items()):
        union_per_cwe[cwe] = {
            "ground_truth": count,
            "detected": detected_by_cwe[cwe],
            "recall": detected_by_cwe[cwe] / count if count else 0.0,
        }
    try:
        version = subprocess.run(
            [str(cppcheck), "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=10,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ).stdout.strip()
    except Exception:
        version = "Cppcheck version unavailable"

    languages = Counter(str(case.get("language") or "unknown") for case in cases)
    metrics = {
        "corpus": {
            "testcases": len(cases),
            "ground_truth_locations": len(all_truth),
            "languages": dict(languages),
            "per_primary_cwe": dict(Counter(str(case.get("pilot_primary_cwe")) for case in cases)),
        },
        "tools": {
            "semgrep_source": str(args.semgrep_alerts.resolve()),
            "cppcheck_command": str(cppcheck),
            "cppcheck_version": version,
        },
        "analyzers": {"semgrep": semgrep_metrics, "cppcheck": cppcheck_metrics},
        "union": {
            "detected_ground_truth_locations": len(union_detected),
            "ground_truth_locations": len(all_truth),
            "location_recall": len(union_detected) / len(all_truth) if all_truth else 0.0,
            "testcases_with_hit": len(union_testcase_hits),
            "testcases": len(cases),
            "testcase_recall": len(union_testcase_hits) / len(cases) if cases else 0.0,
            "cppcheck_unique_ground_truth": len(cppcheck_detected - semgrep_detected),
            "semgrep_unique_ground_truth": len(semgrep_detected - cppcheck_detected),
            "per_cwe": union_per_cwe,
        },
        "cppcheck_runs": {
            "ok": sum(item["status"] == "ok" for item in run_stats),
            "failed": sum(item["status"] != "ok" for item in run_stats),
            "duration_seconds": round(sum(float(item["duration_seconds"]) for item in run_stats), 3),
            "max_case_seconds": max((float(item["duration_seconds"]) for item in run_stats), default=0.0),
        },
    }

    combined = sorted(
        [*semgrep_alerts, *cppcheck_alerts],
        key=lambda item: (
            str(item.get("testcase_root")),
            str(item.get("artifact_path")),
            int(item.get("start_line") or 0),
            str(item.get("engine")),
            str(item.get("rule_id")),
        ),
    )
    review_queue = build_review_queue(combined)
    candidate_counts = Counter(str(item.get("candidate_label")) for item in combined)
    positive_cwes = {
        cwe
        for item in combined
        if item.get("candidate_label") == "target_positive"
        for cwe in item.get("reported_cwes") or []
    }
    viability_checks = {
        "has_positive_volume": candidate_counts["target_positive"] >= 15,
        "has_multiple_positive_families": len(positive_cwes) >= 3,
        "has_false_candidate_seed": candidate_counts["false_positive_candidate"] >= 5,
        "cppcheck_runs_are_reliable": metrics["cppcheck_runs"]["failed"] == 0,
    }
    verdict = "viable for a manual label-quality pilot" if all(viability_checks.values()) else "not yet viable without adjustment"
    recommendations = [
        "Audit the generated review queue with full source context before treating any false-positive candidate as a negative label.",
        "Use target matches as benchmark positives, while keeping intrinsic validity as a separate field.",
        "Measure review agreement and alerts-per-hour before scaling beyond this pilot.",
        "Do not train a new model until the audited labels beat the deterministic baseline data quality gate.",
    ]
    if metrics["union"]["cppcheck_unique_ground_truth"]:
        recommendations.insert(
            0,
            f"Cppcheck contributes {metrics['union']['cppcheck_unique_ground_truth']} target locations missed by Semgrep in this pilot; retain it in the quick analyzer layer.",
        )
    else:
        recommendations.insert(
            0,
            "Cppcheck did not add a target location in this pilot; inspect rule/CWE coverage before assuming it improves recall.",
        )
    viability = {
        "verdict": verdict,
        "checks": viability_checks,
        "counts": {
            "target_positive": candidate_counts["target_positive"],
            "false_positive_candidate": candidate_counts["false_positive_candidate"],
            "unlabeled": candidate_counts["unlabeled"],
            "positive_cwe_families": len(positive_cwes),
            "review_queue": len(review_queue),
        },
        "recommendations": recommendations,
    }

    write_jsonl(output / "semgrep_alerts.jsonl", semgrep_alerts)
    write_jsonl(output / "cppcheck_alerts.jsonl", cppcheck_alerts)
    write_jsonl(output / "normalized_alerts.jsonl", combined)
    write_jsonl(output / "review_queue.jsonl", review_queue)
    write_jsonl(output / "cppcheck_run_stats.jsonl", sorted(run_stats, key=lambda item: item["testcase_root"]))
    (output / "comparison_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    (output / "dataset_viability.json").write_text(json.dumps(viability, indent=2), encoding="utf-8")
    (output / "comparison_report.md").write_text(render_report(metrics, viability), encoding="utf-8")
    print(json.dumps({"metrics": metrics, "viability": viability}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
