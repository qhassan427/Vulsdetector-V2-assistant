"""Build a pilot alert-level dataset from MegaVul vulnerable/fixed pairs.

The script streams MegaVul's multi-gigabyte top-level JSON array, writes each
function pair to temporary C/C++ files, runs Semgrep on both versions, and
emits conservative alert labels.  It never treats every alert in a vulnerable
function as a true positive.

Example:
    python build_alert_dataset.py --limit 1000

Use --semgrep-command when Semgrep is not on PATH:
    python build_alert_dataset.py --limit 1000 \
      --semgrep-command "C:\\path\\to\\semgrep.exe"
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
from collections import Counter
from pathlib import Path
from typing import Any, Iterator


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INPUT = PROJECT_ROOT / "megavul.json"
DEFAULT_RULES = PROJECT_ROOT / "vulsdetector-semgrep-rules-v2.yaml"
DEFAULT_OUTPUT = PROJECT_ROOT / "alert_dataset_pilot"
CPP_EXTENSIONS = {".c", ".cc", ".cpp", ".cxx", ".c++", ".h", ".hh", ".hpp"}
CWE_RE = re.compile(r"CWE[-_ ]?0*(\d+)", re.IGNORECASE)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--rules", type=Path, default=DEFAULT_RULES)
    parser.add_argument(
        "--semgrep-config",
        action="append",
        default=[],
        help="Additional local or Registry config (repeatable, e.g. p/c).",
    )
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument(
        "--limit",
        type=int,
        default=1000,
        help="Maximum eligible C/C++ pairs to scan (default: 1000).",
    )
    parser.add_argument(
        "--offset",
        type=int,
        default=0,
        help="Skip this many eligible pairs before collecting the pilot.",
    )
    parser.add_argument(
        "--max-per-repo",
        type=int,
        default=0,
        help="Maximum selected pairs per repository; 0 disables the cap.",
    )
    parser.add_argument(
        "--exclude-repo-manifest",
        type=Path,
        action="append",
        default=[],
        help=(
            "Exclude repositories named by repo_name or provenance.group_id in a JSONL "
            "manifest (repeatable). Useful for repository-disjoint acquisition."
        ),
    )
    parser.add_argument(
        "--cwe",
        action="append",
        default=[],
        help="Only include this CWE (repeatable, for example --cwe CWE-119 --cwe CWE-125).",
    )
    parser.add_argument(
        "--semgrep-command",
        default=None,
        help="Semgrep executable or command prefix. Defaults to semgrep on PATH.",
    )
    parser.add_argument(
        "--cppcheck-command",
        default=None,
        help="Cppcheck executable or command prefix. Defaults to cppcheck on PATH.",
    )
    parser.add_argument(
        "--no-cppcheck",
        action="store_true",
        help="Disable the Cppcheck pass and collect Semgrep alerts only.",
    )
    parser.add_argument(
        "--keep-temporary-files",
        action="store_true",
        help="Copy extracted before/after files into the output directory.",
    )
    parser.add_argument(
        "--extract-only",
        action="store_true",
        help="Extract pairs and write a manifest without invoking Semgrep.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Replace output files from an earlier pilot run.",
    )
    args = parser.parse_args()
    if args.limit <= 0:
        parser.error("--limit must be positive")
    if args.offset < 0:
        parser.error("--offset cannot be negative")
    if args.max_per_repo < 0:
        parser.error("--max-per-repo cannot be negative")
    args.cwe = sorted(set(normalize_cwes(args.cwe)))
    return args


def stream_json_array(path: Path, chunk_size: int = 1024 * 1024) -> Iterator[dict[str, Any]]:
    """Incrementally decode objects from a top-level JSON array."""
    decoder = json.JSONDecoder()
    buffer = ""
    position = 0
    eof = False

    with path.open("r", encoding="utf-8-sig") as source:
        while True:
            if position >= len(buffer) and not eof:
                buffer = source.read(chunk_size)
                position = 0
                eof = not buffer

            while position < len(buffer) and buffer[position].isspace():
                position += 1
            if position < len(buffer) and buffer[position] == "[":
                position += 1
                break
            if eof:
                raise ValueError(f"{path} is not a top-level JSON array")

        while True:
            while True:
                while position < len(buffer) and (buffer[position].isspace() or buffer[position] == ","):
                    position += 1
                if position < len(buffer):
                    break
                if eof:
                    return
                buffer = source.read(chunk_size)
                position = 0
                eof = not buffer

            if buffer[position] == "]":
                return

            while True:
                try:
                    item, end = decoder.raw_decode(buffer, position)
                    position = end
                    if isinstance(item, dict):
                        yield item
                    break
                except json.JSONDecodeError:
                    if eof:
                        raise
                    buffer = buffer[position:] + source.read(chunk_size)
                    position = 0
                    eof = len(buffer) == 0

            if position > chunk_size * 2:
                buffer = buffer[position:]
                position = 0


def normalize_cwes(values: Any) -> list[str]:
    if not isinstance(values, (list, tuple, set)):
        values = [values]
    result: list[str] = []
    for value in values:
        for match in CWE_RE.finditer(str(value or "")):
            cwe = f"CWE-{int(match.group(1))}"
            if cwe not in result:
                result.append(cwe)
    return result


def is_eligible(entry: dict[str, Any]) -> bool:
    extension = Path(str(entry.get("file_path") or "")).suffix.lower()
    before = str(entry.get("func_before") or "").strip()
    after = str(entry.get("func") or "").strip()
    return extension in CPP_EXTENSIONS and bool(before) and bool(after) and before != after


def stable_pair_id(entry: dict[str, Any], ordinal: int) -> str:
    identity = "\0".join(
        str(entry.get(key) or "")
        for key in ("repo_name", "commit_hash", "file_path", "func_name")
    )
    digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:12]
    return f"p{ordinal:06d}_{digest}"


def changed_lines(before: str, after: str) -> tuple[set[int], set[int], str]:
    before_lines = before.splitlines()
    after_lines = after.splitlines()
    matcher = difflib.SequenceMatcher(a=before_lines, b=after_lines, autojunk=False)
    changed_before: set[int] = set()
    changed_after: set[int] = set()
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag != "equal":
            changed_before.update(range(i1 + 1, i2 + 1))
            changed_after.update(range(j1 + 1, j2 + 1))
    patch = "\n".join(
        difflib.unified_diff(
            before_lines,
            after_lines,
            fromfile="vulnerable",
            tofile="fixed",
            lineterm="",
            n=3,
        )
    )
    return changed_before, changed_after, patch


def write_pair_files(
    entry: dict[str, Any], pair_id: str, before_dir: Path, after_dir: Path
) -> dict[str, Any]:
    before = str(entry["func_before"]).strip() + "\n"
    after = str(entry["func"]).strip() + "\n"
    extension = Path(str(entry.get("file_path") or ".cpp")).suffix.lower()
    if extension not in CPP_EXTENSIONS:
        extension = ".cpp"
    filename = pair_id + extension
    (before_dir / filename).write_text(before, encoding="utf-8")
    (after_dir / filename).write_text(after, encoding="utf-8")
    before_changed, after_changed, patch = changed_lines(before, after)
    return {
        "pair_id": pair_id,
        "repo_name": entry.get("repo_name"),
        "cve_id": entry.get("cve_id"),
        "dataset_cwes": normalize_cwes(entry.get("cwe_ids")),
        "commit_hash": entry.get("commit_hash"),
        "parent_commit_hash": entry.get("parent_commit_hash"),
        "file_path": entry.get("file_path"),
        "func_name": entry.get("func_name"),
        "git_url": entry.get("git_url"),
        "before_file": filename,
        "after_file": filename,
        "code_before": before.rstrip(),
        "code_after": after.rstrip(),
        "changed_before_lines": sorted(before_changed),
        "changed_after_lines": sorted(after_changed),
        "patch": patch,
    }


def command_prefix(value: str | None) -> list[str]:
    if value:
        parts = shlex.split(value, posix=os.name != "nt")
        if parts:
            return parts
    if os.name == "nt":
        try:
            import semgrep.console_scripts.pysemgrep  # noqa: F401

            return [
                sys.executable,
                "-c",
                "from semgrep.console_scripts.pysemgrep import main; main()",
            ]
        except ImportError:
            pass
    discovered = shutil.which("semgrep")
    if discovered:
        return [discovered]
    raise FileNotFoundError(
        "Semgrep was not found on PATH. Pass --semgrep-command with the path "
        "configured for the VulsDetector extension."
    )


def cppcheck_command_prefix(value: str | None) -> list[str]:
    if value:
        parts = shlex.split(value, posix=os.name != "nt")
        if parts:
            return parts
    candidates = [shutil.which("cppcheck")]
    if os.name == "nt":
        candidates.extend(
            [
                r"C:\msys64\ucrt64\bin\cppcheck.exe",
                r"C:\Program Files\Cppcheck\cppcheck.exe",
            ]
        )
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return [str(candidate)]
    raise FileNotFoundError(
        "Cppcheck was not found. Pass --cppcheck-command or use --no-cppcheck."
    )


def run_semgrep(
    prefix: list[str], rules: Path, extra_configs: list[str], target: Path
) -> dict[str, Any]:
    command = prefix + [
        "scan",
        "--config",
        str(rules.resolve()),
    ]
    for config in extra_configs:
        command.extend(["--config", config])
    command += [
        "--json",
        "--metrics=off",
        "--quiet",
        str(target.resolve()),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, encoding="utf-8")
    if completed.returncode not in (0, 1):
        raise RuntimeError(
            f"Semgrep failed with exit code {completed.returncode}.\n"
            f"Command: {subprocess.list2cmdline(command)}\n"
            f"stderr:\n{completed.stderr[-4000:]}"
        )
    try:
        return json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(
            "Semgrep did not return valid JSON. Last stderr output:\n"
            + completed.stderr[-4000:]
        ) from error


def run_cppcheck(prefix: list[str], target: Path) -> dict[str, Any]:
    command = prefix + [
        "--output-format=sarif",
        "--enable=warning",
        "--inconclusive",
        "--check-level=normal",
        "--quiet",
        str(target.resolve()),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, encoding="utf-8")
    raw = (completed.stderr or completed.stdout).strip()
    if completed.returncode not in (0, 1):
        raise RuntimeError(
            f"Cppcheck failed with exit code {completed.returncode}.\n"
            f"Command: {subprocess.list2cmdline(command)}\n"
            f"output:\n{raw[-4000:]}"
        )
    if not raw:
        return {"version": "2.1.0", "runs": []}
    try:
        return json.loads(raw)
    except json.JSONDecodeError as error:
        raise RuntimeError("Cppcheck did not return valid SARIF. Last output:\n" + raw[-4000:]) from error


def pair_id_from_path(path_value: str) -> str:
    return Path(path_value.replace("\\", "/")).stem


def canonical_rule_id(value: Any) -> str:
    rule_id = str(value or "unknown")
    match = re.search(r"cwe-\d+-[A-Za-z0-9_.-]+$", rule_id, re.IGNORECASE)
    return match.group(0) if match else rule_id


def semgrep_error_pair_ids(payload: dict[str, Any]) -> set[str]:
    pair_ids: set[str] = set()
    for error in payload.get("errors") or []:
        paths = [error.get("path")]
        paths.extend(span.get("file") for span in error.get("spans") or [])
        for path_value in paths:
            if path_value:
                pair_ids.add(pair_id_from_path(str(path_value)))
    return pair_ids


def normalize_alert(result: dict[str, Any], revision: str) -> dict[str, Any]:
    extra = result.get("extra") or {}
    metadata = extra.get("metadata") or {}
    start = result.get("start") or {}
    end = result.get("end") or {}
    return {
        "pair_id": pair_id_from_path(str(result.get("path") or "")),
        "revision": revision,
        "engine": "semgrep",
        "rule_id": canonical_rule_id(result.get("check_id")),
        "scanner_cwes": normalize_cwes(metadata.get("cwe")),
        "category": metadata.get("category"),
        "scanner_confidence": metadata.get("confidence"),
        "severity": extra.get("severity"),
        "message": extra.get("message"),
        "start_line": start.get("line"),
        "end_line": end.get("line"),
        "matched_code": extra.get("lines"),
    }


def normalize_cppcheck_alerts(payload: dict[str, Any], revision: str) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    for run in payload.get("runs") or []:
        rules = {
            str(rule.get("id") or "unknown"): rule
            for rule in ((run.get("tool") or {}).get("driver") or {}).get("rules") or []
        }
        for result in run.get("results") or []:
            locations = result.get("locations") or []
            if not locations:
                continue
            primary = locations[-1].get("physicalLocation") or {}
            artifact = primary.get("artifactLocation") or {}
            region = primary.get("region") or {}
            raw_path = urllib.parse.unquote(str(artifact.get("uri") or ""))
            if not raw_path:
                continue
            rule_id = str(result.get("ruleId") or "unknown")
            rule = rules.get(rule_id) or {}
            properties = rule.get("properties") or {}
            scanner_cwes = normalize_cwes(
                [rule_id, properties.get("cwe"), properties.get("tags")]
            )
            if not scanner_cwes:
                continue
            message = result.get("message") or {}
            alerts.append(
                {
                    "pair_id": pair_id_from_path(raw_path),
                    "revision": revision,
                    "engine": "cppcheck",
                    "rule_id": rule_id,
                    "scanner_cwes": scanner_cwes,
                    "category": "security",
                    "scanner_confidence": properties.get("precision"),
                    "severity": result.get("level"),
                    "message": message.get("text") if isinstance(message, dict) else str(message),
                    "start_line": region.get("startLine"),
                    "end_line": region.get("endLine") or region.get("startLine"),
                    "matched_code": None,
                }
            )
    return alerts


def overlaps(lines: list[int], start: Any, end: Any) -> bool:
    if not isinstance(start, int):
        return False
    end_line = end if isinstance(end, int) else start
    changed = set(lines)
    return any(line in changed for line in range(start, end_line + 1))


def enrich_and_label(
    pair: dict[str, Any], alert: dict[str, Any], after_alerts: list[dict[str, Any]]
) -> dict[str, Any]:
    dataset_cwes = set(pair["dataset_cwes"])
    scanner_cwes = set(alert["scanner_cwes"])
    cwe_match = bool(dataset_cwes & scanner_cwes)
    patch_overlap = overlaps(
        pair["changed_before_lines"], alert["start_line"], alert["end_line"]
    )
    # A function can contain many findings from the same rule. Compare the
    # patched region, rather than treating another occurrence elsewhere in the
    # fixed function as persistence of this particular alert.
    persists_at_patch = any(
        candidate["engine"] == alert["engine"]
        and candidate["rule_id"] == alert["rule_id"]
        and overlaps(
            pair["changed_after_lines"],
            candidate["start_line"],
            candidate["end_line"],
        )
        for candidate in after_alerts
    )
    disappeared = not persists_at_patch

    if cwe_match and patch_overlap and disappeared:
        label = "true_positive"
        confidence = 0.95
        label_source = "patch_differential"
        review_reason = None
    else:
        label = "needs_review"
        confidence = 0.0
        label_source = "unresolved"
        missing = []
        if not cwe_match:
            missing.append("CWE mismatch")
        if not patch_overlap:
            missing.append("alert does not overlap changed lines")
        if not disappeared:
            missing.append("same rule persists after the fix")
        review_reason = "; ".join(missing)

    return {
        **alert,
        "repo_name": pair["repo_name"],
        "cve_id": pair["cve_id"],
        "dataset_cwes": pair["dataset_cwes"],
        "file_path": pair["file_path"],
        "func_name": pair["func_name"],
        "code": pair["code_before"],
        "fixed_code": pair["code_after"],
        "patch": pair["patch"],
        "signals": {
            "cwe_match": cwe_match,
            "patch_overlap": patch_overlap,
            "rule_disappears_after_fix": disappeared,
        },
        "label": label,
        "label_confidence": confidence,
        "label_source": label_source,
        "review_reason": review_reason,
    }


def write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as output:
        for record in records:
            output.write(json.dumps(record, ensure_ascii=False) + "\n")


def excluded_repositories(paths: list[Path]) -> set[str]:
    repositories: set[str] = set()
    for path in paths:
        with path.resolve().open("r", encoding="utf-8-sig") as source:
            for line_number, line in enumerate(source, 1):
                if not line.strip():
                    continue
                record = json.loads(line)
                repo_name = str(record.get("repo_name") or "").strip()
                group = str((record.get("provenance") or {}).get("group_id") or "").strip()
                if repo_name:
                    repositories.add(repo_name)
                if group.startswith("repo:") and len(group) > 5:
                    repositories.add(group[5:])
                if not repo_name and not group:
                    raise ValueError(
                        f"{path}:{line_number} has neither repo_name nor provenance.group_id"
                    )
    return repositories


def build_patch_proxy_examples(pairs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    examples = []
    for pair in pairs:
        shared = {
            "pair_id": pair["pair_id"],
            "language": "cpp",
            "repo_name": pair["repo_name"],
            "cve_id": pair["cve_id"],
            "target_cwes": pair["dataset_cwes"],
            "file_path": pair["file_path"],
            "func_name": pair["func_name"],
            "engine": "patch_proxy",
            "rule_id": None,
            "patch": pair["patch"],
            "label_source": "megavul_patch_pair",
            "training_tier": "silver_proxy",
            "evaluation_eligible": False,
        }
        examples.append(
            {
                **shared,
                "revision": "vulnerable",
                "code": pair["code_before"],
                "paired_code": pair["code_after"],
                "label": "true_positive",
                "label_confidence": 0.85,
            }
        )
        examples.append(
            {
                **shared,
                "revision": "fixed",
                "code": pair["code_after"],
                "paired_code": pair["code_before"],
                "label": "false_positive",
                "label_confidence": 0.85,
            }
        )
    return examples


def main() -> int:
    args = parse_args()
    args.input = args.input.resolve()
    args.rules = args.rules.resolve()
    args.output = args.output.resolve()

    if not args.input.is_file():
        raise FileNotFoundError(args.input)
    if not args.extract_only and not args.rules.is_file():
        raise FileNotFoundError(args.rules)
    if args.output.exists() and any(args.output.iterdir()) and not args.force:
        raise FileExistsError(
            f"{args.output} is not empty. Use --force or choose another --output."
        )
    args.output.mkdir(parents=True, exist_ok=True)

    excluded_repos = excluded_repositories(args.exclude_repo_manifest)

    print(f"Streaming pairs from {args.input}")
    pairs: list[dict[str, Any]] = []
    eligible_seen = 0
    selected_by_repo: Counter[str] = Counter()

    with tempfile.TemporaryDirectory(prefix="vulsdetector-alerts-") as temporary:
        temporary_root = Path(temporary)
        before_dir = temporary_root / "before"
        after_dir = temporary_root / "after"
        before_dir.mkdir()
        after_dir.mkdir()

        for entry in stream_json_array(args.input):
            if not is_eligible(entry):
                continue
            if args.cwe and not (set(args.cwe) & set(normalize_cwes(entry.get("cwe_ids")))):
                continue
            repo_name = str(entry.get("repo_name") or "unknown")
            if repo_name in excluded_repos:
                continue
            if args.max_per_repo and selected_by_repo[repo_name] >= args.max_per_repo:
                continue
            if eligible_seen < args.offset:
                eligible_seen += 1
                continue
            pair_id = stable_pair_id(entry, args.offset + len(pairs))
            pairs.append(write_pair_files(entry, pair_id, before_dir, after_dir))
            selected_by_repo[repo_name] += 1
            if len(pairs) % 100 == 0:
                print(f"  extracted {len(pairs):,}/{args.limit:,} pairs", flush=True)
            if len(pairs) >= args.limit:
                break

        if not pairs:
            raise RuntimeError("No eligible vulnerable/fixed C/C++ pairs were found")

        manifest_records = [
            {key: value for key, value in pair.items() if key not in {"code_before", "code_after"}}
            for pair in pairs
        ]
        write_jsonl(args.output / "pairs_manifest.jsonl", manifest_records)
        patch_proxy_examples = build_patch_proxy_examples(pairs)
        write_jsonl(args.output / "patch_proxy_examples.jsonl", patch_proxy_examples)

        if args.keep_temporary_files:
            shutil.copytree(before_dir, args.output / "extracted" / "before", dirs_exist_ok=True)
            shutil.copytree(after_dir, args.output / "extracted" / "after", dirs_exist_ok=True)

        if args.extract_only:
            summary = {
                "status": "extract_only",
                "pairs_extracted": len(pairs),
                "offset": args.offset,
                "selected_cwes": args.cwe,
                "input": str(args.input),
                "patch_proxy_examples": len(patch_proxy_examples),
                "excluded_repositories": len(excluded_repos),
                "exclude_repo_manifests": [str(path.resolve()) for path in args.exclude_repo_manifest],
            }
            (args.output / "stats.json").write_text(
                json.dumps(summary, indent=2), encoding="utf-8"
            )
            print(json.dumps(summary, indent=2))
            return 0

        prefix = command_prefix(args.semgrep_command)
        print(f"Running Semgrep on {len(pairs):,} vulnerable functions")
        before_output = run_semgrep(prefix, args.rules, args.semgrep_config, before_dir)
        print(f"Running Semgrep on {len(pairs):,} fixed functions")
        after_output = run_semgrep(prefix, args.rules, args.semgrep_config, after_dir)

        before_warning_pairs = semgrep_error_pair_ids(before_output)
        after_warning_pairs = semgrep_error_pair_ids(after_output)
        before_alerts = [normalize_alert(item, "vulnerable") for item in before_output.get("results", [])]
        after_alerts = [normalize_alert(item, "fixed") for item in after_output.get("results", [])]
        for alert in before_alerts:
            alert["scanner_parse_warning"] = alert["pair_id"] in before_warning_pairs
        for alert in after_alerts:
            alert["scanner_parse_warning"] = alert["pair_id"] in after_warning_pairs
        if not args.no_cppcheck:
            cppcheck_prefix = cppcheck_command_prefix(args.cppcheck_command)
            print(f"Running Cppcheck on {len(pairs):,} vulnerable functions")
            before_alerts.extend(normalize_cppcheck_alerts(run_cppcheck(cppcheck_prefix, before_dir), "vulnerable"))
            print(f"Running Cppcheck on {len(pairs):,} fixed functions")
            after_alerts.extend(normalize_cppcheck_alerts(run_cppcheck(cppcheck_prefix, after_dir), "fixed"))
        pair_by_id = {pair["pair_id"]: pair for pair in pairs}
        after_by_pair: dict[str, list[dict[str, Any]]] = {}
        for alert in after_alerts:
            after_by_pair.setdefault(alert["pair_id"], []).append(alert)

        labelled = []
        orphan_alerts = []
        for alert in before_alerts:
            pair = pair_by_id.get(alert["pair_id"])
            if pair is None:
                orphan_alerts.append(alert)
                continue
            labelled.append(enrich_and_label(pair, alert, after_by_pair.get(alert["pair_id"], [])))

        automatic = [item for item in labelled if item["label"] == "true_positive"]
        review = [item for item in labelled if item["label"] == "needs_review"]
        write_jsonl(args.output / "before_alerts.jsonl", before_alerts)
        write_jsonl(args.output / "after_alerts.jsonl", after_alerts)
        write_jsonl(args.output / "auto_labelled.jsonl", automatic)
        write_jsonl(args.output / "needs_review.jsonl", review)
        if orphan_alerts:
            write_jsonl(args.output / "orphan_alerts.jsonl", orphan_alerts)
        semgrep_errors = {
            "before": before_output.get("errors", []),
            "after": after_output.get("errors", []),
        }
        (args.output / "semgrep_errors.json").write_text(
            json.dumps(semgrep_errors, indent=2, ensure_ascii=False), encoding="utf-8"
        )

        stats = {
            "status": "complete",
            "input": str(args.input),
            "rules": str(args.rules),
            "additional_semgrep_configs": args.semgrep_config,
            "pairs_extracted": len(pairs),
            "offset": args.offset,
            "selected_cwes": args.cwe,
            "max_per_repo": args.max_per_repo,
            "excluded_repositories": len(excluded_repos),
            "exclude_repo_manifests": [str(path.resolve()) for path in args.exclude_repo_manifest],
            "repositories": dict(selected_by_repo),
            "vulnerable_alerts": len(before_alerts),
            "fixed_alerts": len(after_alerts),
            "auto_true_positives": len(automatic),
            "needs_review": len(review),
            "patch_proxy_examples": len(patch_proxy_examples),
            "pairs_with_vulnerable_alerts": len({item["pair_id"] for item in before_alerts}),
            "pairs_with_fixed_alerts": len({item["pair_id"] for item in after_alerts}),
            "labels": dict(Counter(item["label"] for item in labelled)),
            "rules_before": dict(Counter(str(item["rule_id"]) for item in before_alerts)),
            "engines_before": dict(Counter(str(item["engine"]) for item in before_alerts)),
            "engines_after": dict(Counter(str(item["engine"]) for item in after_alerts)),
            "dataset_cwes": dict(Counter(cwe for pair in pairs for cwe in pair["dataset_cwes"])),
            "semgrep_error_count_before": len(before_output.get("errors", [])),
            "semgrep_error_count_after": len(after_output.get("errors", [])),
            "semgrep_pairs_with_parse_warnings_before": len(before_warning_pairs),
            "semgrep_pairs_with_parse_warnings_after": len(after_warning_pairs),
        }
        (args.output / "stats.json").write_text(
            json.dumps(stats, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        print(json.dumps(stats, indent=2, ensure_ascii=False))
        return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (FileNotFoundError, FileExistsError, RuntimeError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        raise SystemExit(1)
