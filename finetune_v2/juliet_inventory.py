"""Inventory selected NIST Juliet C/C++ testcases from the official ZIP.

Ground truth is read from each testcase's manifest.sarif. Filenames are kept as
metadata but are not used to decide whether a location is vulnerable.
"""

from __future__ import annotations

import argparse
import json
import re
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ARCHIVE = PROJECT_ROOT / "datasets" / "juliet-c-cplusplus-v1-3-1.zip"
DEFAULT_OUTPUT = PROJECT_ROOT / "juliet_evaluation"
DEFAULT_CWES = {
    "CWE-22", "CWE-78", "CWE-119", "CWE-120", "CWE-121", "CWE-122",
    "CWE-125", "CWE-134", "CWE-190", "CWE-191", "CWE-415", "CWE-416",
    "CWE-476", "CWE-787",
}
FLOW_RE = re.compile(r"Flow Variant:\s*(\d+)\s*(.*)", re.IGNORECASE)
CWE_RE = re.compile(r"(?:CWE[-_ ]?)?0*(\d+)$", re.IGNORECASE)


def normalize_cwe(value: Any) -> str | None:
    match = CWE_RE.fullmatch(str(value or "").strip())
    return f"CWE-{int(match.group(1))}" if match else None


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, default=DEFAULT_ARCHIVE)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--cwe", action="append", default=[])
    args = parser.parse_args()
    requested = {normalize_cwe(value) for value in args.cwe}
    args.cwes = sorted((requested - {None}) or DEFAULT_CWES)
    return args


def first_run(manifest: dict[str, Any]) -> dict[str, Any]:
    runs = manifest.get("runs") or []
    return runs[0] if runs and isinstance(runs[0], dict) else {}


def manifest_cwes(run: dict[str, Any]) -> list[str]:
    result: list[str] = []
    for taxonomy in run.get("taxonomies") or []:
        if str(taxonomy.get("name") or "").upper() != "CWE":
            continue
        for taxon in taxonomy.get("taxa") or []:
            cwe = normalize_cwe(taxon.get("id"))
            if cwe and cwe not in result:
                result.append(cwe)
    for finding in run.get("results") or []:
        cwe = normalize_cwe(finding.get("ruleId"))
        if cwe and cwe not in result:
            result.append(cwe)
    return result


def ground_truth_locations(run: dict[str, Any]) -> list[dict[str, Any]]:
    locations: list[dict[str, Any]] = []
    for finding in run.get("results") or []:
        finding_cwe = normalize_cwe(finding.get("ruleId"))
        for item in finding.get("locations") or []:
            physical = item.get("physicalLocation") or {}
            artifact = physical.get("artifactLocation") or {}
            region = physical.get("region") or {}
            locations.append(
                {
                    "cwe": finding_cwe,
                    "path": artifact.get("uri"),
                    "start_line": region.get("startLine"),
                    "end_line": region.get("endLine") or region.get("startLine"),
                    "message": (finding.get("message") or {}).get("text"),
                }
            )
    return locations


def artifacts(run: dict[str, Any]) -> list[dict[str, Any]]:
    values = []
    for item in run.get("artifacts") or []:
        location = item.get("location") or {}
        values.append(
            {
                "path": location.get("uri"),
                "language": item.get("sourceLanguage"),
                "length": item.get("length"),
                "sha256": (item.get("hashes") or {}).get("sha-256"),
            }
        )
    return values


def parse_flow(description: str) -> tuple[int | None, str | None]:
    match = FLOW_RE.search(description)
    if not match:
        return None, None
    return int(match.group(1)), match.group(2).strip() or None


def write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def main() -> int:
    args = parse_args()
    archive = args.archive.resolve()
    output = args.output.resolve()
    if not archive.is_file():
        raise FileNotFoundError(archive)
    output.mkdir(parents=True, exist_ok=True)

    requested = set(args.cwes)
    records: list[dict[str, Any]] = []
    counters: Counter[str] = Counter()
    manifest_names: list[str] = []

    with zipfile.ZipFile(archive) as bundle:
        manifest_names = [name for name in bundle.namelist() if name.endswith("/manifest.sarif")]
        counters["archive_entries"] = len(bundle.infolist())
        counters["manifests"] = len(manifest_names)
        for index, name in enumerate(manifest_names, start=1):
            if index % 5000 == 0:
                print(f"read {index:,}/{len(manifest_names):,} manifests; selected {len(records):,}", flush=True)
            try:
                manifest = json.loads(bundle.read(name))
            except (json.JSONDecodeError, UnicodeDecodeError):
                counters["invalid_manifests"] += 1
                continue
            run = first_run(manifest)
            cwes = manifest_cwes(run)
            if not (requested & set(cwes)):
                continue
            properties = run.get("properties") or {}
            description = str(properties.get("description") or "")
            flow_variant, flow_description = parse_flow(description)
            testcase_root = name.split("/", 1)[0]
            locations = ground_truth_locations(run)
            record = {
                "testcase_root": testcase_root,
                "manifest_path": name,
                "sard_id": properties.get("id"),
                "sard_version": properties.get("version"),
                "status": properties.get("status"),
                "state": properties.get("state"),
                "language": properties.get("language"),
                "operating_system": properties.get("operatingSystem"),
                "cwes": cwes,
                "description": description,
                "flow_variant": flow_variant,
                "flow_description": flow_description,
                "artifacts": artifacts(run),
                "ground_truth_locations": locations,
            }
            if not locations:
                counters["selected_without_locations"] += 1
            records.append(record)

    cwe_counts = Counter(cwe for record in records for cwe in record["cwes"] if cwe in requested)
    flow_counts = Counter(
        str(record["flow_variant"]) if record["flow_variant"] is not None else "unknown"
        for record in records
    )
    language_counts = Counter(str(record["language"] or "unknown") for record in records)
    state_counts = Counter(str(record["state"] or "unknown") for record in records)
    selected_source_files = sum(
        1
        for record in records
        for artifact in record["artifacts"]
        if str(artifact.get("path") or "").lower().endswith((".c", ".cc", ".cpp", ".cxx"))
        and "/testcasesupport/" not in str(artifact.get("path") or "").replace("\\", "/")
    )

    write_jsonl(output / "manifest.jsonl", records)
    inventory = {
        "archive": str(archive),
        "selected_cwes": args.cwes,
        "archive_entries": counters["archive_entries"],
        "manifest_count": counters["manifests"],
        "invalid_manifests": counters["invalid_manifests"],
        "selected_testcases": len(records),
        "selected_source_files": selected_source_files,
        "selected_without_ground_truth_locations": counters["selected_without_locations"],
        "cwe_testcase_counts": dict(cwe_counts.most_common()),
        "flow_variant_counts": dict(sorted(flow_counts.items(), key=lambda item: item[0])),
        "language_counts": dict(language_counts),
        "state_counts": dict(state_counts),
        "ground_truth_source": "per-testcase NIST manifest.sarif",
    }
    (output / "inventory.json").write_text(
        json.dumps(inventory, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(json.dumps(inventory, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
