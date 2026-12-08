"""Extract and verify selected Juliet testcase source artifacts.

The selection comes from juliet_inventory.py. Every extracted source is checked
against the SHA-256 stored in its NIST per-testcase SARIF manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import zipfile
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Any, Iterator


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ARCHIVE = PROJECT_ROOT / "datasets" / "juliet-c-cplusplus-v1-3-1.zip"
DEFAULT_MANIFEST = PROJECT_ROOT / "juliet_evaluation" / "manifest.jsonl"
DEFAULT_OUTPUT = PROJECT_ROOT / "juliet_evaluation" / "sources"
SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx"}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, default=DEFAULT_ARCHIVE)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--force", action="store_true")
    return parser.parse_args()


def records(path: Path) -> Iterator[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if line.strip():
                try:
                    yield json.loads(line)
                except json.JSONDecodeError as error:
                    raise ValueError(f"Invalid JSON on {path}:{line_number}") from error


def safe_relative(value: str) -> Path:
    posix = PurePosixPath(value)
    if posix.is_absolute() or ".." in posix.parts:
        raise ValueError(f"Unsafe archive path: {value}")
    return Path(*posix.parts)


def is_testcase_source(path: str) -> bool:
    normalized = path.replace("\\", "/")
    return (
        PurePosixPath(normalized).suffix.lower() in SOURCE_SUFFIXES
        and "/src/testcases/" in "/" + normalized
        and "/testcasesupport/" not in normalized
    )


def main() -> int:
    args = parse_args()
    archive = args.archive.resolve()
    manifest = args.manifest.resolve()
    output = args.output.resolve()
    evaluation_root = (PROJECT_ROOT / "juliet_evaluation").resolve()
    if not archive.is_file():
        raise FileNotFoundError(archive)
    if not manifest.is_file():
        raise FileNotFoundError(manifest)
    if output.exists():
        if not args.force:
            raise FileExistsError(f"{output} exists; use --force to replace it")
        if evaluation_root != output and evaluation_root not in output.parents:
            raise ValueError(f"Refusing to replace output outside {evaluation_root}: {output}")
        shutil.rmtree(output)
    output.mkdir(parents=True)

    selected: dict[str, dict[str, Any]] = {}
    locations: list[dict[str, Any]] = []
    testcase_count = 0
    for record in records(manifest):
        testcase_count += 1
        root = str(record["testcase_root"])
        artifact_by_path = {
            str(artifact.get("path")): artifact for artifact in record.get("artifacts") or []
        }
        for artifact_path, artifact in artifact_by_path.items():
            if not is_testcase_source(artifact_path):
                continue
            archive_path = f"{root}/{artifact_path}"
            selected[archive_path] = {
                "testcase_root": root,
                "artifact_path": artifact_path,
                "expected_sha256": artifact.get("sha256"),
                "expected_length": artifact.get("length"),
            }
        for location in record.get("ground_truth_locations") or []:
            artifact_path = str(location.get("path") or "")
            locations.append(
                {
                    "testcase_root": root,
                    "sard_id": record.get("sard_id"),
                    "cwes": record.get("cwes"),
                    "cwe": location.get("cwe"),
                    "flow_variant": record.get("flow_variant"),
                    "artifact_path": artifact_path,
                    "archive_path": f"{root}/{artifact_path}",
                    "extracted_path": str(output / safe_relative(root) / safe_relative(artifact_path)),
                    "start_line": location.get("start_line"),
                    "end_line": location.get("end_line"),
                    "message": location.get("message"),
                }
            )

    counters: Counter[str] = Counter()
    extracted_index: list[dict[str, Any]] = []
    with zipfile.ZipFile(archive) as bundle:
        archive_names = set(bundle.namelist())
        for index, (archive_path, metadata) in enumerate(selected.items(), start=1):
            if index % 5000 == 0:
                print(f"extracted {index:,}/{len(selected):,} sources", flush=True)
            if archive_path not in archive_names:
                counters["missing_archive_entries"] += 1
                continue
            data = bundle.read(archive_path)
            actual_hash = hashlib.sha256(data).hexdigest()
            expected_hash = str(metadata.get("expected_sha256") or "").lower()
            if expected_hash and actual_hash != expected_hash:
                counters["hash_mismatches"] += 1
                continue
            expected_length = metadata.get("expected_length")
            if isinstance(expected_length, int) and len(data) != expected_length:
                counters["length_mismatches"] += 1
                continue
            destination = output / safe_relative(archive_path)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
            counters["extracted_sources"] += 1
            counters["extracted_bytes"] += len(data)
            extracted_index.append(
                {
                    **metadata,
                    "archive_path": archive_path,
                    "extracted_path": str(destination),
                    "actual_sha256": actual_hash,
                    "bytes": len(data),
                }
            )

    extracted_paths = {item["archive_path"] for item in extracted_index}
    missing_ground_truth_sources = sum(
        1 for location in locations if location["archive_path"] not in extracted_paths
    )
    with (evaluation_root / "source_index.jsonl").open(
        "w", encoding="utf-8", newline="\n"
    ) as handle:
        for item in extracted_index:
            handle.write(json.dumps(item, ensure_ascii=False) + "\n")
    with (evaluation_root / "ground_truth_locations.jsonl").open(
        "w", encoding="utf-8", newline="\n"
    ) as handle:
        for item in locations:
            handle.write(json.dumps(item, ensure_ascii=False) + "\n")

    summary = {
        "archive": str(archive),
        "manifest": str(manifest),
        "output": str(output),
        "selected_testcases": testcase_count,
        "selected_unique_sources": len(selected),
        "ground_truth_locations": len(locations),
        "missing_ground_truth_sources": missing_ground_truth_sources,
        **dict(counters),
    }
    (evaluation_root / "extraction_stats.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    print(json.dumps(summary, indent=2))
    if counters["missing_archive_entries"] or counters["hash_mismatches"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
