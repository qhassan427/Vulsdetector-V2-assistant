"""Prepare a deterministic, flow-diverse Juliet subset for a CodeQL pilot."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import zipfile
from collections import Counter, defaultdict, deque
from pathlib import Path, PurePosixPath
from typing import Any, Iterator


PROJECT_ROOT = Path(__file__).resolve().parent.parent
ARCHIVE = PROJECT_ROOT / "datasets" / "juliet-c-cplusplus-v1-3-1.zip"
MANIFEST = PROJECT_ROOT / "juliet_evaluation" / "manifest.jsonl"
DEFAULT_OUTPUT = PROJECT_ROOT / "juliet_codeql_pilot"
TARGET_CWES = {
    "CWE-78", "CWE-121", "CWE-122", "CWE-134", "CWE-190",
    "CWE-191", "CWE-415", "CWE-416", "CWE-476",
}
SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx"}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, default=ARCHIVE)
    parser.add_argument("--manifest", type=Path, default=MANIFEST)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--per-cwe", type=int, default=100)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    if args.per_cwe <= 0:
        parser.error("--per-cwe must be positive")
    return args


def jsonl(path: Path) -> Iterator[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def safe_relative(value: str) -> Path:
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError(f"Unsafe archive path: {value}")
    return Path(*path.parts)


def primary_cwe(record: dict[str, Any]) -> str | None:
    for value in record.get("cwes") or []:
        cwe = str(value)
        if cwe in TARGET_CWES:
            return cwe
    return None


def diverse_select(records: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    buckets: dict[tuple[str, str], deque[dict[str, Any]]] = defaultdict(deque)
    for record in sorted(records, key=lambda value: str(value["testcase_root"])):
        key = (str(record.get("flow_variant") or "unknown"), str(record.get("language") or "unknown"))
        buckets[key].append(record)
    selected = []
    keys = sorted(buckets)
    while len(selected) < limit and keys:
        remaining = []
        for key in keys:
            if buckets[key] and len(selected) < limit:
                selected.append(buckets[key].popleft())
            if buckets[key]:
                remaining.append(key)
        keys = remaining
    return selected


BUILD_SCRIPT = r'''"""Compile each Juliet pilot translation unit for CodeQL tracing."""
import json
import subprocess
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "source"
BUILD = ROOT / "build"
GCC = Path(r"C:\msys64\ucrt64\bin\gcc.exe")
GXX = Path(r"C:\msys64\ucrt64\bin\g++.exe")
BUILD.mkdir(exist_ok=True)
counts = Counter()
failures = []

for source in sorted(SOURCE.rglob("*")):
    if source.suffix.lower() not in {".c", ".cc", ".cpp", ".cxx"}:
        continue
    relative = source.relative_to(SOURCE)
    # Every Juliet case contains an identical testcasesupport/io.c copy.
    # Headers are needed, but compiling this support source once per testcase
    # creates thousands of redundant CodeQL compiler invocations.
    if "testcasesupport" in relative.parts:
        counts["skipped_support_sources"] += 1
        continue
    testcase_root = relative.parts[0]
    support = SOURCE / testcase_root / "src" / "testcasesupport"
    compiler = GCC if source.suffix.lower() == ".c" else GXX
    obj = BUILD / testcase_root / ("_".join(relative.parts[1:]) + ".o")
    obj.parent.mkdir(parents=True, exist_ok=True)
    command = [
        str(compiler), "-w", "-DINCLUDEMAIN", "-I", str(support),
        "-c", str(source), "-o", str(obj),
    ]
    completed = subprocess.run(command, capture_output=True, text=True)
    counts["attempted"] += 1
    if completed.returncode == 0:
        counts["compiled"] += 1
    else:
        counts["failed"] += 1
        failures.append({
            "source": str(source), "returncode": completed.returncode,
            "stderr": completed.stderr[-2000:],
        })

(ROOT / "build_stats.json").write_text(json.dumps({
    **dict(counts), "failures": failures,
}, indent=2), encoding="utf-8")
print(json.dumps(dict(counts), indent=2))
# Extraction is still useful when individual platform-specific files fail.
raise SystemExit(0)
'''


def main() -> int:
    args = parse_args()
    archive = args.archive.resolve()
    manifest = args.manifest.resolve()
    output = args.output.resolve()
    if not archive.is_file() or not manifest.is_file():
        raise FileNotFoundError("Juliet archive or manifest is missing")
    if output.exists():
        if not args.force:
            raise FileExistsError(f"{output} exists; use --force")
        if PROJECT_ROOT.resolve() != output and PROJECT_ROOT.resolve() not in output.parents:
            raise ValueError(f"Unsafe output: {output}")
        shutil.rmtree(output)
    source_root = output / "source"
    source_root.mkdir(parents=True)

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in jsonl(manifest):
        cwe = primary_cwe(record)
        if cwe:
            grouped[cwe].append(record)
    selected = []
    for cwe in sorted(TARGET_CWES):
        chosen = diverse_select(grouped[cwe], min(args.per_cwe, len(grouped[cwe])))
        for record in chosen:
            record = {**record, "pilot_primary_cwe": cwe}
            selected.append(record)

    extracted = Counter()
    with zipfile.ZipFile(archive) as bundle:
        names = set(bundle.namelist())
        for record in selected:
            root = str(record["testcase_root"])
            for artifact in record.get("artifacts") or []:
                relative = str(artifact.get("path") or "")
                suffix = PurePosixPath(relative).suffix.lower()
                if suffix not in SOURCE_SUFFIXES | {".h", ".hpp", ".hh"}:
                    continue
                archive_path = f"{root}/{relative}"
                if archive_path not in names:
                    extracted["missing"] += 1
                    continue
                data = bundle.read(archive_path)
                expected = str(artifact.get("sha256") or "").lower()
                if expected and hashlib.sha256(data).hexdigest() != expected:
                    extracted["hash_mismatch"] += 1
                    continue
                destination = source_root / safe_relative(root) / safe_relative(relative)
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(data)
                extracted["files"] += 1
                extracted["bytes"] += len(data)

    with (output / "pilot_manifest.jsonl").open("w", encoding="utf-8", newline="\n") as handle:
        for record in selected:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    (output / "build_pilot.py").write_text(BUILD_SCRIPT, encoding="utf-8")
    counts = Counter(record["pilot_primary_cwe"] for record in selected)
    flow_counts = Counter(str(record.get("flow_variant") or "unknown") for record in selected)
    language_counts = Counter(str(record.get("language") or "unknown") for record in selected)
    stats = {
        "testcases": len(selected),
        "per_cwe": dict(counts),
        "flow_variants": dict(sorted(flow_counts.items())),
        "languages": dict(language_counts),
        "extraction": dict(extracted),
        "source_root": str(source_root),
    }
    (output / "pilot_stats.json").write_text(json.dumps(stats, indent=2), encoding="utf-8")
    print(json.dumps(stats, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
