"""Run Semgrep over Juliet C sources in per-CWE batches and combine JSON."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any, Iterator


PROJECT_ROOT = Path(__file__).resolve().parent.parent
ROOT = PROJECT_ROOT / "juliet_evaluation"
DEFAULT_MANIFEST = ROOT / "manifest.jsonl"
DEFAULT_SOURCES = ROOT / "sources"
DEFAULT_RULES = PROJECT_ROOT / "vulsdetector-semgrep-rules-v2.yaml"
DEFAULT_SEMGREP = Path(
    r"C:\Users\sfaiq\AppData\Local\Python\pythoncore-3.14-64\Scripts\semgrep.exe"
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--sources", type=Path, default=DEFAULT_SOURCES)
    parser.add_argument("--rules", type=Path, default=DEFAULT_RULES)
    parser.add_argument("--semgrep", type=Path, default=DEFAULT_SEMGREP)
    parser.add_argument("--staging", type=Path, default=ROOT / "semgrep_c_batches")
    parser.add_argument("--output", type=Path, default=ROOT / "semgrep_c_raw.json")
    parser.add_argument("--force", action="store_true")
    return parser.parse_args()


def jsonl(path: Path) -> Iterator[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def normalized(value: Path | str) -> str:
    return os.path.normcase(os.path.abspath(str(value))).replace("\\", "/")


def main() -> int:
    args = parse_args()
    manifest = args.manifest.resolve()
    sources = args.sources.resolve()
    rules = args.rules.resolve()
    semgrep = args.semgrep.resolve()
    staging = args.staging.resolve()
    output = args.output.resolve()
    if not all(path.is_file() for path in (manifest, rules, semgrep)):
        missing = [str(path) for path in (manifest, rules, semgrep) if not path.is_file()]
        raise FileNotFoundError(", ".join(missing))
    if not sources.is_dir():
        raise FileNotFoundError(sources)
    if staging.exists():
        if not args.force:
            raise FileExistsError(f"{staging} exists; use --force")
        if ROOT.resolve() != staging and ROOT.resolve() not in staging.parents:
            raise ValueError(f"Unsafe staging directory: {staging}")
        shutil.rmtree(staging)
    staging.mkdir(parents=True)

    path_map: dict[str, str] = {}
    batch_counts: Counter[str] = Counter()
    for record in jsonl(manifest):
        cwes = [str(value) for value in record.get("cwes") or []]
        if not cwes:
            continue
        cwe = cwes[0]
        root = str(record["testcase_root"])
        for artifact in record.get("artifacts") or []:
            relative = str(artifact.get("path") or "")
            if Path(relative).suffix.lower() != ".c" or "/testcasesupport/" in relative.replace("\\", "/"):
                continue
            source = sources / root / Path(*relative.replace("\\", "/").split("/"))
            if not source.is_file():
                continue
            destination = staging / cwe / root / source.name
            destination.parent.mkdir(parents=True, exist_ok=True)
            if not destination.exists():
                os.link(source, destination)
                batch_counts[cwe] += 1
                path_map[normalized(destination)] = str(source.resolve())

    (ROOT / "semgrep_c_batch_map.json").write_text(
        json.dumps(path_map, indent=2), encoding="utf-8"
    )
    print("Staged C files by CWE:")
    for cwe, count in batch_counts.most_common():
        print(f"  {cwe}: {count:,}")

    combined_results: list[dict[str, Any]] = []
    combined_errors: list[dict[str, Any]] = []
    combined_scanned: list[str] = []
    raw_dir = ROOT / "semgrep_c_batch_raw"
    if raw_dir.exists() and args.force:
        shutil.rmtree(raw_dir)
    raw_dir.mkdir(exist_ok=True)

    for cwe in sorted(batch_counts):
        target = staging / cwe
        raw_path = raw_dir / f"{cwe}.json"
        command = [
            str(semgrep), "scan", "--config", str(rules), "--json",
            "--metrics=off", "--quiet", str(target),
        ]
        print(f"Scanning {cwe} ({batch_counts[cwe]:,} C files)...", flush=True)
        completed = subprocess.run(command, capture_output=True, text=True, encoding="utf-8")
        if completed.returncode not in (0, 1):
            raise RuntimeError(
                f"Semgrep failed for {cwe} ({completed.returncode}):\n{completed.stderr[-4000:]}"
            )
        raw_path.write_text(completed.stdout, encoding="utf-8")
        batch = json.loads(completed.stdout)
        for result in batch.get("results") or []:
            mapped = path_map.get(normalized(str(result.get("path") or "")))
            if mapped:
                result["path"] = mapped
            combined_results.append(result)
        combined_errors.extend(batch.get("errors") or [])
        for path in (batch.get("paths") or {}).get("scanned") or []:
            combined_scanned.append(path_map.get(normalized(path), path))
        print(f"  findings: {len(batch.get('results') or []):,}", flush=True)

    combined = {
        "version": "combined-per-cwe-c-batches",
        "results": combined_results,
        "errors": combined_errors,
        "paths": {"scanned": combined_scanned},
        "batch_counts": dict(batch_counts),
    }
    output.write_text(json.dumps(combined, ensure_ascii=False), encoding="utf-8")
    summary = {
        "c_files": sum(batch_counts.values()),
        "batches": len(batch_counts),
        "results": len(combined_results),
        "errors": len(combined_errors),
        "paths_scanned": len(combined_scanned),
        "output": str(output),
    }
    (ROOT / "semgrep_c_batch_stats.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
