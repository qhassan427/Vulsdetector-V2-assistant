"""Merge multiple Semgrep JSON result files with duplicate suppression."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, action="append", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    results = []
    errors = []
    scanned = []
    seen_results = set()
    seen_paths = set()
    for path in args.input:
        value = json.loads(path.read_text(encoding="utf-8-sig"))
        errors.extend(value.get("errors") or [])
        for result in value.get("results") or []:
            start = result.get("start") or {}
            end = result.get("end") or {}
            key = (
                str(result.get("path") or "").casefold(),
                result.get("check_id"),
                start.get("line"), start.get("col"), end.get("line"), end.get("col"),
            )
            if key not in seen_results:
                seen_results.add(key)
                results.append(result)
        for scanned_path in (value.get("paths") or {}).get("scanned") or []:
            key = str(scanned_path).casefold()
            if key not in seen_paths:
                seen_paths.add(key)
                scanned.append(scanned_path)
    merged = {
        "version": "merged-vulsdetector-juliet",
        "results": results,
        "errors": errors,
        "paths": {"scanned": scanned},
        "inputs": [str(path.resolve()) for path in args.input],
    }
    args.output.write_text(json.dumps(merged, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({
        "inputs": len(args.input), "results": len(results),
        "errors": len(errors), "paths_scanned": len(scanned),
        "output": str(args.output.resolve()),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
