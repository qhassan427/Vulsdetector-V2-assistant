"""Merge ordered review-part JSONL files and reject missing/duplicate IDs."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8-sig") as source:
        return [json.loads(line) for line in source if line.strip()]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--batch", type=Path, required=True)
    parser.add_argument("--part", type=Path, action="append", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--allow-partial", action="store_true")
    args = parser.parse_args()

    batch = read_jsonl(args.batch.resolve())
    expected = {record["review_id"]: record["record_id"] for record in batch}
    merged: dict[str, dict[str, Any]] = {}
    for part_path in args.part:
        for record in read_jsonl(part_path.resolve()):
            review_id = str(record.get("review_id") or "")
            if review_id in merged:
                raise ValueError(f"duplicate review_id across parts: {review_id}")
            if review_id not in expected:
                raise ValueError(f"unknown review_id in {part_path}: {review_id}")
            if record.get("record_id") != expected[review_id]:
                raise ValueError(f"record_id mismatch for {review_id}")
            merged[review_id] = record
    missing = sorted(set(expected) - set(merged))
    if missing and not args.allow_partial:
        raise ValueError(f"missing {len(missing)} reviews: {', '.join(missing)}")

    ordered = [merged[record["review_id"]] for record in batch if record["review_id"] in merged]
    output = args.output.resolve()
    with output.open("w", encoding="utf-8", newline="\n") as destination:
        for record in ordered:
            destination.write(json.dumps(record, ensure_ascii=False) + "\n")
    print(json.dumps({"merged": len(ordered), "output": str(output)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
