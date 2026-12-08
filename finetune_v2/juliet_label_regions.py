"""Derive auditable Juliet good/bad source spans and validate NIST bad lines."""

from __future__ import annotations

import argparse
import bisect
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterator


PROJECT_ROOT = Path(__file__).resolve().parent.parent
ROOT = PROJECT_ROOT / "juliet_evaluation"
DEFAULT_SOURCE_INDEX = ROOT / "source_index.jsonl"
DEFAULT_GROUND_TRUTH = ROOT / "ground_truth_locations.jsonl"
DIRECTIVE_RE = re.compile(r"^\s*#\s*(ifndef|ifdef|if|endif|else|elif)\b(.*)$")
FUNCTION_RE = re.compile(
    r"\b(?P<name>[A-Za-z_]\w*(?:(?:bad)|(?:good))[A-Za-z_0-9]*)\s*"
    r"\([^;{}]*\)\s*(?:const\s*)?\{",
    re.IGNORECASE | re.DOTALL,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-index", type=Path, default=DEFAULT_SOURCE_INDEX)
    parser.add_argument("--ground-truth", type=Path, default=DEFAULT_GROUND_TRUTH)
    parser.add_argument("--output", type=Path, default=ROOT / "line_regions.jsonl")
    return parser.parse_args()


def jsonl(path: Path) -> Iterator[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def merge_line_labels(labels: list[str | None], sources: list[str | None]) -> list[dict[str, Any]]:
    spans = []
    start = 0
    for index in range(1, len(labels) + 1):
        if index == len(labels) or labels[index] != labels[start] or sources[index] != sources[start]:
            if labels[start] is not None:
                spans.append(
                    {
                        "start_line": start + 1,
                        "end_line": index,
                        "label": labels[start],
                        "source": sources[start],
                    }
                )
            start = index
    return spans


def directive_labels(lines: list[str]) -> tuple[list[str | None], list[str | None]]:
    labels: list[str | None] = [None] * len(lines)
    sources: list[str | None] = [None] * len(lines)
    stack: list[str | None] = []
    current: str | None = None
    for index, line in enumerate(lines):
        match = DIRECTIVE_RE.match(line)
        if match:
            kind, rest = match.group(1).lower(), match.group(2).upper()
            if kind in {"ifndef", "ifdef", "if"}:
                stack.append(current)
                if "OMITBAD" in rest:
                    current = "bad"
                elif "OMITGOOD" in rest:
                    current = "good"
            elif kind == "endif":
                current = stack.pop() if stack else None
            elif kind == "else" and current in {"good", "bad"}:
                current = "bad" if current == "good" else "good"
        labels[index] = current
        sources[index] = "preprocessor" if current else None
    return labels, sources


def line_starts(text: str) -> list[int]:
    starts = [0]
    starts.extend(match.end() for match in re.finditer(r"\n", text))
    return starts


def matching_brace(text: str, opening: int) -> int | None:
    depth = 0
    state = "code"
    index = opening
    while index < len(text):
        char = text[index]
        nxt = text[index + 1] if index + 1 < len(text) else ""
        if state == "code":
            if char == "/" and nxt == "/":
                state = "line_comment"
                index += 1
            elif char == "/" and nxt == "*":
                state = "block_comment"
                index += 1
            elif char == '"':
                state = "string"
            elif char == "'":
                state = "char"
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    return index
        elif state == "line_comment":
            if char == "\n":
                state = "code"
        elif state == "block_comment":
            if char == "*" and nxt == "/":
                state = "code"
                index += 1
        elif state in {"string", "char"}:
            if char == "\\":
                index += 1
            elif (state == "string" and char == '"') or (state == "char" and char == "'"):
                state = "code"
        index += 1
    return None


def apply_function_labels(
    text: str, labels: list[str | None], sources: list[str | None]
) -> None:
    starts = line_starts(text)
    for match in FUNCTION_RE.finditer(text):
        name = match.group("name").lower()
        label = "bad" if "bad" in name else "good"
        opening = text.find("{", match.start(), match.end())
        closing = matching_brace(text, opening) if opening >= 0 else None
        if closing is None:
            continue
        start_line = bisect.bisect_right(starts, match.start()) - 1
        end_line = bisect.bisect_right(starts, closing) - 1
        for index in range(max(0, start_line), min(len(labels), end_line + 1)):
            if labels[index] is None:
                labels[index] = label
                sources[index] = "function_name"


def label_at(spans: list[dict[str, Any]], line: int) -> str | None:
    for span in spans:
        if int(span["start_line"]) <= line <= int(span["end_line"]):
            return str(span["label"])
    return None


def main() -> int:
    args = parse_args()
    sources = list(jsonl(args.source_index.resolve()))
    truth_by_path: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in jsonl(args.ground_truth.resolve()):
        truth_by_path[str(Path(item["extracted_path"]).resolve()).casefold()].append(item)

    records = []
    counters: Counter[str] = Counter()
    unclassified_truth = []
    wrongly_good_truth = []
    for index, source in enumerate(sources, start=1):
        if index % 5000 == 0:
            print(f"classified {index:,}/{len(sources):,} sources", flush=True)
        path = Path(source["extracted_path"]).resolve()
        text = path.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        labels, label_sources = directive_labels(lines)
        apply_function_labels(text, labels, label_sources)
        spans = merge_line_labels(labels, label_sources)
        for span in spans:
            counters[f"{span['label']}_spans"] += 1
        for truth in truth_by_path.get(str(path).casefold(), []):
            line = truth.get("start_line")
            if not isinstance(line, int):
                continue
            observed = label_at(spans, line)
            counters[f"ground_truth_label_{observed or 'unknown'}"] += 1
            if observed is None:
                unclassified_truth.append(truth)
            elif observed != "bad":
                wrongly_good_truth.append(truth)
        records.append(
            {
                "extracted_path": str(path),
                "archive_path": source.get("archive_path"),
                "line_count": len(lines),
                "spans": spans,
            }
        )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    audit = {
        "sources": len(records),
        **dict(counters),
        "unclassified_ground_truth_locations": len(unclassified_truth),
        "ground_truth_locations_in_good_regions": len(wrongly_good_truth),
        "status": "pass" if not unclassified_truth and not wrongly_good_truth else "needs_review",
    }
    (ROOT / "line_region_audit.json").write_text(
        json.dumps(audit, indent=2), encoding="utf-8"
    )
    if unclassified_truth:
        with (ROOT / "unclassified_ground_truth.jsonl").open(
            "w", encoding="utf-8", newline="\n"
        ) as handle:
            for item in unclassified_truth:
                handle.write(json.dumps(item, ensure_ascii=False) + "\n")
    print(json.dumps(audit, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
