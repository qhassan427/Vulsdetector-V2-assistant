"""Score a frozen alert set with the deployed HF classifier and evaluate ranking."""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path
from typing import Any

from evaluate_alert_ranking_baselines import metrics, read_jsonl


def classifier_code(record: dict[str, Any], mode: str, window_lines: int) -> str:
    context = str((record.get("model_input") or {}).get("context") or "")
    if mode == "full":
        return context
    lines = context.splitlines()
    start_line = (record.get("provenance") or {}).get("start_line")
    if not isinstance(start_line, int) or not lines:
        return context
    center = max(0, min(len(lines) - 1, start_line - 1))
    first = max(0, center - window_lines)
    last = min(len(lines), center + window_lines + 1)
    return "\n".join(lines[first:last])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--records", type=Path, required=True)
    parser.add_argument("--python", type=Path, required=True)
    parser.add_argument("--classifier-script", type=Path, required=True)
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--context-mode", choices=("full", "alert-window"), default="full")
    parser.add_argument("--window-lines", type=int, default=30)
    args = parser.parse_args()

    records = read_jsonl(args.records.resolve())
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    findings = []
    for index, record in enumerate(records):
        model_input = record.get("model_input") or {}
        cwes = record.get("reported_cwes") or []
        findings.append(
            {
                "index": index,
                "cwe": cwes[0] if cwes else "",
                "ruleId": record.get("rule_id", ""),
                "code": classifier_code(record, args.context_mode, args.window_lines),
                "evidence": {
                    "engine": record.get("engine", ""),
                    "message": record.get("message", ""),
                    "confidence": "",
                    "flaggedCode": model_input.get("flagged_line", ""),
                    "path": [],
                },
            }
        )
    request = {
        "modelPath": str(args.model.resolve()),
        "threshold": 0.3,
        "filterThreshold": 0.15,
        "findings": findings,
    }
    request_path = output / "request.json"
    request_path.write_text(json.dumps(request, ensure_ascii=False) + "\n", encoding="utf-8")
    completed = subprocess.run(
        [str(args.python.resolve()), str(args.classifier_script.resolve()), str(request_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if completed.returncode != 0:
        raise SystemExit(f"Classifier failed ({completed.returncode}):\n{completed.stderr[-4000:]}")
    payload = json.loads(completed.stdout)
    results = payload.get("results") or []
    if len(results) != len(records):
        raise SystemExit(f"Expected {len(records)} scores, received {len(results)}")

    label_config = json.loads((args.model.resolve() / "label_config.json").read_text(encoding="utf-8"))
    supported = set(label_config.get("target_cwes") or [])
    scores: dict[str, float] = {}
    scored: list[dict[str, Any]] = []
    supported_records: list[dict[str, Any]] = []
    for record, result in zip(records, results):
        score = float(result["score"])
        scores[record["record_id"]] = score
        cwes = record.get("reported_cwes") or []
        target_supported = bool(cwes and cwes[0] in supported)
        if target_supported:
            supported_records.append(record)
        scored.append(
            {
                "record_id": record["record_id"],
                "intrinsic_validity": record["intrinsic_validity"],
                "target_cwe": cwes[0] if cwes else None,
                "target_cwe_supported": target_supported,
                **result,
            }
        )
    with (output / "scored_records.jsonl").open("w", encoding="utf-8", newline="\n") as destination:
        for record in scored:
            destination.write(json.dumps(record, ensure_ascii=False) + "\n")

    report = {
        "records": len(records),
        "supported_target_records": len(supported_records),
        "unsupported_target_records": len(records) - len(supported_records),
        "context_mode": args.context_mode,
        "window_lines_each_side": args.window_lines if args.context_mode == "alert-window" else None,
        "overall": metrics(records, scores),
        "supported_target_only": metrics(supported_records, scores) if supported_records else None,
        "caveats": [
            "This is a source-code vulnerability/CWE classifier, not a purpose-trained alert-validity model.",
            f"Only the selected {args.context_mode} code text is tokenized and it is right-truncated to 512 tokens by the deployed scorer.",
            "Scores are not calibrated probabilities; no labels, patches, provenance, or reviewer evidence were passed to the model.",
        ],
    }
    (output / "metrics.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
