"""Evaluate transparent non-ML alert-ranking baselines on a frozen set."""

from __future__ import annotations

import argparse
import json
import math
import random
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Callable


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8-sig") as source:
        return [json.loads(line) for line in source if line.strip()]


def label(record: dict[str, Any]) -> int:
    return int(record["intrinsic_validity"] == "true_positive")


def severity_score(record: dict[str, Any]) -> float:
    return {"error": 1.0, "warning": 0.6, "info": 0.2, "style": 0.1}.get(
        str(record.get("severity", "")).lower(), 0.0
    )


def evidence_score(record: dict[str, Any]) -> float:
    """Deployment-available, label-free heuristic; deliberately excludes provenance."""
    score = severity_score(record)
    engine = str(record.get("engine", "")).lower()
    rule = str(record.get("rule_id", "")).lower()
    message = str(record.get("message", "")).lower()
    flagged = str((record.get("model_input") or {}).get("flagged_line", "")).strip()
    high_specificity = (
        "doublefree", "useafterfree", "nullpointer", "bufferoverrun",
        "bufferaccessoutofbounds", "arrayindexoutofbounds", "memleak", "uninitvar",
    )
    if engine == "cppcheck" and any(token in rule for token in high_specificity):
        score += 0.45
    if any(token in message for token in ("is freed twice", "out of bounds", "null pointer", "use after free")):
        score += 0.25
    if any(token in message for token in ("potential", "possible", "may ", "could ")):
        score -= 0.20
    if flagged:
        score += 0.05
    return score


def rule_prior_scores(
    records: list[dict[str, Any]], training_records: list[dict[str, Any]] | None = None
) -> dict[str, float]:
    scores: dict[str, float] = {}
    for target in records:
        group = target["evaluation_group"]
        source = training_records if training_records is not None else records
        others = [record for record in source if record.get("evaluation_group") != group]
        same_rule = [
            record for record in others
            if (record.get("engine"), record.get("rule_id")) == (target.get("engine"), target.get("rule_id"))
        ]
        same_engine = [record for record in others if record.get("engine") == target.get("engine")]
        evidence = same_rule or same_engine or others
        positives = sum(label(record) for record in evidence)
        scores[target["record_id"]] = (positives + 1.0) / (len(evidence) + 2.0)
    return scores


def metrics_for_order(ranked: list[dict[str, Any]]) -> dict[str, float | int | None]:
    total_positive = sum(label(record) for record in ranked)
    if total_positive == 0:
        return {"average_precision": None}
    cumulative = 0
    precision_sum = 0.0
    recovery_90_rank = None
    target_90 = math.ceil(0.9 * total_positive)
    for rank, record in enumerate(ranked, start=1):
        if label(record):
            cumulative += 1
            precision_sum += cumulative / rank
            if cumulative >= target_90 and recovery_90_rank is None:
                recovery_90_rank = rank
    result: dict[str, float | int | None] = {
        "average_precision": precision_sum / total_positive,
        "alerts_to_recover_90pct": recovery_90_rank,
    }
    for requested_k in (5, 10, 20):
        k = min(requested_k, len(ranked))
        hits = sum(label(record) for record in ranked[:k])
        result[f"precision_at_{requested_k}"] = hits / k
        result[f"recall_at_{requested_k}"] = hits / total_positive
    return result


def metrics(records: list[dict[str, Any]], scores: dict[str, float], repeats: int = 500) -> dict[str, Any]:
    total_positive = sum(label(record) for record in records)
    prevalence = total_positive / len(records)
    buckets: defaultdict[float, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        buckets[scores[record["record_id"]]].append(record)
    ordered_scores = sorted(buckets, reverse=True)
    samples: list[dict[str, float | int | None]] = []
    for repeat in range(repeats):
        generator = random.Random(20260714 + repeat)
        ranked: list[dict[str, Any]] = []
        for score in ordered_scores:
            tied = list(buckets[score])
            generator.shuffle(tied)
            ranked.extend(tied)
        samples.append(metrics_for_order(ranked))

    result: dict[str, Any] = {
        "records": len(records),
        "positives": total_positive,
        "prevalence": prevalence,
        "unique_score_values": len(buckets),
        "tie_permutations": repeats,
    }
    for key in samples[0]:
        values = [float(sample[key]) for sample in samples if sample[key] is not None]
        result[key] = sum(values) / len(values) if values else None
    result["average_precision_lift_over_prevalence"] = (
        result["average_precision"] / prevalence if prevalence and result["average_precision"] is not None else None
    )
    return result


def evaluate_slice(
    records: list[dict[str, Any]], prior_training_records: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    priors = rule_prior_scores(records, prior_training_records)
    score_functions: dict[str, Callable[[dict[str, Any]], float]] = {
        "severity": severity_score,
        "deterministic_evidence": evidence_score,
    }
    output = {
        name: metrics(records, {record["record_id"]: function(record) for record in records})
        for name, function in score_functions.items()
    }
    prior_name = "external_development_rule_prior" if prior_training_records is not None else "leave_one_group_out_rule_prior"
    output[prior_name] = metrics(records, priors)
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--records", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--prior-training-records", type=Path)
    args = parser.parse_args()
    records = read_jsonl(args.records.resolve())
    prior_training_records = (
        read_jsonl(args.prior_training_records.resolve()) if args.prior_training_records else None
    )
    if not records:
        raise SystemExit("Evaluation set is empty")

    by_source: defaultdict[str, list[dict[str, Any]]] = defaultdict(list)
    by_engine: defaultdict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        by_source[str((record.get("provenance") or {}).get("source_kind", "unknown"))].append(record)
        by_engine[str(record.get("engine", "unknown"))].append(record)

    report = {
        "dataset": {
            "records": len(records),
            "labels": dict(Counter(record["intrinsic_validity"] for record in records)),
            "groups": len({record["evaluation_group"] for record in records}),
        },
        "overall": evaluate_slice(records, prior_training_records),
        "by_source": {
            source: evaluate_slice(
                items,
                [record for record in prior_training_records or [] if str((record.get("provenance") or {}).get("source_kind", "unknown")) == source]
                if prior_training_records is not None else None,
            )
            for source, items in sorted(by_source.items())
        },
        "by_engine": {
            engine: evaluate_slice(
                items,
                [record for record in prior_training_records or [] if str(record.get("engine", "unknown")) == engine]
                if prior_training_records is not None else None,
            )
            for engine, items in sorted(by_engine.items())
        },
        "methodology": {
            "rule_prior": (
                "Priors are learned only from the separately supplied development records. A Beta(1,1)-smoothed engine+rule prior falls back to engine then global prior; matching evaluation groups are excluded."
                if prior_training_records is not None
                else "For each record, labels from its entire evaluation group are excluded. A Beta(1,1)-smoothed engine+rule prior is used, falling back to engine then global prior."
            ),
            "deterministic_evidence": "Uses only deployment-available engine, rule, severity, message, and flagged-line presence. It never reads labels, source provenance, Juliet target metadata, patches, or review fields.",
            "tie_policy": "Metrics are means over 500 deterministic-seed random permutations within equal-score buckets; unique_score_values exposes coarse-ranking risk.",
        },
    }
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
