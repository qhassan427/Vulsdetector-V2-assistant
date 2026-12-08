"""Score the human validation batch against the LLM labels and the contract.

Every accuracy figure this project reports is agreement with labels an LLM
produced, audited by the same model family. That is the standing threat to all
of them: a systematically wrong oracle produces a confidently wrong precision.

This script answers two different questions, and the second is the one that
matters:

1. **How good is the oracle?** Human versus the LLM label, over the whole
   stratified batch, as raw agreement and Cohen's kappa.
2. **Does the human confirm the decisive verdicts?** The contract's precision of
   1.00 is measured against the LLM labels. Re-scoring only the records the
   contract was decisive on, against the human, tests that claim against an
   independent reviewer. A single human-confirmed miss here matters more than
   any amount of agreement in (1).
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path

LABELS = ("true_positive", "false_positive", "uncertain")


def binomial_upper_bound(errors: int, trials: int, confidence: float = 0.95) -> float | None:
    """One-sided Clopper-Pearson upper bound on the error rate.

    This is the number the batch exists to move. With zero errors observed the
    bound is 1 - (1 - confidence) ** (1 / n), so eight confirmations license
    "at most 31.2%" and thirty license "at most 9.5%". Reporting the point
    estimate alone — "precision 1.00" — hides how few observations it rests on.
    """
    if trials <= 0:
        return None
    if errors == 0:
        return 1.0 - (1.0 - confidence) ** (1.0 / trials)

    def cdf_at(probability: float) -> float:
        # P(X <= errors) for X ~ Binomial(trials, probability).
        total = 0.0
        coefficient = 1.0
        for successes in range(errors + 1):
            if successes:
                coefficient *= (trials - successes + 1) / successes
            total += coefficient * probability ** successes * (1 - probability) ** (trials - successes)
        return total

    low, high = 0.0, 1.0
    for _ in range(200):
        middle = (low + high) / 2
        if cdf_at(middle) > 1 - confidence:
            low = middle
        else:
            high = middle
    return (low + high) / 2


def cohens_kappa(pairs: list[tuple[str, str]]) -> float | None:
    if not pairs:
        return None
    observed = sum(left == right for left, right in pairs) / len(pairs)
    left_counts = Counter(left for left, _ in pairs)
    right_counts = Counter(right for _, right in pairs)
    expected = sum(
        (left_counts[label] / len(pairs)) * (right_counts[label] / len(pairs))
        for label in set(left_counts) | set(right_counts)
    )
    if expected == 1:
        return None
    return (observed - expected) / (1 - expected)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--batch", type=Path, default=Path("../../validation/batch_v1"))
    parser.add_argument(
        "--evaluation",
        type=Path,
        default=Path("evaluation/results/reviewed-alert-ranking.context-on.json"),
    )
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    batch = args.batch.resolve()
    key = json.loads((batch / ".answer_key.json").read_text(encoding="utf-8-sig"))
    # `_composition` records the cell sizes, which batch v2 seals rather than
    # printing in the pack. It is metadata, not a record.
    composition = key.pop("_composition", None)
    with (batch / "answers.csv").open(encoding="utf-8-sig") as source:
        answers = {row["id"]: row for row in csv.DictReader(source)}

    contracts = {}
    if args.evaluation.exists():
        rows = json.loads(args.evaluation.read_text(encoding="utf-8-sig"))["rows"]
        contracts = {row["id"]: row for row in rows}

    unanswered = [rid for rid in key if not answers.get(rid, {}).get("verdict", "").strip()]
    scored = [rid for rid in sorted(key) if rid not in unanswered]

    def llm_label(rid: str) -> str | None:
        """The oracle's label, where one exists.

        Batch v1 drew only from the labelled corpus, so every record had one.
        Batch v2 draws over half its records from unlabelled unseen repositories
        on purpose: there the human judgement *is* the ground truth, and there is
        no oracle to agree or disagree with.
        """
        entry = key[rid]
        return entry.get("codex_label") if "codex_label" in entry else entry.get("llm_label")

    # ---- 1. the oracle -----------------------------------------------------
    # Only over records that have a label; an unlabelled record contributes
    # nothing to an agreement figure and must not be counted as agreement.
    oracle_ids = [rid for rid in scored if llm_label(rid)]
    pairs = [(answers[rid]["verdict"].strip(), llm_label(rid)) for rid in oracle_ids]
    agreement = (sum(left == right for left, right in pairs) / len(pairs)) if pairs else None
    kappa = cohens_kappa(pairs)

    disagreements = [
        {
            "id": rid,
            "human": answers[rid]["verdict"].strip(),
            "llm": llm_label(rid),
            "engine": key[rid]["engine"],
            "rule": key[rid]["rule_id"],
            "note": answers[rid].get("note", ""),
        }
        for rid in oracle_ids
        if answers[rid]["verdict"].strip() != llm_label(rid)
    ]

    by_engine: dict[str, dict[str, int]] = {}
    for rid in oracle_ids:
        engine = key[rid]["engine"]
        bucket = by_engine.setdefault(engine, {"records": 0, "agreed": 0})
        bucket["records"] += 1
        bucket["agreed"] += answers[rid]["verdict"].strip() == llm_label(rid)

    # ---- 2. the decisive verdicts -----------------------------------------
    # A refutation the human calls a true positive is an unsafe refutation that
    # the LLM-labelled precision figure could never have shown.
    decisive = []
    for rid in scored:
        entry = key[rid]
        # Batch v2 seals the outcome in the key, so an unseen record needs no
        # join. Batch v1 keys carry only a record id, so the outcome is looked
        # up in the evaluation report as before.
        if "evidence_outcome" in entry:
            outcome = entry["evidence_outcome"]
            pack = entry.get("property_pack", "")
            identity = entry.get("identity", rid)
            population = entry.get("population", "corpus")
        else:
            contract = contracts.get(entry.get("record_id"))
            if not contract:
                continue
            outcome = contract["evidenceOutcome"]
            pack = contract["propertyPack"]
            identity = entry.get("record_id", rid)
            population = "corpus"
        if outcome not in ("violation-supported", "bounded-safety-evidenced"):
            continue
        human = answers[rid]["verdict"].strip()
        expected = "true_positive" if outcome == "violation-supported" else "false_positive"
        decisive.append(
            {
                "id": rid,
                "record": identity,
                "population": population,
                "outcome": outcome,
                "pack": pack,
                "human": human,
                "llm": llm_label(rid),
                "confirmed": human == expected,
                "contradicted": human != expected and human != "uncertain",
                "note": answers[rid].get("note", ""),
            }
        )

    supported = [item for item in decisive if item["outcome"] == "violation-supported"]
    refuted = [item for item in decisive if item["outcome"] == "bounded-safety-evidenced"]

    # A judged record is one the human was willing to decide. An `uncertain`
    # neither confirms nor contradicts, so it cannot count toward the bound.
    judged = [item for item in decisive if item["human"] != "uncertain"]
    errors = sum(item["contradicted"] for item in judged)
    bound = binomial_upper_bound(errors, len(judged))

    report = {
        "batch": str(batch),
        "composition": composition,
        "records": len(key),
        "scored": len(scored),
        "unanswered": unanswered,
        "oracle": {
            "labelledRecords": len(oracle_ids),
            "agreement": None if agreement is None else round(agreement, 4),
            "cohensKappa": None if kappa is None else round(kappa, 4),
            "humanDistribution": dict(Counter(left for left, _ in pairs)),
            "llmDistribution": dict(Counter(right for _, right in pairs)),
            "byEngine": by_engine,
            "disagreements": disagreements,
        },
        "decisiveAgainstHuman": {
            "records": len(decisive),
            "matchedInBatch": len(decisive),
            "judged": len(judged),
            "uncertain": len(decisive) - len(judged),
            "contradicted": errors,
            "errorRateUpperBound95": None if bound is None else round(bound, 4),
            "byPopulation": {
                population: {
                    "records": sum(1 for item in decisive if item["population"] == population),
                    "judged": sum(1 for item in judged if item["population"] == population),
                    "contradicted": sum(
                        item["contradicted"] for item in judged if item["population"] == population
                    ),
                }
                for population in sorted({item["population"] for item in decisive})
            },
            "supported": {
                "records": len(supported),
                "confirmed": sum(item["confirmed"] for item in supported),
                "contradicted": sum(item["contradicted"] for item in supported),
            },
            "refuted": {
                "records": len(refuted),
                "confirmed": sum(item["confirmed"] for item in refuted),
                "contradicted": sum(item["contradicted"] for item in refuted),
            },
            "humanConfirmedUnsafeRefutations": [
                item for item in refuted if item["contradicted"]
            ],
            "rows": decisive,
        },
    }

    print(f"human validation batch: {len(scored)} of {len(key)} scored")
    if unanswered:
        print(f"  unanswered: {', '.join(unanswered)}")
    print("\n== the oracle: human vs LLM label ==")
    if not pairs:
        print("  no labelled record in this batch; the oracle question does not apply")
    else:
        print(f"  labelled       {len(pairs)} of {len(scored)} scored")
        print(f"  raw agreement  {agreement:.1%}")
        print(f"  Cohen's kappa  {kappa:.3f}" if kappa is not None else "  Cohen's kappa  undefined")
    for engine, bucket in sorted(by_engine.items()):
        print(f"  {engine:<10} {bucket['agreed']}/{bucket['records']}")
    if disagreements:
        print(f"\n  {len(disagreements)} disagreement(s):")
        for item in disagreements:
            print(f"    {item['id']}  human={item['human']:<15} llm={item['llm']:<15} {item['engine']}/{item['rule']}")
            if item["note"]:
                print(f"      {item['note'][:150]}")

    print("\n== the decisive verdicts, judged by the human ==")
    if not decisive:
        print("  no batch record was decisive under the contract")
    else:
        print(f"  violation-supported  {sum(i['confirmed'] for i in supported)}/{len(supported)} confirmed, "
              f"{sum(i['contradicted'] for i in supported)} contradicted")
        print(f"  bounded-safety       {sum(i['confirmed'] for i in refuted)}/{len(refuted)} confirmed, "
              f"{sum(i['contradicted'] for i in refuted)} contradicted")
        for item in decisive:
            mark = "ok " if item["confirmed"] else ("UNSAFE" if item["contradicted"] else "?  ")
            print(f"    {mark} {item['id']}  {item['outcome']:<26} {item['pack']:<22} human={item['human']}")
        print(f"\n  judged {len(judged)} of {len(decisive)} "
              f"({len(decisive) - len(judged)} uncertain), {errors} contradicted")
        if bound is not None:
            print(f"  95% upper bound on the decisive error rate: {bound:.1%}")
        for population, bucket in sorted(report["decisiveAgainstHuman"]["byPopulation"].items()):
            print(f"    {population:<8} judged {bucket['judged']}/{bucket['records']}, "
                  f"contradicted {bucket['contradicted']}")

    if args.output:
        args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"\nreport written to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
