"""Build a blind human-validation batch for the corpus's gold labels.

Every label in this project was produced by Codex and audited by Codex. High
inter-reviewer agreement between two runs of the same model measures
self-consistency, not correctness, so nothing external should rest on those
labels until a human has checked a sample of them.

This produces a review pack where the label is hidden. The reviewer sees exactly
what the original reviewers saw — the same snippet, the same fixed-version and
patch evidence — so the comparison is like for like. Anything extra would make
the human better informed than the labels being validated, and the agreement
figure would mean nothing.

Sampling is stratified over engine x label so neither the engine confound nor
the label imbalance can dominate the sample, and it is seeded so the batch is
reproducible.

Outputs under validation/batch_v1/:
    REVIEW.md            the pack to read, labels hidden
    answers.csv          template to fill in
    INSTRUCTIONS.md      how to review and what the verdicts mean
    .answer_key.json     hidden labels — do not open before reviewing

Run:  python finetune_v2/build_validation_batch.py
"""

from __future__ import annotations

import json
import os
import random
from typing import Any, Iterable

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS = os.path.join(ROOT, "corpus")
OUT_DIR = os.path.join(ROOT, "validation", "batch_v1")

PER_CELL = 10
SEED = 20260804


def read_jsonl(path: str) -> Iterable[dict[str, Any]]:
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                yield json.loads(line)


def main() -> None:
    os.makedirs(OUT_DIR, exist_ok=True)
    alerts = {a["record_id"]: a for a in read_jsonl(os.path.join(CORPUS, "alerts.jsonl"))}
    labels = [row for row in read_jsonl(os.path.join(CORPUS, "labels.jsonl"))
              if row["tier"] == "gold_unanimous"
              and row["gate_status"] != "retracted"
              and row["label"]]

    cells: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in labels:
        cells.setdefault((row["engine"], row["label"]), []).append(row)

    rng = random.Random(SEED)
    selected: list[dict[str, Any]] = []
    composition: dict[str, int] = {}
    for key in sorted(cells):
        pool = sorted(cells[key], key=lambda r: r["record_id"])
        take = min(PER_CELL, len(pool))
        picked = rng.sample(pool, take)
        selected.extend(picked)
        composition[f"{key[0]}/{key[1]}"] = f"{take} of {len(pool)} available"

    # Shuffle so the reviewer cannot infer a label from position in the pack.
    rng.shuffle(selected)

    answer_key = {}
    sections: list[str] = []
    for index, row in enumerate(selected, 1):
        record_id = row["record_id"]
        alert = alerts[record_id]
        evidence = alert.get("reviewer_evidence") or {}
        answer_key[f"R{index:02d}"] = {
            "record_id": record_id,
            "codex_label": row["label"],
            "engine": row["engine"],
            "rule_id": row["rule_id"],
        }

        patch = (evidence.get("patch") or "").strip()
        fixed = (evidence.get("fixed_context") or "").strip()

        section = [
            f"## R{index:02d}",
            "",
            f"- **analyzer**: {alert['engine']}",
            f"- **rule**: `{alert['rule_id']}`",
            f"- **reported CWE**: {', '.join(alert.get('reported_cwes') or []) or 'unspecified'}",
            f"- **severity**: {alert.get('severity')}",
            f"- **repository**: {row.get('repo_name') or 'n/a'}",
            "",
            f"**Analyzer message**",
            "",
            "```",
            (alert.get("message") or "").strip(),
            "```",
            "",
            "**Flagged line**",
            "",
            "```c",
            alert["flagged_line"],
            "```",
            "",
            "**Function (vulnerable revision)**",
            "",
            "```c",
            alert["context"][:9000],
            "```",
        ]
        if patch:
            section += ["", "**Patch that was applied later** (evidence, not proof)", "",
                        "```diff", patch[:3000], "```"]
        elif fixed:
            section += ["", "**Fixed revision of this function**", "",
                        "```c", fixed[:3000], "```"]
        section += ["", "**Your verdict for R%02d**: `true_positive` / `false_positive` / `uncertain`" % index,
                    "", "---", ""]
        sections.append("\n".join(section))

    header = f"""# Blind validation batch v1

{len(selected)} gold-labelled alerts with the label hidden. Read each one and
record a verdict in `answers.csv`.

Composition (stratified over analyzer x label):

""" + "\n".join(f"- {k}: {v}" for k, v in sorted(composition.items())) + f"""

Sampled with seed {SEED} from gold, unanimous, non-retracted labels only.
Order is shuffled, so position carries no information.

Read `INSTRUCTIONS.md` first. Do not open `.answer_key.json` until you are done.

---

"""

    with open(os.path.join(OUT_DIR, "REVIEW.md"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(header + "\n".join(sections))

    with open(os.path.join(OUT_DIR, "answers.csv"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("id,verdict,confidence,note\n")
        for index in range(1, len(selected) + 1):
            fh.write(f"R{index:02d},,,\n")

    with open(os.path.join(OUT_DIR, ".answer_key.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(answer_key, fh, indent=2, sort_keys=True)

    instructions = f"""# How to review this batch

## What this is for

Every label in the corpus was produced by Codex and audited by Codex. Agreement
between two runs of one model measures self-consistency, not correctness. This
batch checks whether those labels track human judgement.

You are validating the **labels**, not the analyzers. The question for each
alert is not "is this code good" but:

> Does this specific analyzer alert report a real defect at this location?

## Verdicts

- `true_positive` — the alert is correct; a real defect is present as described.
- `false_positive` — the alert is wrong; the condition it describes does not hold.
- `uncertain` — you cannot decide from the information given.

**`uncertain` is a legitimate answer and you should use it freely.** The
original reviewers abstained about 60% of the time on snippet-only evidence.
Forcing a verdict you do not believe would make the agreement figure look better
and mean less.

## Important

- Answer the question **the rule asks**. A copy that fits its buffer can still
  violate a rule about NUL-termination, initialisation or lifetime. Read the
  analyzer message carefully.
- A patch shown below an alert is **evidence, not proof**. Code is often changed
  for reasons unrelated to the alert.
- You see exactly what the original reviewers saw. Do not look up the repository
  — that would make you better informed than the labels being validated, and the
  comparison would no longer be like for like.
- Do not open `.answer_key.json` until every row of `answers.csv` is filled.

## Steps

1. Read `REVIEW.md` top to bottom.
2. Fill `answers.csv`: one row per id, verdict required, confidence 0-1 optional,
   note optional but useful where you hesitated.
3. Run the scorer:

```
python finetune_v2/score_validation.py
```

It reports raw agreement, Cohen's kappa, and a per-alert breakdown of every
disagreement so they can be examined individually.

## Reading the result

- **kappa >= 0.6 and agreement >= 80%** — the Codex labels are defensible; say so
  in the report and cite this batch.
- **Below that** — the labels are not trustworthy ground truth, and every result
  resting on them needs restating. That is a genuine finding, not a failure, and
  it is far better to discover it here than in a viva.

Either outcome belongs in the report's threats-to-validity section.
"""
    with open(os.path.join(OUT_DIR, "INSTRUCTIONS.md"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(instructions)

    print(f"batch of {len(selected)} written to {OUT_DIR}")
    for key, value in sorted(composition.items()):
        print(f"  {key:28} {value}")


if __name__ == "__main__":
    main()
