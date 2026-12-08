# How to review this batch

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
