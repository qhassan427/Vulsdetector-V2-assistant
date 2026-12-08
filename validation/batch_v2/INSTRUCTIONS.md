# How to review batch v2

## What this is for

Batch v1 asked whether the *corpus labels* track human judgement. They did
(kappa 1.00 over 37 records). But only **8** of those records were ones this
project's evidence contract actually decided, so the headline claim — precision
1.00 on decisive verdicts — rests on eight confirmations. With zero observed
errors, the 95% upper bound on the decisive error rate is **31.2%**, which is
too wide to carry a claim.

This batch fixes that by sampling decisive verdicts directly: 37 records,
stratified over the outcome the contract reached, with the safety verdicts
deliberately over-represented relative to how often they occur — those are the
ones where being wrong tells a developer that a real vulnerability is fine.

**How many fall on each side is sealed in the answer key.** Knowing the split
would let a fixed answer score well without reading anything, so treat every
record as if it could go either way.

Some of the records come from **jansson, libpng and toybox**, which have no
labels of any kind. For those, your judgement is the only ground truth there is,
and the comparison is against the verdict itself rather than against another
model's opinion.

## The question

For each alert:

> Does this analyzer alert report a real defect at this location?

- `true_positive` — the alert is correct; the defect it describes is present.
- `false_positive` — the alert is wrong; the condition it describes does not
  hold. This includes the case where the code is guarded, bounded, or otherwise
  cannot exhibit the reported problem.
- `uncertain` — you cannot decide from what is shown.

**`uncertain` is a real answer; use it freely.** A forced verdict you do not
believe makes the number look better and mean less. An `uncertain` on a record
where the tool was decisive is itself informative: it says the tool claimed more
than the visible evidence supports.

## Important

- **Answer the question the rule asks.** A copy that fits its buffer can still
  violate a rule about NUL-termination, initialisation or lifetime. Read the
  analyzer message.
- **You may read the repository for the unseen records** (jansson, libpng,
  toybox). This differs from v1 deliberately: there, extra information would
  have made you better informed than the labels under test. Here the thing under
  test is the *tool's verdict*, and the tool had the whole workspace indexed, so
  you should too. Where a buffer is declared in a header, go and look.
- A patch shown under an alert is evidence, not proof.
- Do not open `.answer_key.json` until every row of `answers.csv` is filled.

## Steps

1. Read `REVIEW.md` top to bottom.
2. Fill `answers.csv`: one row per id, verdict required, confidence and note
   optional but useful where you hesitated.
3. Run the scorer:

```
python scripts/score_human_validation.py --batch ../../validation/batch_v2 --output evaluation/results/human-validation-batch-v2.json
```

## Reading the result

The number that matters is **decisive-verdict confirmation**: how often your
judgement agrees with the outcome the contract reached, where you were willing
to judge.

- A `bounded-safety-evidenced` record you call `true_positive` is an
  **unsafe refutation** — the most serious defect this project can produce, and
  the whole reason for the soundness work in FINDINGS §5. Every one found will
  be traced to the analyzer path that produced it.
- A `violation-supported` record you call `false_positive` is a false alarm:
  less dangerous, but it is what the precision claim asserts does not happen.

If ~30 decisive records confirm with no errors, the 95% upper bound on the
error rate falls from 31.2% to roughly 9.5%. If errors turn up, that is the
finding, and it is far better found here than in a viva.
