# VulsDetector alert-adjudication evaluation

This directory contains the reproducible evaluation harness for the evidence-based alert adjudicator.

## Leakage policy

- Cases are split by synthetic project identity, not by individual function.
- `validation` selects the reporting threshold.
- `frozen_test` is evaluated only after threshold selection.
- Frozen-test outcomes must not be used to modify validators or weights. Add new development/validation projects instead.
- Controlled matched cases validate invariants; they are not evidence of real-world production accuracy.

## Commands

```powershell
npm run adjudication:test
npm run dynamic:test
npm run evaluation
npm run evaluation:juliet:v2:development
npm run evaluation:juliet:v2:validation
npm run accuracy-generation2:lock
npm run evaluation:juliet:v2:frozen
npm run accuracy-generation2:finalize
```

`evaluation` runs the deterministic evidence ranking harness. Results are written to `evaluation/results/` in JSON and Markdown formats.

The ablation report disables semantic validators, analyzer paths, and engine agreement independently. This makes the contribution of each evidence source measurable.

### Compare two saved external scans

Run this from the extension directory. The two tags select files under `evaluation/results/`.

```powershell
python scripts/compare_external_scans.py unseen-c-v46 unseen-c-v53-post12 --churn-json changes.json
```

The console reports scanner issues and changes in the evidence outcome. The optional JSON includes each input's digest, scanner metadata, and every original observation. Matching uses repository origin, revision, file, span, engine, and rule. Repeated identical keys on either side of a shared location are marked ambiguous. A one-sided finding is qualified when its engine reported issues on the other side of that repository revision. These saved scans have no independent correctness label for each decision.

## Dynamic evidence

Generated bug-class demonstrations are compiled with ASan and UBSan when the configured compiler provides those runtimes. This evidence is explicitly scoped as `bug_class`; it does not prove that the original application alert is reachable. A missing sanitizer toolchain produces `unavailable`, never a fabricated confirmation.

## Expanding the benchmark

Real-world cases should come from authoritative vulnerable/fixed commits or careful manual audits. Store the project/revision, scanner rule, exact alert, label rationale, and reviewer. Projects used for development or validation must not appear in the frozen test split.

## Generation 2

Generation 2 keeps the generation-1 artifacts immutable and partitions Juliet by
template group. Development and validation are allowed before the implementation
lock; `frozenTest` requires that lock and must be opened once.

The extension uses four visible evidence queues: verified, needs review,
safety-evidenced, and analysis-unavailable. Ranking changes review order only; it
does not suppress alerts. Broad syntax rules are marked as leads and demoted
within their queue unless deterministic evidence supports them.

The current frozen-v2 result is intentionally modest: 1 true positive, 0 false
positives, and 16 false negatives (100% measured precision, 5.9% recall). This
supports a narrow evidence-quality claim, not broad vulnerability detection.
See `accuracy-generation2-final-manifest.json` for locks, verification results,
external behavior, and limitations.
