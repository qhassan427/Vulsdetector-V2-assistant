# Unseen-repository alert evaluation v2

## Bottom line

The existing GraphCodeBERT classifier does not rank alert validity. A deterministic/rule-aware policy looks strong overall, but the result is dominated by analyzer identity rather than demonstrated within-analyzer discrimination. The extension must prioritize and abstain; it must not filter alerts yet.

## Construction

- Source batch: 60 alerts from 43 repository groups excluded from calibration
- Selection used analyzer/rule diversity only; it did not use patch overlap, proxy labels, model scores, or ranker scores
- Primary review: 16 TP, 14 FP, 30 uncertain
- Two-review agreement: 76.7% raw, Cohen's kappa 0.641
- All 14 disagreements were decisive-versus-uncertain; there were no TP-versus-FP conflicts
- Blind third review resolved the boundary cases by majority
- Final set: 30 alerts, 17 TP / 13 FP, 25 repository groups
- Label tiers: 26 unanimous double-reviewed, 4 majority third-adjudicated
- Remaining 30 records are uncertain and excluded

The full three-way raw-agreement gate did not pass, so this remains a conservative pilot rather than a final benchmark.

## Overall ranking

Positive prevalence is 0.567. Rule priors are trained only on the separate 32-record development set; no evaluation labels enter the score.

| Ranker | AP | Lift | Precision@5 | Precision@10 | Alerts for 90% recall |
|---|---:|---:|---:|---:|---:|
| Severity | 0.723 | 1.28x | 0.688 | 0.693 | 22.6 |
| Deterministic evidence | 0.843 | 1.49x | 1.000 | 0.833 | 23.0 |
| External development rule prior | 0.965 | 1.70x | 1.000 | 1.000 | 17.5 |
| Existing GraphCodeBERT | 0.564 | 1.00x | 0.400 | 0.500 | 26.0 |

GraphCodeBERT is effectively at the base rate and is not suitable as the alert classifier.

## Critical confound

| Engine | TP | FP |
|---|---:|---:|
| Cppcheck | 16 | 0 |
| Semgrep | 1 | 13 |

The rule prior's near-perfect overall AP is largely an engine-prior result. It is not evidence that it distinguishes good and bad alerts from the same analyzer.

Within the Semgrep slice (14 alerts, one TP):

- Severity AP: 0.095
- Deterministic evidence AP: 0.102
- External rule-prior AP: 0.077

No tested method successfully ranks the lone Semgrep true alert. The Cppcheck slice contains no negative example, so within-Cppcheck ranking cannot be measured.

## Project decision

1. Keep Semgrep and Cppcheck as complementary candidate generators.
2. Remove the current GraphCodeBERT classifier from any filtering/gating role.
3. Use analyzer/rule priors and deterministic evidence only for ordering, with visible confidence and abstention.
4. Never discard low-ranked alerts while recall remains unmeasured within each engine/rule family.
5. Build the next calibration batches specifically to acquire Cppcheck false positives and Semgrep true positives across unseen repositories.
6. Train an alert-level ranker only after the gold data contains both labels within each important engine/rule stratum.

## Artifacts

- `records.jsonl`: repository-disjoint majority-adjudicated evaluation records
- `freeze_report.json`: composition and duplicate audit
- `baseline_results.json`: overall and per-engine baseline metrics
- `hf_classifier/metrics.json`: deployed classifier metrics
- `D:\FYP\real_patch_evaluation_round1\agreement_report.json`: two-review agreement
- `D:\FYP\real_patch_evaluation_round1\resolved\resolution_report.json`: third-review resolution policy and counts

