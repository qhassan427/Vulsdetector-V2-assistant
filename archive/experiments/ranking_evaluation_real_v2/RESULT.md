# Real-patch alert evaluation v2

## Decision

The earlier mixed Juliet/real ranking gain did not generalize to the first real-only gold set. The current classifier and the two proposed ranking heuristics must not be used to suppress alerts.

## Frozen set

- 20 independently agreed, manually adjudicated real-patch alerts
- 6 true positives and 14 false positives
- 10 repository groups
- 19 Semgrep and 1 Cppcheck alert
- No Juliet proxy labels, uncertain records, disputes, single reviews, or duplicates

Five of the six positives are one Semgrep rule in the OP-TEE repository. Group-aware results are therefore more informative than the raw positive count and expose the lack of cross-repository evidence.

## Ranking results

| Ranker | AP | Lift over 0.300 prevalence | Precision@5 | Alerts for 90% recall |
|---|---:|---:|---:|---:|
| Severity | 0.531 | 1.77x | 0.433 | 12.8 |
| Deterministic evidence | 0.437 | 1.46x | 0.200 | 14.0 |
| Leave-one-group-out rule prior | 0.193 | 0.64x | 0.000 | 20.0 |
| Existing GraphCodeBERT classifier | 0.269 | 0.90x | 0.400 | 20.0 |
| GraphCodeBERT, alert-centered window (exploratory) | 0.237 | 0.79x | 0.200 | 20.0 |

The deterministic heuristic that looked strong on the mixed set is worse than severity here. The rule prior fails badly when the positive repository is excluded, which shows that it learned rule/repository association rather than transferable alert validity. The existing classifier also ranks below the dataset base rate. Centering its input on the flagged line made it worse, so truncation alone does not explain the task mismatch.

These estimates remain small-sample results, but they are already sufficient to reject using any of these methods as a filter. No heuristic will be tuned against these 20 frozen records.

## Interpretation

This is useful negative evidence:

1. Juliet-heavy evaluation inflated the apparent ranking improvement.
2. Function-level vulnerability classification does not transfer reliably to alert-level validity.
3. Rule priors are dangerous when positives are concentrated by repository or rule.
4. Analyzer severity is currently the strongest tested baseline, but it is still only a prioritizer.
5. The project should continue as an evidence-fusion and abstaining alert-ranking system, trained only after a larger repository-diverse real-world gold set exists.

## Next gate

The 1,000-pair MegaVul expansion produced a 40-alert targeted blind-review batch across 29 repository groups. Freeze the next real-only set only after independent review, then rerun this exact unchanged evaluation. The immediate target remains at least 30 real true positives and 30 real false positives across multiple repositories.

## Artifacts

- `records.jsonl`: frozen real-only gold records
- `freeze_report.json`: composition and duplicate audit
- `baseline_results.json`: severity, deterministic, and group-excluded prior metrics
- `hf_classifier/metrics.json`: deployed GraphCodeBERT metrics
- `hf_classifier/scored_records.jsonl`: score/record join without patch or reviewer leakage
- `hf_classifier_alert_window/`: exploratory flagged-line-centered input result
