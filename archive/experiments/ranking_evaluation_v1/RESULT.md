# Alert-ranking evaluation v1

## Decision

The alert-level dataset approach is viable enough to continue. The pipeline produced a frozen set of 54 deduplicated alerts with decisive labels, and every manually supplied label in the set is independently agreed. This is a valid pilot evaluation set, not yet a training-sized or production-representative dataset.

## Dataset

- 54 alerts: 34 true positives and 20 false positives
- 32 positives from exact Juliet target-location matches
- 22 manually adjudicated, double-reviewed alerts
- 13 independent project/CWE-family groups
- 21 Cppcheck alerts and 33 Semgrep alerts
- 41 Juliet alerts and 13 real-patch alerts
- No uncertain, disputed, single-reviewed, duplicate, or conflicting-label records

The decisive Round-3 subset had 14/14 blind-review agreement (100%, Cohen's kappa = 1.0). The 15 uncertain Round-3 alerts remain excluded.

## Baseline results

Metrics average 500 random permutations inside tied-score buckets. Average precision (AP) should be compared with the set's 0.630 positive prevalence.

| Ranker | AP | AP lift | Precision@10 | Precision@20 | Alerts for 90% recall |
|---|---:|---:|---:|---:|---:|
| Severity only | 0.630 | 1.00x | 0.593 | 0.599 | 49.3 |
| Deterministic evidence | 0.849 | 1.35x | 1.000 | 1.000 | 49.5 |
| Leave-one-group-out rule prior | 0.865 | 1.37x | 1.000 | 1.000 | 51.0 |

Severity is effectively random on this set. Deterministic evidence and the group-excluded rule prior put true alerts at the top much more reliably. However, neither is a safe binary filter: recovering 90% of positives still requires inspecting almost the entire set. The evidence score is therefore useful as a prioritizer, not as a mechanism for discarding low-ranked alerts.

## Important limitation

The mixed result is strongly Juliet-heavy: 33 of the 34 positives are Juliet records. The manually reviewed-only slice has just 22 alerts and 2 positives. Its deterministic-evidence AP is 0.557 versus a 0.091 base rate, but two positives are far too few for a stable conclusion. The real-patch slice contains only one positive, so its apparently perfect deterministic ranking is not evidence of generalization.

The rule prior is especially brittle: it performs well on the mixed set but falls to the base rate on the real-patch slice. It should remain a baseline, not become the product's decision rule.

## What this establishes

1. Semgrep and Cppcheck alerts can be normalized into a usable alert-level schema.
2. Decisive intrinsic labels can be obtained with strong reviewer agreement when context is sufficient.
3. Evidence-aware prioritization beats analyzer severity on this pilot.
4. The next bottleneck is no longer pipeline engineering. It is acquiring enough independently verified real-world true alerts.

## Next gate

Build a targeted real-patch labeling batch instead of sampling unresolved alerts uniformly. Prioritize alerts overlapping or data-flow-adjacent to known vulnerable patch hunks, while retaining non-overlapping alerts as false-positive candidates. Freeze a real-world set only after it contains enough positives to evaluate reliably; a practical next milestone is at least 30 real true positives and 30 real false positives across unseen repositories.

After that gate, evaluate the existing classifier on the same frozen records. Train a replacement alert ranker only if the existing classifier and deterministic baseline leave measurable headroom.

## Artifacts

- `records.jsonl`: frozen mixed evaluation records
- `freeze_report.json`: dataset composition and deduplication audit
- `baseline_results.json`: full metrics, source slices, and methodology
- `manual_gold_only/`: separately frozen and evaluated double-reviewed-only slice

