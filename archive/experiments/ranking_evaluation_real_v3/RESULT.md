# Real-patch development evaluation v3

## Status

This is a real-only, double-reviewed **development** set. It is not the final test set because its newest records were deliberately selected using patch-adjacency signals to acquire positives efficiently.

## Dataset

- 32 gold alerts: 14 TP and 18 FP
- 19 repository groups
- 28 Semgrep and 4 Cppcheck alerts
- Zero Juliet, uncertain, disputed, single-reviewed, or duplicate records
- Round-2 calibration agreement across all 40 reviewed candidates: 80% raw, Cohen's kappa 0.638
- Round-2 promotion: 12 gold (8 TP / 4 FP), 20 uncertain, 8 disputed

## Unchanged rankers

Positive prevalence is 0.438.

| Ranker | AP | Lift | Precision@5 | Precision@10 | Alerts for 90% recall |
|---|---:|---:|---:|---:|---:|
| Severity | 0.593 | 1.36x | 0.550 | 0.544 | 23.2 |
| Deterministic evidence | 0.621 | 1.42x | 0.708 | 0.491 | 24.0 |
| Leave-one-group-out rule prior | 0.502 | 1.15x | 0.400 | 0.500 | 31.0 |
| Existing GraphCodeBERT | 0.418 | 0.95x | 0.400 | 0.400 | 31.0 |
| GraphCodeBERT alert window | 0.342 | 0.78x | 0.000 | 0.300 | 31.0 |

The deterministic ranker now modestly beats severity in AP and top-5 precision, but loses at precision@10 and 90% recovery cost. This is promising prioritization evidence, not a filtering result. GraphCodeBERT remains below the base rate, confirming the function-level objective mismatch.

## Selection-bias control

The next batch at `D:\FYP\real_patch_evaluation_round1` contains 60 alerts selected without patch overlap, differential labels, classifier scores, or ranker scores. It excludes all 35 repository groups used by the calibration batches and spans 43 new groups. The batch is analyzer/rule-diverse and is the first appropriate test of whether the development result generalizes.

