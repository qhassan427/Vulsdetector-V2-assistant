# Alert-review dataset status

This project no longer uses a classifier as a decision gate. The reviewed data remains valuable for evaluating ranking quality and for any future classifier experiment, but it is not currently adequate to train an alert-level classifier.

## Latest independently reviewed development corpus

The repository-diverse counterexample calibration reports in `D:\FYP\counterexample_calibration_round3` report 107 deduplicated decisive development records with no group or content overlap with the frozen evaluation set.

| Engine and label | Records | Repository groups | Rules | Gate |
|---|---:|---:|---:|---|
| Semgrep true positive | 19 | 11 | 8 | Fail: fewer than 30 records |
| Semgrep false positive | 42 | 26 | 12 | Pass |
| Cppcheck true positive | 39 | 18 | 14 | Pass |
| Cppcheck false positive | 7 | 4 | 2 | Fail: fewer than 30 records and 8 groups |

The review gate requires at least 30 decisive records and 8 repository groups for each engine/label stratum. Therefore, **do not train a classifier yet**.

## Evidence from the latest calibration rounds

- Round 2 reviewed 65 alerts from 47 groups; 37 became decisive gold records, with 81.5% reviewer agreement and Cohen's kappa 0.724.
- Round 3 reviewed fixed-revision Cppcheck alerts across 25 groups and 18 rules; 17 became decisive gold records, with 85.7% agreement and kappa 0.764.
- Persistent fixed-revision Cppcheck alerts were usually genuine findings or unrelated quality issues, so patch persistence must not be used as an automatic false-positive label.

## Next acquisition work

1. Blind-review strict Semgrep patch-differential candidates to obtain at least 11 more Semgrep true positives.
2. Collect Cppcheck candidates from independently validated safe code and regression tests, then retain only intrinsic false positives with explicit type/helper contracts. This needs at least 23 more decisive records across at least 4 additional repository groups.
3. Keep the repository-disjoint held-out set untouched. Use all new labels for ranking evaluation first; consider training only after every gate passes.

## Current role in VulsDetector

The pipeline uses this evidence to guide evaluation and validate deterministic checks. The extension always retains analyzer alerts, shows its evidence packet, and lets the developer make the final review decision.
