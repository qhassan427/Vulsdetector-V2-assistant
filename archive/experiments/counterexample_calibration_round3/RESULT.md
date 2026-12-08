# Counterexample expansion and calibration result

## Bottom line

The development data is still **not balanced enough to train** an alert-level
classifier. Two new, independently reviewed rounds improved coverage and
showed that Cppcheck false positives are genuinely rare in the current
MegaVul-derived pool; they cannot be manufactured by relabelling persistent
post-patch alerts.

## Repository-disjoint expansion

The dataset collector now supports `--exclude-repo-manifest`. A new scan
selected 1,000 vulnerable/fixed pairs while excluding all 117 repositories
that had label-bearing records in the earlier real-patch expansion. Projects
previously scanned but never represented by a selected alert were allowed;
they do not overlap the labelled development or held-out evaluation groups.

New scan yield:

- 1,173 vulnerable-version alerts: 1,089 Semgrep and 84 Cppcheck.
- 1,153 fixed-version alerts: 1,056 Semgrep and 97 Cppcheck.
- 31 strict patch-differential positive candidates.
- 1,010 normalized unresolved alerts across 152 repository groups.
- Zero repository or content overlap with the frozen unseen evaluation set.

## Round 2: vulnerable-version counterexamples

- Blind batch: 65 alerts across 47 groups.
- Targeting: 40 Semgrep TP candidates and 25 Cppcheck FP candidates.
- Cppcheck coverage: 16 rule families.
- Agreement: 53/65 (81.5%), Cohen's kappa 0.724.
- Gold: 37 records (20 TP / 17 FP).

Gold by engine:

| Engine | TP | FP |
|---|---:|---:|
| Semgrep | 5 | 17 |
| Cppcheck | 15 | 0 |

The Cppcheck-negative selector failed: its supposedly FP-enriched alerts were
mostly genuine findings. This path was stopped rather than tuned to reviewer
labels.

## Round 3: fixed-revision Cppcheck alerts

The pipeline was extended to reconstruct complete review packets for Cppcheck
alerts emitted on patched functions. Persistence after a patch was used only
for review allocation, never as a label.

- Eligible fixed-revision pool: 70 alerts across 33 non-held-out groups.
- Blind batch: 35 alerts across 25 groups and 18 rules.
- Agreement: 30/35 (85.7%), Cohen's kappa 0.764.
- Gold: 17 records (14 TP / 3 FP).
- Uncertain: 13; disputed: 5; both excluded from binary training.

Most persistent alerts were real vulnerabilities or code-quality weaknesses
unrelated to the CVE patch. A security patch fixing one issue does not certify
the entire function as safe.

## Combined training gate

After deduplication, the real development corpus contains 107 decisive records:

| Stratum | Records | Groups | Rules | Gate |
|---|---:|---:|---:|---|
| Semgrep TP | 19 | 11 | 8 | Fail: needs 30 records |
| Semgrep FP | 42 | 26 | 12 | Pass |
| Cppcheck TP | 39 | 18 | 14 | Pass |
| Cppcheck FP | 7 | 4 | 2 | Fail: needs 30 records and 8 groups |

There is zero group or content overlap with the frozen unseen evaluation set.

## Decision and next acquisition

Do not train yet. The next collection should use two different sources:

1. Human-verify the new scan's strict Semgrep patch-differential candidates to
   close the remaining Semgrep-TP gap efficiently.
2. Collect Cppcheck alerts from independently validated safe code and
   regression tests, not merely vulnerable or patched MegaVul functions. Keep
   only intrinsic false positives with explicit type/helper contracts.

The classifier must remain out of the filtering role until the Cppcheck-FP
stratum gains both volume and rule/repository diversity.

## Primary artifacts

- `D:\FYP\alert_dataset_counterexample_expansion_1000`
- `D:\FYP\real_patch_stratified_counterexample_v2`
- `D:\FYP\counterexample_calibration_round2`
- `D:\FYP\fixed_cppcheck_review_pool_v1`
- `D:\FYP\counterexample_calibration_round3`
- `D:\FYP\counterexample_calibration_round3\training_balance_report.json`
