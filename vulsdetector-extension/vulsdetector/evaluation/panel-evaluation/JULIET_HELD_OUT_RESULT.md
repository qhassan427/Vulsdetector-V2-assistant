# Locked Juliet held-out comparison

The candidate rule bundle detected **57 of 120 published positive regions (47.5%)**. The original bundle detected **51 of 120 (42.5%)**. The paired gain was six cases, or 5.0 percentage points. Both bundles detected 51 of the same cases. The candidate detected six additional cases, and 63 were missed by both.

| Positive regions | Original rules | Candidate rules |
| --- | ---: | ---: |
| CWE-126 buffer over-read | 10/30 | 13/30 |
| CWE-467 use of `sizeof` on a pointer | 30/30 | 30/30 |
| CWE-690 unchecked return value leading to null dereference | 11/30 | 11/30 |
| CWE-789 uncontrolled allocation | 0/30 | 3/30 |
| **Total** | **51/120** | **57/120** |

Both runs used the same compiled evaluator, scanner versions, paths within each staged source tree, and label bytes. The held-out split covers 33 Juliet template groups, 158 primary source files, and 374 safe spans mapped from Juliet's published guard convention. Both Semgrep runs covered all 158 files and reported zero diagnostics. Both Cppcheck runs exited zero with zero execution notifications or parse alerts. Original and candidate Cppcheck detection counts were both 40/120. Semgrep detection rose from 12/120 to 18/120. [Frozen cohort and exposure audit](JULIET_FROZEN_COHORT.md)

| Alert and assessment metric | Original rules | Candidate rules |
| --- | ---: | ---: |
| Raw scanner alerts | 995 | 1,001 |
| Alerts matching a published positive region | 56 | 62 |
| Compatible alerts inside a mapped safe region | 17 | 17 |
| Compatible alerts outside labeled regions | 2 | 2 |
| Judged scanner-alert precision | 56/73 (76.7%) | 62/79 (78.5%) |
| Decisive coverage among judged alerts | 6/73 (8.2%) | 6/79 (7.6%) |
| Correct decisive calls | 6/6 | 6/6 |
| Judged alerts unresolved | 67 | 73 |
| Unsafe refutations | 0 | 0 |

Each of the six added alerts matched a different positive region. The candidate retained the original 17 safe-region alerts and made zero bounded-safety claims among the judged alerts, so the unsafe-refutation rate per safety claim is undefined. Raw priority and VulsDetector ranking each surfaced three known true alerts in the candidate's first five entries. Raw priority placed two known false alerts there, while VulsDetector placed two unjudged alerts there. These are measured results for four synthetic Juliet weakness categories. The judged precision denominator excludes incompatible and unlabeled alerts, and results from a real-world project cohort remain a separate claim.

## Reproducibility

The original rule bytes came from commit `244cb1e8108a863bba50965a1b36fddfa92f21f6` and matched the original development receipt. The candidate bytes matched the final development receipt. The lock pinned both bundles, the cohort, the archive, the compiled evaluator, the scoring scripts, and Semgrep 1.168.0 and Cppcheck 2.21.0 before the opening marker was created. Both scan receipts and raw artifact hashes were checked against that lock. A tampered rule-bundle check failed before staging any source. [Implementation lock](juliet-heldout-lock-v1.json) · [Machine-readable comparison](juliet-heldout-comparison-v1.json)

The [development procedure](JULIET_DEVELOPMENT_BASELINE.md) produces the two prerequisite receipts. With those directories available as `$OriginalDevelopment` and `$CandidateDevelopment`, choose a new directory `$Study` and set `$Archive` to the pinned SARD ZIP. Run from the repository root.

```powershell
npm --prefix vulsdetector-extension/vulsdetector run compile-tests
python finetune_v2/run_panel_juliet_heldout.py lock "$Study" --baseline-ref 244cb1e8108a863bba50965a1b36fddfa92f21f6 --original-development "$OriginalDevelopment" --candidate-development "$CandidateDevelopment"
python finetune_v2/run_panel_juliet_heldout.py evaluate "$Study" --archive "$Archive"
```

| Retained artifact | SHA-256 of audited bytes |
| --- | --- |
| Implementation lock | `a3e46c821e03b247746dbb1dbb6b32a8b7d17822992593c368b47f4020fed49d` |
| Paired report | `589aeac632380d9db02dd5c93979f090db5901b778e5f5da3cae5c1e5ddb8ab1` |

The published held-out result is fixed. Use an independent cohort for confirmation of changes motivated by these results.
