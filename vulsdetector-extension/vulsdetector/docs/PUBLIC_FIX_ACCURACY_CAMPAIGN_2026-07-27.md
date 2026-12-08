# Public-Fix Accuracy Campaign — 2026-07-27

## Purpose

This campaign tests VulsDetector against real upstream C/C++ security fixes instead of only synthetic examples. It does not claim universal vulnerability detection. Scanner recall, ranking behaviour, parser failures, and post-fix alert persistence are reported separately.

## Frozen benchmark

- 20 public upstream fixes.
- 22 vulnerable/patched production file pairs.
- Development: Assimp, curl, and Expat (13 pairs).
- Untuned validation: libsndfile (9 pairs).
- Every pair records exact first-parent and fix commits, changed ranges, and SHA-256 hashes.
- Selection and labels were frozen before VulsDetector was run.
- The sealed libarchive pilot split was not opened or modified.
- The patched revision is considered fixed only for the originating public defect, not globally safe.

Artifacts:

- `evaluation/public-fixes/manifest.json`
- `evaluation/public-fixes/frozen-pairs.json`
- `evaluation/public-fixes/results/public-fix-results.json`
- `evaluation/public-fixes/results/public-fix-results.md`

## Corrections and demonstrated improvements

| Problem | Evidence before change | Small change | Regression evidence |
|---|---|---|---|
| Production Semgrep rules skipped `.c` files | All 51 rules declared only `cpp`; a real curl `malloc(len * 2)` produced no finding | Declared both `c` and `cpp` for the same 51 rules | Direct curl probe finds CWE-190; controlled corpus remains passing |
| Constant-factor overflow guards were not ranked | Both unguarded `malloc(len * 2)` and `len > SIZE_MAX / 2` ranked inconclusive | Added deterministic support/refute evidence for allocation multiplication | New adjudication cases pass; upstream vulnerable curl alert ranks above 0.71 and the fixed allocation alert clears |
| Global-qualified C library calls were missed | Assimp's `::memcpy(...)` produced no finding | Existing memcpy rules now also match `::memcpy` | Exact upstream call is detected; controlled corpus remains passing |
| Project allocation wrappers were missed | Expat uses `MALLOC`, `REALLOC`, and `ms->malloc_fcn` | Added one wrapper-allocation multiplication rule and corresponding ranking evidence | Vulnerable/safe/stale controlled triplet passes; two Expat pairs are detected |
| `(size_t)(-1)` maximum guards were not understood | Expat-style maximum expression was treated as unguarded | Added this equivalent maximum spelling to rule and ranking checks | Dedicated guarded regression passes |
| Initial evaluator hid parser failures and matched unrelated nearby code | Full-file Semgrep errors were counted as normal misses; a 40-line window could select unrelated alerts | Scan only enclosing functions touched by each fix and surface parser errors explicitly | Current report includes parser-error counts and function-pair scope |

No ranking threshold was changed. Alerts remain visible regardless of rank.

## Current results

Fixed ranking threshold: 0.71.

| Split | Pairs | Scanner detected | Missed | Recall | Semgrep parse errors | Detected above threshold |
|---|---:|---:|---:|---:|---:|---:|
| Development | 13 | 8 | 5 | 61.5% | 8 | 3/8 |
| Untuned validation | 9 | 0 | 9 | 0.0% | 4 | 0/0 |

Development by project:

| Project | Detected | Total | Recall |
|---|---:|---:|---:|
| Assimp | 4 | 5 | 80.0% |
| curl | 2 | 5 | 40.0% |
| Expat | 2 | 3 | 66.7% |

Only 2 of the 8 detected development pairs currently show a positive maximum-score separation between vulnerable and patched functions. Seven pairs still have a compatible nearby alert in the patched function; this is a persistence signal, not automatically a false positive.

## Regression gates

- `npm run compile`: passed.
- `npm run adjudication:test`: passed (77 checks).
- `npm run corpus:test`: passed (108/108 expectations; scanner TP=56, TN=34, FP=11, FN=2).
- `npm run integration:fast`: passed (7 Semgrep findings, 5 Cppcheck findings; missing-tool resilience exercised).
- `npm run evaluation`: passed at the unchanged 0.71 threshold (frozen synthetic split: 4 TP, 4 TN, 0 FP, 0 FN).
- Semgrep configuration validation: passed (52 rules).

## Remaining weaknesses

1. Untuned validation recall is 0/9. This is the strongest evidence that current real-world generalization is not satisfactory.
2. Semgrep parser failures affect 8 development and 4 validation function-pair targets. Partial findings can still occur, so these are reported independently rather than treated as clean scans.
3. The scanner misses non-local defects such as loop-state invariants, one-past-end reads, negative-length API contracts, and ownership relationships spread across connection/request objects.
4. Ranking provides strong separation for only 2/8 detected development pairs. Most findings remain uncertain or persist after the upstream fix because the validators do not model the relevant invariant.
5. The benchmark is small and project-clustered. It is stronger than the synthetic corpus but still insufficient for a final accuracy claim.
6. Cppcheck did not recover the public-fix misses in these isolated function targets. Some checks require build configuration or whole-file context.

## Next highest-value task

Build a dual-scope evaluation path:

1. scan the original pinned repository revision with project-aware include/configuration settings;
2. map findings to the frozen changed functions;
3. retain function slices only for deterministic ranking;
4. distinguish scanner parse failure, configuration failure, true scanner miss, and ranking miss;
5. use development projects only for improvements and run libsndfile validation once after the implementation is frozen.

This is higher value than adding many CVE-specific regex rules because it tests the scanners in the environment they are designed to analyze while preserving leakage-safe ranking evaluation.

## Project-aware follow-up

The follow-up implemented detached pinned-revision worktrees, scans of original upstream source files, mapping to enclosing changed functions, explicit parser/configuration failure reporting, CRLF-safe frozen hash verification, and a locked validation gate.

Development-only changes:

- Added a narrow CWE-125 countdown rule for `left != right` combined with decrementing `right`.
- Added a narrow CWE-125 NUL-pointer lookahead rule for reading `ptr[1]` after checking only `*ptr`.
- Added six vulnerable/safe/deceptive corpus cases for these forms.
- Strengthened shared enclosing-function extraction for preprocessor-alternative and one-line-function cases.
- Fixed Windows CRLF mapping without weakening frozen source hashes.

The exact implementation was frozen before validation:

- Rules SHA-256: `3abf78c9f94eeeb921c347cf1d5118317f84cc644be157bc322b7eabcd4cafb9`
- Adjudication SHA-256: `69f356dbcb917e7dbbfb67ff354cecf0dc64806c6cd53cf2458b4a74270b8878`
- Threshold: `0.71`

### Frozen project-aware results

| Split | File pairs | Function detected | Function recall | Origin-region detected | Origin recall | Parser-error files | Target parse failures | Patched origin alerts | Above threshold |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Development | 13 | 8 | 61.5% | 7 | 53.8% | 10 | 6 | 4 | 1/8 |
| Untuned libsndfile validation | 9 | 1 | 11.1% | 0 | 0.0% | 0 | 0 | 0 | 0/1 |

Origin-region detection means a compatible-CWE alert occurred within ten lines of the upstream changed hunk. It is the stricter headline measure because a compatible warning elsewhere in a large changed function may be unrelated.

The sole validation function-level alert was unrelated to the originating fix. Its score was `0.049`, tier `likely_false_positive`, with deterministic refuting evidence. Because no alert occurred near any validation fix and no validation target had a parser failure, validation origin recall is genuinely `0/9`; it is not an infrastructure artifact.

Validation results were not used to modify rules, adjudication, or threshold.

Reproducible artifacts:

- `evaluation/public-fixes/project-aware-implementation-lock.json`
- `evaluation/public-fixes/results/project-aware-development.json`
- `evaluation/public-fixes/results/project-aware-validation.json`
- `evaluation/public-fixes/results/project-aware-frozen-summary.json`
- `evaluation/public-fixes/results/project-aware-frozen-summary.md`

### Revised conclusion and next task

The controlled corpus and small synthetic frozen split are regression gates, not credible real-world accuracy estimates. The project-aware validation result demonstrates that current Semgrep/Cppcheck patterns do not generalize to many real integer-size and buffer-bound fixes.

The next highest-value task is not validation-driven rule tuning. Build a new development-only benchmark from different projects and add a structural analysis layer for:

1. arithmetic range propagation into allocations and buffer indices;
2. loop and iterator convergence;
3. source/destination extent relationships;
4. ownership and lifetime across aliases and object fields;
5. explicit scanner coverage telemetry for partially parsed files.

After that implementation is frozen, evaluate it on a new untouched project split. The current libsndfile validation must remain a historical held-out result and must not become development data.
