# 40-Alert Real-World C/C++ Pilot Benchmark Status

Updated: 2026-07-25

## Executive Summary

The 40-alert real-world C/C++ pilot benchmark for evaluating VulsDetector's deterministic ranking system is **constructed and passes its integrity checks**. This confirms dataset construction and reproducibility; it does **not** yet establish ranking accuracy because the human review and ranking evaluation have not been completed.

All candidate projects were screened against strict preflight criteria (>= 15 raw security findings, >= 10 deduped & capped findings, and >= 3 distinct CWE families) without inspecting ranking scores or sealed labels.

## Benchmark Split & Project Allocation

| Split | Project | Commit | License | Scanned source files | Eligible candidates | CWE families in sample | Status |
|---|---|---|---|---:|---:|---|---|
| `development` | `assimp` | `a939f2479513a4d92060f2348909886b67d548aa` | MIT | 1,283 | 817 | 7 (`CWE-22`, `CWE-125`, `CWE-134`, `CWE-401`, `CWE-415`, `CWE-416`, `CWE-787`) | 10 alerts sampled |
| `development` | `memcached` | `2d51e364799bc9698bd4b11728ea978cea12da6e` | MIT | 93 | 47 | 5 (`CWE-119`, `CWE-190`, `CWE-401`, `CWE-476`, `CWE-788`) | 10 alerts sampled |
| `validation` | `libwebsockets` | `fb9ca7dd28f15a836853964a4e4497c048d22a4c` | Apache-2.0 | 1,106 | 76 | 8 (`CWE-22`, `CWE-119`, `CWE-125`, `CWE-190`, `CWE-401`, `CWE-476`, `CWE-787`, `CWE-788`) | 10 alerts sampled |
| `sealed_test` | `libarchive` | `f5509ae993ac30417f81acc5118f232ae3f2d27d` | BSD-2-Clause | 230 | 55 | 5 (`CWE-119`, `CWE-125`, `CWE-401`, `CWE-476`, `CWE-787`) | 10 alerts sampled |

Total benchmark size: **40 alerts** (10 alerts per project across 4 projects).

## Split Isolation & Neutrality Rules

1. **Strict Split Isolation**: Each project belongs exclusively to one split (`development`, `validation`, or `sealed_test`).
2. **Sealed Test Isolation**: `libarchive_labels.sealed.json` remains preserved and sealed in `evaluation/datasets/sealed/` without modification or inspection.
3. **Deterministic Sampling**: Random sampling seed `vulsdetector-pilot-2026-v1` with max 3 alerts per rule ID across production non-test/non-fuzzing source files.
4. **Ranking Neutrality**: Blind packets contain zero VulsDetector ranking scores, confidence tiers, or validator verdicts.

## Pipeline Commands & Verification

- `npm run pilot:setup` — Clones and pins all 4 repositories to exact 40-character commits.
- `npm run pilot:scan` — Generates raw Cppcheck XML & Semgrep JSON inventories.
- `npm run pilot:sample` — Deterministic 10-alert sampling per project.
- `npm run pilot:blind` — Generates anonymized review packets.
- `npm run pilot:validate` — Runs `scripts/validate_pilot_benchmark.py`. It requires exactly four project packets, 40 unique alerts, the 2/1/1 split allocation, manifest/packet metadata alignment, ranking-neutral fields, raw scanner inventories, and pinned checkout alignment.

## Remaining Evaluation Work

1. Independently label the development and validation packets using a written rubric and retain reviewer disagreement.
2. Run the current deterministic ranker without tuning on validation labels, then report per-project and per-CWE confusion matrices and calibration.
3. Keep the `libarchive` labels sealed until all ranking rules and thresholds are frozen.
4. Unseal once for the final test and report the result without post-test tuning.

The non-sealed review workflow and decision criteria are defined in `docs/PILOT_REVIEW_RUBRIC.md`. Generate the protected 30-alert template with `npm run pilot:review:prepare`; after review, `npm run pilot:review:validate` refuses incomplete decisions.

Review packets obtain bounded source context from the pinned local checkout. Scanner placeholders such as `requires login` are rejected by both benchmark-integrity and review-template validation.

## Primary Review Status

An AI-assisted primary technical review (`codex-ai-primary-2026-07-26`) has completed the 30 non-sealed records:

- 7 `true_positive`
- 22 `false_positive`
- 1 `uncertain`
- 23 high-confidence and 7 medium-confidence decisions

These are traceable primary-review decisions, not final human ground truth. The validation project (`libwebsockets`) still requires an independent second review before its labels are used for defensible ranking metrics. The sample also contains some test or bundled third-party locations; this sampling limitation must be reported and addressed in a future benchmark revision rather than silently relabelled or removed from the frozen pilot.

Gemini completed an independent review of the 10 `libwebsockets` records. The two reviews agree on 9/10 decisions (90% raw agreement; Cohen's kappa 0.750). Claude independently adjudicated `LIBWEBSOCKETS-010-c70462eb31687e5d` as `false_positive` after correcting the earlier pointer-size multiplication threshold analysis. The resulting 10 validation labels are frozen with reviewer provenance and SHA-256 hashes in `evaluation/pilot/review/frozen-validation-labels.json`.

## Unchanged Ranking Evaluation

The current deterministic ranker was evaluated without modification at the pre-existing threshold of `0.71`. Development and frozen validation labels were scored separately; the sealed `libarchive` split was not read.

| Split | Records | TP | FP | TN | FN | Precision | Recall | F1 | Abstention |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Development | 20 | 2 | 7 | 8 | 3 | 22.2% | 40.0% | 28.6% | 50.0% |
| Validation | 10 | 0 | 2 | 6 | 2 | 0.0% | 0.0% | 0.0% | 70.0% |

This is a failed real-world ranking gate, not a successful accuracy claim. On validation, both genuine alerts remained `uncertain` at score `0.35`, while two false positives exceeded the threshold. Eight of ten validation alerts had only inconclusive semantic evidence. The full per-project, CWE, engine, and tier breakdown is generated in `evaluation/pilot/results/pilot-ranking-results.md`.

No threshold, validator, ranking weight, scanner rule, or label was changed in response to these outcomes.
