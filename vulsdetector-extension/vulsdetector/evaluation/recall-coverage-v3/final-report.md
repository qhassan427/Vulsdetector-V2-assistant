# Recall and coverage continuation, 2026-10-06

Release decision: **not accepted**. Final outcomes remain unopened. Earlier reviews, plans and frozen results are preserved.

## Implemented and checked

- Compiler output uses bounded streaming instead of rejecting a 30.2 MB pretty-printed AST solely because of the former 16 MiB transport limit. All retained AST fields are preserved; malformed UTF8/JSON, depth/size limits and process-tree cleanup are tested.
- Compiler source attribution follows Clang's actual file-location elision. Self-included source bodies can be mapped while foreign headers, scratch-space bodies and unsupported macro locations remain unproved. Exact original byte/line mapping has dedicated controls.
- A selected named build configuration is retained in campaign coverage, including skipped/cancelled files, instead of being silently renamed default.
- The source-offset memcpy rule adds one narrow pattern for insufficient remaining char-array capacity. The pack has 56 rules. Supplemental origin hits are 1/4 before versus 4/4 after; safe-region flags remain 1/5. This is a small fixture result, not broad recall.
- The evaluator collects baseline, raw-rule-change, recovery-only, structural-only and combined observations through product modules, with a candidate-recovery auxiliary arm. It rejects missing review/build inputs, duplicate source/region cases, stale executable identities and accidental final opening. Its baseline is old rules under the current raw wrapper, not an archived full-product implementation.
- 85 local gate suites passed. Fresh corpus and soundness outputs are kept outside historical result folders. Historical evaluation/evaluation:reviewed were not reopened; their non-frozen constituent gates were run instead.

## Accuracy and speed evidence

The latest combined arm detects 0/5 originating defects; the baseline also detects 0/5. This small incomplete campaign does not meet the recall target.

Controlled corpus expectations passed 114/114; scanner-only counts are TP=59, TN=36, FP=11, FN=2. Passing expected behavior is not zero false alarms. The soundness audit reports 0 soundness failures, 0 base regressions and 0 recall regressions.

Fresh five-pair exploratory project comparisons are in `D:/FYP/task-evidence/recall-coverage-v3/remaining-s7/named-arms-final`. Findings, partial/failed analysis and unknown dependencies stay visible; inspect each arm's numerator/denominator and miss causes before making a recall claim. The previous corrected run detected 0/5 originating defects; the new run binds the updated mapper and runtime separately.

The paired raw-stage benchmark ran twenty cold-cache and twenty warm-cache pairs. Warm runs verified zero scanner calls. Cold candidate/baseline p95 ratio: 0.993. This is one self-contained TU and excludes UI, other engines and archived whole-product comparison; it does not satisfy full performance acceptance.

## Remaining acceptance work

Twenty additional upstream pairs were prepared (6 development, 3 validation, 11 final). All 40 source and 20 patch hashes were checked. Seven have specific label/location/configuration follow-up; all twenty still need verified build contexts. None is admitted for acceptance. The required independent split sizes remain 40/20/40 pairs. The corpus acquisition subagent stopped after an external content filter rejected its task; retained proposals were independently reviewed without treating them as completed data.

The isolated native VS Code host opened and activated VulsDetector, but reached the Windows lock screen before a report panel. No native report checks passed. Unlocking the desktop is required before Luna can test the complete-empty, 200-alert, partial/missing-header, disabled-engine, 2001-file, multi-root, cancellation/race and malformed-output scenarios against both panels, Problems and exports. The computer-use skill requires stopping at a locked desktop. Contract tests and package smoke tests do not replace screen acceptance.

Acquire and review the remaining independent cases, materialize exact build profiles, complete native acceptance, freeze a genuinely admitted final manifest plus executable/tool identities, then run final outcomes once. Keep the original numerical targets. A candidate identity record here is not a completed final freeze or a release approval.

Source identity, executable inventory, exploratory input hashes and unavailable final metrics are recorded in `implementation-lock.json` and `final-results.json`; unavailable measurements are null rather than fabricated zeros. The packaged candidate and final preservation receipts are in `D:/FYP/task-evidence/recall-coverage-v3/remaining-s8`.
