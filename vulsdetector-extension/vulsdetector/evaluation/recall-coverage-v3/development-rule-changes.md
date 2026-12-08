# Bounded source-capacity development rule change

Date: 2026-10-05. Baseline Sol HEAD: `99d7f8c7b8e658e433df664dd7f76fa77083ab92`.
Baseline rule SHA256: `7fbc79330c95d90ab95717c1895eb1d1404dca69627e73fc883a1fc14a2bc991`.
Candidate rule SHA256: `03dfdd2acb7fdf35b5766143c7b80d918d623ed4173d466866cfcfc220999226`.

Added `cwe-125-memcpy-source-capacity`, a MEDIUM-confidence Semgrep candidate for initialized char arrays with literal decimal sizes and a destination-sized memcpy count larger than the readable source array. The previous generic source rule excluded `sizeof(destination)` without comparing source capacity. No existing rule was removed or renamed; old alerts stay visible and evidence/repair gates are unchanged. This is a general array-size relation, with no CVE-specific names.

Source semantics were independently reviewed before scans. Positive/safe/unsupported tests include ordinary and qualified C++ calls, reverse declarations, smaller/equal copies, sizeof(source), parameters/decay, non-char elements, shadowing and displaced source pointers. The displaced-source case is vulnerable but unsupported by this rule and is not a safe counterpart.

Installed Semgrep 1.168.0 validated the full staged rules (55 current IDs) before promotion. Three rule-specific positives and nine near-misses pass. The whole raw rule pack detects 1/4 supplemental unsafe origins at baseline and 3/4 afterward; safe target-region alerts remain 1/5 in both. Two strict copy-site misses gained. The three rule-specific assertions do not mean three new whole-pack detections.

The new source-backed project batch has five vulnerable/scoped-safe pairs across three candidate projects, reviewed separately by the parent. Its exploratory raw/recovery/structural/combined probe remains 0/5 in both arms with disclosed partial/failed coverage. No real-project gain is claimed, no tuning followed that result, and the batch does not satisfy S1 minimums. Validation/final groups remain unfilled/unopened. Historical frozen data and old result documents remain unchanged.

The separate embedded configuration validates with three rules. A temporary valid custom configuration validates and scans independently; invalid YAML exits 5. The active default rules remain unchanged by those checks. The new default-pack rule is not automatically added to custom or embedded packs.

Evidence: `D:/FYP/task-evidence/recall-coverage-v3/s7/` includes baseline/candidate rules, RED/GREEN logs, validation, supplemental strict-origin comparison, corrected project ablations, corpus/soundness results and final suites. Artifact harnesses are copied there with hashes for reproducibility; they call the actual product modules and distinguish strict origin hits from function-only observations. Full production/evidence acceptance is recorded in `docs/2026-10-05-parallel-s1-g5-s7-progress.md` and the consolidated receipt.

Semgrep syntax reference used via Context7: [official rule syntax](https://github.com/semgrep/semgrep-docs/blob/main/docs/writing-rules/rule-syntax.mdx). That documentation is not version-pinned; installed 1.168.0 validation and empirical scans are the version-specific gates.
