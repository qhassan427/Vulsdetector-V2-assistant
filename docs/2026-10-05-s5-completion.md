# S5 implementation and verification — 5 October 2026

S5 is complete on `codex/recall-coverage-sol`: scan snapshots, request ownership, worker cleanup, bounded caching and stronger repair verification. Starting commit: `fc89dc05294311fb8e85555547ec63fe56e59e1c`. The implementation commit is recorded in the final evidence receipt.

Product checkout: `C:/Users/sfaiq/.codex/worktrees/recall-coverage-sol/FYP/vulsdetector-extension/vulsdetector`. Evidence: `D:/FYP/task-evidence/s5-completion-2026-10-05`. Old reviews/plans, the dirty original checkout and the Gemini candidate are preserved. No merge, push, normal-extension installation, new detector family or rule tuning is included.

## What changed, in basic English

- A scan captures the exact code and document version before it starts. Scanner results, retries, compiler facts and report context refer to that captured code.
- Older scans cannot overwrite newer results. Edits, closes and shutdown cancel ownership. Incomplete or failed work keeps earlier alerts visible with a warning.
- Empty persistent-scanner output is unknown coverage. It cannot make a file appear fully checked or clear earlier alerts.
- Persistent workers use captured rule contents rather than file timestamps. Failed startup, cancellation and shutdown observe process-tree termination and remove owned temporary rule files.
- Shared cached analysis is limited to 128 entries and 32 MiB. Only complete, current results with known dependencies can be reused. Changing code, headers, rules, profiles or recorded tool/analysis identities changes reuse eligibility. Explanation caching is memory-only and never provides repair permission.
- Fix approval requires explicit verification receipts. An empty incomplete scanner result does not count as success. The extension compares individual bug occurrences, including another occurrence of an existing rule.
- The Problems-panel Apply action uses the existing guarded transaction, with certificate validation and post-Apply replay. It no longer exposes an unchecked WorkspaceEdit shortcut. New scanner engines cannot grant Apply without their own replay.
- Separate findings on the same line or under different configurations stay visible, and Explain resolves the correct finding after VS Code serializes the diagnostic.

## Repair scope

The current repair compiler replay covers the disclosed fallback C11/C++17 invocation. It does **not** replay arbitrary project compilation-database flags or selected project configurations. Those inputs now prevent certification; suggestions and explanations remain available.

Resource-scoped selected profile/database inputs are hashed and re-resolved before certificate issuance, before Apply and during post-Apply verification. A same-size, same-timestamp database edit changes identity. A configuration change during verification fails replay. Original/patched transitive compiler include hashes are captured for Semgrep and secret-scanner repair proofs; unavailable or changed dependencies prevent certification.

This deliberately reduces automatic Apply for project profiles until equivalent replay is implemented. It is not a claim of project-wide correctness. Existing CodeQL/Cppcheck proof and transaction checks remain in place.

## Independent review and corrections

One fresh Sol 6.1 reviewer at max effort reviewed the S5 diff and new files against the starting commit, read-only. Four P2 findings were reproduced before correction:

| Finding | Correction and regression evidence |
|---|---|
| Problems collapsed findings by message and line | Preserve current occurrences; reconcile retained findings using range/rule/configuration identity. Actual publication and serialized action tests retain three distinct observations. |
| A throwing final freshness check erased scanner findings | Keep recorded observations and append an incomplete input-unavailable issue; do not cache them. |
| Repair certificates omitted selected build inputs | Hash resource-scoped settings/resolved profiles/database content; abstain beyond the supported replay profile. Tests also cover a configuration change during post-Apply replay. |
| Persistent worker identity used rule size/mtime | Include captured contents/hash/tool/profile identity. Initialize from an owned immutable rule snapshot and clean it on startup failure/disposal. |

One fix pass was used; no second reviewer was used as proof. The reviewer had no matching GitNexus worktree index and did not claim graph/PDG or native-screen coverage. Actual process, compiler and host verification is recorded separately.

## Verification record

The final receipt is `D:/FYP/task-evidence/s5-completion-2026-10-05/receipt.json`; it consolidates exact commands, exit codes, durations, source hashes and limits.

| Check | Observed result |
|---|---|
| Required and affected suites | 30 current suites passed; corrected Cppcheck trust fixture and post-Apply timing checks included |
| Compile tests / abstention guard | Passed |
| Product types, ESLint and bundles | Passed |
| Real VS Code 1.140.0 host | Both tests passed; final run 50,497 ms, concurrent with the real scanner sample |
| Real snapshot/recovery sample | Passed in 16,962 ms; truthful partial coverage and exact original mapping |
| Failed-startup/cancellation/close cleanup | Dedicated Windows process-tree tests passed; final audit found zero fixture workers/job wrappers |
| Original checkout / Gemini candidate | 64 original product input hashes unchanged; Gemini worktree clean at `2864d21fe63af179e198d23356038c9493cdbd57` |
| Git whitespace check | Passed; earlier plans/reviews unchanged |

An earlier concurrent VS Code/scanner attempt left an old alert on one safe file past the test deadline. Its cause was not established from that log. The test now includes actual diagnostic details on failure; an isolated rerun and a repeat concurrent run both passed. This is recorded as a stability limitation for S8, not presented as a proven scanner-performance fix. Existing test-runtime API-proposal/resource warnings are separate from the two passing assertions. Native screen acceptance remains G5 work.

The real Semgrep 1.168.0/Clang 22.1.8 development sample used a captured C source, an inactive invalid branch, a reserved identifier and a project header. Raw, identifier-rewritten and preprocessed attempts each retained one finding mapped to the captured original. The preprocessing receipt recorded 12 transitive headers. All three attempts correctly remained **partial**; system-header constructs still limited Semgrep parsing. The original file was unchanged.

This is integration evidence, not a measured recall improvement or final held-out evaluation.

## Limits and remaining work

- Source admission is bounded to 16 MiB per file and 32 MiB per campaign. Scanner/AST/dependency reads, concurrency, queues, caches and process lifetimes are bounded; limits are disclosed as incomplete coverage.
- Owning-header preprocessing without an immutable owning translation unit abstains. Raw/rewrite observations are retained.
- Unknown dependency closures do not reuse analysis/explanation results. This can reduce cache hits; it prevents reuse being mistaken for fresh evidence.
- Persistent protocol output still lacks a complete file/version receipt, so it remains unknown/partial even when empty.
- Windows process-tree cleanup is exercised. Other operating systems and G5 native screen acceptance are not claimed verified here.
- One earlier integration timing failure remains recorded; successful repetitions do not prove its cause or broad stability under load.
- S1's independent corpus/measurements, S6 structural detection, S7 rule tuning and S8 final evaluation/release remain pending. S5 introduces reliability safeguards; it does not establish the scanner's overall recall or release readiness.
