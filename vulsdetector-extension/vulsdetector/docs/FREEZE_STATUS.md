# Freeze-Lock Status (Task 1.12)

Written 2026-08-31, at the end of Phase 1's `extension.ts` split (Tasks
1.1–1.11). Per the refactor plan's Task 1.12: document that the project's
four SHA-256 freeze locks were already stale **before this refactor touched
anything**, so a frozen-partition accuracy number in any report is not
silently re-legitimized by this work, and is not further broken by it in any
way this document doesn't call out.

**This refactor did not run any `:lock`/`:freeze`/`--freeze` script and does
not re-freeze anything below.** Doing so would silently bless whatever has
drifted since 2026-07-28, destroying the evidence of what the frozen numbers
were actually measured against. See [[vulsdetector-freeze-locks-stale]] in
this project's memory for the standing rule.

## The four scripts

| Script | npm script | Frozen at | Verifies |
|---|---|---|---|
| `scripts/freeze_accuracy_generation2_baseline.cjs` | *(none — invoke directly)* | 2026-07-28T12:45:59.123Z | Generation-1 baseline artifacts + source inputs, for the Generation-2 campaign |
| `scripts/freeze_accuracy_generation2_implementation.cjs` | `accuracy-generation2:verify-lock` | 2026-07-28T13:27:33.085Z | Generation-2 implementation source, chained to the baseline lock above |
| `scripts/freeze_accuracy_improvement_baseline.cjs` | *(none — invoke directly)* | 2026-07-28T11:40:08.663Z | Generation-1 baseline artifacts + source inputs, for the accuracy-improvement campaign |
| `scripts/freeze_accuracy_improvement_implementation.cjs` | `accuracy-improvement:verify-lock` | 2026-07-28T12:31:08.709Z | Accuracy-improvement implementation source, chained to the baseline lock above |

All four SHA-256 `src/extension.ts` as one of their tracked inputs (plus
several other `src/*.ts` analyzer files, `rules/vulsdetector-semgrep-rules-v2.yaml`,
one or two `scripts/evaluate_*.cjs` drivers, and the recorded
`evaluation/results/juliet-*.json` outputs — see each script's
`sourceBaseline`/`files` list for the exact set).

## Finding: all four locks predate Task 0.1 and were already broken then

Task 0.1 (this refactor's own starting point) captured a baseline snapshot of
`extension.ts` on **2026-08-30T09:39:07.997Z**, at git HEAD
`446ec27fc8c1d2e3585fdabcbb7251d76d89f169` (recorded in
`scripts/refactor/baseline_tests.json`):

```
lineCount:            9668
topLevelFunctionCount: 218
sha256:                c3d2f5512e3fa236e3f76ce5029b724a7db26a5285e3096e6c11537859e9b998
```

All four freeze locks were sealed a full month earlier, on **2026-07-28**,
and each recorded a *different* `extension.ts` hash than the Task 0.1
baseline above:

| Lock | Frozen at | Recorded `extension.ts` SHA-256 |
|---|---|---|
| improvement baseline | 2026-07-28T11:40:08.663Z | `ec0aa5625c0ee9ca42b4aca95ce37991ff6f28b40e1f2fe22e2f0971a642de25` |
| improvement implementation | 2026-07-28T12:31:08.709Z | `b527c8699e389f4eb833730814712d0aabcc2ec8fce2782941e25b869176b736` |
| generation2 baseline | 2026-07-28T12:45:59.123Z | `b527c8699e389f4eb833730814712d0aabcc2ec8fce2782941e25b869176b736` (same hash as the row above — the two locks were frozen 15 minutes apart with no `extension.ts` edit in between, not by any chaining relationship) |
| generation2 implementation | 2026-07-28T13:27:33.085Z | `15436f7cca4579721ba906c2ce19195193649ca998298ce7ff087ee5e015b31b` |

None of these four recorded hashes equal the Task 0.1 baseline hash
(`c3d2f551...`). Since Task 0.1 ran before any Task 1.x edit touched
`extension.ts`, this means **`extension.ts` alone was already enough to
break all four locks before this refactor's first commit** — ordinary
post-2026-07-28 development (accuracy-campaign work, bug fixes, the accuracy
work these very locks were meant to gate) had already moved the file past
what was frozen. This matches the independent finding recorded on
2026-08-29/30 (before this refactor began — see
[[vulsdetector-freeze-locks-stale]]): running the two implementation locks'
`:verify-lock` scripts against files **unmodified vs HEAD** already reported
~10 mismatches each, meaning the lock files themselves — not local edits —
were the source of the drift.

## Current state, verified directly (2026-08-31)

Re-running both implementation locks' `verify-lock` today (after Tasks
1.1–1.11) reproduces that same pre-existing drift, with `src/extension.ts`
now also mismatching for the additional, expected reason that this refactor
changed its content and line count:

```
$ npm run accuracy-generation2:verify-lock
Generation-2 implementation lock mismatch: src/adjudication.ts, src/evidenceContract.ts,
src/intervalAnalyzer.ts, src/constraintSolver.ts, src/functionSummaries.ts, src/extension.ts,
rules/vulsdetector-semgrep-rules-v2.yaml, scripts/function_summaries_test.cjs,
scripts/evaluate_juliet.cjs, scripts/evaluate_external_repositories.cjs,
evaluation/results/juliet-v2-development.json
  (11 files)

$ npm run accuracy-improvement:verify-lock
Implementation lock mismatch: src/adjudication.ts, src/evidenceContract.ts, src/compilerFacts.ts,
src/intervalAnalyzer.ts, src/extension.ts, rules/vulsdetector-semgrep-rules-v2.yaml,
scripts/evaluate_juliet.cjs, scripts/evaluate_external_repositories.cjs,
evaluation/results/juliet-development.json
  (9 files)
```

`src/adjudication.ts`, `src/evidenceContract.ts`, and `src/intervalAnalyzer.ts`
carry genuine uncommitted content differences unrelated to this refactor
(regex-escape lint fixes from a separate, in-progress line of work — not
edited by any Task 1.x step). `scripts/evaluate_external_repositories.cjs` is
similarly unrelated pre-existing dirt. None of the five new modules this
refactor created (`repoBuildCommand.ts`, `llmProviders.ts`, `calibration.ts`,
`semgrepRuleFiles.ts`, `pocGeneration.ts`) are tracked by either lock — the
locks only ever hashed `extension.ts` as one file, so code moving *within*
`extension.ts`'s originally-tracked scope doesn't add new tracked paths, it
just changes `extension.ts`'s hash, which — per the finding above — was
already certain to mismatch regardless of this refactor.

Current `extension.ts`, for the record:

```
lineCount: 6720   (was 9668 at Task 0.1)
sha256:    1916953b47b615ae5a8f9539a6d75b39cff025ebc51e2d88addbcc508ca61180
```

The two baseline-side locks (`*_baseline.cjs`) were read directly from their
lock JSON rather than re-executed this session (their verify path has no
dedicated npm script and this session did not invoke them as raw `node`
commands); their recorded `extension.ts` hashes are given in the table above
and already independently prove the pre-Task-0.1 drift claim without needing
a live re-run.

## What this means for any report

**Do not cite a frozen-partition accuracy number as "measured against the
current implementation."** As of 2026-07-28, that claim already required all
four locks to hold, and they have not held since. Any such number in an
existing report should be read as "measured against the implementation as of
whatever commit actually produced it" — traceable via `git log`, not via
these locks — until a decision is made to either re-measure the frozen
partition against current code, or explicitly re-freeze (with the staleness
this document records made visible in that decision, not silently
overwritten).

This refactor (Tasks 1.1–1.11) is a pure `extension.ts` code-motion exercise
with `verify:refactor`'s 64/66 gated-green baseline enforced after every
step; it did not change analyzer behavior on the Job 2 / soundness path (see
Task 1.13, run after this document). It adds to the freeze-lock mismatch
list for one already-mismatching file (`extension.ts`) and touches no other
locked file.
