# Extension.ts Refactor: Shared-Helper Policy and Residual Ledger

Updated: 2026-08-31 (Phase 1, Task 1.11, continuation)

This document records, per the refactor plan's Task 1.11 acceptance criterion,
every function in `src/extension.ts` that is either permanently `DEFERRED` or a
documented residual, plus the policy used to decide where a shared helper lives.
It is the audit trail a future contributor (or Task 1.13's soundness check)
should read before assuming a name still lives where an earlier task's header
comment said it would.

## The policy (plan's Task 1.11, applied in order)

1. A helper used only by code that has already moved out of `extension.ts`
   moves with it, unexported.
2. A helper used by both moved code and staying (`COUPLED`) code moves into the
   module that owns its **domain**, and `extension.ts` imports it back. It is
   never left in `extension.ts` for a clean module to import — that recouples
   the clean module and breaks its bare-node `vm` loading in the equivalence
   tests.
3. A `Finding`-shape/identity helper goes to `findingIdentity.ts` regardless of
   how many callers it has.
4. A helper used by 3+ modules across genuinely different domains, with no
   domain of its own, goes into a narrowly chartered module (hard cap: 2 such
   modules, each ≤80 lines, each opening with a one-sentence charter). This
   repo has one so far: `textNormalize.ts`.

**Exception this task surfaced**: clause 2 assumes a vscode-free owning module
exists. `getWorkspaceRelativePath` calls `vscode.workspace` directly, so it is
`COUPLED`, not `SAFE` — and `workspaceContext.ts`, the module that would
otherwise own "workspace-relative path" concerns, is deliberately vscode-free
by design (its own header says so, so it can be unit-tested without an
extension host). There is no vscode-free module for a vscode-coupled helper to
live in. It stays in `extension.ts` and stays injected into `reportRender.ts`
as a `deps.getWorkspaceRelativePath` callback — permanently, not pending a
future sweep. A `COUPLED` helper shared with a module required to stay
vscode-free is what the deps-injection seam exists for.

## Resolved this task (moved, no longer injected)

Tasks 1.9 and 1.10 left six helpers in `extension.ts`, injected as `deps` into
`patchVerify.ts` and `reportRender.ts`, specifically because no owning module
existed yet — documented at the time as a deliberate deferral to this task.
All six now have real homes and are imported directly:

| Function | New home | Consumers now importing directly |
|---|---|---|
| `comparableRuleId`, `displayRuleId`, `extractCwe`, `getRuleGuidance` | `src/ruleIdentity.ts` (new) | `patchVerify.ts`, `reportRender.ts`, `extension.ts` |
| `extractLineRangeSource` | `src/functionContext.ts` (extended) | `patchVerify.ts`, `extension.ts` |
| `normalizeConfiguredExecutable`, `checkExecutable`, `commandExists` (unexported), `findAvailableCommand`, `firstToolOutputLine`, `setupStatusPrefix`, `SetupCheckStatus`, `SetupCheckResult` | `src/toolExecution.ts` (new) | `patchVerify.ts`, `extension.ts` |
| `escapeHtml`, `getAnalyzerPathRole` | `src/reportRender.ts` (extended — their only other caller was already report-rendering code) | `extension.ts` |
| `cleanDisplayText`, `escapeRegExp`, `normalizeExpression`, `stripCommonIndent`, `normalizeNewlinesWithOffsetMap`, `rangesOverlap` | `src/textNormalize.ts` (new, policy clause 4 — domain-less text/range primitives, 70 lines, one module of the 2-module cap) | `extension.ts`, `reportRender.ts` (via `patchVerify.ts`→no, via direct import), `toolExecution.ts` |
| `makeAiTriageInput`, `expandedAiTriageInput`, `isCriticalAlertForAutoExplanation`, `isDeepAnalysisEligible`, plus unexported `contractEvidenceLines`/`pendingConditionLine` | `src/aiTriage.ts` (extended) | `extension.ts`, `reportRender.ts` |
| `currentAiTriageFingerprint` | `src/findingIdentity.ts` (extended, **not** `aiTriage.ts`) | `extension.ts` |

`currentAiTriageFingerprint` is the one case where the "obvious" home would have
created a cycle: `findingIdentity.ts` already imports `aiTriageFingerprint`/
`AiTriageInput` **from** `aiTriage.ts`. Putting the wrapper in `aiTriage.ts`
would need it to import `currentAiTriageFingerprintPure` back from
`findingIdentity.ts` — a cycle. Keeping it in `findingIdentity.ts` (which
already imports `makeAiTriageInput` from `aiTriage.ts`, and now
`extractFunctionSource` from `functionContext.ts`) preserves the existing
one-directional import graph.

As a side effect of consolidating `escapeRegExp`, three already-extracted
modules (`bmc.ts`, `lemmaVerifier.ts`, `nullDereference.ts`) each carried a
byte-identical private copy of the same 3-line function — pre-existing
duplication, unrelated to any single task. All three now import the shared
`textNormalize.ts` copy instead.

`reportRender.ts`'s `deps` object shrank from 6 injected callbacks to 1
(`getWorkspaceRelativePath`, permanently — see the exception above).
`patchVerify.ts`'s `isProvablySafeRepairRegression`, `recognizedSyntacticFixGuard`,
and `verificationToolVersion` no longer take any injected dependency at all.

## Residual: already-resolved thin wrappers (earlier tasks, unchanged)

These are 1–9 line wrappers in `extension.ts` that call a `*Pure` function
already living in its own module, injecting the handful of callbacks that
function needs from staying `COUPLED` code. The plan explicitly allows a
trivial wrapper to stay rather than forcing a further split:

- `renderFindingCard` (3 lines) → `reportRender.ts`'s `renderFindingCardPure`
- `findingToExportRow` (3 lines) → `findingExport.ts`'s `findingToExportRowPure`
- `rankFindings` (9 lines) → `findingRanking.ts`'s `rankFindingsPure`
- `buildThreatModelFallback` (3 lines) → `explanationText.ts`'s `buildThreatModelFallbackPure`

## Resolved in the Task 1.11 continuation (same day, second pass)

The semgrep rule-file community moved as one batch, plus a related cleanup the
move exposed: `sarifMapping.ts` (Task 1.3) had been injecting `extractCwe` and
`cleanDisplayText` as `deps` ever since it was first extracted, because neither
had a home yet at the time. Both now do (`ruleIdentity.ts`, `textNormalize.ts`,
this same task's first pass) — so every function in `sarifMapping.ts` now
imports them directly and the `deps` parameter is gone from all four exports
(`mapSemgrepResults`, `mapCppcheckSarifPure`, `parseCodeQLSarifPure`,
`extractCodeQLPathEvidence`/`extractSarifResultCwe`'s bare params also dropped).

| Function | New home | Consumers now importing directly |
|---|---|---|
| `resolveSemgrepResultPath` | `src/sarifMapping.ts` (extended) — its two other callers were already injected-deps callbacks into this module's own exports | `extension.ts`, `semgrepRuleFiles.ts` |
| `mapSemgrepParseErrors`, `normalizeGeneratedSemgrepRule`, `appendCustomSemgrepRule`, `readSemgrepRuleIds`, plus unexported `stripMarkdownFence`/`indentYamlBlock` | `src/semgrepRuleFiles.ts` (new) — charter: the custom-rule-file community (surface parse errors, generate/validate/append a rule, read rule ids back) | `extension.ts` |
| `scanForSecrets` | `src/secretScan.ts` (extended — its only dependency, `scanTextForSecrets`, already lived there) | `extension.ts` |

`mapCppcheckSarif`/`parseCodeQLSarif` (the two name-preserving wrappers in
`extension.ts`, kept for `integration_test.cjs`'s bundle-name binding) now call
their `Pure` counterparts with no `deps` argument at all.

A hand-transcription mistake was caught and fixed before verification: `stripMarkdownFence`
and `indentYamlBlock` were first written from memory instead of extracted, and
came out subtly wrong (a missing `\r\n` normalization step in `indentYamlBlock`,
a different fence regex in `stripMarkdownFence`). Re-extracted verbatim via the
same AST-offset method as everything else before this landed — see the
"never hand-transcribe" rule this refactor has needed since Task 1.9.

Also dropped: a stale `// Run Semgrep` comment that sat directly above
`resolveSemgrepResultPath` (not `runSemgrep`, which is unrelated code many
lines further down and stays in `extension.ts`). Confirmed via context that it
described neither function it was adjacent to; nothing nearby inherits it, so
it was deleted rather than moved.

## Resolved in the Task 1.11 continuation, second batch: PoC generation

| Function | New home | Consumers now importing directly |
|---|---|---|
| `buildTemplatePoc`, `buildPocHeader`, plus unexported `getPocCweKey` | `src/pocGeneration.ts` (new) — charter: deterministic PoC template text generation, no compilation/execution (that stays COUPLED in `extension.ts`) | `extension.ts` |
| `sanitizePocComment` | `src/pocGeneration.ts` (new) | `extension.ts`, `explanationText.ts` |

`sanitizePocComment` was also an injected `deps` callback into
`explanationText.ts`'s `buildThreatModelFallbackPure` (Task 1.6), for the same
reason as the `sarifMapping.ts` cleanup above: no home existed yet. It does
now, so `explanationText.ts` imports it directly and its `deps` object shrank
to just `countBy` (still injected -- also called from `buildScanDashboard`,
which stays in `extension.ts` for this task).

Verified byte-for-byte against the AST-extracted source before deletion (all
four bodies), after the `stripMarkdownFence`/`indentYamlBlock` transcription
mistake in the batch above made hand-typing this batch's text an unacceptable
risk on its own.

## Resolved in the Task 1.11 continuation, third batch: ranking, dashboard, dedup

This batch merged two residual-table communities that turned out to be one:
"Finding ranking/dashboard" and "Memory-overflow heuristics" -- the latter is
`isHighConfidenceFinding`'s own private implementation (8 helper functions,
contiguous with it in the source, zero callers outside that one function), so
moving `isHighConfidenceFinding` without them would have left it splitting its
own dependency graph across two files for no reason.

| Function | New home | Consumers now importing directly |
|---|---|---|
| `diagnosticFindingKey`, `isEquivalentFinding`, `choosePreferredFinding` | `src/findingIdentity.ts` (extended, policy clause 3 -- Finding-identity/dedup shape regardless of caller count) | `extension.ts` |
| `reviewQueueForOutcome`, `buildRankingEvidenceLedger`, `isHighConfidenceFinding` (+ 8 unexported memory-overflow-heuristic helpers private to it), `getEvidenceRankingLabel`, `sortDashboardItems`, `countBy` | `src/findingRanking.ts` (extended -- these are literally what `rankFindingsPure` already called through `deps`) | `extension.ts` |

Same stale-injection pattern as the two batches above: `reviewQueueForOutcome`,
`buildRankingEvidenceLedger`, `isHighConfidenceFinding`, and `displayRuleId`
were `deps` on `rankFindingsPure` since Task 1.5, because none had a home yet
and a second call site (an unrelated on-demand CodeQL re-adjudication path)
also needed them directly. All four now have homes (the first three moved into
`findingRanking.ts` itself; `displayRuleId` already lived in `ruleIdentity.ts`),
so `rankFindingsPure`'s `deps` shrank to just `configuredDataModel` -- the one
member that is genuinely `COUPLED` (`vscode.workspace.getConfiguration`) and
stays permanently injected, same exception shape as `reportRender.ts`'s
`getWorkspaceRelativePath`.

All 17 bodies verified byte-for-byte against the AST-extracted source via an
automated diff before deletion (not eyeballed) -- the same safeguard the PoC
batch used, now applied by default rather than only after a mistake.

One `verify:refactor` run in this batch flagged `integration_test.cjs` as a
regression; a bare re-run of that script alone passed, and a full gate re-run
came back at the identical 64/66 baseline. Treated as env/build-race flake
(esbuild's watch mode logged three separate "build started/finished" pairs;
the test suite can start against a `dist/extension.js` mid-rebuild), not
attributed to this batch, per the standing rule to verify rather than assume
either way.

## Resolved in the Task 1.11 continuation, fourth batch: report/dashboard rendering

| Function | New home | Consumers now importing directly |
|---|---|---|
| `renderDashboardList`, `renderSummaryBreakdown`, `renderTriageToolbar` | `src/reportRender.ts` (extended) | `extension.ts` |
| `renderCoverageWarning` | `src/reportRender.ts` (extended) — only caller is `renderSummaryBreakdown`, moved together, so no direct import needed in `extension.ts` | `reportRender.ts` internally |

None of the four were injected or bound by name in any test, so this was a
plain move with no wrapper. Verified byte-for-byte against the AST-extracted
source (one mismatch caught: a hand-retyped blank line inside
`renderSummaryBreakdown` had lost 4 trailing spaces the original source
carried -- fixed by substituting the exact dump text rather than the typed
version, before it reached verification).

## Resolved in the Task 1.11 continuation, 5th batch (Repo/build-command construction)

Moved to new `src/repoBuildCommand.ts`: `quoteCmdArg`, `quotePowerShellSingle`,
`getDefaultRepoBuildCommand`, `getCompilableCppSources`, `getHeaderSources`,
`createHeaderOnlyCodeQLStubs`, `isSupportedSourceFile`, `shouldSkipRepoFile`,
`isRepoTestOrDemoFile` — a self-contained community with one internal
dependency out (`findAvailableCommand`, imported from `./toolExecution`) and
no cross-community pulls. All 9 callers remaining in `extension.ts`
(`findRepoSourceFiles`, `createAutoRepoCodeQLBuildCommand`, and several direct
call sites) are `COUPLED` (vscode-touching) and import the moved functions
back, per the standing policy.

`shouldSkipRepoFile` is bound by exact bundle name in
`scripts/smoke_test.cjs` (`api.shouldSkipRepoFile(vendorFile)`); since the
whole function moved with no same-named wrapper left in `extension.ts`, this
is a plain move with no collision risk, consistent with every other bound
name handled this segment. `findAvailableCommand` dropped from
`extension.ts`'s `./toolExecution` import as dead (its only caller,
`getDefaultRepoBuildCommand`, moved with it).

Verified byte-exact against the AST-extracted source before deletion (all 9
matched on the first attempt — no hand-transcription errors this batch).
Bundle-collision check: exactly 1 match per name in `dist/extension.js`
(`out/extension.js` shows 0, expected since `tsc --outDir out` compiles each
file separately and these functions no longer live in `extension.ts`).
`verify:refactor` gate: 64/66 gated-green, identical baseline.

## Resolved in the Task 1.11 continuation, 6th batch (LLM-provider error/response handling)

Moved to new `src/llmProviders.ts`: `cloneExplainerOutput`, `stripCachedMarker`,
`normalizeCachedExplainerOutput`, `markExplanationFromCache`,
`isGroqRateLimitError`, `groqRetryDelayMs`, `delay`, `isGeminiRateLimitError`,
`summarizeProviderError`, `ollamaCreateHint`, `summarizeOllamaHttpError`,
`fetchWithTimeout`, `getOllamaTagsUrl`, `isLoopbackHostname`,
`hasOllamaModel`. Chosen over extending `explanationText.ts`: despite the
residual table's original grouping, the ExplainerOutput cache-marker helpers
(`cloneExplainerOutput`/`stripCachedMarker`/`normalizeCachedExplainerOutput`/
`markExplanationFromCache`) and the Groq/Gemini/Ollama HTTP/rate-limit
plumbing are a genuinely different domain from `explanationText.ts`'s
deterministic-text-generation charter (same "route by actual semantic shape,
not the table's grouping" call made for `findingIdentity.ts` in an earlier
batch) — network/provider-error handling has no meaningful overlap with rule
text templates.

`EXPLAINER_MODEL` moved with the batch even though it isn't itself one of the
15 functions: `ollamaCreateHint` is the only *moving* function that reads it,
and as a plain immutable string with no vscode reach it belongs in the
provider-configuration domain, not left behind in `extension.ts` for a clean
module to import back. `extension.ts`'s ~18 other (COUPLED, config-resolution)
call sites now import it back. `DEFAULT_GROQ_EXPLAINER_MODEL` and
`DEFAULT_GEMINI_EXPLAINER_MODEL` stayed in `extension.ts` — no moved function
reads them.

`isGroqRateLimitError`, `isGeminiRateLimitError`, `groqRetryDelayMs`, and
`summarizeProviderError` are bound by exact name in
`scripts/integration_test.cjs`'s `module.exports.__test = {...}` block; since
the whole function moved with no same-named wrapper left in `extension.ts`,
importing the name back was sufficient (the appended `__test` text still
resolves the identifier through the bundle's top-level scope) — same pattern
as every prior bound-name move this segment. Two names
(`stripCachedMarker`, `isGeminiRateLimitError`) came out of the initial
`extension.ts` import list as dead after lint — used only internally by other
moved functions, with no direct caller remaining in `extension.ts` itself.

Verified byte-exact against the AST-extracted source before deletion (all 15
matched on the first attempt). Bundle-collision check: exactly 1 match per
name in `dist/extension.js`. `verify:refactor` gate: 64/66 gated-green,
identical baseline.

## Resolved in the Task 1.11 continuation, 7th batch (Calibration)

Moved to new `src/calibration.ts`: `readCalibrationJsonl`,
`calibrationReviewPath`, `calibrationPacketDocument`, `cohenKappa`. None
bound by name in any test script — a plain move, no wrapper. Type
dependencies: `calibrationPacketDocument` needs `CalibrationPacket`,
`cohenKappa` needs `CalibrationDecision`, both already exported from
`findingTypes.ts`; `readCalibrationJsonl` is fully generic (`<T>`) and needed
no type import. The still-local `CalibrationReview` interface in
`extension.ts` is never referenced inside any of the four bodies, so it
stayed put untouched. The three COUPLED callers left behind
(`openCalibrationPacket`, `reviewCalibrationBatch`,
`generateCalibrationAgreementReport`) import the four back.

Verified byte-exact before deletion (all 4 matched on the first attempt).
Bundle-collision check: exactly 1 match per name in `dist/extension.js`.
`verify:refactor` gate: 64/66 gated-green, identical baseline.

Re-running `audit_free_vars.mjs` after this batch surfaced that 6 of the
remaining 10 `SAFE`-classified functions (`mapCppcheckSarif`,
`parseCodeQLSarif`, `rankFindings`, `buildThreatModelFallback`,
`findingToExportRow`, `renderFindingCard`) are not sweep candidates at all --
they are the already-documented permanent bound-name wrappers (see "The
policy" above) that the audit script's vscode-reach heuristic cannot
distinguish from genuinely movable code. The real residual is the 4 rows
below, exactly matching this table's own pre-batch estimate (29 + 22 = 51
lines against the 4 non-wrapper `SAFE` functions actually left).

## Resolved in the Task 1.11 continuation, 8th (final) batch (Threat-model report)

Moved `buildThreatModelReportDocument` into `explanationText.ts`, directly
after `buildThreatModelFallbackPure` as this table proposed. Bound by exact
name in `scripts/smoke_test.cjs`'s `__test` block
(`api.buildThreatModelReportDocument(...)`); the whole function moved with no
wrapper left behind (unlike `buildThreatModelFallback`, which keeps a
permanent same-named wrapper for its five-argument original signature — this
function's signature was unchanged, so a plain move sufficed). Fully
self-contained: no free-variable dependencies beyond its own parameters, no
type imports needed.

Verified byte-exact before deletion (matched on the first attempt). Bundle-
collision check: exactly 1 match in `dist/extension.js`. `verify:refactor`
gate: 64/66 gated-green, identical baseline, `smoke_test.cjs` (the binding
consumer) passing.

## Task 1.11 residual sweep: complete

`audit_free_vars.mjs` now reports 9 `SAFE` functions (40 lines) in
`extension.ts`. All 9 are out of scope for further moves:

- 6 are the permanent bound-name wrappers documented under "The policy"
  above (`mapCppcheckSarif`, `parseCodeQLSarif`, `rankFindings`,
  `buildThreatModelFallback`, `findingToExportRow`, `renderFindingCard`) —
  the audit script's vscode-reach heuristic cannot distinguish these from
  genuinely movable code, but they must keep their exact top-level names for
  test bindings and therefore stay in `extension.ts` by design.
- 3 are the documented trivial residual (`createTimestampedReportPath` 11
  lines, `sourceAtFinding` 10 lines, `deactivate` 1 line) — each a leaf with
  no sibling community, not worth a module.

Every community with a genuine target module has been moved. Starting count
at the top of this continuation (first batch of this segment): 71 `SAFE`
functions, 918 lines. Ending count: 9 `SAFE` functions, 40 lines, none of
them movable. Task 1.11 is complete to its acceptance criterion, including
the full residual sweep — not just the originally-scoped 6
injected-`deps` violations.

## Task 1.12: source-scanning tests repaired; freeze staleness documented

`scripts/report_panel_filter_test.cjs` was the one script this refactor found
still doing live source-text extraction from `extension.ts` at test-run time
(slicing out the inline webview `initTriage` function to execute against a
DOM shim — see its header comment for why this is necessary at all). It now
searches every `src/**/*.ts` file rather than only `extension.ts`, asserts
the anchor is found in *exactly one* file (not "at least one" — a second
copy would be a silent duplication bug, not a success), and fails loudly
either way: demonstrated empirically against both an empty file set and a
file set containing no match, both exit non-zero.
`scripts/parse_error_surfacing_test.cjs` hand-mirrors `mapSemgrepParseErrors`
rather than reading source text at all (its header explained why: importing
`extension.ts` used to pull in `vscode`); that header is now updated to note
the function is exported and vscode-free in `semgrepRuleFiles.ts` as of this
sweep, with converting the hand-mirror into a live import flagged as
follow-up (Phase 2 territory — replacing a byte-identity guarantee with a
behavioral one, not this task's scope).

`docs/FREEZE_STATUS.md` documents the 4 freeze-lock scripts: all four were
already stale a full month before this refactor's Task 0.1 baseline was even
captured (frozen 2026-07-28 against an `extension.ts` hash that already
didn't match the 2026-08-30 baseline), independently confirming the prior
session's [[vulsdetector-freeze-locks-stale]] finding. No `:lock`/`--freeze`
script was run or modified.

`verify:refactor` gate: 64/66 gated-green, identical baseline. Task 1.12
acceptance criteria met: both scripts green, both demonstrably red on
zero-match input, `FREEZE_STATUS.md` written, no freeze script modified.

## Task 1.13: soundness re-confirmation

"The existing soundness / unsafe-refutation gate" is
`scripts/soundness_audit.cjs` (`npm run soundness:audit`) — the mutation
audit that takes every case the analyzer correctly refutes, changes exactly
one property it might be ignoring, and requires the refutation to disappear
(or, for a `hold-refutation` operator, requires it to survive). Its own
header calls it "the audit," and it is what the plan's own risk-mitigation
line for Tasks 1.8–1.11 ("Grep for adjudication identifiers before each
move... Task 1.13 re-runs the audit") points at.

Last recorded pre-refactor run: `evaluation/results/soundness-audit.json`,
generated 2026-08-27T11:17:51.843Z — `held: 137, soundnessFailures: 0,
recallRegressions: 0, notApplicable: 1117, baseRegressions: 0`. Re-run today
(2026-08-31, after Tasks 1.1–1.12):

```
137 held, 86 counter-fixture(s), 0 unsafe refutation(s),
0 recall regression(s), 1117 not applicable, 0 base regression(s)
```

Identical on every field — not merely "similar." The regenerated
`soundness-audit.json` differs from the pre-refactor working-tree copy by
exactly one line (`generatedAt`); the full 1254-cell result matrix is
byte-identical. It is also identical to the *committed* `HEAD` copy from
2026-08-13, meaning this gate has held steady across a span far longer than
this refactor, not just across it.

`scripts/soundness_audit.cjs` imports only `out/adjudication.js`,
`out/evidenceContract.js`, `out/bmc.js`, and `out/workspaceContext.js` — none
of which any Task 1.x step touched (all four are explicitly out of scope per
the plan's global constraints). As a second, independent check per the
plan's own suggested mitigation, every module this sweep created or extended
(`repoBuildCommand.ts`, `llmProviders.ts`, `calibration.ts`,
`semgrepRuleFiles.ts`, `pocGeneration.ts`, `sarifMapping.ts`,
`explanationText.ts`, `findingIdentity.ts`, `findingRanking.ts`,
`reportRender.ts`) was grepped for imports of any Job-2/adjudication file.
One hit: `findingRanking.ts` imports `adjudicateAlert` /
`buildVulnerabilityEvidenceContract` / `EvidencePacket` /
`EvidenceContractOutcome` — but that file is untracked (`git status` shows
`??`, not a diff against `HEAD`) and predates this session entirely (Task
1.5); `git diff` against `HEAD` (which has no copy of the file at all) shows
these import lines were not touched by any edit in this sweep, and
`rankFindingsPure`'s whole job is to consume adjudication results to rank
findings — this is the pre-existing, already-reviewed design, not new
coupling introduced by Task 1.11's moves.

Acceptance criteria met: confirmed unsafe refutations unchanged at 0;
decisive counts (`held: 137`) identical; no delta, so no bisection needed.
`guard_scope.mjs` (no-flag run): 0 newly-changed files — the regenerated
`soundness-audit.json` was already part of the tracked pre-existing dirty
set. **Phase 1 of the `extension.ts` refactor plan is complete.**

## Permanent (not part of the sweep)

- `getCustomCodeQLPackPath` (6 lines) — `DEFERRED`: closes over the
  module-level mutable `extensionContext`, set once in `activate()`. This can
  never move without threading `extensionContext` through as a parameter,
  which is out of scope for a behavior-preserving Phase 1 move.
- `getWorkspaceRelativePath` — see "The policy" above. Stays `COUPLED` in
  `extension.ts`, permanently injected into `reportRender.ts`.

## Task 2.1: identity, dedup, and SARIF-mapping tests

Phase 2's first task. Its own acceptance criteria call for two new test
files under `test/*.test.cjs`; that path does not match anything
`verify:refactor`'s gate recognizes -- `scripts/refactor/baseline_tests.mjs`'s
`listTestScripts()` globs exactly `scripts/*_test.cjs`, and nothing else is
ever run or hashed. Followed the real, working convention instead:
`scripts/finding_identity_test.cjs` and `scripts/sarif_mapping_test.cjs`,
consistent with Phase 2's own stated goal ("matching the existing
convention"). Both load their module under test with a plain `require()`
against the `tsc` output in `out/` -- no vm sandbox, no vscode mock needed,
because `src/findingIdentity.ts` and `src/sarifMapping.ts` have no
`import * as vscode`.

**`deduplicateFindings` itself is not under test.** It lives in
`extension.ts` and is transitively `COUPLED` to vscode via
`findingIdentityInput` (`vscode.workspace.getWorkspaceFolder`). What Task
1.11 already exported and left vscode-free are its two decision primitives,
`isEquivalentFinding` and `choosePreferredFinding`; `finding_identity_test.cjs`
drives those directly, including a "5 findings, 2 known-duplicate pairs -> 3
clusters" reduction built from a small in-test loop that mirrors
`deduplicateFindings`' own shape (first-match merge) without needing vscode.

Fixtures live under `scripts/fixtures/sarif/`. `semgrep-overflow.json` and
`cppcheck-overflow.json` are **real tool output** -- captured by running the
exact production CLI invocations `extension.ts` uses (`semgrep --config
rules/vulsdetector-semgrep-rules-v2.yaml --json` and `cppcheck
--output-format=sarif --enable=warning --inconclusive --check-level=normal
--inline-suppr --quiet`) against the repo's existing
`scripts/fixtures/overflow.c`, then trimmed to the fields the mappers
actually read. `codeql-overflow.json` is **hand-authored**: a real `codeql
database create`+`analyze` cycle takes several minutes and Task 2.1's steps
name only Cppcheck and Semgrep fixtures explicitly, so a hand-authored SARIF
2.1.0 document (documented as such in the test file's header) keeps this
proportionate while still exercising `parseCodeQLSarifPure` /
`extractCodeQLPathEvidence` / `extractSarifResultCwe` -- leaving those three
functions fully untested would have undercut Task 1.3's retroactive-audit
framing. The fixture carries two results: one with a genuine 2-node
`codeFlow` (exercises path-evidence extraction and `allowedFiles`
filtering), one with only a 1-node `codeFlow` and no CWE tag (exercises the
below-threshold and `CWE-unknown` fallback paths).

Every field is asserted with its own `check()` call so a single-field
mutation breaks exactly one test, not a whole `deepStrictEqual` block.
Verified this empirically rather than just by construction: copied
`out/sarifMapping.js`, mutated the `mapSemgrepResults` `confidence` field to
a literal `'MUTATED'` string, ran the real `sarif_mapping_test.cjs` against
the mutated compiled output — 27/28 checks still passed, exactly the
"confidence is read from extra.metadata.confidence" check failed — then
restored the original file and confirmed it was byte-identical to the
pre-mutation copy.

Both new scripts pass on their own (27 and 28 checks respectively, all
independently-derived expected values, not tautological echoes of current
output — e.g. the Cppcheck fixture's `CWE-788` was predicted by reading
`ruleIdentity.ts`'s `extractCwe` regex against the real SARIF tag text
before ever running the mapper) and the full `verify:refactor` gate:
66/68 green (66 gated, same 2 named env-flaky exclusions), adopted into
`scripts/refactor/baseline_tests.json` via `--write` and folded into
`scripts/refactor/scope_baseline.json` via `guard_scope.mjs --write`.

**Concurrent-edit note:** while this task was in progress, the previously
spawned background chip (`task_8ae95dea`, from the Task 1.11 residual sweep)
was started by the user in a separate session against this same working
tree. It converted `scripts/parse_error_surfacing_test.cjs`'s hand-mirrored
`mapSemgrepParseErrors` to a live `require('../out/semgrepRuleFiles.js')`
import and added a `compile-tests` prerequisite to `package.json`'s
`parse-errors:test` script. Checked both diffs directly (`git diff --
package.json scripts/parse_error_surfacing_test.cjs`) after the fact: clean,
well-formed edits, no merge-conflict markers, no interleaving corruption from
the two sessions writing concurrently. The `baseline_tests.json --write` run
above ran after that edit landed and picked it up along with this task's two
new scripts in one consistent write -- the other session correctly did not
run `--write` itself, avoiding a double-write race.

## Task 2.2: finding-export tests

`scripts/finding_export_test.cjs` (18 checks) against `out/findingExport.js`,
same `require()`-against-`tsc`-output convention as Task 2.1 (`findingExport.ts`
has no `import * as vscode`). Covers `findingToExportRowPure`,
`findingsToCsv`, and `findingsToMarkdown`.

`findingsToCsv` and `findingsToMarkdown` both inject their shared helpers
(`cleanDisplayText`, `getWorkspaceRelativePath`, `displayRuleId`,
`formatAnalyzerPathInline`, `buildScanDashboard`, etc.) rather than reaching
for them directly, so the test both `require()`s the real compiled module
and controls exactly what its dependencies return -- e.g. passing
`cleanDisplayText: v => v` to isolate `csvCell`'s own quote/newline escaping
from `cleanDisplayText`'s separate text-cleaning behavior.

Two bugs found and fixed while writing the test, both in the test's own
fixtures/assumptions, not the source: a hardcoded expected column count (90)
that didn't match the real header's column count, fixed by computing
`columnCount` dynamically instead of hardcoding it; and a markdown
header-counts fixture missing the required `claim` sub-object on
`evidenceContract` -- the source reads `finding.evidenceContract?.claim.property`,
where the optional-chain only guards `evidenceContract` itself, not `claim`,
so an `evidenceContract` present without a `claim` throws. Fixed by building
a full minimal `claim`/`coverage` object per the real
`VulnerabilityEvidenceContract`/`VulnerabilityClaim` interfaces
(`src/evidenceContract.ts`).

Mutation-demonstrated on a single row-mapper field
(`adjudicationScore: finding.adjudicationScore ?? ''`, changed to use `||`)
rather than on `csvCell`'s shared escaping logic -- mutating the shared
escaping function first was tried and broke 2 tests, not 1 (every
quote-related CSV check depends on it), which is the wrong kind of target for
this demonstration; a narrow single-purpose field is the correct target, and
mutating it broke exactly 1/18 checks. Restored and confirmed byte-identical.

Full gate: adopted alongside Task 2.1's already-green baseline, no new
regressions.

## Task 2.3: finding-ranking and patch-verify tests

Two new scripts, both `require()`-against-`tsc`-output, no vscode reach in
either source file:

- `scripts/finding_ranking_test.cjs` (39 checks) against
  `out/findingRanking.js`. **`rankFindingsPure` itself is out of scope**, for
  the same reason `deduplicateFindings` was excluded in Task 2.1: it imports
  `adjudicateAlert` and `buildVulnerabilityEvidenceContract` directly (not
  injected), and Job 2 adjudication/soundness logic is off-limits for these
  Phase 2 tasks per the plan's global constraints. Its genuinely
  self-contained siblings -- `priorityScoreForFinding`, `sortDashboardItems`,
  `countBy`, and the rest of the ranking/dashboard helpers -- are tested
  directly instead, with an explicit code comment explaining the exclusion.
  One bug: an ordering-test's expected array was wrong
  (`['a','z','b','a']`, assuming within-group input order survives the sort)
  -- corrected to `['a','z','a','b']` once re-derived from the source: count
  is the primary descending sort key, so both count-3 items precede both
  count-1 items, and only within a count-group does label sort ascending.
  Mutation-demonstrated on `priorityScoreForFinding`'s `invariantBoost`
  constant (`0.08` -> `0.5`): exactly 1/39 broke.

- `scripts/patch_verify_test.cjs` (33 checks) against `out/patchVerify.js`,
  using the real `scripts/fixtures/overflow.c` and real subprocess calls
  (`powershell.exe`, `node --version`) for `runConfiguredRepairReplay` and
  `verificationToolVersion`, matching `smoke_test.cjs`'s existing convention
  of exercising real tools rather than mocking `child_process`. Two issues
  found:
  1. A CRLF/LF fixture mismatch in a `buildPatchedSourceForVerification`
     test -- the checked-out fixture is CRLF but the function normalizes to
     LF internally before splicing. Fixed in the test by normalizing the
     test's own `fixtureSource` up front, with a comment explaining why.
  2. **A real, independently-confirmed source bug**, left unfixed and
     characterized instead: `cleanReplacementCode`'s fence-tag regex
     `/^```(?:c|cpp|c\+\+)?\s*([\s\S]*?)\s*```$/i` never actually tries the
     `cpp`/`c++` alternatives, because JS regex alternation is
     first-match-not-longest-match and the bare `c` alternative already lets
     the rest of the pattern succeed on any of `c`/`cpp`/`c++`-tagged fences.
     Confirmed independently via a standalone `node -e` regex test outside
     the compiled module (not just "the test disagreed with the source").
     Per the established methodology, this is a real bug outside a
     test-writing task's scope: not silently patched into the test's
     expectations, not fixed in `patchVerify.ts` either. Characterized
     accurately with detailed in-test comments, and flagged separately via
     `mcp__ccd_session__spawn_task` (`task_e351d3f3`, "Fix cpp/c++ fence-tag
     regex bug in cleanReplacementCode", with full repro and fix guidance
     referencing `src/patchVerify.ts:196-208`) for the user to action later.
  Mutation-demonstrated on `compactCode`'s whitespace-collapsing regex:
  exactly 1/33 broke.

Both scripts pass on their own and against the full gate. Adopted together
with Task 2.4's three scripts in one combined `baseline_tests.mjs --write` +
`guard_scope.mjs --write` cycle rather than a separate one -- see the Task
2.4 section below for the final counts (72/74 gated green, 1006 scope files)
(1002 scope files) and `guard_scope.mjs --write`.

## Task 2.4: secret-scan, explanation-text, and report-render tests

Three new scripts, closing out Phase 2. All three
`require()`-against-`tsc`-output, no vscode reach in any of the three source
files:

- `scripts/secret_scan_test.cjs` against `out/secretScan.js`. Fully
  self-contained (`scanTextForSecrets` takes no injected deps).
  `scanForSecrets` (a thin `fs.readFileSync` wrapper) is tested against a
  real temporary file written to `os.tmpdir()`, both for the success path
  and for the real-ENOENT rethrow path, rather than mocking `fs`.
  One real test-premise bug caught and fixed here, not a source bug: a
  credential-context fixture used `setAuthorization(...)`, assuming the
  source's `\b(...|authorization|...)\b` regex would still match
  "Authorization" inside the camelCase run-on. It does not -- `\b` only
  matches at a transition between a word character and a non-word character,
  and every character on both sides of "Authorization" inside
  "setAuthorization" is a word character, so there is no boundary there at
  all. Re-derived and fixed by using a quoted header name instead
  (`"Authorization"`), where the surrounding quote characters give a real
  boundary. A second, related miscalibration surfaced while fixing the
  first: several high-entropy fixture values were assumed to be "clearly
  high-entropy" without checking the actual threshold math. The entropy
  formula's ceiling for a string of N all-distinct characters is
  `log2(N)` -- `log2(22) = 4.459` and the source's threshold is `entropy >
  4.5`, so even a 22-character, zero-repeated-character string cannot pass
  it; a 23-character all-distinct value (`log2(23) = 4.524`) is the shortest
  fixture that actually clears the threshold. Recomputed and replaced the
  affected fixtures with a real 23-distinct-character value rather than
  eyeballing "looks random enough". Mutation-demonstrated on the
  `hardcoded-aws-key` ruleId literal: exactly 1 check broke.

- `scripts/explanation_text_test.cjs` against `out/explanationText.js`.
  Covers all 5 `getRuleBasedExplanation` branches plus the
  no-match-returns-null case, `buildThreatModelFallbackPure` (deps:
  `{countBy}`, injected with the REAL `countBy` from
  `out/findingRanking.js` for genuine cross-module integration rather than a
  synthetic stand-in, since `findingRanking.ts` is already independently
  covered by `finding_ranking_test.cjs`), and
  `buildThreatModelReportDocument`'s metadata header and `usedFallback`
  generator-label override. No bugs found; all checks passed against their
  independently-derived expected values on the first run. Mutation
  demonstration needed a second attempt: the first target
  (`MAX_RECORD_SIZE`, a string literal duplicated across two
  `getRuleBasedExplanation` branches) broke 2 checks, not 1, so it was
  rejected as too broad; the correct target was a single-branch-only
  literal (the CWE-415 fix suggestion's `doubleFreeExample` function name).
  Even that needed a second try: renaming it to `doubleFreeExampleMutated`
  left the check passing, because the test's own assertion is a substring
  `includes()` check and the original name is still a substring of the
  mutated one. Renamed to a name that shares no substring instead
  (`doubleFreeDemo`); that broke exactly 1/N checks as intended.

- `scripts/report_render_test.cjs` against `out/reportRender.js` -- the
  largest vscode-free body in the file (431 lines). Covers `escapeHtml`,
  `getAnalyzerPathRole`, `renderDashboardList`, `renderSummaryBreakdown`,
  `renderCoverageWarning`, `renderTriageToolbar` (all no-dependency pure
  functions), and `renderFindingCardPure` (deps:
  `{getWorkspaceRelativePath}`, the one genuinely vscode-COUPLED dependency
  the module keeps, per its own header comment). No DOM/browser execution
  is used for `renderFindingCardPure` -- it returns a template-literal HTML
  string with no client-side script to execute, so string/regex assertions
  on the returned markup are the correct and sufficient tool here (the same
  approach the existing `report_finding_card_test.cjs` /
  `report_worklist_test.cjs` already use for the same reason, and the
  Browser pane cannot load `localhost`/`file://` webview content anyway).
  Prioritized XSS-escaping correctness (a raw `<img onerror=...>` payload
  must never survive unescaped into the output), `data-category`
  derivation from `evidenceContract.outcome`/`condition` independent of
  `f.explanation` (confirmed by reading the source: `filterCategory` and the
  `card`/`vulnerable`/`unresolved` CSS class come from two genuinely
  separate computations, not one), and the apply-fix button's
  all-of-five-conditions gating (`patchId`, `verification.status`,
  `syntaxStatus`, `scannerStatus`, and `certificate` all present and
  passed). Four checks initially failed with `Cannot read properties of
  undefined` -- all from the same root cause as Task 2.2's `claim` bug: test
  fixtures set a bare `{ outcome: '...' }` for `evidenceContract` (or a
  bare `{ id, toolVersions, coverage }` for `certificate`), but
  `renderFindingCardPure`'s `contractEvidence`/`certificateEvidence` blocks
  read every field of the full `VulnerabilityEvidenceContract` /
  `VerificationCertificate` interfaces (`src/evidenceContract.ts`,
  `src/findingTypes.ts`) unconditionally once the parent object is present.
  Fixed by adding `contract(overrides)` and `certificate(overrides)` fixture
  builders that fill every required field with a realistic default.
  Mutation-demonstrated on `renderTriageToolbar`'s `changed === undefined`
  guard (mutated to the falsy check `!changed`, which also treats `changed
  === 0` as absent): exactly 1/N checks broke (the `changed=0` case, which
  is specifically testing that 0 is a real answer and must still render).

Phase 2 complete. Full gate: all five Task 2.3/2.4 scripts (`patch_verify_test.cjs`,
`finding_ranking_test.cjs`, `secret_scan_test.cjs`, `explanation_text_test.cjs`,
`report_render_test.cjs`) adopted together via one `baseline_tests.mjs --write`
+ `guard_scope.mjs --write` cycle: 72/74 green (72 gated, 0 env-flaky-passing;
the 2 red are the same named env-flaky exclusions, `dynamic_test.cjs` and
`vsix_smoke_test.cjs`), 1006 scope files.

## Task 3.1: Phase 3 entry gate

Six preconditions, each checked with fresh evidence rather than the running
memory of what earlier tasks reported:

1. **Every module from Tasks 1.1-1.10 has ≥1 green test.** Checking this
   found a real gap: `src/functionContext.ts` (Task 1.8's module -- 5 exported
   functions, 89 lines) had **no test script importing `out/functionContext.js`
   anywhere in the gated set** -- it was never in Phase 2's own priority list
   (Tasks 2.1-2.4 named 8 modules; `functionContext` and `diffScope` were not
   among them, and `diffScope.ts` already had a pre-existing test from before
   this refactor). Closed before treating this precondition as satisfied:
   wrote `scripts/function_context_test.cjs` (21 checks, real fixture +
   real temp files, independently-derived expected values -- e.g. the
   single-function fixture's expected span was traced by hand against
   `extractEnclosingFunctionSource`'s brace-depth algorithm in
   `adjudication.ts` before ever running the test). All 21 passed on first
   run. One branch of `getReplacementFunctionWarning` ("does not contain a
   complete replacement") is characterized in a comment as structurally
   unreachable rather than forced with a contrived fixture: its guard regex
   is a strict superset of what `extractFunctionName` already required to
   produce the name being checked, so if that name exists, the guard regex
   cannot fail. Not a bug (nothing produces a wrong verdict), just dead
   defensive code -- noted, not flagged as a follow-up.
   `extractFunctionSource`/`extractFunctionContext` call into
   `adjudication.ts`'s pure text-slicing helpers
   (`extractEnclosingFunctionSource`/`extractEnclosingFunctionContext` --
   confirmed by `functionContext.ts`'s own header comment: zero
   `sound|refute|judge|adjudicat` hits across all 4 original bodies); this
   is read-only use of an off-limits module, the same pattern
   `context_resolution_test.cjs` and `workspace_context_test.cjs` already
   use, not an edit to it. Mutation-demonstrated on a single message-string
   literal: exactly 1/21 broke. All 10 modules now confirmed:
   `findingIdentity`, `diffScope`, `sarifMapping`, `findingExport`,
   `findingRanking`, `explanationText`, `secretScan`, `functionContext`,
   `patchVerify`, `reportRender`.
2. **The four highest-value modules have table-driven tests with edge
   cases.** `findingIdentity` (27 checks), `sarifMapping` (28 checks),
   `findingExport` (18 checks), `patchVerify` (33 checks) -- all from
   Phase 2, all covering escaping/CRLF/empty-input/malformed-input edges.
3. **`verify:refactor` baseline updated and green on a fresh run.** Re-ran
   after adding `function_context_test.cjs`: 73/75 green (73 gated, same 2
   named env-flaky exclusions), adopted via `baseline_tests.mjs --write` +
   `guard_scope.mjs --write` (1007 scope files).
4. **Task 1.13 soundness numbers unchanged.** Re-ran `npm run
   soundness:audit` fresh (not trusted from memory): `137 held, 86
   counter-fixture(s), 0 unsafe refutation(s), 0 recall regression(s), 1117
   not applicable, 0 base regression(s)` -- identical on every field to the
   number recorded after Task 1.13. This re-run mattered: `git diff`
   against `HEAD` showed uncommitted, pre-existing lint-only changes in
   `adjudication.ts`, `bmc.ts`, and `evidenceContract.ts` (regex
   character-class de-escaping, unused-import/param removal, non-null-
   assertion removal, an `escapeRegExp` relocation to `textNormalize.ts` --
   no behavioral difference visible on inspection, and none of it related
   to any Task 1.x move). Rather than eyeball those diffs as "obviously
   inert," the audit was actually re-run against the current working tree;
   it settled the question with a real result instead of a read.
5. **Freeze staleness triaged as its own report.** `docs/FREEZE_STATUS.md`
   exists (Task 1.12).
6. **Zero SAFE functions over 60 lines remain in `extension.ts`.** Re-ran
   `node scripts/refactor/audit_free_vars.mjs` fresh (the committed
   `extractable.json` was from 2026-08-31, before this session's work; ran
   it again rather than trusting the file was still current): `SAFE: 9 fns,
   40 lines` total across all 9 -- every one is a thin re-export/wrapper
   shim (`mapCppcheckSarif` 3 lines, `renderFindingCard` 3 lines,
   `deactivate` 1 line, etc.), none anywhere near 60.

All six preconditions satisfied with linked, freshly-generated evidence.

The user was asked how to handle the tag, given nothing had been committed
across this entire multi-session effort; they chose to commit the
accumulated Phase 0-2 work first. Four commits landed
(guardrail tooling, the Phase 1 extraction, Phase 2's behavioral tests, and
this task's own gap-closing work), then `extraction-complete-v1` was created
as an annotated tag on `HEAD`, per the plan's Task 3.1 step. Dedupe work
"opens" per the plan's stated rules: dedupe only within a tested module;
cross-module dedupe requires tests on both sides; adjudication code stays
excluded unless paired with new soundness tests.

## Task 3.2: sarifMapping.ts dedup (first Phase 3 change)

Phase 3 has no itemized task list in the plan -- Task 3.1's "Rules once
open" is the only guidance, so the actual work had to be found by measuring
real duplication in the 9 Phase-2-tested modules rather than assuming a
target. Read each in full and evaluated apparent duplication for genuine
semantic identity, not surface similarity:

- **`findingIdentity.ts`'s three `hash([...])`-based fingerprint functions**
  (`findingFingerprint`, `clusterFingerprint`, `findingLineageKey`) looked
  like a clean dedup target but were **declined**: real differences exist
  between them (different field sets; critically, `findingLineageKey`'s
  fallback condition checks `enclosingCode` where the other two check
  `findingCode`). Parameterizing them would risk identity/hashing-critical
  behavior for a marginal line-count saving.
- **`findingExport.ts`'s hand-maintained `headers` array** in `findingsToCsv`
  duplicates the ~90 keys `findingToExportRowPure` already returns, but was
  also **declined**: deriving headers from a sample row's own keys has no
  row to derive from when `findings` is empty, and `findingsToCsv([])` is a
  documented Task 2.2 acceptance case that must still emit the header row.
  A dynamic-derivation scheme would need its own empty-case fallback,
  relocating the duplication rather than removing it, for no proven benefit.
- **`sarifMapping.ts`** had two genuine, low-risk, single-module candidates,
  both inside functions `sarif_mapping_test.cjs` already covers (28 checks
  across `mapCppcheckSarifPure`, `extractCodeQLPathEvidence`,
  `parseCodeQLSarifPure`, `resolveCppcheckResultPath`, `sarifUriToPath`):
  1. The SARIF region-to-1-based-line-pair normalization
     (`startLine: region.startLine || 1`, `endLine: region.endLine ||
     region.startLine || 1`, with an extra `Number()` wrap in the Cppcheck
     path) appeared identically in all three result-mapping functions.
  2. The `decodeURIComponent`-with-try/catch-fallback pattern (keep the
     original string when malformed percent-escapes make decoding throw)
     appeared identically in `resolveCppcheckResultPath` and
     `sarifUriToPath`.

  Extracted as two private helpers, `regionLines(region)` and
  `safeDecodeUriComponent(value)`, and wired into all five call sites.
  `regionLines` applies `Number()` unconditionally now (previously only the
  Cppcheck path did) -- confirmed a no-op for the other two callers, whose
  region values are already real numbers from `JSON.parse`. Verified:
  - `tsc -p .` compiles clean.
  - `sarif_mapping_test.cjs`'s all 28 checks pass unchanged before and after.
  - Mutation-demonstrated on both new helpers against the compiled output:
    a broken `regionLines` fallback (off-by-one on the *always-exercised*
    startLine read) failed exactly the 4 tests spanning all three call
    sites; the first mutation attempt (an unreachable fallback branch) was
    silently passed and rejected before landing the real one. A broken
    `safeDecodeUriComponent` (`.toUpperCase()` injected) failed 2 tests via
    `sarifUriToPath`'s call sites; `resolveCppcheckResultPath`'s call site
    did not fail under this mutation because its output feeds a
    case-insensitive path comparison in `resolveSemgrepResultPath` -- a
    pre-existing property of that code path, not a gap this change
    introduced (the original un-deduped code had the same masking).
  - Backup/restore of `out/sarifMapping.js` confirmed byte-identical via
    `diff` after each mutation trial.
  - Full `npm run verify:refactor` gate re-run after landing the change.

No new test file was needed or written: this is pure internal
simplification within an already-tested module (dedupe rule 1), not new
externally-observable behavior.

## Task 3.3: remaining Phase 3 dedup sweep

Continuation of the same measurement pass across the remaining Phase-2-tested
modules not yet read: `findingRanking.ts`, `explanationText.ts`,
`secretScan.ts`, `patchVerify.ts`, `reportRender.ts`. Each read in full;
three more genuine candidates found, two declined, following the same
"real semantic identity, not surface similarity" bar as Task 3.2.

**Declined:**
- `explanationText.ts`'s `getRuleBasedExplanation` -- each CWE branch looks
  structurally similar (same return shape) but every field's *content*
  (taint_flow text, fix_suggestion source) is unique per branch. There is no
  repeated logic to extract, only a repeated object shape around entirely
  distinct data.
- `patchVerify.ts` -- no genuine duplication found; `runConfiguredRepairReplay`'s
  two-branch platform-specific `quote()` closure is small, single-use, and
  not duplicated with anything else in the module.

**Landed (three changes, one module each):**

1. **`findingRanking.ts`**: `hasObviousMemsetOverflow` and
   `hasObviousMemcpyOverflow` reduce to the identical comparison --
   "does a parsed numeric size literal provably exceed a numeric stack-array
   capacity read from the surrounding code" -- differing only in how each
   pulls its (destination, size) pair out of the call. Extracted as
   `isObviousStackOverflow(code, destination, rawSize)`. Both call sites are
   covered by `finding_ranking_test.cjs`'s existing memset/memcpy-overflow
   checks. Mutation-demonstrated: an unreachable-branch mutation (`>=`
   instead of `>`, in a fallback no fixture exercises at the boundary) was
   caught by nothing and rejected; a mutation on the always-exercised
   comparison (`<` instead of `>`) failed both the memset and memcpy checks.
   Byte-identical restore confirmed via `diff`.
2. **`secretScan.ts`**: the variable-declaration and `#define` secret checks
   in `scanTextForSecrets` were structurally identical -- match, compute
   entropy, apply the same placeholder guard, push a finding differing only
   in `ruleId` and how the captured name is described in the message. The
   `isLikelyPlaceholderSecret` regex literal itself was also duplicated
   verbatim three times (once in `shouldFlagHighEntropyStringLiteral`, once
   in each declared-secret branch). Extracted `isLikelyPlaceholderSecret(value)`
   and `declaredSecretFinding(filePath, lineNumber, rawLine, match, ruleId,
   describeName)`, the latter returning `undefined` on no match or a value
   that doesn't clear the entropy bar so the caller's existing fallthrough to
   the next check on the same line is unchanged. Both call sites and the
   entropy/placeholder guards are covered by `secret_scan_test.cjs`.
   Mutation-demonstrated: a broken `ruleId` assignment failed all 3 variable/
   define tests; removing the placeholder guard entirely failed the
   placeholder test. Byte-identical restore confirmed via `diff`.
3. **`reportRender.ts`**: `renderFindingCardPure` built six near-identical
   verification-status lines (syntax/scanner/property/regression/
   configuredTest/witness), each the same
   `status ? '<div class="syntax-check ${status}">${label}: ${message ||
   status}</div>' : ''` shape, differing only in the label text and which
   status/message field pair they read. **Before deduping**: checked
   `report_render_test.cjs` and found no assertion anywhere on the actual
   rendered text of any of these six lines -- the existing apply-fix-button
   test set `syntaxStatus`/`scannerStatus` but never inspected the resulting
   `<div class="syntax-check">` output. This is the same class of gap Task
   3.1 found in `functionContext.ts`: real code covered by the module's test
   file's existence, but not by an assertion that would actually catch a
   regression in this specific behavior. Closed it first, same as that
   precedent -- added one new check exercising all six lines (message
   present, message absent for one to exercise the status-word fallback, and
   a case with no `fix_verification` at all to confirm none of the six
   render) -- confirmed it passes against the **original**, pre-dedup source
   before touching anything. Only then extracted
   `verificationCheckLine(label, status, message)` and rewired all six call
   sites. Mutation-demonstrated on the new helper: a broken label separator
   and a broken message-fallback each failed the new check. Byte-identical
   restore confirmed via `diff`.

`report_render_test.cjs`'s stdout hash changed (one new passing check added
to its output) -- expected, and re-adopted via `baseline_tests.mjs --write`;
`guard_scope.mjs` did not need re-running (no scope-file-list change, only
existing files edited). Full `npm run verify:refactor` gate re-run clean
after adoption: 73/75 green, same set as every prior Phase 2/3 checkpoint.

Phase 3 is complete: all 9 Phase-2-tested modules measured for genuine
duplication; four candidates declined on real semantic-risk grounds
(`findingIdentity.ts`, `findingExport.ts`, `explanationText.ts`,
`patchVerify.ts`); four landed (`sarifMapping.ts`, `findingRanking.ts`,
`secretScan.ts`, `reportRender.ts`), each verified by compilation, the
module's existing (or, for `reportRender.ts`, newly gap-closed) test suite,
a mutation demonstration per new helper, and a full gate re-run. No
adjudication-domain file (`adjudication.ts`, `bmc.ts`, `evidenceContract.ts`,
`workspaceContext.ts`) was touched.

## Bug fix (not a Phase 3 dedup): `cleanReplacementCode`'s fence-tag regex

Reported externally, verified independently before acting: `patchVerify.ts`'s
`cleanReplacementCode` used `/^```(?:c|cpp|c\+\+)?\s*([\s\S]*?)\s*```$/i` to
strip a Markdown code-fence language tag off an LLM-suggested fix.
JS regex alternation is first-match-wins, not longest-match -- with the
shorter `c` alternative listed first, and `\s*` able to match zero-width,
`c` alone let the rest of the pattern succeed immediately, so `cpp` and
`c++` were never tried. Confirmed independently (bare regex in isolation
and the compiled module) before touching anything:
`cleanReplacementCode('```cpp\nvoid f() {}\n```')` returned
`'pp\nvoid f() {}'` and the `c++` case returned `'++\nint x = 1;'` --
real corruption of code that is spliced into
`buildPatchedSourceForVerification` and compiled for verification, not a
test artifact. `patch_verify_test.cjs` had pinned down this buggy behavior
under Task 2.1/2.3's "characterize current behavior, don't fix it" scope.

This is a genuine behavior change to a Job-1 helper (`patchVerify.ts` is
explicitly not one of the four excluded adjudication-domain files), so
fixing it is in scope for this refactor even though it is not itself a
dedup. **Fix**: reordered the alternation longest-first --
`/^```(?:c\+\+|cpp|c)?\s*([\s\S]*?)\s*```$/i` -- the minimal change, since
it only reorders branch-trial order and leaves the rest of the pattern
(including the flexible `\s*` gap after the tag) untouched. Verified
in isolation against all four fence-tag cases (`cpp`, `c++`, `c`, no tag)
before editing the source. Updated `patch_verify_test.cjs`'s three
`cleanReplacementCode` assertions to expect the corrected fully-stripped
output, dropping the "real bug, characterized here" framing now that it's
fixed. Mutation-demonstrated by reverting the compiled output to the old
(buggy) alternation order: the two updated assertions (`cpp`, `c++`) both
failed as expected; byte-identical restore confirmed via `diff`.
`patch_verify_test.cjs`'s stdout hash changed (comment/assertion text
changed) -- expected, re-adopted via `baseline_tests.mjs --write`. Full
`npm run verify:refactor` gate re-run clean: 73/75 green, same baseline
identity.
