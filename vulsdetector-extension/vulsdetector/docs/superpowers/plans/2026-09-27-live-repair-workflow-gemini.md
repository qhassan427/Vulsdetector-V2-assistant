# Live repair workflow implementation plan for Gemini

> **For Gemini:** Implement the tasks in order. Preserve the existing certificate and guarded Apply checks. Record each task's failing test, passing test, and diff before moving on. This plan is based on the 27 September 2026 live VS Code test and the current source tree; inspect local changes before editing because this checkout contains uncommitted work.

**Goal:** Make a suggested fix understandable, regenerable, verifiable, previewable, and safely applicable for supported CodeQL, Semgrep, and Cppcheck findings.

**Architecture:** Keep explanation generation advisory. Bind a candidate fix to the exact saved source and scanner configuration, run the appropriate scanner on baseline and patched inputs, and issue a certificate only after all mandatory checks pass. The report must expose each state and reason; Apply continues to require a current certificate and post-Apply replay with rollback.

**Tech stack:** TypeScript VS Code extension/webview, Node test scripts, C/C++, Semgrep, Cppcheck SARIF, CodeQL, CMake/Ninja.

**Reference:** `docs/CODEQL_REPAIR.md` describes the existing CodeQL safety boundary. The observed behavior and acceptance criteria below are the change specification. Do not broaden CodeQL repair to arbitrary project build commands in this work.

## Observed behavior and scope

1. A cached Groq explanation and fix suggestion appeared on the CodeQL CWE-416 card. `ExplainerCache` in `src/extension.ts` persists to `.vulsdetector-cache.json`; its key uses rule, CWE, flagged code, enclosing function, and analyzer path. The cache is real, but cached text must not imply current verification.
2. The first live CodeQL verification ran and rejected a suggestion because the patched suite found `cpp/incorrect-allocation-error-handling`. Apply correctly stayed disabled. The regenerated suggestion introduced `std::nothrow` without its required header; full-source compilation rejected it. The issue is generation and recovery quality, not a reason to weaken the gate.
3. The Cppcheck CWE-476 card produced a suggestion, then reported that originating Cppcheck verification is unavailable; Apply stayed disabled. `runFixContextVerification` currently handles Semgrep, lifetime, and CodeQL, then falls through to that message.
4. `Preview diff` previously opened only the source. This was fixed and live-tested as a native side-by-side diff; retain it and add it to the end-to-end regression matrix.
5. No passing, generated suggestion reached Apply during the live session. Existing disposable host tests exercise CodeQL Apply and rollback, but the installed extension's successful Apply path remains unverified.

**Policy:** Verification is scanner-specific. CodeQL findings require CodeQL; Semgrep findings require Semgrep; Cppcheck findings require Cppcheck. All require syntax verification, no-new-finding checks, property evidence, current inputs, and a valid certificate before Apply. Never present scanner disappearance alone as proof of semantic correctness.

## File map

- `src/extension.ts`: orchestration, explainer prompt/retry, cache lifecycle, scanner verification, certificate issuance, action handlers, Apply replay.
- `src/codeqlRepair.ts`: isolated CodeQL baseline/patched analysis and proof; keep its CMake/Ninja and input-hash safeguards.
- `src/repairVerification/cppcheck.ts` **create**: isolated Cppcheck baseline/patched runner and result comparison, keeping this logic out of `extension.ts`.
- `src/repairVerification/diagnostics.ts` **create**: typed failure categories and user-facing concise messages shared by verification and report.
- `src/findingTypes.ts`: verification/certificate types only if the new Cppcheck proof or failure category requires them.
- `src/report/reportViewModel.ts`, `src/report/model.ts`, `src/report/client/findingCard.ts`, `src/report/host/reportPanel.ts`, `src/report/client/main.ts`: explicit action/status model and rendering.
- `src/llmProviders.ts`: preserve cached-content labeling while separating it from verification freshness.
- `scripts/*test.cjs`, `src/test/*`: focused unit/host tests; `scripts/verify_release_candidate.cjs`: required release checks.
- `docs/CODEQL_REPAIR.md`: scanner-specific workflow, supported project limits, and troubleshooting.

## Global constraints

- Do not edit the user's demo source files to make a suggestion pass. Use disposable fixtures for tests.
- Do not turn a warning, skipped check, unavailable scanner, compile failure, new alert, or stale proof into an applicable fix.
- Preserve the native read-only preview diff and exact unique replacement matching in `src/report/suggestedFixPreview.ts`.
- Preserve dirty editor protection, source/project/query/config hashes, scan-generation checks, post-Apply analysis, and rollback.
- Keep cloud model calls opt-in under the existing provider/consent settings. Bound repair retries and never silently consume repeated calls.
- Preserve existing uncommitted work; inspect diffs before editing or committing.

## Task 1 — Make cache and verification state explicit

**Files:** `src/extension.ts`, `src/llmProviders.ts`, `src/findingTypes.ts`, `src/report/reportViewModel.ts`, `src/report/client/findingCard.ts`; add focused cache/view-model tests.

- [ ] Write a failing test: loading a cached explanation displays its provider and a visible `Cached explanation` label, but yields no current certificate merely because the text came from cache.
- [ ] Write a failing test: a cached suggestion whose source, scanner configuration, model/prompt version, query/rule files, or verification inputs changed remains readable but requires fresh verification. A cache hit must never restore an applicable `patchId` from stale proof.
- [ ] Split cached **content** from current **verification** in the model. Prefer explicit fields such as `explanationSource: 'fresh' | 'cache'` and `verificationState`, rather than parsing `explainedBy` or `explainerError` strings to infer state.
- [ ] Define deterministic cache-key/version behavior for changed source and prompts. Keep old-format cache readable or discard it safely; never silently treat it as certified. Add a documented way to regenerate a fresh suggestion that bypasses the content cache.
- [ ] Run focused tests and `npm run compile`; verify the report shows cache provenance without implying that a fix passed.

## Task 2 — Give verification a typed, visible state machine

**Files:** `src/repairVerification/diagnostics.ts` (new), `src/findingTypes.ts`, `src/report/model.ts`, `src/report/reportViewModel.ts`, `src/report/client/findingCard.ts`, `src/report/host/reportPanel.ts`, `src/report/client/main.ts`; extend existing report tests.

- [ ] Write failing tests for `not-run`, `running`, `passed`, `failed`, `blocked`, and `stale`, with a concise reason and the check that failed (`syntax`, `originating scanner`, `new findings`, `property`, `configured test`, or `inputs`).
- [ ] Replace status detection by string prefixes in `src/report/reportViewModel.ts` with typed state. Ensure the host posts progress and final results to the same finding and scan generation; stale async results must not update a newer scan.
- [ ] Display an immediate running state and a final reason in the card; keep the action enabled for a legitimate retry. Show a short reason beside disabled Apply, not only a title tooltip. Surface an action failure returned through `report/actionResult` rather than making a click appear inert.
- [ ] Show scanner-specific button labels: `Verify fix with CodeQL`, `Verify fix with Semgrep`, or `Verify fix with Cppcheck` only when that path is supported. For unsupported builds/tools, explain the missing prerequisite and keep Apply disabled.
- [ ] Add tests for repeated clicks, provider failure, scan refresh during verification, and report reopen. Run report view-model, card, action-bridge, and compile checks.

## Task 3 — Improve generated candidate quality and recovery

**Files:** `src/extension.ts`; add focused explainer/repair tests.

- [ ] Reproduce both live failures in tests: a CWE-416 candidate that replaces a dangling read but introduces `cpp/incorrect-allocation-error-handling`, and a candidate that uses `std::nothrow` without an available header. Both must remain non-applicable and display the specific reason.
- [ ] Before any expensive CodeQL replay, build the complete patched translation unit. Return compiler diagnostics that identify missing declarations/includes. Do not auto-insert `#include` inside a function.
- [ ] Update the initial and repair prompts to preserve the original function signature and behavior, obey the file's existing includes, avoid gratuitous allocation strategy changes, and use compiler/CodeQL diagnostics from the previous candidate. Permit file-scope edits only if a separate, exact, reviewable patch format and verifier are implemented; otherwise ask for a function-only fix compatible with the current file.
- [ ] Implement one bounded `Regenerate suggestion` path that forces a new model response, does not reuse cached text, preserves the previous suggestion for inspection if generation fails, and clears only that candidate's old certificate. The UI must distinguish regenerate from reverify.
- [ ] Stop retrying once the configured attempt limit is reached; show the last failure and let the user retry explicitly. Test no model call occurs from merely opening a cached card or clicking Verify.
- [ ] Run focused tests, `npm run compile`, and the CodeQL repair tests. Do not weaken CodeQL's no-unmatched-alert comparison just to make a generated fix pass.

## Task 4 — Add conservative Cppcheck verification

**Files:** `src/repairVerification/cppcheck.ts` (new), `src/extension.ts`, `src/findingTypes.ts`; add `scripts/cppcheck_repair_test.cjs` and a host-level test.

- [ ] Create disposable baseline and patched source snapshots from the exact saved finding. Run Cppcheck with the same executable, security filter, include paths, and relevant options used by `runCppcheckTargets`; parse SARIF through the existing mapper. Prove the baseline reproduces the selected rule and location before evaluating the patch.
- [ ] Require the originating Cppcheck finding to disappear from the replacement region. Compare all relevant Cppcheck findings after line-offset normalization and reject any new finding; account for rule ID, file, region, and duplicate counts. Scanner error, partial SARIF, timeout, or changed inputs must block certification.
- [ ] Add a Cppcheck proof bound to source hash, replacement hash, executable/version, configuration, and baseline/patched result digests. Extend `createVerificationCertificate` and `validateVerificationCertificate` so the proof cannot be reused after source/config/tool changes.
- [ ] Apply only after the existing syntax, property, regression, configured replay, and certificate gates also pass. Repeat Cppcheck verification after Apply; if it fails, use the existing guarded rollback.
- [ ] Cover CWE-476 positive fix, unchanged vulnerable code, a new Cppcheck alert, stale source/config, scanner absence, and post-Apply rollback. Run the new test, host test, `npm run compile`, and the fast release gate.

## Task 5 — Keep CodeQL certification sound and make success reachable

**Files:** `src/extension.ts`, `src/codeqlRepair.ts` only if a proven issue is found, `scripts/codeql_repair_test.cjs`, `scripts/codeql_repair_host_test.cjs`, `scripts/codeql_failure_diagnostics_test.cjs`.

- [ ] Add a valid CWE-416 fixture whose corrected function compiles under existing includes and removes the alert without introducing another query-suite finding. Verify a certificate is issued and the report enables Apply.
- [ ] Verify the two observed bad candidates above remain blocked, and the report identifies whether compilation or CodeQL suite comparison failed. No model prompt or UI change may bypass baseline reproduction, query coverage, project hashes, or new-alert rejection.
- [ ] Exercise Apply on a disposable fixture through the same host handler the webview uses; assert the saved file matches the certified patch, post-Apply CodeQL passes, the finding state refreshes, and rollback restores the original file on a forced replay failure.
- [ ] Confirm unsupported non-CMake, dirty editor, missing tool, changed query pack, and scan generation changes give actionable `blocked/stale` results. Keep the existing supported-project boundary unless separately scoped and proven.
- [ ] Run `npm run codeql-repair:test`, `npm run codeql-failure:test`, and the real disposable CodeQL host test where tools are installed.

## Task 6 — End-to-end report and installed-extension acceptance

**Files:** `scripts/verify_release_candidate.cjs`, `scripts/report_action_bridge_test.cjs`, `scripts/report_finding_card_test.cjs`, `scripts/suggested_fix_preview_test.cjs`, `docs/CODEQL_REPAIR.md`.

- [ ] Add report tests proving action messages, progress, errors, reverify, regenerate, disabled/enabled Apply, cache provenance, and scanner-specific labels. Include the preview diff's side-by-side candidate behavior and source-unchanged assertion.
- [ ] Run `npm run compile`, relevant report and scanner tests, `node scripts/verify_release_candidate.cjs --profile=fast`, and `git diff --check`; record failures rather than marking the plan complete from packaging alone.
- [ ] Package a VSIX, run `npm run package:vsix:smoke -- <path>` using the package script's actual argument form, install it in an Extension Development Host or disposable VS Code profile, reload, and run a fresh scan of disposable examples.
- [ ] In the live UI, exercise CodeQL failure then regeneration then successful verification and Apply; Cppcheck successful verification and Apply; Semgrep's existing path; cache after reload; stale source; scanner unavailable; and preview diff. Confirm no test changed the user's demo source files.
- [ ] Update documentation with the exact supported scanner/project matrix, cache semantics, verification checks, common failure remedies, and the distinction between a passing scanner gate and functional correctness.

## Completion criteria

- A user can tell whether an explanation was cached, what verification ran, why it failed, and how to retry without guessing from a disabled button.
- A generated valid fix can reach Apply for supported CodeQL and Cppcheck fixtures; invalid, unsupported, stale, or regressing fixes cannot.
- Apply succeeds on disposable positive fixtures and rolls back on failed post-Apply verification; the installed extension reproduces these behaviors through its real report UI.
- Preview diff remains a real side-by-side view and leaves the source unchanged until Apply.
- No claim of general vulnerability elimination or functional equivalence is made from scanner success alone.
