# Judge Report

## Scores
- Plan 1: 9/10
- Plan 2: 7/10
- Plan 3: 4.5/10

## Comparative Analysis

**Plan 1** is the only plan that confronts the central technical trap: the brief's "142 vscode-free functions" figure is token-based (absence of a `vscode.` substring), and a function can be free of that token while still closing over module-level mutable state. Its Task 0.2 free-variable audit converts that estimate into a measured SAFE set and explicitly says the resulting budget will be *smaller* than 2935. It is also the only plan to notice that if a new module imports `Finding` from `./extension`, `require('out/newModule.js')` under bare node will pull in `require('vscode')` and throw â€” destroying the "testable immediately with no harness work" property the brief hands us. Extracting types first (Task 0.5) and using a bare-node `require` as a per-step cycle detector is the sharpest single idea across all three plans. Its self-critiques are load-bearing rather than decorative: it concedes textual identity â‰  behavioral identity, that Phase 2 goldens encode existing bugs, and that a Task 1.3 regression stays invisible until Task 2.1. Cost: it is long, and some tooling (`bundle_diff.mjs` with a "no hunk inside a function body" assertion) is more aspirational than the rest.

**Plan 2** has a sound spine â€” baseline capture, diff-proof script, finish the half-done modules first, sub-batching the 39-symbol patch community, an explicit anti-`utils.ts` decision rule with a numeric threshold, and a Phase-2 readiness gate with concrete preconditions. Its ordering rationale for functionContext-before-patchVerification is the best-argued cycle-avoidance argument in the set, and it honestly flags that rationale as inferred and requires a grep to confirm. Two real gaps: it never questions the token-based extractable count, and it never addresses the `Finding` type's import direction, so its "testable immediately" claim rests on an assumption it doesn't check. Its line target (6700â€“6900) is arithmetic on an unaudited input. It also under-specifies the 2 source-extracting tests â€” the exact place where a green-on-no-data hollowing can occur.

**Plan 3** is the weakest and is partly unsafe. It repeatedly instructs "no vscode.* API calls (type references are OK)" â€” precisely the condition that silently makes a module unloadable under bare node. Its Edge Case 5 proposes changing `renderFindingCard`'s signature to decouple it from a vscode type, which violates the byte-identical constraint outright. Edge Case 1 proposes *renaming* extracted functions on collision, another behavior-adjacent change. It assigns `verifySuggestedFix` to `parseRecovery.ts` on a name-similarity guess, then instructs "assume audit passes based on context" â€” assuming away the one check it correctly identified. Its "24 hours of green tests" and "run tests 3 times for flakiness" are cargo-cult gates for a deterministic node script suite. It also asks five Open Questions (test command, where `Finding` lives) that a plan of this specificity should have resolved by inspection, and its stated outcome, ~1500â€“2300 lines extracted for a 7000â€“8000 target, is looser than either rival.

On brevity: Plan 3 is shortest but pays for it in correctness; Plan 2 has the best value-per-line; Plan 1 earns most of its length, though the final plan below compresses its repeated per-task boilerplate into one shared procedure.

## Missing Steps

- **None of the three verify the baseline is 58 green.** The brief says 58 of 66 pass; all three plans assume it. The first action must be to *observe* the 58/8 split and record the 8 red names, because a plan that treats an already-red script as a new regression will burn a debugging pass.
- **No plan runs a manual F5 activation smoke test at the right cadence.** Plan 3 hand-waves it, Plan 2 does it once per phase, Plan 1 only mentions it inside a self-critique. Module-init-order regressions in the activation path are invisible to every automated gate proposed; this needs to be a named step after the riskiest moves.
- **No plan checks whether other modules or tests import symbols *from* `extension.ts`.** Plan 1 gets closest ("check first with a grep before adding re-export shims"). Since extension.ts is the only vscode importer, nothing vscode-free should import from it â€” but that must be confirmed, not assumed, before the first move.
- **No plan pins `renderFindingCard`'s webview coupling before scheduling it.** A card renderer that takes a `vscode.Uri` or CSP nonce is not extractable without a signature change. This must be checked in the audit, not discovered at the last task.
- **No plan states what happens to the 4 stale freeze scripts during CI.** All three say "out of scope," none says whether they currently run as part of any gate. If they do, every step will show a new failure and the "same set green" invariant breaks.
- **No plan records the pre-refactor `extension.ts` line count and function count as a committed artifact** for the final honest before/after claim. Plan 3 measures at the end only, against a remembered baseline.

## Contradictions

- **Plan 3, internal:** requires bodies be "byte-identical" throughout, then Edge Case 1 proposes renaming functions on collision and Edge Case 5 proposes changing a function signature to strip a vscode type. Both break the stated constraint.
- **Plan 3, internal:** Task 4.1 mandates a soundness audit before moving `verifySuggestedFix`, then instructs "Assume audit passes based on context." A gate you pre-assume passes is not a gate.
- **Plan 3, vs. brief:** assigns patch verification to `parseRecovery.ts`. The brief lists "Patch verification pipeline" (39) and parse recovery as separate concerns; `parseRecovery.ts` exists for the parse-recovery community. This is a name-collision error that would put 39 symbols in the wrong module.
- **Plan 3, vs. brief:** claims "only 1 of 66 tests actually runs extension.ts code" in one place and "3 of 66 touch it, 2 string-extract" elsewhere in its own reasoning. The brief's figure is 3 touching / 2 string-extracting.
- **Plan 2 vs. Plan 1 on ordering:** Plan 2 extracts `functionContext` before `patchVerification` to avoid a back-edge; Plan 1 orders by risk (pure transforms first, stateful pipelines later) and lands at the same relative order for those two. No real conflict â€” Plan 2's rationale is the better-stated one and is adopted below.
- **Plan 2 vs. Plan 1 on line target:** 6700â€“6900 vs. 7000â€“7400. Plan 1's is correct in *form* (it refuses to commit before the audit); Plan 2's is a subtraction on an unvalidated input. Adopt Plan 1's stance.
- **Plan 3 vs. Plans 1/2 on the anti-junk-drawer rule:** Plan 3's Edge Case 2 explicitly permits "keep it in extension.ts and have both modules import it" as a general resolution, which re-couples clean modules to the vscode-importing file and breaks bare-node loading. Plans 1 and 2 both correctly route shared helpers to a domain owner instead.

## Improvements

- Merge Plan 1's Phase 0 (baseline + free-variable audit + TS-compiler-API body verifier + types-first) with Plan 2's ordering rationale and its numeric anti-`utils.ts` rule (3+ consumers, â‰¤80 lines, charter comment, forbidden filenames).
- Collapse Plan 1's per-task step lists into one **Standard Move Procedure** stated once. Plan 1's tasks repeat seven gates ten times; that is the bulk of its excess length and none of its value.
- Downgrade Plan 1's `bundle_diff.mjs` from a hard gate ("assert no hunk inside a function body," which is hard to implement reliably against esbuild output) to a **reviewed artifact** on the three highest-risk steps only. Keep the byte-identity verifier as the hard gate.
- Replace Plan 3's flakiness rituals (3 runs, 24-hour soak) with Plan 1's stdout-hash comparison, which catches real drift deterministically.
- Adopt Plan 1's Task 1.12 verbatim in spirit: the 2 source-extracting tests must gain a **non-zero-match assertion**. This is the project's own documented failure mode â€” a `filter(existsSync)` that turned missing inputs into a green gate.
- Make the manual F5 smoke test a **named, checklisted step** after SARIF mapping, patch verification, and card rendering â€” the three moves with the most non-compiler-visible surface.
- State the line target as a **formula pending measurement**, not a number: `9637 âˆ’ SAFE_LINES + import_overhead`, with SAFE_LINES produced by the audit. Given this project's history of subject-blind sizing probes being wrong by 3x, quoting a number before Task 0.2 is exactly the error to avoid.
- Keep Plan 1's discipline that a function which resists a move gets **reclassified as DEFERRED**, never "lightly refactored" to make it movable. That single rule is what keeps the byte-identity guarantee real.

---

## Final Plan

# Plan

## Overview
Turn `src/extension.ts` (9637 lines, 218 functions) into a thin VS Code adapter by mechanically relocating its vscode-free functions into domain-named modules, finishing the extraction that `diffScope.ts`, `findingIdentity.ts`, and `parseRecovery.ts` already began. Because `extension.ts` is effectively untested, the safety net for every move is a byte-identity body diff plus a frozen per-script test baseline â€” not tests. Tests are added to each module the moment it exists, and only when that behavioral net is complete does a second phase of genuine simplification begin.

## Scope
- In:
  - Relocating vscode-free functions from `src/extension.ts` into new or existing domain modules, bodies byte-identical.
  - Extracting `Finding` and related type declarations to a dependency-free types module **first**, to keep new modules loadable under bare `node`.
  - A free-variable audit that narrows the token-based "142 extractable" figure to a provably safe subset.
  - New `.cjs` test scripts per extracted module, following the existing `out/<module>.js` convention.
  - Repairing the 2 source-extracting test scripts, including a non-zero-match assertion.
- Out:
  - Any edit to Job 2 adjudication logic, rules, or the soundness gate.
  - Re-freezing the 4 SHA-256 freeze scripts (already stale in committed state; documented, not fixed).
  - Refactoring the 76 vscode-coupled functions / 5637 lines, or introducing a vscode-adapter seam.
  - Renames, signature changes, declaration-form changes, formatting churn, or any file named `utils.ts` / `helpers.ts` / `common.ts`.

## Phases

### Phase 0: Guardrails before any code moves
**Goal**: Make "did this move change behavior?" a scriptable question, and shrink the candidate set to functions that are genuinely safe to move.

#### Task 0.1: Observe and freeze the test baseline
- Location: `scripts/refactor/baseline_tests.mjs`, `scripts/refactor/baseline_tests.json`
- Description: Record the exact pass/fail identity of all 66 test scripts, so a step's verification is "same named set green, same named set red" â€” not a bare count. Do not assume the 58/8 split; measure it.
- Estimated Tokens: 4000
- Dependencies: none
- Steps:
  - `cd vulsdetector-extension/vulsdetector` (git root is `D:/FYP`; npm project is the subdir â€” running npm at the root gives ENOENT).
  - Run `npm run compile`, then `tsc -p . --outDir out`, then execute each `.cjs` script under `node`, capturing name, exit code, and stdout SHA-256.
  - Write `baseline_tests.json` with the observed green names, the observed red names, and each green script's stdout hash. If the green count is not 58, stop and reconcile before proceeding.
  - Record `src/extension.ts`'s current line count, top-level function count, and SHA-256 into the same file.
  - Add `npm run verify:refactor` that re-runs this and fails on any name changing state or any green script's stdout hash changing.
  - Determine whether the 4 freeze scripts run inside any gated command. If they do, exclude them from `verify:refactor` and note why.
- Acceptance Criteria:
  - `verify:refactor` exits 0 on unmodified HEAD.
  - Deliberately mutating one exported function in `findingIdentity.ts` makes it exit non-zero â€” confirm the gate bites before trusting it.
  - Green/red split and `extension.ts` metrics committed as measured values.

#### Task 0.2: Free-variable audit â€” narrow 142 to the provably safe set
- Location: `scripts/refactor/audit_free_vars.mjs`, output `scripts/refactor/extractable.json`
- Description: "142 vscode-free" is a token-based count (absence of `vscode.`). A function with no such token can still close over module-level mutable state (`let currentFindings`, a cached channel, a memo `Map`); moving it forks that state with no compiler error. Compute free variables per candidate.
- Estimated Tokens: 9000
- Dependencies: 0.1
- Steps:
  - Parse `src/extension.ts` with the TypeScript compiler API; per top-level function, collect identifiers resolving to module scope.
  - Classify each as SAFE (free vars are only imports, module-level `const` of primitive/frozen data, type-only references, or other candidates), DEFERRED (touches module-level `let`/`var`, or a mutable `const` such as `Map`/`Set`/array, or a class instance), or COUPLED (`vscode.` present).
  - Flag separately any candidate whose **signature** references a vscode type (e.g. `renderFindingCard` taking a `Uri` or CSP nonce). These are not extractable without a signature change â†’ DEFERRED.
  - Grep all 34 other modules and all 66 test scripts for imports *from* `./extension`; any hit is a blocker recorded here.
  - Emit `extractable.json`: SAFE set with target module assignment, DEFERRED set with reasons, SAFE line total.
- Acceptance Criteria:
  - All 218 functions classified exactly once, each with a reason string.
  - COUPLED reconciles to 76; SAFE + DEFERRED reconciles to 142.
  - **SAFE line total reported explicitly â€” this, not 2935, is the Phase 1 budget.**
  - Zero non-test modules import from `./extension`, or each exception is listed.

#### Task 0.3: Body-identity verifier
- Location: `scripts/refactor/verify_move.mjs`
- Description: Prove a moved body is textually unchanged, tolerating CRLF and uniform indentation shifts only.
- Estimated Tokens: 7000
- Dependencies: 0.2
- Steps:
  - Input `{name, fromRef, toFile}`. Read `git show <fromRef>:src/extension.ts` and the current target module.
  - Extract each named function via the TS compiler API â€” **not regex**; `renderFindingCard` contains nested template literals that defeat brace matching.
  - Normalize `\r\n` â†’ `\n` (repo is LF-committed, CRLF-checked-out), strip a uniform leading-indent delta, require exact body equality. The signature may gain `export `; nothing else may differ.
  - Fail with a unified diff on mismatch.
- Acceptance Criteria:
  - Passes on a no-op self-comparison; fails on a single whitespace change inside a string literal.

#### Task 0.4: Scope guard
- Location: `scripts/refactor/guard_scope.mjs`
- Description: Guarantee no adjudication file is edited and no stray file slips in.
- Estimated Tokens: 5000
- Dependencies: 0.1
- Steps:
  - Fail if `git diff --name-only HEAD` (plus untracked) includes anything outside `src/extension.ts`, the step's declared target module, `scripts/refactor/**`, `test/**`, `docs/**`. Job 2 adjudication sources are outside that list.
  - Treat an untracked new file as in-scope only if it is the step's declared target.
  - Fail on any file named `utils.ts`, `helpers.ts`, or `common.ts`.
- Acceptance Criteria:
  - Runs standalone; wired into `verify:refactor`.

#### Task 0.5: Extract shared types first
- Location: new `src/findingTypes.ts`; edit `src/extension.ts`
- Description: Move `Finding` and every type/interface/enum referenced by candidate signatures into a runtime-free module. **This is the single most important ordering decision**: a new module importing `Finding` from `./extension` still compiles and bundles, but `require('out/newModule.js')` under bare node then reaches `require('vscode')` and throws â€” destroying the "testable immediately, no harness work" property. `import type` erasure would save it today, but that is a compiler-setting accident, not a guarantee.
- Estimated Tokens: 8000
- Dependencies: 0.3, 0.4
- Steps:
  - Move the type declarations; in `extension.ts` replace them with `export type { Finding, ... } from './findingTypes';` so existing consumers keep working.
  - Move overload declarations together with implementations where any appear; moving only the implementation compiles but silently degrades call-site types.
  - Run `node -e "require('./out/findingTypes.js')"`.
- Acceptance Criteria:
  - `npm run compile` and `verify:refactor` green.
  - `out/findingTypes.js` loads under bare node; compiles to a near-empty JS module.

### Phase 1: Ordered extractions
**Goal**: Move the SAFE set out, one commit per module, ordered: existing homes â†’ pure data transforms â†’ pure text generators â†’ stateful pipelines â†’ largest single body.

**Standard Move Procedure** (applies to Tasks 1.1â€“1.10; not restated per task):
1. `git rev-parse HEAD` â†’ `fromRef`.
2. Cut bodies from `extension.ts`, paste into target, add `export`, import types from `./findingTypes`. Never change declaration form â€” a hoisted `function` converted to a `const` arrow becomes a TDZ error at an early call site.
3. Add one grouped `import { ... } from './<module>';` to `extension.ts`. Add a re-export shim only if a grep shows an existing consumer imports that symbol from `extension.ts`; unnecessary shims re-inflate the file.
4. Gate, in order: `npm run compile` â†’ `tsc -p . --outDir out` â†’ `node -e "require('./out/<module>.js')"` â†’ `verify_move.mjs` â†’ `verify:refactor` â†’ `guard_scope.mjs`.
5. Write the module's test (Phase 2) in the same commit. Commit with the moved-function list in the body.
6. If a function resists the move, reclassify it DEFERRED and record the reason. **Never "lightly refactor" it into movability** â€” that forfeits the byte-identity guarantee, which is the only thing standing in for tests.

The bare-node `require` in step 4 is the cycle and vscode-leak detector: a module that reaches back into `extension.ts` throws immediately.

#### Task 1.1: Reunite the Finding identity & dedup community
- Location: `src/findingIdentity.ts`; `src/extension.ts`
- Description: 9 graph symbols still in `extension.ts` despite the module existing. Smallest, clearest home â€” use it to shake out the Phase 0 tooling.
- Estimated Tokens: 9000
- Dependencies: 0.5
- Steps: Standard Move Procedure. Private helpers used only by these 9 move with them, unexported.
- Acceptance Criteria: All gates green; `verify_move.mjs` reports 9/9 byte-identical.

#### Task 1.2: Reunite the Diff-time scope filter community
- Location: `src/diffScope.ts`; `src/extension.ts`
- Description: 18 graph symbols back to their existing home.
- Estimated Tokens: 10000
- Dependencies: 1.1
- Steps: Standard Move Procedure. Watch for git-path helpers also called by staying command handlers â†’ apply the Task 1.11 rule.
- Acceptance Criteria: All gates green; 18/18 byte-identical.

#### Task 1.3: SARIF result mapping
- Location: new `src/sarifMapping.ts`; `src/extension.ts`
- Description: The 16-symbol SARIF community plus `mapCppcheckSarif` (54). Highest silent-regression risk in the file: a mapping bug manifests as *fewer findings*, which reads as an improvement rather than an error.
- Estimated Tokens: 12000
- Dependencies: 1.2
- Steps: Standard Move Procedure. Keep per-tool mappers in one module. **Then run the manual F5 activation-and-scan smoke test** (see Testing Strategy).
- Acceptance Criteria: All gates green; 17/17 byte-identical; smoke test produces a non-empty finding list.

#### Task 1.4: Finding export
- Location: new `src/findingExport.ts`; `src/extension.ts`
- Description: `findingsToMarkdown` (163), `findingsToCsv` (98), `findingToExportRow` (100) â€” 361 lines of pure `Finding[]` â†’ string. `findingToExportRow` is likely the shared substrate of the other two; move all three together to avoid a cross-module private helper.
- Estimated Tokens: 12000
- Dependencies: 1.3
- Steps: Standard Move Procedure.
- Acceptance Criteria: All gates green; 3/3 byte-identical.

#### Task 1.5: Finding ranking and selection
- Location: new `src/findingRanking.ts`; `src/extension.ts`
- Description: `rankFindings` (86) and `selectFindingsForAutoExplanation` (64) â€” both ordering/selection policy, both prime Phase 3 dedup targets.
- Estimated Tokens: 8000
- Dependencies: 1.4
- Steps: Standard Move Procedure. If `rankFindings` reads a module-scope severity table, move it and confirm the audit classified it as non-mutated `const`.
- Acceptance Criteria: All gates green; 2/2 byte-identical.

#### Task 1.6: Explanation text generation
- Location: new `src/explanationText.ts`; `src/extension.ts`
- Description: `getRuleBasedExplanation` (163) and `buildThreatModelFallback` (72). Non-decisive triage text â€” cannot touch soundness, making it a safe large-body rehearsal for Task 1.10.
- Estimated Tokens: 10000
- Dependencies: 1.5
- Steps: Standard Move Procedure. Template-literal whitespace must survive exactly; the verifier catches drift.
- Acceptance Criteria: All gates green; 2/2 byte-identical.

#### Task 1.7: Secret scanning
- Location: new `src/secretScan.ts`; `src/extension.ts`
- Description: `scanTextForSecrets` (116) plus its regex table. Self-contained leaf.
- Estimated Tokens: 7000
- Dependencies: 1.6
- Steps: Standard Move Procedure. If the table holds module-scope `/g` literals, move them and note the `lastIndex` statefulness for Task 2.4.
- Acceptance Criteria: All gates green; 1/1 byte-identical.

#### Task 1.8: Function context extraction
- Location: new `src/functionContext.ts`; `src/extension.ts`
- Description: The 32-symbol community. Moved **before** patch verification: patch verification plausibly consumes function-boundary data, so extracting context first avoids `patchVerify.ts` importing back into `extension.ts`. This ordering is inferred, not confirmed â€” verify it.
- Estimated Tokens: 13000
- Dependencies: 1.7
- Steps:
  - **Before moving**, grep to confirm the dependency direction: context symbols called *by* patch-verification symbols, not the reverse. If reversed, swap Tasks 1.8 and 1.9.
  - Move in sub-batches of ~10, gating after each rather than as one 32-symbol commit.
  - Default to a new module; fold into `parseRecovery.ts` only if the audit shows â‰¥2 shared private helpers, and say so in the commit message.
  - Grep to-be-moved bodies for adjudication identifiers (`sound`, `refute`, `judge`, `adjudicat`); any hit is a hard stop pending manual review.
- Acceptance Criteria: All gates green per sub-batch; SAFE subset byte-identical; DEFERRED members listed; `guard_scope.mjs` shows zero adjudication-file edits.

#### Task 1.9: Patch verification pipeline
- Location: new `src/patchVerify.ts`; `src/extension.ts`
- Description: `verifySuggestedFix` (119) plus the SAFE members of the 39-symbol patch-verification community. **This is its own module â€” not `parseRecovery.ts`**, which owns the separate parse-recovery community. Sequenced late because this community most likely holds DEFERRED functions carrying process/temp-dir state.
- Estimated Tokens: 14000
- Dependencies: 1.8
- Steps:
  - Sub-batch: `verifySuggestedFix` + direct callees first, then remaining symbols in batches of ~10â€“12.
  - Anything spawning a process or writing temp files that the audit marked DEFERRED stays put.
  - **Manual F5 smoke test** after the final sub-batch, exercising a suggested-fix verification.
- Acceptance Criteria: All gates green per sub-batch; SAFE subset byte-identical; every one of the 39 resolved to moved, DEFERRED, or COUPLED with the vscode API named.

#### Task 1.10: Finding card rendering
- Location: new `src/reportRender.ts`; `src/extension.ts`
- Description: `renderFindingCard` (236) â€” the largest vscode-free body. Last: nested template literals maximize whitespace-mistake risk, and webview HTML errors are invisible to the compiler.
- Estimated Tokens: 12000
- Dependencies: 1.9
- Steps:
  - If Task 0.2 flagged a vscode type in its signature (CSP nonce, webview `Uri`), it is DEFERRED â€” do not change the signature to enable the move.
  - Standard Move Procedure, plus `node --check` on any emitted inline script string.
  - **Manual F5 smoke test**, opening the results panel and confirming cards render.
- Acceptance Criteria: All gates green; 1/1 byte-identical; panel renders.

#### Task 1.11: Shared-helper policy and residual sweep
- Location: modules above; policy in `docs/REFACTOR_POLICY.md`
- Description: Resolve helpers used by both moved and staying code without a junk drawer, then sweep remaining small SAFE functions into their community's module.
- Estimated Tokens: 10000
- Dependencies: 1.10
- Steps:
  - Apply in order: (a) used only by moved code â†’ move it, unexported; (b) used by moved *and* staying code â†’ place it in the module owning its **domain** and import it back into `extension.ts` â€” never leave it in `extension.ts` for clean modules to import, which re-couples them and breaks bare-node loading; (c) `Finding`-shape/identity helpers â†’ `findingIdentity.ts` regardless of caller count; (d) used by 3+ modules across domains and genuinely domain-less â†’ a narrowly chartered module, e.g. `src/textNormalize.ts` for CRLF/indent/path-string primitives.
  - Hard cap on (d): at most two such modules, each â‰¤80 lines, each opening with a one-sentence charter stating what may *not* go in it. `utils.ts`/`helpers.ts`/`common.ts` are forbidden â€” enforced by `guard_scope.mjs`.
  - Sweep remaining SAFE functions into their community's module. A trivial 1â€“5 line wrapper may stay; record it as residual rather than forcing a split.
- Acceptance Criteria: All gates green; no forbidden filename exists; `docs/REFACTOR_POLICY.md` lists every DEFERRED and residual function with its reason.

#### Task 1.12: Repair source-scanning tests; document freeze staleness
- Location: the 2 source-extracting test scripts; `docs/FREEZE_STATUS.md`
- Description: Two of the three tests touching `extension.ts` read its source text. Once text moves they either fail or â€” worse â€” silently match nothing and pass. A green gate on no data is this project's documented failure mode.
- Estimated Tokens: 8000
- Dependencies: 1.11
- Steps:
  - Repoint each at `[src/extension.ts, ...new modules]`.
  - Add an explicit **non-zero-match assertion**: the script must fail if it matched zero candidates.
  - Normalize `\r\n` â†’ `\n` before matching.
  - Write `docs/FREEZE_STATUS.md`: the 4 freeze scripts were already stale at the pre-refactor commit (~10 file mismatches each, including files unmodified vs HEAD); this work changes `extension.ts`'s hash and does **not** re-freeze. Record the pre-refactor SHA-256 from Task 0.1.
- Acceptance Criteria: Both scripts green, and demonstrably red when fed an empty file list; `FREEZE_STATUS.md` committed; no freeze script modified.

#### Task 1.13: Soundness re-confirmation
- Location: existing soundness / unsafe-refutation gate
- Description: Independent confirmation that Job 2 is untouched. "We didn't edit those files" is necessary but not sufficient â€” a moved helper could sit on an adjudication code path.
- Estimated Tokens: 5000
- Dependencies: 1.12
- Steps:
  - Run the existing gate on the same corpus at the same settings as the last recorded pre-refactor run.
  - Compare confirmed-unsafe-refutation count and decisive count.
- Acceptance Criteria: Confirmed unsafe refutations unchanged (expected 0); decisive counts **identical**, not "similar". Any delta blocks the phase and is bisected across the Phase 1 commits.

### Phase 2: Tests for the extracted modules
**Goal**: Replace the byte-identity guarantee with a behavioral one, so Phase 3 may legally change bodies. Each task adds `.cjs` scripts importing `out/<module>.js`, matching the existing convention.

#### Task 2.1: Identity, dedup, and SARIF mapping tests
- Location: `test/findingIdentity.test.cjs`, `test/sarifMapping.test.cjs`, `test/fixtures/sarif/`
- Description: Highest value first â€” identity/dedup and mapping bugs both manifest as *fewer findings*, which reads as an improvement rather than a failure. Treat this as a **retroactive audit of Tasks 1.1 and 1.3**, not merely new coverage.
- Estimated Tokens: 14000
- Dependencies: 1.13
- Steps:
  - Table-driven identity tests: same finding two ways â†’ same key; differing line/column/rule â†’ different keys; dedup over a list with a known duplicate count.
  - Run a committed Cppcheck SARIF fixture and a Semgrep SARIF fixture through the mappers; assert exact finding count and full field equality against a golden JSON.
  - Every test asserts its fixture parsed to a non-zero count before asserting on output.
  - Prefer fixtures pulled from real corpora already used elsewhere in the project over synthetic ones.
- Acceptance Criteria: Green; added to `baseline_tests.json`; mutating one mapper field makes exactly one test fail.

#### Task 2.2: Export golden tests
- Location: `test/findingExport.test.cjs`, `test/fixtures/export/`
- Estimated Tokens: 9000
- Dependencies: 2.1
- Steps:
  - Fixed `Finding[]` input including a finding with a comma, a quote, a newline, and a non-ASCII path (CSV escaping edges).
  - Compare after `\r\n` â†’ `\n` normalization. Include the empty-input case.
- Acceptance Criteria: Green; each of the three functions has â‰¥1 escaping-edge assertion.

#### Task 2.3: Patch verification and ranking tests
- Location: `test/patchVerify.test.cjs`, `test/findingRanking.test.cjs`
- Estimated Tokens: 11000
- Dependencies: 2.2
- Steps:
  - `verifySuggestedFix` on fixture patches: valid fix, invalid fix, no-op fix, malformed patch. No network, no real compiler invocation.
  - `rankFindings`: total ordering, tie-break stability across two runs on a shuffled copy, empty input. `selectFindingsForAutoExplanation`: cap and selection policy.
- Acceptance Criteria: Green; the ranking test fails if the comparator's tie-break is removed.

#### Task 2.4: Secret scan, explanation, render tests
- Location: `test/secretScan.test.cjs`, `test/explanationText.test.cjs`, `test/reportRender.test.cjs`
- Estimated Tokens: 10000
- Dependencies: 2.3
- Steps:
  - Secret scan: known-secret positives, known-non-secret negatives, and a repeat-call test proving no `/g` `lastIndex` leakage.
  - Explanation: per rule family, output non-empty and mentions the CWE; fallback path returns the fallback.
  - Render: `node --check` the card's inline script text plus a DOM-shim test asserting required element IDs (the Browser pane cannot run local-file JS).
- Acceptance Criteria: Green; final green count = baseline + added, recorded in `baseline_tests.json`.

### Phase 3: Internal simplification (gated, not started here)
**Goal**: Only after the gate below, dedupe helpers and collapse branches inside extracted modules â€” work that necessarily breaks byte-identity and is therefore illegal until tests replace the diff as the safety net.

#### Task 3.1: Entry gate
- Location: `docs/REFACTOR_POLICY.md`; tag `extraction-complete-v1`
- Estimated Tokens: 3000
- Dependencies: Phase 2 complete
- Steps:
  - Confirm with evidence, not memory: every module from 1.1â€“1.10 has â‰¥1 green test; the four highest-value modules (`findingIdentity`, `sarifMapping`, `findingExport`, `patchVerify`) have table-driven tests with edge cases; `verify:refactor` baseline updated and green on a fresh run; Task 1.13 soundness numbers unchanged; freeze staleness triaged as its own report; zero SAFE functions over 60 lines remain in `extension.ts`.
  - Rules once open: dedupe only within a tested module; cross-module dedupe requires tests on both sides; adjudication code stays excluded unless paired with new soundness tests.
  - Tag `extraction-complete-v1` as the revert anchor.
- Acceptance Criteria: All preconditions checked off with linked evidence; otherwise Phase 3 does not start.

## Testing Strategy
- **Per-step gate** (mandatory, in order): `npm run compile` â†’ `tsc -p . --outDir out` â†’ `node -e "require('./out/<module>.js')"` â†’ `verify_move.mjs` â†’ `verify:refactor` (same named greens, same stdout hashes, same named reds) â†’ `guard_scope.mjs`.
- **Bundle diff as reviewed artifact, not hard gate**: on Tasks 1.3, 1.9, and 1.10 only, build non-minified esbuild output before and after into the scratchpad (never into git) and `git diff --no-index`. Read every hunk; hunks should be module-wrapper, ordering, and import changes. Any changed statement inside a function body is a stop. Automating this assertion reliably against esbuild output is not attempted.
- **Manual F5 activation-and-scan smoke test** after Tasks 1.3, 1.9, and 1.10 â€” the three moves with the most non-compiler-visible surface. This is the only coverage for module-init-order regressions on the activation path; record the result in the commit message.
- New tests follow the existing convention exactly: standalone `.cjs`, run under `node`, importing `out/<module>.js`. No harness work needed.
- Source-scanning tests normalize `\r\n` â†’ `\n` **and** assert a non-zero match count.
- Test-writing priority (highest leverage first): `findingIdentity` and `sarifMapping` (silent under-counting) > `findingExport` (externally visible, cheap to snapshot) > `patchVerify` > `findingRanking` > `secretScan` / `explanationText` / `reportRender` (feed only the non-decisive triage path).
- Every golden fixture carries a header comment: **behavior snapshot, not an oracle.**
- Job 2 adjudication is untouched by this plan; if it is ever moved, that is its own isolated commit with a dedicated soundness run, never bundled.

## Risks
- **The 142 figure is token-based and will shrink.** Some vscode-free functions close over module-level mutable state; moving them forks it with no compiler error. â†’ Task 0.2 gates the SAFE set; DEFERRED functions stay and are documented, never force-moved.
- **A new module importing `Finding` from `./extension` silently poisons testability** â€” it compiles and bundles but cannot be `require`d under bare node. â†’ Task 0.5 extracts types first; the bare-node require is a per-step gate.
- **Graphify communities are structural groupings and may mix coupled and free symbols.** A community name does not imply uniform coupling. â†’ Re-verify vscode-freedom per function immediately before each move, from `extractable.json`, not from the headline count.
- **Moving text out of `extension.ts` may hollow the 2 source-extracting tests into green no-ops.** â†’ Task 1.12 repoints them and adds a non-zero assertion; the stdout-hash check catches a test that starts matching nothing.
- **Declaration-form drift.** A hoisted `function` called before its declaration works today; converted to `const` arrow it becomes a TDZ error. â†’ Never change declaration form; the byte-identity verifier rejects it.
- **Freeze scripts will diverge further.** They already mismatch ~10 files each. â†’ Out of scope, documented in `docs/FREEZE_STATUS.md`; excluded from `verify:refactor` if they run in any gated command. Hash growth is not a rollback trigger; evidence of a real behavior change is.
- **Accidental soundness coupling.** A helper extracted into `functionContext.ts` could sit on an adjudication path even though the coupling filter is clean. â†’ Grep for adjudication identifiers before each move in Tasks 1.8â€“1.11; Task 1.13 re-runs the audit.
- **Self-critique: the recipe proves *textual* identity, not *behavioral* identity, and `extension.ts` has no tests.** If a moved function depended on module-init order, evaluation order, `Function.prototype.name`, or a stack-trace lookup, the diff is clean and the bug ships. The bundle diff makes ordering changes *visible*, not *safe*. The SAFE classification plus the three manual smoke tests are the real mitigation, and the smoke tests are manual and only partly recorded.
- **Self-critique: the line target is a formula, not a number.** `final â‰ˆ 9637 âˆ’ SAFE_LINES + import_overhead`, where SAFE_LINES comes from Task 0.2 and will be below 2935, and import overhead is roughly 60â€“120 lines from grouped imports plus helpers imported back. Quoting a figure before Task 0.2 completes is quoting an estimate; this project has seen a subject-blind sizing probe wrong by 3x. The irreducible remainder is the 76 vscode-coupled functions (5637 lines) plus the ~1065 lines of non-function scaffolding â€” activation, command registration, webview wiring â€” which no extraction touches.
- **Self-critique: Phase 2 goldens are written by whoever just moved the code, against current behavior, and will encode existing bugs.** Acceptable as a regression net; must never be reported as correctness validation â€” especially for `sarifMapping` and `findingIdentity`, where a golden baking in an over-merging dedup would make Phase 3 *preserve* the defect.
- **Self-critique: 13 serial commits with no module tests until Phase 2 means a Task 1.3 mapping regression stays invisible until Task 2.1.** Writing that test earlier is impossible â€” it would have to import `out/extension.js`, which requires `vscode`. That is precisely the trap the god file creates. Accept the ordering; treat Task 2.1 as a retroactive audit.

## Rollback Plan
- Every task is one commit touching `src/extension.ts`, one target module, and its test. `git revert <sha>` restores prior state exactly, because the cut and the paste are in the same commit.
- Out-of-order revert is safe for Tasks 1.1â€“1.10 that share no helper. If Task 1.11 moved a helper into an earlier task's module, revert 1.11 first.
- If a step's gate fails and the cause is not obvious within one debugging pass: `git reset --hard HEAD` (nothing is staged mid-step), re-run `verify:refactor` to confirm a clean baseline, and move the offending function to DEFERRED rather than fighting it.
- If Task 1.8's dependency-direction check proves the ordering backwards: revert the in-progress sub-batch, re-sequence 1.8/1.9, resume. Do not force the move with a temporary import back into `extension.ts`.
- Phase 0 scripts and `docs/` files are additive and never need reverting; leave them if the effort is abandoned.
- To abandon entirely: revert Phase 1 commits newest-first; `baseline_tests.json` then matching HEAD exactly is itself the proof the revert was complete.

## Edge Cases
- CRLF vs LF (`core.autocrlf=true`): every text comparison in `verify_move.mjs` and in source-scanning tests normalizes first.
- Nested template literals in `renderFindingCard` defeat regex extraction â€” the verifier must use the TS compiler API.
- Module-scope `/g` regexes carry `lastIndex` across calls; the move preserves the behavior and Task 2.4 pins it.
- Functions referenced by name in strings (command IDs, `switch` on `fn.name`) survive a move but break under any later rename â€” flagged in `docs/REFACTOR_POLICY.md` as rename-hostile.
- Overloaded/generic signatures move with all overload declarations; moving only the implementation compiles but silently degrades call-site types.
- Name collisions between a moved function and an existing symbol in the target module: **do not rename** (that is a behavior-adjacent change). Choose a different target module, or mark DEFERRED.
- A candidate whose signature references a vscode type is not extractable without a signature change â†’ DEFERRED, not "decoupled."
- Circular imports: if a moved function calls back into a staying function, the move is invalid â†’ DEFERRED. Do not add a callback parameter; that is a signature change.
- Empty-input paths â€” `rankFindings([])`, `findingsToCsv([])`, `scanTextForSecrets('')` â€” are explicitly tested; several likely produce header-only or empty output that must be pinned before Phase 3.
- Any test that silently matches zero files or loads zero fixtures is a green gate on no data â€” every such test asserts non-zero input.

## Open Questions
- None blocking. Three resolve during execution: the true SAFE line budget and the resulting final line count (settled by Task 0.2, which supersedes both the 2935 figure and any target derived from it); whether the Function context community folds into `parseRecovery.ts` or gets its own module (settled by the shared-helper count in Task 1.8; default is a new module); and whether Tasks 1.8 and 1.9 must swap (settled by the grep in Task 1.8).