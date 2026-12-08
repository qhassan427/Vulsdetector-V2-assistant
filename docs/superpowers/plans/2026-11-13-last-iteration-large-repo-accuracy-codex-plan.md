# Last Iteration Large-Repo + Accuracy Stack Implementation Plan

> The [November 16 Antigravity cloud implementation plan](2026-11-16-antigravity-cloud-implementation-plan.md) is the current execution authority. It maps every task below to the current source, freezes the baseline earlier and strengthens the proof and cloud acceptance requirements.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make VulsDetector scan large C/C++ repositories with honest, receipted coverage (admission, cancel, memory budgets, CodeQL build preference, virtualized report) and, on that substrate, improve decisive accuracy through sink anchoring, sized property-pack probes, a real-code soundness audit across every decisive pack, a hardened (advisory-only) LLM layer, and violation-only runtime witnesses, finishing with a measured campaign and a FINDINGS.md section.

**Architecture:** Every new behaviour lands as a small, `vscode`-free TypeScript module under `src/` (unit-tested by `scripts/*_test.cjs` against `out/*.js` after `npm run compile-tests`), then gets wired into `src/extension.ts` with a thin call. Job 1 (Semgrep/Cppcheck/CodeQL/local analyzers) finds; Job 2 (`src/evidenceContract.ts`) judges deterministically; LLM layers (`aiTriage.ts`, `explainerContract.ts`, `contextLookup.ts`) remain advisory and are gated by evidence-ID/range grounding. Sized work is gated by a committed declaration file written *before* a probe runs, and every probe writes a results JSON whether it builds or declines.

**Tech Stack:** TypeScript 5.5, VS Code Extension API, Node CommonJS tests, Semgrep/Cppcheck/CodeQL

**Spec:** `docs/2026-11-13-last-iteration-large-repo-and-accuracy.md`, relative to the repository root.

**Review revision (2026-11-16):** Required campaign inputs fail closed, real-code coverage is tracked by pack and outcome, and all contract entry points share sink anchoring. The implementation tasks below remain pending.

---

## How to read this plan

- `ROOT` is the checkout returned by `git rev-parse --show-toplevel`. `EXT` is `ROOT/vulsdetector-extension/vulsdetector`. **Every `npm`/`node` command runs with `EXT` as the working directory**. Paths in **Files:** blocks are relative to `EXT`. Historical `D:/FYP` paths in examples refer to `ROOT` and must resolve against the active checkout. On Linux, source `scripts/codex/environment.sh` from `ROOT` before development commands.
- Line anchors (`src/extension.ts:3442`) are from the 2026-11-13 working tree. **Before every edit, re-locate the anchor by symbol name** (e.g. `rg -n "async function findRepoSourceFiles" src/extension.ts`); line numbers drift as earlier tasks land.
- Test style is fixed: CommonJS, `const assert = require('assert')`, `require('../out/<module>.js')`, a `check(name, fn)` helper or plain top-level asserts, final `console.log('<suite> tests passed')`, `process.exit(1)` on failure. Host-level tests that need `extension.ts` internals use the module-wrapping pattern already used by `scripts/explainer_host_test.cjs` (stub `vscode` via `Module._load`, append a `module.exports.<name>Test = {...}` block, `_compile`).
- `npm run compile-tests` = `tsc -p . --outDir out && node scripts/abstention_guard.cjs`. Every new `npm run <x>:test` script in this plan has the form `"npm run compile-tests && node scripts/<x>_test.cjs"` unless stated.
- Commits: run `git add` / `git commit` from `EXT` (git root is `D:/FYP`; relative paths resolve from the current directory). Conventional-commit prefixes as shown.
- A task is done only when its acceptance checks pass **and** `npm run compile-tests` is clean. End of every block: run the block gate listed at the end of the block.

---

## Global Constraints

- **Job split (verbatim from spec):** "Job 1 finds; Job 2 judges; LLM never decides `violation-supported` / `bounded-safety-evidenced`."
- **No LLM numeric facts in Job 2:** a number proposed by a model (capacity, length, bound) must never become an `EvidenceContractFact`, `ResolvedCapacityFact`, or `AlertInput` field. Only deterministic resolvers (`WorkspaceContext`, `executeLookupAndVerify`, `lemmaVerifier`) produce Job 2 facts.
- **Zero silent suppression:** every scanner finding stays in the report. Anything not analysed — truncated admission, cancelled batches, budget-skipped local analyses, CodeQL refused builds, context-index truncation — is counted in the UI **and** the coverage receipt, and the clean-result message is never shown for a partial/cancelled scan.
- **Abstention first-class:** every abstention in `src/evidenceContract.ts` goes through `AbstentionCollector.record(band, text, subject?)` with `band ∈ {'not-read','no-static-bound','nothing-established','out-of-scope'}`. Any resolver module whose object literals carry `reason:` must carry `band` within 3 lines and must be added to the file list in `scripts/abstention_guard.cjs`.
- **Sizing before build:** for each sized probe (CWE-467, lifetime index, aggregate layout, CWE-22 decisive, inter-procedural write length, witness decisive surface, witness yield) a declaration JSON with the threshold is **committed before** the probe script runs (enforced by `scripts/lib/probeRecord.cjs`), and a results JSON is written **even when declining**.
- **Thresholds (declared here, copied into declarations):** CWE-467 decidable ≥ 10; lifetime-index attachable ≥ 20; aggregate-layout interval-decidable ≥ 20; CWE-22 decidable confined ≥ 20 (historical ≈ 3/90 → expect decline of the decisive pack); inter-procedural write length all-call-sites-bounded ≥ 20 (historical 0); witness decisive surface ≥ 20; witness yield (guard-page-witnessed violations) ≥ 20.
- **Witness asymmetry:** a witness may only add violation-supporting evidence (provenance `witness-runtime`). A clean run leaves the contract `unresolved` with a "witness-clean: proves nothing" assumption. A clean run **never** becomes `bounded-safety-evidenced`.
- **CWE-22:** ranking/classification facets only. No decisive CWE-22 safety verdict in this iteration unless the probe clears ≥ 20; if it clears, stop and escalate (Task 20).
- **Aggregate layout:** sound interval `[min,max]` only; refuse bitfields, packed attributes/pragmas, flexible array members, unions, unresolved member types, system types; never an exact-number `sizeof`.
- **No §10 opinion layer:** do not add any LLM "likely-safe / likely-unsafe" ranking or decisive layer (FINDINGS.md §10 declined at 0.133–0.400 agreement).
- **Human validation closed:** do not reopen batch v3. Any precision number written anywhere is stated next to "95% upper bound on decisive error rate 16.1% (FINDINGS.md §6.2)".
- **Gates:** `npm run accuracy:gate` and `npm run soundness:audit` pass at the end of every block and at the end of the iteration; reviewed-corpus `unsafeRefutations` stays `0`; real-code audit survivors stay `0`.
- **No new runtime dependencies.** `package.json` has no `dependencies` today; keep it that way (no `minimatch`, no `glob`).
- **Platform:** Windows 10/11 with PowerShell and MinGW `gcc`/`g++`, plus Linux cloud development using the committed setup scripts. Keep npm scripts portable. Windows witness checks require the Windows toolchain and must report an explicit capability skip on Linux until the task supplies a Linux implementation. Record the platform beside campaign results.
- **Concrete defaults:** `vulsdetector.repoSourceAdmissionLimit` = 10000 (0 = uncapped with soft warning); `vulsdetector.repoScanConcurrency` = 1; `vulsdetector.localAnalysisMaxFiles` = 500; `vulsdetector.localAnalysisMaxTotalBytes` = 32000000; `vulsdetector.contextResolutionMaxFiles` = 4000 (0 = uncapped); `vulsdetector.repoCodeQLAutoBuildMaxSources` = 400; `vulsdetector.repoCodeQLBuildTimeoutMs` = 600000; `vulsdetector.autoExplainHardCeiling` = 25; `vulsdetector.aiTriageHardCeiling` = 50; `vulsdetector.enableRuntimeWitnesses` = false.

## Review Focus

1. **`findFiles` returns exactly its ceiling.** A workspace with more files than the discovery ceiling must report `truncated: true` and a "≥N discovered" lower bound, never an exact count that reads as complete. Pinned by `scripts/repo_discovery_test.cjs` check "ceiling hit is a lower bound" (Task 1).
2. **Cancel while a Semgrep child is running.** The child must be killed, findings from finished batches kept, unfinished files listed as unanalysed with reason "cancelled", no "No findings" message, receipt status `cancelled`. Pinned by `scripts/repo_scan_cancel_host_test.cjs` (Task 3) and `deriveScanStatus` tests (Task 4).
3. **Two sink statements on one line / a sink inside a macro expansion.** The contract must not borrow the neighbour statement's proof; without columns the anchor is `ambiguous` and the verdict abstains with band `not-read`. Pinned by `scripts/sink_anchor_test.cjs` and the three acceptance checks added to `scripts/evidence_contract_test.cjs` (Tasks 13–14).
4. **Triage rationale cites `E9` when only `E1`–`E2` exist, or cites nothing when no evidence was supplied.** Both must be downgraded to `needs_context` with `groundingViolation: true`. Pinned in `scripts/ai_triage_test.cjs` (Task 5).
5. **A witness that faults for the wrong reason.** A stub that calls `abort()`, a NULL argument dereference, or a zero-filled data stub dereference must not count as a witnessed overflow; only a fault whose address lies in the guard page counts. Pinned by `scripts/witness_workspace_test.cjs` checks "stub exits 3, never aborts" and "non-guard fault is not witnessed" (Task 23).

---

## Codebase facts Codex must know (verified 2026-11-13)

- The working tree is **dirty** (≈30 modified files including `src/extension.ts`, `src/evidenceContract.ts`, `package.json`). Task 0 handles this; never stash, revert or commit someone else's changes without the human.
- `src/extension.ts:3442` `findRepoSourceFiles(root)` calls `vscode.workspace.findFiles(pattern, exclude, 2000)` and filters with `isSupportedSourceFile`, `shouldSkipRepoFile`, `isRepoTestOrDemoFile` from `src/repoBuildCommand.ts`. Callers: `scanRepository` (`:6451`) and `generateThreatModel` (`:7601`).
- `src/extension.ts:745` `runSemgrepBatched` (batch 25, 180 s per batch, per-file retry, `recoverUnparsedFiles`) and `:894` `runCppcheckBatched` take no `AbortSignal`. `runSemgrepTargets` (`:706`) does not forward a signal, but `runSemgrepCli` in `src/semgrepProcess.ts:42` already accepts `options.signal` and kills the child.
- `src/extension.ts:6423` `scanRepository` uses `withProgress({ cancellable: false })` (`:6448`), loads **every** admitted file into `localSources` (`:6475-6485`), then runs `analyzeInterproceduralLifetime(localSources)` and `analyzeInterproceduralBuffers(localSources)`. Other `cancellable: false` sites: `:6008` (explain, has its own deadline), `:6108` (`scanFile`, single file), `:7415` (Ollama status), `:7472` (`rebuildCodeQLDb`), `:7548`/`:7598` (LLM generation). Only `scanRepository` and `rebuildCodeQLDb` change in this plan.
- `src/workspaceContext.ts:30` hardcodes `MAX_FILES = 4000`, so `vulsdetector.contextResolutionMaxFiles` above 4000 has no effect; `buildWorkspaceContext` (`src/extension.ts:3486`) reads every URI into an array first.
- `src/extension.ts:1362` `createAutoRepoCodeQLBuildCommand` writes a PS1 that compiles every source file; `:1423` `ensureRepoCodeQLDatabase` picks `repoCodeQLBuildCommand` → `getDefaultRepoBuildCommand` (build-codeql.ps1 / CMake / Make) → auto PS1, with a hardcoded 600000 ms timeout. `src/compilerFacts.ts:110-165` already reads `compile_commands.json` (private `commandTokens`, exported `compileCommandForFile`).
- `vulsdetector.useNewReportPanel` defaults to `false` and is read in 17 places in `extension.ts` (`:5191 … :6747`); the new panel already virtualizes (`src/report/client/virtualList.ts` `computeWindow`, used in `src/report/client/main.ts:254`).
- `src/aiTriage.ts:183-184`: `ungrounded = verdict !== 'needs_context' && evidenceIds.length > 0 && !cited`, where `cited` is "any supplied ID appears". So (a) no supplied evidence → verdict stands, (b) a fabricated `E9` is ignored, (c) real+fake passes. `scripts/ai_triage_test.cjs:143-147` currently **asserts** behaviour (a); Task 5 flips that assertion on purpose.
- `src/explainerContract.ts:223-225`: a `false_positive` verdict with zero valid citations only adds a warning; the verdict stays `false_positive` (UI shows "Model considers this alert safe").
- `src/findingRanking.ts:302` `selectFindingsForAutoExplanation(findings, limit)` returns **all** findings when `limit <= 0` ("0 for no cap" in `package.json`). On a large repo with the setting at 0 this is thousands of LLM calls. `scanRepository` also posts a UI update for every confirmed finding inside the explain loop (`:6702-6773`).
- `src/sarifMapping.ts` drops Semgrep `start.col`/`end.col`/`extra.lines`, and SARIF `startColumn`/`endColumn`/`snippet`. `Finding` (`src/findingTypes.ts`) has no column/snippet/revision fields. `findingCode` is the **whole line range** (`extractLineRangeSource`) and participates in `src/findingIdentity.ts` fingerprints — **never rewrite `findingCode`**.
- `src/evidenceContract.ts:366` `structuralContext` uses `alert.findingCode` as `sinkText`; two statements on one line are both "the sink". `findSinkRelativeLine` (`:223`) already refuses repeated text when `codeStartLine` is absent.
- `scripts/audit_real_findings.cjs` perturbs only `bounded-safety-evidenced` findings with five extent/read operators. `npm run soundness:real` points at `.vulsdetector-tmp/unseen-repos` (civetweb/dnsmasq/tinyproxy) with `--scan=unseen-c-v44`, whose repositories are jansson/libpng/toybox — **the npm script silently audits nothing** (`existsSync` → `continue`). The real repos live in `D:/FYP/unseen_evaluation/repos_c` and the latest frozen scan is `evaluation/results/external-repository-scan-unseen-c-v53-post12.json` (1,862 findings; 213 safety, 44 violation; CWE-22: 94 all unresolved; CWE-467: 1).
- `scripts/evaluate_external_repositories.cjs:102` caps every repository at `MAX_FILES_PER_REPOSITORY = 250`.
- Reviewed corpus metrics (`evaluation/results/reviewed-alert-ranking.json` → `contractMetrics`): decisiveCoverage 0.36, supportedPrecision 1, safetyEvidencePrecision 1, unsafeRefutations 0. `soundness-audit.json` summary: held 137, soundnessFailures 0.
- `src/witnessHarness.ts:197` `isFault` counts **any** access violation, `0xC0000409`, 134 (SIGABRT) and 139 as a witnessed fault. Combined with `zero`-role NULL arguments this can witness a NULL dereference as an "overflow". Task 23 replaces this decision with a guard-page-address check.
- `jansson` and `libpng` in `D:/FYP/unseen_evaluation/repos_c` have a `compile_commands.json` (generated by `scripts/prepare_repo_build_config.cjs`); `toybox` has none.
- Local candidates for the large-repo target (raw C/C++ file counts, before excludes): mongoose 2291, assimp 1537, botan 1457, libwebsockets 1090, curl 1010 under `.vulsdetector-tmp/`. None is guaranteed > 2000 *eligible*; Task 16 selects deterministically and falls back to cloning FFmpeg `n7.0`.

---

## File Structure & Responsibility Map

| File (relative to `EXT`) | Action | Responsibility | Task |
|---|---|---|---|
| `src/repoDiscovery.ts` | Create | Pure admission of discovered repo sources; counts discovered/eligible/admitted/truncated; exclude-glob builder | 1 |
| `src/extension.ts` | Modify | Wire discovery, cancel, budgets, CodeQL plan, panel selection, receipt, anchors, explain ceilings | 2,3,4,7,8,9,10,11,12,14,25 |
| `src/report/model.ts` | Modify | `ScanSummary.admission`, `scanStatus`, `localAnalysis`, `receiptPath`; `ReportModel.pathOriginCounts` | 2,4,7,11,20 |
| `src/report/client/overview.ts` | Modify | Admission / cancelled / budget banners; CWE-22 origin counts | 2,4,7,20 |
| `src/reportRender.ts` | Modify | Legacy panel: same banners in `renderSummaryBreakdown` | 2,4,7 |
| `src/scanBatches.ts` | Create | Generic cancellable, bounded-concurrency batch runner | 3 |
| `scripts/fixtures/fake_semgrep.cjs` | Create | Slow fake Semgrep CLI for cancel host test | 3 |
| `src/scanCoverageReceipt.ts` | Create | `ScanStatus`, `deriveScanStatus`, receipt types/builder/writer | 4,11 |
| `src/aiTriage.ts` | Modify | Evidence-ID gate (`assessGrounding`) | 5 |
| `scripts/last_iteration_replay.cjs` | Create | Baseline freeze / snapshot / compare helper | 6 |
| `src/localAnalysisBudget.ts` | Create | File/byte budgets for inter-procedural local analyses | 7 |
| `src/workspaceContext.ts` | Modify | Configurable `maxFiles`/`maxFileBytes`, iterable input | 8 |
| `src/codeqlBuildPlan.ts` | Create | Build-method preference incl. `compile_commands.json`; fail-fast refusal | 9 |
| `src/compilerFacts.ts` | Modify | Export `tokenizeCompileCommand` | 9 |
| `src/reportPanelSelection.ts` | Create | Default/auto selection of virtualized report panel | 10 |
| `src/findingTypes.ts` | Modify | `startColumn`, `endColumn`, `sinkSnippet`, `sourceRevision`, `sinkAnchor` | 12,14 |
| `src/sarifMapping.ts` | Modify | Retain columns + snippets for Semgrep/Cppcheck/CodeQL | 12 |
| `src/sinkAnchor.ts` | Create | Sink anchor + revision binding | 13 |
| `src/adjudication.ts` | Modify | `AlertInput.sinkAnchor` | 14 |
| `src/findingRanking.ts` | Modify | Pass anchor; path-origin feature | 14,20 |
| `src/evidenceContract.ts` | Modify | Anchor abstention; lifetime evidence facts; new fact kinds/provenance; `signEvidenceContract`; conditional packs | 14,17,18,19,24 |
| `scripts/audit_real_findings.cjs` | Modify | Per-pack operators (null/format/allocation), `byPack`, fail on zero repos | 15,27 |
| `scripts/lib/probeRecord.cjs` | Create | Declaration-before-run enforcement + results writer | 16 |
| `scripts/select_large_repo_target.cjs` | Create | Deterministic large-repo target selection + manifest | 16 |
| `scripts/evaluate_external_repositories.cjs` | Modify | `--max-files=`, admission counts, anchors, timings, maxRSS | 16,14 |
| `evaluation/probes/*.declaration.json` | Create | Thresholds, committed before probes | 17–23 |
| `scripts/probe_cwe467.cjs` | Create | CWE-467 population probe | 17 |
| `src/pointerSizeofProof.ts` | Create (conditional) | CWE-467 consequence-gated violation proof | 17 |
| `src/lifetimeIndex.ts` | Create | Lexical `free_sites` / `field_writes` index | 18 |
| `scripts/probe_lifetime_index.cjs` | Create | Attachable-evidence population probe | 18 |
| `scripts/probe_aggregate_layout.cjs` | Create | Layout interval population probe | 19 |
| `src/layoutInterval.ts` | Create (conditional) | Sound size interval of aggregates | 19 |
| `src/pathProvenance.ts` | Create | CWE-22 path-argument origin classification | 20 |
| `src/unresolvedRanking.ts` | Modify | Path-origin tiebreak | 20 |
| `scripts/probe_cwe22.cjs` | Create | Decidable-confined probe | 20 |
| `scripts/probe_interproc_write_length.cjs` | Create | Re-size of §4.12 ceiling on large corpus | 21 |
| `scripts/size_witness_decisive_v2.cjs` | Create | Parametrized decisive-surface sizing (D1) | 22 |
| `src/witnessHarness.ts` | Modify | Guard-page-address fault decision | 23 |
| `src/witnessWorkspace.ts` | Create | compile_commands TU harness, stubs, refinement, global destinations | 23 |
| `scripts/run_workspace_witness_campaign.cjs` | Create | Runs D2 over the eligible surface; per-repo concentration | 23 |
| `src/witnessEvidence.ts` | Create | Violation-only application of witness results to contracts | 24 |
| `src/explainerContract.ts` | Modify | Verdict downgrade on ungrounded `false_positive`; broad-citation rejection | 25 |
| `src/autoExplainBudget.ts` | Create | Hard ceilings for auto-explain / AI triage | 25 |
| `src/contextLookup.ts` | Modify | Catalog record budget; numeric-field rejection test | 26 |
| `src/contextLookupLoop.ts` | Create | One-fact-at-a-time loop with stop reasons and budgets | 26 |
| `scripts/soundness_coverage_matrix.cjs` | Create | pack × outcome × {fixture, counter, real-code, human} matrix | 27 |
| `scripts/last_iteration_campaign.cjs` | Create | Orchestrates the accuracy + large-repo campaign | 28 |
| `scripts/fill_findings_section.cjs` | Create | Fills FINDINGS §11 tokens from campaign JSON | 30 |
| `D:/FYP/FINDINGS.md` | Modify | New §11 with measured numbers (gains and declines) | 30 |
| `package.json` | Modify | Settings, commands, npm scripts, gate composition | 1–30 |
| `scripts/abstention_guard.cjs` | Modify | Add new resolver modules to the guarded list | 17,19 |

---

## Block 0 — Preflight

### Task 0: Preflight — clean tree, green gates, branch

**Files:** none modified.

**Interfaces:**
- Consumes: nothing.
- Produces: branch `last-iteration`; a known-green starting point every later task is diffed against.

- [ ] **Step 1: Check the working tree**

Run (from `D:/FYP`): `git status --porcelain`
Expected: empty output. **If not empty: STOP.** Report the list to the human and ask them to commit (or explicitly approve committing) their work-in-progress. Do not `git stash`, `git checkout --`, or commit those files yourself.

- [ ] **Step 2: Create the branch**

Run: `git switch -c last-iteration`
Expected: `Switched to a new branch 'last-iteration'`.

- [ ] **Step 3: Confirm the gates are green before touching anything**

Run (from `EXT`): `npm run accuracy:gate`
Expected: exit 0; last lines include the soundness audit summary with `0 soundness failures`.
Run: `npm run soundness:audit`
Expected: exit 0.
Run: `npm run ai-triage:test`
Expected: `AI triage tests passed (...)`.

If any gate is red: STOP and report; do not start Task 1 on a red baseline.

- [ ] **Step 4: Confirm the tools the plan relies on**

Run: `semgrep --version; cppcheck --version; codeql --version; gcc --version; git --version`
Expected: each prints a version. Record the output in your task notes (it is copied into the baseline in Task 6). A missing `codeql` or `gcc` does not block Block 1, but Tasks 9/23 must then record `unavailable` instead of results.

---

## Block 1 — Discovery admission, cancel, triage evidence IDs, baseline replay

### Task 1: Pure repository discovery admission (`src/repoDiscovery.ts`)

**Files:**
- Create: `src/repoDiscovery.ts`
- Create: `scripts/repo_discovery_test.cjs`
- Modify: `package.json` (`contributes.configuration.properties`, `scripts`)

**Interfaces:**
- Consumes: `isSupportedSourceFile`, `shouldSkipRepoFile`, `isRepoTestOrDemoFile` from `src/repoBuildCommand.ts`.
- Produces (used by Tasks 2, 11, 16, 28):

```ts
export const REPO_SOURCE_GLOB = '**/*.{c,cc,cpp,cxx,h,hh,hpp,hxx}';
export const DEFAULT_REPO_EXCLUDE_DIRECTORIES: readonly string[];
export const DEFAULT_REPO_SOURCE_ADMISSION_LIMIT = 10000;
export const UNCAPPED_SOFT_WARN_THRESHOLD = 20000;

export interface RepoDiscoveryReceipt {
    discovered: number;              // raw hits returned by the file search
    discoveredIsLowerBound: boolean; // the search hit its own ceiling
    eligible: number;                // after supported/skip/test filters
    admitted: number;
    notAdmitted: number;             // eligible - admitted (a lower bound if discoveredIsLowerBound)
    truncated: boolean;              // notAdmitted > 0 || discoveredIsLowerBound
    skippedUnsupported: number;
    skippedByDirectoryRule: number;
    skippedTestOrDemo: number;
    admissionLimit: number;          // 0 = uncapped
    searchCeiling?: number;          // maxResults passed to the search, if any
    excludeGlob: string;
    includeGlobs: string[];
    uncappedWarning?: string;
}
export interface RepoDiscoveryResult { files: string[]; receipt: RepoDiscoveryReceipt; }
export interface RepoAdmissionOptions {
    admissionLimit: number;
    searchCeiling?: number;
    excludeGlob: string;
    includeGlobs?: readonly string[];
}
export function buildRepoExcludeGlob(extraExcludeGlobs?: readonly string[]): string;
export function searchCeilingFor(admissionLimit: number): number | undefined;
export function admitRepoSources(rawPaths: readonly string[], options: RepoAdmissionOptions): RepoDiscoveryResult;
export function formatAdmissionSummary(receipt: RepoDiscoveryReceipt): string;
```

- [ ] **Step 1: Write the failing test** — `scripts/repo_discovery_test.cjs`

```js
'use strict';
const assert = require('assert');
const path = require('path');
const {
    admitRepoSources, buildRepoExcludeGlob, searchCeilingFor, formatAdmissionSummary,
    DEFAULT_REPO_SOURCE_ADMISSION_LIMIT, UNCAPPED_SOFT_WARN_THRESHOLD
} = require('../out/repoDiscovery.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }
const root = path.join('C:', 'repo');
const p = rel => path.join(root, ...rel.split('/'));
const exclude = buildRepoExcludeGlob();

check('default limit is 10000', () => assert.strictEqual(DEFAULT_REPO_SOURCE_ADMISSION_LIMIT, 10000));

check('filters unsupported, vendored and test files and counts each', () => {
    const r = admitRepoSources([
        p('src/a.c'), p('src/b.h'), p('src/readme.txt'),
        p('third_party/z.c'), p('src/a_test.c'), p('src/tests/t.c')
    ], { admissionLimit: 10, excludeGlob: exclude });
    assert.deepStrictEqual(r.files, [p('src/a.c'), p('src/b.h')]);
    assert.strictEqual(r.receipt.discovered, 6);
    assert.strictEqual(r.receipt.eligible, 2);
    assert.strictEqual(r.receipt.admitted, 2);
    assert.strictEqual(r.receipt.skippedUnsupported, 1);
    assert.strictEqual(r.receipt.skippedByDirectoryRule, 2);
    assert.strictEqual(r.receipt.skippedTestOrDemo, 1);
    assert.strictEqual(r.receipt.truncated, false);
});

check('admission limit truncates deterministically by sorted path', () => {
    const r = admitRepoSources([p('src/c.c'), p('src/a.c'), p('src/b.c')], { admissionLimit: 2, excludeGlob: exclude });
    assert.deepStrictEqual(r.files, [p('src/a.c'), p('src/b.c')]);
    assert.strictEqual(r.receipt.truncated, true);
    assert.strictEqual(r.receipt.notAdmitted, 1);
});

check('ceiling hit is a lower bound and marks truncation even when eligible <= limit', () => {
    const raw = [p('src/a.c'), p('src/b.c'), p('src/c.c'), p('src/d.c')];
    const r = admitRepoSources(raw, { admissionLimit: 10, searchCeiling: 4, excludeGlob: exclude });
    assert.strictEqual(r.receipt.discoveredIsLowerBound, true);
    assert.strictEqual(r.receipt.truncated, true);
    assert.match(formatAdmissionSummary(r.receipt), /≥4 discovered/);
});

check('limit 0 is uncapped and has no search ceiling', () => {
    assert.strictEqual(searchCeilingFor(0), undefined);
    assert.strictEqual(searchCeilingFor(10), 40);
    const raw = Array.from({ length: 50 }, (_, i) => p(`src/f${String(i).padStart(3, '0')}.c`));
    const r = admitRepoSources(raw, { admissionLimit: 0, excludeGlob: exclude });
    assert.strictEqual(r.receipt.admitted, 50);
    assert.strictEqual(r.receipt.truncated, false);
    assert.strictEqual(r.receipt.uncappedWarning, undefined);
});

check('uncapped admission above the soft threshold warns but admits everything', () => {
    const raw = Array.from({ length: UNCAPPED_SOFT_WARN_THRESHOLD + 1 }, (_, i) => p(`src/f${i}.c`));
    const r = admitRepoSources(raw, { admissionLimit: 0, excludeGlob: exclude });
    assert.strictEqual(r.receipt.admitted, UNCAPPED_SOFT_WARN_THRESHOLD + 1);
    assert.match(r.receipt.uncappedWarning, /20000/);
});

check('case-variant duplicates are admitted once on win32', () => {
    if (process.platform !== 'win32') { return; }
    const r = admitRepoSources([p('src/A.c'), p('src/a.c')], { admissionLimit: 10, excludeGlob: exclude });
    assert.strictEqual(r.receipt.admitted, 1);
});

check('extra exclude globs are merged into one brace glob', () => {
    assert.strictEqual(buildRepoExcludeGlob(), '**/{.git,node_modules,dist,out,build,cmake-build*,.vscode,.vulsdetector-*,test,tests,docs,examples,contrib,vendor,third_party,external}/**');
    assert.strictEqual(buildRepoExcludeGlob(['**/gen/**', '**/*.pb.c']),
        '{**/{.git,node_modules,dist,out,build,cmake-build*,.vscode,.vulsdetector-*,test,tests,docs,examples,contrib,vendor,third_party,external}/**,**/gen/**,**/*.pb.c}');
});

check('summary names the setting when truncated', () => {
    const r = admitRepoSources([p('src/a.c'), p('src/b.c')], { admissionLimit: 1, excludeGlob: exclude });
    assert.match(formatAdmissionSummary(r.receipt), /Admitted 1 of 2 eligible/);
    assert.match(formatAdmissionSummary(r.receipt), /vulsdetector\.repoSourceAdmissionLimit=1/);
});

console.log(`repo discovery tests passed (${passed})`);
```

- [ ] **Step 2: Run it to verify it fails**

Add to `package.json` `scripts`: `"repo-discovery:test": "npm run compile-tests && node scripts/repo_discovery_test.cjs"`.
Run: `npm run repo-discovery:test`
Expected: FAIL — `Cannot find module '../out/repoDiscovery.js'`.

- [ ] **Step 3: Implement `src/repoDiscovery.ts`**

```ts
// Admission of repository sources for a repo scan. Pure (no `vscode`), so the
// extension and the evaluation harness count discovered/eligible/admitted the
// same way. A scan that did not read every eligible file must be able to say so.
import * as path from 'path';
import { isSupportedSourceFile, shouldSkipRepoFile, isRepoTestOrDemoFile } from './repoBuildCommand';

export const REPO_SOURCE_GLOB = '**/*.{c,cc,cpp,cxx,h,hh,hpp,hxx}';
export const DEFAULT_REPO_EXCLUDE_DIRECTORIES: readonly string[] = [
    '.git', 'node_modules', 'dist', 'out', 'build', 'cmake-build*', '.vscode', '.vulsdetector-*',
    'test', 'tests', 'docs', 'examples', 'contrib', 'vendor', 'third_party', 'external'
];
export const DEFAULT_REPO_SOURCE_ADMISSION_LIMIT = 10000;
export const UNCAPPED_SOFT_WARN_THRESHOLD = 20000;
/** The search over-fetches so that filtering cannot hide files beyond the limit. */
const SEARCH_OVERFETCH_FACTOR = 4;

// (interfaces exactly as in the Interfaces block above)

export function buildRepoExcludeGlob(extraExcludeGlobs: readonly string[] = []): string {
    const base = `**/{${DEFAULT_REPO_EXCLUDE_DIRECTORIES.join(',')}}/**`;
    const extra = extraExcludeGlobs.map(glob => glob.trim()).filter(Boolean);
    return extra.length ? `{${[base, ...extra].join(',')}}` : base;
}

export function searchCeilingFor(admissionLimit: number): number | undefined {
    return admissionLimit > 0 ? admissionLimit * SEARCH_OVERFETCH_FACTOR : undefined;
}

function identity(file: string): string {
    const normalized = path.normalize(file);
    return process.platform === 'win32' ? normalized.toLowerCase() : normalized;
}

export function admitRepoSources(rawPaths: readonly string[], options: RepoAdmissionOptions): RepoDiscoveryResult {
    const seen = new Set<string>();
    const eligible: string[] = [];
    let skippedUnsupported = 0, skippedByDirectoryRule = 0, skippedTestOrDemo = 0;
    for (const file of rawPaths) {
        const key = identity(file);
        if (seen.has(key)) { continue; }
        seen.add(key);
        if (!isSupportedSourceFile(file)) { skippedUnsupported++; continue; }
        if (shouldSkipRepoFile(file)) { skippedByDirectoryRule++; continue; }
        if (isRepoTestOrDemoFile(file)) { skippedTestOrDemo++; continue; }
        eligible.push(file);
    }
    eligible.sort((a, b) => a.localeCompare(b));
    const limit = Math.max(0, Math.floor(options.admissionLimit || 0));
    const files = limit > 0 ? eligible.slice(0, limit) : eligible;
    const discoveredIsLowerBound = options.searchCeiling !== undefined && rawPaths.length >= options.searchCeiling;
    const notAdmitted = eligible.length - files.length;
    const receipt: RepoDiscoveryReceipt = {
        discovered: rawPaths.length,
        discoveredIsLowerBound,
        eligible: eligible.length,
        admitted: files.length,
        notAdmitted,
        truncated: notAdmitted > 0 || discoveredIsLowerBound,
        skippedUnsupported, skippedByDirectoryRule, skippedTestOrDemo,
        admissionLimit: limit,
        ...(options.searchCeiling !== undefined ? { searchCeiling: options.searchCeiling } : {}),
        excludeGlob: options.excludeGlob,
        includeGlobs: [...(options.includeGlobs || [])],
        ...(limit === 0 && eligible.length > UNCAPPED_SOFT_WARN_THRESHOLD
            ? { uncappedWarning: `Admission is uncapped and ${eligible.length} files exceed the ${UNCAPPED_SOFT_WARN_THRESHOLD}-file soft threshold; expect a long scan.` }
            : {})
    };
    return { files, receipt };
}

export function formatAdmissionSummary(r: RepoDiscoveryReceipt): string {
    const discovered = `${r.discoveredIsLowerBound ? '≥' : ''}${r.discovered} discovered`;
    if (!r.truncated) { return `Admitted all ${r.admitted} eligible C/C++ files (${discovered}).`; }
    const why = r.notAdmitted > 0
        ? `truncated by vulsdetector.repoSourceAdmissionLimit=${r.admissionLimit}`
        : `the file search stopped at its ${r.searchCeiling}-result ceiling`;
    return `Admitted ${r.admitted} of ${r.eligible}${r.discoveredIsLowerBound ? '+' : ''} eligible C/C++ files (${discovered}; ${why}). Files not admitted were not scanned — results are incomplete, not clean.`;
}
```

- [ ] **Step 4: Add the settings to `package.json`** (inside `contributes.configuration.properties`, next to `vulsdetector.contextResolutionMaxFiles`)

```json
"vulsdetector.repoSourceAdmissionLimit": {
  "type": "number",
  "default": 10000,
  "minimum": 0,
  "description": "Maximum eligible C/C++ files a repository scan admits. 0 admits every eligible file (a warning is shown above 20000). Files beyond the limit are reported as not scanned, never as clean."
},
"vulsdetector.repoScanIncludeGlobs": {
  "type": "array",
  "items": { "type": "string" },
  "default": [],
  "description": "Optional workspace-relative globs that replace the default C/C++ source pattern for repository scans (for example \"src/**/*.c\")."
},
"vulsdetector.repoScanExcludeGlobs": {
  "type": "array",
  "items": { "type": "string" },
  "default": [],
  "description": "Additional globs excluded from repository scans, on top of the built-in vendor/test/build exclusions."
}
```

- [ ] **Step 5: Run the test to verify it passes**

Run: `npm run repo-discovery:test`
Expected: `repo discovery tests passed (9)`.

- [ ] **Step 6: Commit**

```bash
git add src/repoDiscovery.ts scripts/repo_discovery_test.cjs package.json
git commit -m "feat(scan): honest repository source admission with truncation receipt"
```

**Acceptance checks:** all 9 checks pass; `npm run compile-tests` clean; no `vscode` import in `src/repoDiscovery.ts` (`rg -n "from 'vscode'" src/repoDiscovery.ts` → no output).

**Do NOT:** prioritise "interesting" files when truncating (deterministic path order only — a ranking-driven admission would make coverage depend on the analyser's own opinion); change `shouldSkipRepoFile` semantics (the evaluation harness and smoke test bind it).

---

### Task 2: Wire admission into `findRepoSourceFiles` and surface it in both report panels

**Files:**
- Modify: `src/extension.ts:3442-3450` (`findRepoSourceFiles`), `:6451` (`scanRepository` caller), `:7601` (`generateThreatModel` caller), `:6549-6581` (no-findings branch), `:6776-6778` (final message)
- Modify: `src/report/model.ts:207-222` (`ScanSummary`)
- Modify: `src/report/client/overview.ts:18-28` (`coverageBlock`)
- Modify: `src/reportRender.ts:355-400` (summary breakdown)
- Create: `scripts/repo_discovery_host_test.cjs`
- Modify: `scripts/report_overview_test.cjs`, `scripts/report_render_test.cjs`

**Interfaces:**
- Consumes: Task 1 exports.
- Produces: `findRepoSourceFiles(root: vscode.Uri): Promise<RepoDiscoveryResult>`; `ScanSummary.admission?: RepoDiscoveryReceipt`.

- [ ] **Step 1: Write the failing host test** — `scripts/repo_discovery_host_test.cjs`

```js
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const Module = require('node:module');

const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'repo-discovery-host-'));
const settings = { repoSourceAdmissionLimit: 3, repoScanIncludeGlobs: [], repoScanExcludeGlobs: ['**/gen/**'] };
const config = { get: (key, fallback) => (key in settings ? settings[key] : fallback), inspect: () => undefined };
const calls = [];
const uris = Array.from({ length: 5 }, (_, i) => ({ fsPath: path.join(repo, 'src', `f${i}.c`) }));
const vscode = {
    Uri: { file: fsPath => ({ fsPath }) },
    RelativePattern: class { constructor(base, pattern) { this.base = base; this.pattern = pattern; } },
    workspace: {
        workspaceFolders: [{ uri: { fsPath: repo } }],
        getConfiguration: () => config,
        getWorkspaceFolder: () => ({ uri: { fsPath: repo } }),
        findFiles: async (include, exclude, max) => { calls.push({ include, exclude, max }); return uris.slice(0, max ?? uris.length); }
    },
    window: { showWarningMessage: () => {}, showInformationMessage: () => {}, showErrorMessage: () => {} }
};
const filename = path.resolve(__dirname, '../out/extension.js');
const extension = new Module(filename, module);
extension.filename = filename;
extension.paths = Module._nodeModulePaths(path.dirname(filename));
const originalLoad = Module._load;
Module._load = function (request) { return request === 'vscode' ? vscode : originalLoad.apply(this, arguments); };
try {
    extension._compile(fs.readFileSync(filename, 'utf8') + '\nmodule.exports.discoveryTest = { findRepoSourceFiles };\n', filename);
} finally { Module._load = originalLoad; }

(async () => {
    const { findRepoSourceFiles } = extension.exports.discoveryTest;
    const result = await findRepoSourceFiles({ fsPath: repo });
    assert.equal(calls.length, 1);
    assert.equal(calls[0].max, 12, 'search over-fetches 4x the admission limit');
    assert.match(calls[0].exclude.pattern, /\*\*\/gen\/\*\*/, 'user excludes reach the search');
    assert.equal(result.files.length, 3);
    assert.equal(result.receipt.eligible, 5);
    assert.equal(result.receipt.truncated, true);

    settings.repoSourceAdmissionLimit = 0;
    calls.length = 0;
    const uncapped = await findRepoSourceFiles({ fsPath: repo });
    assert.equal(calls[0].max, undefined, 'limit 0 searches without a ceiling');
    assert.equal(uncapped.files.length, 5);
    assert.equal(uncapped.receipt.truncated, false);

    settings.repoScanIncludeGlobs = ['src/**/*.c', 'lib/**/*.c'];
    calls.length = 0;
    await findRepoSourceFiles({ fsPath: repo });
    assert.equal(calls.length, 2, 'one search per include glob');
    console.log('repo discovery host tests passed');
})().catch(error => { console.error(error); process.exit(1); });
```

Add script: `"repo-discovery-host:test": "npm run compile-tests && node scripts/repo_discovery_host_test.cjs"`.

- [ ] **Step 2: Run it to verify it fails**

Run: `npm run repo-discovery-host:test`
Expected: FAIL — `calls[0].max` is `2000` (or `result.files` undefined because the function returns `string[]`).

- [ ] **Step 3: Rewrite `findRepoSourceFiles`** (replace the whole function at `src/extension.ts:3442`)

```ts
async function findRepoSourceFiles(root: vscode.Uri): Promise<RepoDiscoveryResult> {
    const config = vscode.workspace.getConfiguration('vulsdetector');
    const admissionLimit = Math.max(0, config.get<number>('repoSourceAdmissionLimit', DEFAULT_REPO_SOURCE_ADMISSION_LIMIT));
    const includeGlobs = (config.get<string[]>('repoScanIncludeGlobs', []) || []).map(g => String(g).trim()).filter(Boolean);
    const excludeGlob = buildRepoExcludeGlob(config.get<string[]>('repoScanExcludeGlobs', []) || []);
    const searchCeiling = searchCeilingFor(admissionLimit);
    const exclude = new vscode.RelativePattern(root, excludeGlob);
    const patterns = includeGlobs.length ? includeGlobs : [REPO_SOURCE_GLOB];
    const raw: string[] = [];
    for (const pattern of patterns) {
        const uris = await vscode.workspace.findFiles(new vscode.RelativePattern(root, pattern), exclude, searchCeiling);
        raw.push(...uris.map(uri => uri.fsPath));
    }
    return admitRepoSources(raw, { admissionLimit, searchCeiling, excludeGlob, includeGlobs });
}
```

Add the import near the other local imports at the top of `extension.ts`:

```ts
import {
    admitRepoSources, buildRepoExcludeGlob, searchCeilingFor, formatAdmissionSummary,
    REPO_SOURCE_GLOB, DEFAULT_REPO_SOURCE_ADMISSION_LIMIT, RepoDiscoveryResult
} from './repoDiscovery';
```

Note: with several include globs the per-glob ceiling makes `discoveredIsLowerBound` conservative (`raw.length >= searchCeiling` across globs). That is intentional — over-reporting truncation is honest; under-reporting is not.

- [ ] **Step 4: Update both callers**

In `scanRepository` (`:6450-6455`):

```ts
progress.report({ message: 'Finding C/C++ files...' });
const discovery = await findRepoSourceFiles(root);
const sourceFiles = discovery.files;
if (discovery.receipt.truncated) {
    vscode.window.showWarningMessage(`VulsDetector: ${formatAdmissionSummary(discovery.receipt)}`);
}
if (discovery.receipt.uncappedWarning) {
    vscode.window.showWarningMessage(`VulsDetector: ${discovery.receipt.uncappedWarning}`);
}
if (sourceFiles.length === 0) {
    vscode.window.showInformationMessage('VulsDetector: No C/C++ files found in selected folder.');
    return;
}
```

Add `admission: discovery.receipt` to the `summary: ScanSummary` literal (`:6532`). In the no-findings branch (`:6575`) prefix the information message with the truncation text when `discovery.receipt.truncated`:

```ts
const admissionNote = discovery.receipt.truncated ? ` ${formatAdmissionSummary(discovery.receipt)}` : '';
// existing message + admissionNote; when truncated, never say "No findings in N scanned files." alone:
vscode.window.showInformationMessage(
    (unanalyzedFiles.length === 0 && !discovery.receipt.truncated)
        ? `VulsDetector: No findings in ${sourceFiles.length} scanned files.`
        : `VulsDetector: No findings in ${sourceFiles.length} scanned files, but coverage is incomplete — this is not a clean result.${admissionNote}`
        + (unanalyzedFiles.length ? ` ${unanalyzedFiles.length} file(s) were not fully analysed.` : '')
);
```

In `generateThreatModel` (`:7601`): `const files = (await findRepoSourceFiles(workspaceFolders[0].uri)).files;`.

- [ ] **Step 5: Extend `ScanSummary`** (`src/report/model.ts`)

```ts
import type { RepoDiscoveryReceipt } from '../repoDiscovery';
// inside ScanSummary:
    /** How the scanned file set was admitted. Absent for single-file scans. */
    admission?: RepoDiscoveryReceipt;
```

(`model.ts` is bundled into the webview client; a `type`-only import erases at build time — keep it `import type`.)

- [ ] **Step 6: Write the failing report tests**

Append to `scripts/report_overview_test.cjs` before the final `console.log`:

```js
check('a truncated admission is announced even when every admitted file was read', () => {
    const truncated = { ...model,
        coverage: { total: 0, notParsedAtAll: 0, partial: 0, fullyRead: true, files: [] },
        summary: { ...model.summary, admission: { discovered: 12000, discoveredIsLowerBound: false, eligible: 11000,
            admitted: 10000, notAdmitted: 1000, truncated: true, skippedUnsupported: 0, skippedByDirectoryRule: 0,
            skippedTestOrDemo: 0, admissionLimit: 10000, excludeGlob: 'x', includeGlobs: [] } } };
    const html = renderOverview(truncated);
    assert.match(html, /10000 of 11000/);
    assert.match(html, /not scanned/i);
});
check('an untruncated admission adds no banner', () => {
    const full = { ...model, coverage: { total: 0, notParsedAtAll: 0, partial: 0, fullyRead: true, files: [] },
        summary: { ...model.summary, admission: { discovered: 5, discoveredIsLowerBound: false, eligible: 5, admitted: 5,
            notAdmitted: 0, truncated: false, skippedUnsupported: 0, skippedByDirectoryRule: 0, skippedTestOrDemo: 0,
            admissionLimit: 10000, excludeGlob: 'x', includeGlobs: [] } } };
    assert.doesNotMatch(renderOverview(full), /not scanned/i);
});
```

Append the analogous check to `scripts/report_render_test.cjs` using the function that renders the legacy summary (`renderSummaryBreakdown` is exported from `out/reportRender.js`; open the test file, find how it already calls it, and reuse its `summary` fixture):

```js
const truncatedSummary = { ...summaryFixture, admission: { discovered: 12000, discoveredIsLowerBound: true, eligible: 11000,
    admitted: 10000, notAdmitted: 1000, truncated: true, skippedUnsupported: 0, skippedByDirectoryRule: 0,
    skippedTestOrDemo: 0, admissionLimit: 10000, searchCeiling: 40000, excludeGlob: 'x', includeGlobs: [] } };
const legacyHtml = renderSummaryBreakdown([], truncatedSummary);
assert.match(legacyHtml, /10000 of 11000\+/);
assert.match(legacyHtml, /not scanned/i);
```

(If the existing fixture variable is named differently, use that name — do not create a second fixture.)

Run: `npm run report-overview:test` and `npm run compile-tests && node scripts/report_render_test.cjs`
Expected: FAIL on the new checks.

- [ ] **Step 7: Render the banners**

`src/report/client/overview.ts` — add above `coverageBlock` and call it first inside `coverageBlock`:

```ts
function admissionBlock(model: ReportModel): string {
    const a = model.summary.admission;
    if (!a || !a.truncated) { return ''; }
    const eligible = `${a.eligible}${a.discoveredIsLowerBound ? '+' : ''}`;
    return `<section class="coverage-banner">
        <strong>${a.admitted} of ${eligible} eligible files were scanned</strong>
        <p>${a.notAdmitted > 0 ? `${a.notAdmitted} files were not scanned (admission limit ${a.admissionLimit}).` : 'The file search stopped at its ceiling, so more files may exist.'}
           Files not scanned are not clean &mdash; they're unread.</p>
    </section>`;
}

function coverageBlock(model: ReportModel): string {
    const admission = admissionBlock(model);
    const c = model.coverage;
    if (c.fullyRead) { return admission; }
    // ... existing body, returning `${admission}<section class="coverage-banner">...`
}
```

`src/reportRender.ts` — in the function containing `Files scanned:` (`:362`), add right after that span:

```ts
${summary.admission?.truncated ? `<span class="coverage-warning">Files admitted: ${summary.admission.admitted} of ${summary.admission.eligible}${summary.admission.discoveredIsLowerBound ? '+' : ''} eligible — the rest were not scanned</span>` : ''}
```

Use the file's existing `escapeHtml` helper for any string that is not a number (all interpolated values above are numbers).

- [ ] **Step 8: Run all affected tests**

Run: `npm run repo-discovery-host:test; npm run report-overview:test; npm run compile-tests; node scripts/report_render_test.cjs; npm run smoke`
Expected: all pass. (`npm run smoke` exercises `scanRepository` plumbing via the bundle.)

- [ ] **Step 9: Commit**

```bash
git add src/extension.ts src/report/model.ts src/report/client/overview.ts src/reportRender.ts scripts/repo_discovery_host_test.cjs scripts/report_overview_test.cjs scripts/report_render_test.cjs package.json
git commit -m "feat(scan): admit >2000 repo sources and surface truncation in both report panels"
```

**Acceptance checks:** a repo scan of a tree with 3000 eligible files admits 3000 (manual F5 run on `.vulsdetector-tmp/random-repo-evaluation/mongoose` or any >2000 tree: summary shows admitted count; no banner when not truncated); setting the limit to 100 shows the warning toast and both banners.

**Do NOT:** keep any literal `2000` in `findRepoSourceFiles`; show "No findings" without the incomplete-coverage qualifier when `truncated`.

---

### Task 3: Cancellable, bounded-concurrency batch runner and signal threading

**Files:**
- Create: `src/scanBatches.ts`
- Create: `scripts/scan_batches_test.cjs`
- Create: `scripts/fixtures/fake_semgrep.cjs`
- Create: `scripts/repo_scan_cancel_host_test.cjs`
- Modify: `src/extension.ts:706-743` (`runSemgrepTargets`), `:745-814` (`runSemgrepBatched`), `:576-673` (`recoverUnparsedFiles`), `:852-892` (`runCppcheckTargets`), `:894-913` (`runCppcheckBatched`)
- Modify: `package.json` (setting `vulsdetector.repoScanConcurrency`, scripts)

**Interfaces:**
- Produces:

```ts
// src/scanBatches.ts
export interface BatchOutcome<T> { index: number; batch: string[]; value?: T; error?: unknown; aborted: boolean; }
export interface BatchRunResult<T> {
    outcomes: BatchOutcome<T>[];      // sorted by index
    completedFiles: string[];         // files in batches that resolved or failed non-abort
    abortedFiles: string[];           // files in batches that were running when the signal fired
    notStartedFiles: string[];        // files never handed to runBatch
    cancelled: boolean;
}
export interface BatchRunOptions<T> {
    items: readonly string[];
    batchSize: number;
    concurrency: number;
    signal?: AbortSignal;
    runBatch(batch: string[], signal: AbortSignal | undefined, index: number): Promise<T>;
    onBatchStart?(startIndex: number, endIndex: number, total: number): void;
}
export function clampConcurrency(value: unknown): number;   // integer in [1, 8], default 1
export function isAbortError(error: unknown): boolean;      // code 'ABORT_ERR' or name 'AbortError'
export async function runCancellableBatches<T>(options: BatchRunOptions<T>): Promise<BatchRunResult<T>>;
export const CANCELLED_REASON = 'the scan was cancelled before this file was analysed';
```

- `runSemgrepBatched(filePaths, rulesPath, progress?, label?, options?: { signal?: AbortSignal; concurrency?: number })` → `{ findings, failures, unanalyzed, cancelled: boolean, notScanned: string[] }`.
- `runCppcheckBatched(filePaths, progress?, options?: { signal?: AbortSignal; concurrency?: number })` → `{ findings, failures, cancelled: boolean, notScanned: string[] }`.

- [ ] **Step 1: Write the failing unit test** — `scripts/scan_batches_test.cjs`

```js
'use strict';
const assert = require('assert');
const { runCancellableBatches, clampConcurrency, isAbortError, CANCELLED_REASON } = require('../out/scanBatches.js');

const delay = (ms, signal) => new Promise((resolve, reject) => {
    const timer = setTimeout(resolve, ms);
    signal?.addEventListener('abort', () => { clearTimeout(timer); const e = new Error('aborted'); e.code = 'ABORT_ERR'; reject(e); }, { once: true });
});
const files = Array.from({ length: 10 }, (_, i) => `f${i}.c`);

(async () => {
    assert.strictEqual(clampConcurrency(undefined), 1);
    assert.strictEqual(clampConcurrency(0), 1);
    assert.strictEqual(clampConcurrency(99), 8);
    assert.strictEqual(clampConcurrency(3.7), 3);
    assert.ok(isAbortError(Object.assign(new Error('x'), { code: 'ABORT_ERR' })));
    assert.ok(isAbortError(Object.assign(new Error('x'), { name: 'AbortError' })));
    assert.ok(!isAbortError(new Error('ETIMEDOUT')));
    assert.match(CANCELLED_REASON, /cancelled/);

    // Serial run completes every batch in order.
    const serial = await runCancellableBatches({ items: files, batchSize: 3, concurrency: 1, runBatch: async b => b.length });
    assert.deepStrictEqual(serial.outcomes.map(o => o.value), [3, 3, 3, 1]);
    assert.strictEqual(serial.cancelled, false);
    assert.strictEqual(serial.completedFiles.length, 10);

    // Abort during the second batch: first kept, second aborted, rest not started.
    const controller = new AbortController();
    const cancelled = await runCancellableBatches({
        items: files, batchSize: 3, concurrency: 1, signal: controller.signal,
        runBatch: async (batch, signal, index) => { if (index === 1) { setTimeout(() => controller.abort(), 10); } await delay(50, signal); return batch; }
    });
    assert.strictEqual(cancelled.cancelled, true);
    assert.deepStrictEqual(cancelled.completedFiles, ['f0.c', 'f1.c', 'f2.c']);
    assert.deepStrictEqual(cancelled.abortedFiles, ['f3.c', 'f4.c', 'f5.c']);
    assert.deepStrictEqual(cancelled.notStartedFiles, ['f6.c', 'f7.c', 'f8.c', 'f9.c']);

    // Already-aborted signal starts nothing.
    const pre = new AbortController(); pre.abort();
    const none = await runCancellableBatches({ items: files, batchSize: 5, concurrency: 2, signal: pre.signal, runBatch: async () => { throw new Error('must not run'); } });
    assert.strictEqual(none.notStartedFiles.length, 10);
    assert.strictEqual(none.outcomes.length, 0);

    // Non-abort errors are recorded and the run continues.
    const failing = await runCancellableBatches({ items: files, batchSize: 5, concurrency: 1, runBatch: async (b, s, i) => { if (i === 0) { throw new Error('boom'); } return b.length; } });
    assert.strictEqual(failing.outcomes[0].error.message, 'boom');
    assert.strictEqual(failing.outcomes[1].value, 5);
    assert.strictEqual(failing.cancelled, false);

    // Concurrency 3 runs at most 3 at once and still reports by index.
    let active = 0, peak = 0;
    const parallel = await runCancellableBatches({ items: files, batchSize: 1, concurrency: 3, runBatch: async (b) => { active++; peak = Math.max(peak, active); await delay(5); active--; return b[0]; } });
    assert.ok(peak <= 3 && peak >= 2, `peak concurrency ${peak}`);
    assert.deepStrictEqual(parallel.outcomes.map(o => o.value), files);
    console.log('scan batch tests passed');
})().catch(error => { console.error(error); process.exit(1); });
```

Add scripts: `"scan-batches:test": "npm run compile-tests && node scripts/scan_batches_test.cjs"`.

- [ ] **Step 2: Run it to verify it fails**

Run: `npm run scan-batches:test`
Expected: FAIL — module not found.

- [ ] **Step 3: Implement `src/scanBatches.ts`**

```ts
// A batch runner a cancelled scan can stop mid-way without losing the batches
// it already finished. Files it never analysed are returned by name so the
// caller can report them as unread, not clean.
export const CANCELLED_REASON = 'the scan was cancelled before this file was analysed';

export function clampConcurrency(value: unknown): number {
    const n = Math.floor(Number(value));
    return Number.isFinite(n) ? Math.min(8, Math.max(1, n)) : 1;
}

export function isAbortError(error: unknown): boolean {
    const e = error as { code?: unknown; name?: unknown } | undefined;
    return e?.code === 'ABORT_ERR' || e?.name === 'AbortError';
}

export async function runCancellableBatches<T>(options: BatchRunOptions<T>): Promise<BatchRunResult<T>> {
    const size = Math.max(1, Math.floor(options.batchSize));
    const batches: string[][] = [];
    for (let start = 0; start < options.items.length; start += size) {
        batches.push(options.items.slice(start, start + size));
    }
    const outcomes: BatchOutcome<T>[] = [];
    let next = 0;
    const worker = async () => {
        while (next < batches.length && !options.signal?.aborted) {
            const index = next++;
            const batch = batches[index];
            const start = index * size;
            options.onBatchStart?.(start + 1, start + batch.length, options.items.length);
            try {
                const value = await options.runBatch(batch, options.signal, index);
                outcomes.push({ index, batch, value, aborted: false });
            } catch (error) {
                outcomes.push({ index, batch, error, aborted: isAbortError(error) || Boolean(options.signal?.aborted) });
            }
        }
    };
    await Promise.all(Array.from({ length: Math.min(clampConcurrency(options.concurrency), batches.length || 1) }, worker));
    outcomes.sort((a, b) => a.index - b.index);
    const started = new Set(outcomes.map(o => o.index));
    return {
        outcomes,
        completedFiles: outcomes.filter(o => !o.aborted).flatMap(o => o.batch),
        abortedFiles: outcomes.filter(o => o.aborted).flatMap(o => o.batch),
        notStartedFiles: batches.filter((_, i) => !started.has(i)).flat(),
        cancelled: Boolean(options.signal?.aborted)
    };
}
```

(Paste the interfaces from the Interfaces block above into the file, above the functions.)

- [ ] **Step 4: Run the unit test to verify it passes**

Run: `npm run scan-batches:test`
Expected: `scan batch tests passed`.

- [ ] **Step 5: Thread the signal through Semgrep and Cppcheck**

`runSemgrepTargets` — add a trailing parameter and forward it:

```ts
export async function runSemgrepTargets(
    filePaths: string[], rulesPath: string, timeoutMs: number,
    unanalyzed?: UnanalyzedFile[], signal?: AbortSignal
): Promise<Finding[]> {
    // ...
    const { stdout } = await runSemgrepCli(semgrep.executable, args, {
        cwd: getSemgrepWorkingDirectory(filePaths[0]), timeoutMs, maxBuffer: 20 * 1024 * 1024, signal
    });
```

and make the catch rethrow abort errors untouched as the very first line of the `catch` block: `if (isAbortError(e) || signal?.aborted) { throw e; }` (before the stdout-reparse logic, which would otherwise turn a killed process into a partial "result").

Replace the loop in `runSemgrepBatched` with the runner (keep the per-file retry and `recoverUnparsedFiles` behaviour for non-abort failures):

```ts
async function runSemgrepBatched(
    filePaths: string[], rulesPath: string,
    progress?: vscode.Progress<{ message?: string }>, label = 'Running Semgrep',
    options: { signal?: AbortSignal; concurrency?: number } = {}
): Promise<{ findings: Finding[]; failures: number; unanalyzed: UnanalyzedFile[]; cancelled: boolean; notScanned: string[] }> {
    const findings: Finding[] = [];
    const unanalyzed: UnanalyzedFile[] = [];
    let failures = 0;
    const run = await runCancellableBatches<Finding[]>({
        items: filePaths, batchSize: 25, concurrency: options.concurrency ?? 1, signal: options.signal,
        onBatchStart: (start, end, total) => progress?.report({ message: `${label} ${start}-${end}/${total}` }),
        runBatch: async (batch, signal) => {
            try {
                return await runSemgrepTargets(batch, rulesPath, 180000, unanalyzed, signal);
            } catch (batchError: any) {
                if (isAbortError(batchError) || signal?.aborted) { throw batchError; }
                // existing per-file retry block, moved here verbatim, with `signal` combined into
                // the retry controller: AbortSignal.any([signal, retryController.signal]) when both exist
                return await retrySemgrepFilesIndividually(batch, rulesPath, batchError, signal, unanalyzed, () => failures++);
            }
        }
    });
    for (const outcome of run.outcomes) { if (outcome.value) { findings.push(...outcome.value); } }
    const notScanned = [...run.abortedFiles, ...run.notStartedFiles];
    for (const file of notScanned) { unanalyzed.push({ file, severity: 'total', reason: CANCELLED_REASON }); }
    // existing "merged" de-duplication block unchanged
    // Parse recovery costs extra Semgrep runs; skip it when the user asked to stop.
    const recovery = run.cancelled ? { findings: [], recovered: [] as string[] } : await recoverUnparsedFiles([...merged.values()], rulesPath, progress, options.signal);
    // existing recovery merge unchanged
    return { findings, failures, unanalyzed: [...merged.values()], cancelled: run.cancelled, notScanned };
}
```

Extract the existing retry loop body (`:763-792`) into `async function retrySemgrepFilesIndividually(batch, rulesPath, batchError, signal, unanalyzed, countFailure): Promise<Finding[]>` placed directly above `runSemgrepBatched`; inside, stop the loop and push `CANCELLED_REASON` entries when `signal?.aborted`. `recoverUnparsedFiles` gains a trailing `signal?: AbortSignal` and checks `if (signal?.aborted) { break; }` at the top of its `for` loop.

Cppcheck — `runCppcheckTargets(filePaths, timeoutMs, signal?)` passes `signal` in the `execFileAsync` options object and rethrows abort errors first in `catch`; `runCppcheckBatched` uses `runCancellableBatches` the same way, counting `failures += batch.length` for non-abort errors and returning `{ findings, failures, cancelled, notScanned }`.

Imports in `extension.ts`: `import { runCancellableBatches, isAbortError, CANCELLED_REASON } from './scanBatches';`.

- [ ] **Step 6: Add the concurrency setting** (`package.json`)

```json
"vulsdetector.repoScanConcurrency": {
  "type": "number",
  "default": 1,
  "minimum": 1,
  "maximum": 8,
  "description": "How many Semgrep/Cppcheck batches a repository scan runs at once. 1 (serial) is the safe default; higher values use more memory and CPU."
}
```

- [ ] **Step 7: Write the failing cancel host test** — fake Semgrep + host test

`scripts/fixtures/fake_semgrep.cjs`:

```js
'use strict';
// Behaves like `semgrep --json` but takes 3 s per invocation, so a test can cancel mid-batch.
const targets = process.argv.slice(2).filter(a => /\.(c|h|cpp)$/i.test(a));
setTimeout(() => {
    process.stdout.write(JSON.stringify({ results: targets.map(t => ({ path: t, start: { line: 1, col: 1 }, end: { line: 1, col: 5 },
        check_id: 'fake.rule', extra: { message: 'fake', metadata: { cwe: 'CWE-120' }, lines: 'x' } })), errors: [] }));
    process.exit(0);
}, 3000);
```

`scripts/repo_scan_cancel_host_test.cjs` — same module-wrapping skeleton as Task 2's host test, with:

```js
const settings = { semgrepCommand: process.execPath, semgrepCommandArgs: [path.join(__dirname, 'fixtures', 'fake_semgrep.cjs')] };
// files: create 60 tiny .c files in a temp dir (three batches of 25,25,10)
// exports appended: module.exports.cancelTest = { runSemgrepBatched };
(async () => {
    const controller = new AbortController();
    const started = Date.now();
    setTimeout(() => controller.abort(), 4000);      // after batch 1 finished, during batch 2
    const result = await extension.exports.cancelTest.runSemgrepBatched(files, rulesPath, undefined, 'Running Semgrep', { signal: controller.signal });
    assert.equal(result.cancelled, true);
    assert.equal(result.findings.length, 25, 'batch 1 findings are kept');
    assert.equal(result.notScanned.length, 35, 'batch 2 (aborted) and batch 3 (not started)');
    assert.ok(result.unanalyzed.every(u => !result.notScanned.includes(u.file) || /cancelled/.test(u.reason)));
    assert.ok(Date.now() - started < 6500, 'the running Semgrep child was killed, not awaited');
    console.log('repo scan cancel host tests passed');
})();
```

`rulesPath` can be any existing file (use `path.join(__dirname, '..', 'rules', 'vulsdetector-semgrep-rules-v2.yaml')`); the fake ignores it.

Add script: `"repo-scan-cancel:test": "npm run compile-tests && node scripts/repo_scan_cancel_host_test.cjs"`.

Run: `npm run repo-scan-cancel:test` — before Step 5 this fails (`options` ignored, no `cancelled` field). After Step 5: PASS.

- [ ] **Step 8: Run regressions**

Run: `npm run scan-batches:test; npm run repo-scan-cancel:test; npm run compile-tests; node scripts/semgrep_batch_test.cjs; node scripts/semgrep_process_cleanup_test.cjs; npm run parse-errors:test; npm run smoke`
Expected: all pass.

- [ ] **Step 9: Commit**

```bash
git add src/scanBatches.ts src/extension.ts scripts/scan_batches_test.cjs scripts/fixtures/fake_semgrep.cjs scripts/repo_scan_cancel_host_test.cjs package.json
git commit -m "feat(scan): cancellable bounded-concurrency Semgrep/Cppcheck batches with unread-file accounting"
```

**Acceptance checks:** cancel host test proves the child is killed (< 6.5 s with a 3 s fake per batch); cancelled files carry `CANCELLED_REASON`; a non-abort batch failure still falls back to per-file retry exactly as before.

**Do NOT:** run parse recovery after a cancel; swallow an abort as a "scanner failed on this file" entry (that wording means something else to users); raise the default concurrency.

---

### Task 4: `scanRepository` becomes cancellable with an honest scan status

**Files:**
- Create: `src/scanCoverageReceipt.ts` (status part only; receipt in Task 11)
- Create: `scripts/scan_coverage_receipt_test.cjs` (status checks; extended in Task 11)
- Modify: `src/extension.ts:6423-6779` (`scanRepository`), `:1423-1493` (`ensureRepoCodeQLDatabase` signature), `:7454-7520` (`rebuildCodeQLDb`)
- Modify: `src/report/model.ts` (`ScanSummary.scanStatus`, `scanStatusReasons`)
- Modify: `src/report/client/overview.ts`, `src/reportRender.ts` (cancelled banner)

**Interfaces:**
- Produces:

```ts
export type ScanStatus = 'complete' | 'partial' | 'cancelled';
export interface ScanStatusInput {
    cancelled: boolean;
    admissionTruncated: boolean;
    unanalyzedCount: number;
    engineFailures: number;          // semgrep + cppcheck failed files, codeql 'failed'
    localAnalysisSkipped: number;    // Task 7; pass 0 until then
    contextIndexTruncated: boolean;  // Task 8; pass false until then
}
export function deriveScanStatus(input: ScanStatusInput): { status: ScanStatus; reasons: string[] };
```

- `ScanSummary.scanStatus?: ScanStatus; ScanSummary.scanStatusReasons?: string[]`.
- `ensureRepoCodeQLDatabase(rootPath, sourceFiles, config, progress, signal?: AbortSignal)`; `runRepoCodeQL(..., signal?)` passes `signal` into its `execFileAsync`/`analyzeCodeQLWithCacheRecovery` options.

- [ ] **Step 1: Write the failing test** — `scripts/scan_coverage_receipt_test.cjs`

```js
'use strict';
const assert = require('assert');
const { deriveScanStatus } = require('../out/scanCoverageReceipt.js');
let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }
const clean = { cancelled: false, admissionTruncated: false, unanalyzedCount: 0, engineFailures: 0, localAnalysisSkipped: 0, contextIndexTruncated: false };

check('a full read is complete', () => assert.deepStrictEqual(deriveScanStatus(clean), { status: 'complete', reasons: [] }));
check('cancel wins over every other reason', () => {
    const r = deriveScanStatus({ ...clean, cancelled: true, admissionTruncated: true });
    assert.strictEqual(r.status, 'cancelled');
    assert.ok(r.reasons[0].includes('cancelled'));
    assert.ok(r.reasons.some(x => x.includes('admission')));
});
for (const [field, value, word] of [['admissionTruncated', true, 'admission'], ['unanalyzedCount', 3, 'not fully analysed'],
    ['engineFailures', 2, 'engine'], ['localAnalysisSkipped', 7, 'inter-procedural'], ['contextIndexTruncated', true, 'context index']]) {
    check(`${field} makes the scan partial`, () => {
        const r = deriveScanStatus({ ...clean, [field]: value });
        assert.strictEqual(r.status, 'partial');
        assert.ok(r.reasons.some(x => x.includes(word)), r.reasons.join('|'));
    });
}
console.log(`scan coverage receipt tests passed (${passed})`);
```

Add script: `"scan-receipt:test": "npm run compile-tests && node scripts/scan_coverage_receipt_test.cjs"`. Run it: FAIL (module missing).

- [ ] **Step 2: Implement the status part of `src/scanCoverageReceipt.ts`**

```ts
// What a scan actually covered, stated as data. A cancelled or partial scan
// must never be presented the way a complete one is.
export type ScanStatus = 'complete' | 'partial' | 'cancelled';
// ScanStatusInput as in Interfaces

export function deriveScanStatus(input: ScanStatusInput): { status: ScanStatus; reasons: string[] } {
    const reasons: string[] = [];
    if (input.cancelled) { reasons.push('the scan was cancelled before every stage finished'); }
    if (input.admissionTruncated) { reasons.push('admission was truncated, so some eligible files were not scanned'); }
    if (input.unanalyzedCount > 0) { reasons.push(`${input.unanalyzedCount} file(s) were not fully analysed`); }
    if (input.engineFailures > 0) { reasons.push(`${input.engineFailures} engine failure(s) left files unanalysed`); }
    if (input.localAnalysisSkipped > 0) { reasons.push(`${input.localAnalysisSkipped} file(s) were outside the inter-procedural analysis budget`); }
    if (input.contextIndexTruncated) { reasons.push('the context index was truncated, so cross-file facts may be missing'); }
    const status: ScanStatus = input.cancelled ? 'cancelled' : reasons.length ? 'partial' : 'complete';
    return { status, reasons };
}
```

Run `npm run scan-receipt:test` → PASS.

- [ ] **Step 3: Make `scanRepository` cancellable**

At `:6445`:

```ts
await vscode.window.withProgress({
    location: vscode.ProgressLocation.Notification,
    title: 'VulsDetector repo scan',
    cancellable: true
}, async (progress, token) => {
    const controller = new AbortController();
    const cancelSubscription = token.onCancellationRequested(() => controller.abort());
    const signal = controller.signal;
    const concurrency = clampConcurrency(config.get<number>('repoScanConcurrency', 1));
    try {
        // ... existing body ...
    } finally {
        cancelSubscription.dispose();
    }
});
```

Inside the body:
1. `runSemgrepBatched(sourceFiles, rulesPath, progress, 'Running Semgrep', { signal, concurrency })`.
2. Run Cppcheck only `if (!signal.aborted && config.get('enableCppcheck', true))`, passing `{ signal, concurrency }`; when cancelled before it ran set `cppcheckStatus = 'cancelled'`.
3. The secrets/interval/local loop: `if (signal.aborted) { break; }` at the top of each iteration.
4. CodeQL: `if (runCodeqlThisScan && !signal.aborted)`; pass `signal` to `ensureRepoCodeQLDatabase` and `runRepoCodeQL`; on abort set `codeqlStatus = 'cancelled'`.
5. After `allFindings` is computed, compute status:

```ts
const { status: scanStatus, reasons: scanStatusReasons } = deriveScanStatus({
    cancelled: signal.aborted,
    admissionTruncated: discovery.receipt.truncated,
    unanalyzedCount: unanalyzedFiles.length,
    engineFailures: semgrepFailures + cppcheckFailures + (codeqlStatus.startsWith('failed') ? 1 : 0),
    localAnalysisSkipped: 0,
    contextIndexTruncated: false
});
```

and add `scanStatus, scanStatusReasons` to the `summary` literal.
6. When `signal.aborted`: still dedupe/rank/report what exists (ranking is local and deterministic), but **skip** `runAsyncAiTriage` and the explain loop (set every `f.explainerError = 'Scan was cancelled; select Explain to request an explanation.'`), and finish with:

```ts
vscode.window.showWarningMessage(
    `VulsDetector: Scan cancelled — showing ${confirmed.length} finding(s) from the stages that finished. `
    + `Coverage is incomplete, not clean: ${scanStatusReasons.join('; ')}.`);
```

In the zero-findings branch, when `scanStatus !== 'complete'` use the incomplete-coverage message from Task 2 Step 4 and append `scanStatusReasons`.
7. Final success message (`:6776`): when `scanStatus === 'partial'` append ` Coverage is partial: ${scanStatusReasons.join('; ')}.`.

`ensureRepoCodeQLDatabase`: add `signal?: AbortSignal` and pass `signal` in the `execFileAsync` options (`:1465`); if `signal?.aborted` after the catch, return `null` without the warning toast.

`rebuildCodeQLDb` (`:7454`): change its `withProgress` to `cancellable: true`, create an `AbortController` the same way, and pass the signal to `ensureRepoCodeQLDatabase`.

Import: `import { deriveScanStatus } from './scanCoverageReceipt'; import { clampConcurrency } from './scanBatches';`.

- [ ] **Step 4: Render the cancelled/partial banner**

`ScanSummary` (`src/report/model.ts`):

```ts
    scanStatus?: import('../scanCoverageReceipt').ScanStatus;
    scanStatusReasons?: string[];
```

(Use `import type { ScanStatus } from '../scanCoverageReceipt';` at the top instead of the inline form, matching the file's style.)

`overview.ts` — new `scanStatusBlock(model)` rendered first in `coverageBlock`:

```ts
function scanStatusBlock(model: ReportModel): string {
    const status = model.summary.scanStatus;
    if (!status || status === 'complete') { return ''; }
    const reasons = (model.summary.scanStatusReasons || []).map(r => `<li>${escapeHtml(r)}</li>`).join('');
    return `<section class="coverage-banner">
        <strong>${status === 'cancelled' ? 'Scan cancelled' : 'Partial coverage'}</strong>
        <ul>${reasons}</ul>
        <p>Unscanned or unfinished parts are not clean results.</p>
    </section>`;
}
```

Add a test to `scripts/report_overview_test.cjs`: a model with `summary.scanStatus: 'cancelled', scanStatusReasons: ['the scan was cancelled before every stage finished']` renders `/Scan cancelled/` and the reason; `scanStatus: 'complete'` renders neither. Add the equivalent one-line legacy banner in `src/reportRender.ts` next to the admission line from Task 2 and a matching assertion in `scripts/report_render_test.cjs`.

- [ ] **Step 5: Run tests**

Run: `npm run scan-receipt:test; npm run report-overview:test; npm run compile-tests; node scripts/report_render_test.cjs; npm run smoke; npm run report-panel-host:test`
Expected: all pass.

- [ ] **Step 6: Manual verification (record result in the commit body)**

Press F5 (Extension Development Host), run "VulsDetector: Scan Repository" on `D:/FYP/unseen_evaluation/repos_c/toybox`, click **Cancel** on the progress notification while it shows "Running Semgrep 26-50/…". Expected: the notification closes within ~5 s, a warning says "Scan cancelled — showing N finding(s)…", the report opens with the "Scan cancelled" banner.

- [ ] **Step 7: Commit**

```bash
git add src/scanCoverageReceipt.ts scripts/scan_coverage_receipt_test.cjs src/extension.ts src/report/model.ts src/report/client/overview.ts src/reportRender.ts scripts/report_overview_test.cjs scripts/report_render_test.cjs package.json
git commit -m "feat(scan): cancellable repo scan with partial results and complete/partial/cancelled status"
```

**Acceptance checks:** cancelling yields a report (not nothing) with status `cancelled`; no AI triage / explain calls start after cancel; `rebuildCodeQLDb` can be cancelled.

**Do NOT:** throw away collected findings on cancel; label a cancelled scan "complete"; make `scanFile` or the LLM-generation commands cancellable in this task (out of scope; they have their own deadlines).

---

### Task 5: AI triage evidence-ID gate (Track C1)

**Files:**
- Modify: `src/aiTriage.ts:34-50` (`AiTriageDecision`), `:149-195` (`evidenceIdsOf`, `parseAiTriageDecision`)
- Modify: `scripts/ai_triage_test.cjs:143-147` and append new checks
- Modify: `package.json` (`accuracy:gate` gains `npm run ai-triage:test` — do this in Task 29 with the other gate edits; record it there)

**Interfaces:**
- Produces:

```ts
export type GroundingViolationReason = 'no-evidence-supplied' | 'no-citation' | 'fabricated-citation';
export function citedEvidenceIds(rationale: string): string[];   // unique, in order of first appearance, /\bE\d+\b/g
export function assessGrounding(verdict: AiTriageVerdict, rationale: string, suppliedIds: readonly string[]):
    { grounded: boolean; reason?: GroundingViolationReason; cited: string[]; fabricated: string[] };
// AiTriageDecision gains:
    groundingViolationReason?: GroundingViolationReason;
    citedEvidenceIds?: string[];
```

Rules (locked):
- `needs_context` is always grounded (it claims nothing).
- `supports`/`refutes` with **no supplied IDs** → `no-evidence-supplied`.
- `supports`/`refutes` citing **no** ID → `no-citation`.
- Any cited ID not in the supplied set → `fabricated-citation` — even when a real ID is also cited (mixed real+fake is ungrounded).
- Lowercase `e2` and tokens like `E2E` are not citations (`\bE\d+\b` does not match inside `E2E`).
- Ungrounded → verdict `needs_context`, confidence `low`, `groundingViolation: true`, `groundingViolationReason`, rationale kept verbatim. `missingContext` keeps the model's categories; if empty, set `['declaration']`? **No** — keep `[]`; `needs_context` produced by the downgrade is exempt from the "must identify a category" check, which only applies to the model's own `needs_context` (unchanged ordering: that check runs on the parsed verdict before grounding).

- [ ] **Step 1: Write the failing tests** — edit `scripts/ai_triage_test.cjs`

Replace lines 143-147 (`noEvidenceSupplied` block) with:

```js
  const noEvidenceSupplied = parseAiTriageDecision(
    '{"verdict":"refutes","confidence":"high","rationale":"The code looks fine to me.","missing_context":[]}',
    'test-model', 'fp', []);
  assert.strictEqual(noEvidenceSupplied.verdict, 'needs_context',
    'with nothing supplied there is nothing a verdict could rest on, so it is ungrounded');
  assert.strictEqual(noEvidenceSupplied.groundingViolation, true);
  assert.strictEqual(noEvidenceSupplied.groundingViolationReason, 'no-evidence-supplied');
```

Update the import at the top to also take `citedEvidenceIds, assessGrounding`, and append before the CWE-focus section:

```js
  // --- evidence-ID gate (last iteration, Track C1) ---
  assert.deepStrictEqual(citedEvidenceIds('E2 and E1, then E2 again; not e3, not E2E'), ['E2', 'E1']);
  const fabricated = parseAiTriageDecision(
    '{"verdict":"supports","confidence":"high","rationale":"E9 shows the write is unbounded.","missing_context":[]}',
    'test-model', 'fp', ['E1', 'E2']);
  assert.strictEqual(fabricated.verdict, 'needs_context', 'a citation of an id that was never supplied is fabricated');
  assert.strictEqual(fabricated.groundingViolationReason, 'fabricated-citation');
  const mixed = parseAiTriageDecision(
    '{"verdict":"refutes","confidence":"medium","rationale":"E1 and E7 together bound the copy.","missing_context":[]}',
    'test-model', 'fp', ['E1', 'E2']);
  assert.strictEqual(mixed.verdict, 'needs_context', 'one real id does not launder a fabricated one');
  assert.strictEqual(mixed.groundingViolationReason, 'fabricated-citation');
  assert.deepStrictEqual(mixed.citedEvidenceIds, ['E1', 'E7']);
  const noCitation = parseAiTriageDecision(
    '{"verdict":"supports","confidence":"high","rationale":"Clearly overflows.","missing_context":[]}',
    'test-model', 'fp', ['E1']);
  assert.strictEqual(noCitation.groundingViolationReason, 'no-citation');
  const honestNeed = parseAiTriageDecision(
    '{"verdict":"needs_context","confidence":"low","rationale":"Caller not shown.","missing_context":["caller"]}',
    'test-model', 'fp', []);
  assert.strictEqual(honestNeed.verdict, 'needs_context');
  assert.notStrictEqual(honestNeed.groundingViolation, true, 'asking for context is never a grounding violation');
  const fine = parseAiTriageDecision(
    '{"verdict":"supports","confidence":"high","rationale":"E2 shows no guard.","missing_context":[]}',
    'test-model', 'fp', ['E1', 'E2']);
  assert.strictEqual(fine.verdict, 'supports');
  assert.deepStrictEqual(assessGrounding('supports', 'E2 shows no guard.', ['E1', 'E2']), { grounded: true, cited: ['E2'], fabricated: [] });
```

- [ ] **Step 2: Run to verify it fails**

Run: `npm run ai-triage:test`
Expected: FAIL at `noEvidenceSupplied.verdict` (`refutes` !== `needs_context`).

- [ ] **Step 3: Implement**

In `src/aiTriage.ts`, below `evidenceIdsOf`:

```ts
export type GroundingViolationReason = 'no-evidence-supplied' | 'no-citation' | 'fabricated-citation';

export function citedEvidenceIds(rationale: string): string[] {
    return [...new Set(rationale.match(/\bE\d+\b/g) || [])];
}

export function assessGrounding(verdict: AiTriageVerdict, rationale: string, suppliedIds: readonly string[]):
    { grounded: boolean; reason?: GroundingViolationReason; cited: string[]; fabricated: string[] } {
    const cited = citedEvidenceIds(rationale);
    const supplied = new Set(suppliedIds);
    const fabricated = cited.filter(id => !supplied.has(id));
    if (verdict === 'needs_context') { return { grounded: true, cited, fabricated }; }
    if (supplied.size === 0) { return { grounded: false, reason: 'no-evidence-supplied', cited, fabricated }; }
    if (cited.length === 0) { return { grounded: false, reason: 'no-citation', cited, fabricated }; }
    if (fabricated.length > 0) { return { grounded: false, reason: 'fabricated-citation', cited, fabricated }; }
    return { grounded: true, cited, fabricated };
}
```

Replace lines 179-194 of `parseAiTriageDecision` with:

```ts
    // A verdict resting on nothing that was supplied — or on an id that was never
    // supplied — is an opinion about the code, which is exactly what the
    // deterministic layer exists to replace. It is downgraded rather than
    // dropped: the reviewer still sees the model ran and could not ground it.
    const grounding = assessGrounding(verdict, rationale, evidenceIds);
    const ungrounded = !grounding.grounded;
    return {
        verdict: ungrounded ? 'needs_context' : verdict,
        confidence: ungrounded ? 'low' : parsed.confidence as AiTriageConfidence,
        rationale,
        missingContext,
        provider,
        fingerprint,
        cached: false,
        citedEvidenceIds: grounding.cited,
        ...(ungrounded ? { groundingViolation: true, groundingViolationReason: grounding.reason } : {})
    };
```

Add the two optional fields to `AiTriageDecision`.

- [ ] **Step 4: Run to verify it passes, plus neighbours**

Run: `npm run ai-triage:test; npm run compile-tests; node scripts/evaluate_llm_judge_test.cjs; node scripts/llmjudge_test.cjs`
Expected: all pass. If `evaluate_llm_judge_test.cjs` or `llmjudge_test.cjs` asserted the old "no evidence → verdict stands" behaviour, update that single assertion the same way as Step 1 and say so in the commit body.

- [ ] **Step 5: Commit**

```bash
git add src/aiTriage.ts scripts/ai_triage_test.cjs
git commit -m "feat(triage): reject empty, missing and fabricated evidence-id citations as ungrounded"
```

**Acceptance checks:** empty evidence, fabricated IDs, and mixed real+fake are all `needs_context` + `groundingViolation`; triage remains advisory (no code path reads `aiTriage.verdict` to change `evidenceContract.outcome` — verify with `rg -n "aiTriage\.verdict" src` and confirm no assignment to `evidenceContract`).

**Do NOT:** hide or reorder findings based on triage; add a "likely-safe" label; touch `CWE_FOCUS`.

---

### Task 6: Baseline freeze and before/after replay helper

**Files:**
- Create: `scripts/last_iteration_replay.cjs`
- Create: `scripts/last_iteration_replay_test.cjs`
- Create (by running): `evaluation/results/last-iteration/baseline.json`
- Modify: `package.json` (scripts)

**Interfaces:**
- Produces (used by Tasks 14, 28, 30):

```js
// module.exports of scripts/last_iteration_replay.cjs
extractMetrics({ reviewed, unseenScan, largeScan, soundness, realAudit, git }) -> Metrics
compareMetrics(before: Metrics, after: Metrics) -> { rows: Array<{ metric, before, after, delta }>, regressions: string[] }
renderMarkdown(comparison, labels) -> string
// Metrics shape (schemaVersion 1):
{
  schemaVersion: 1, label: string, generatedAt: string,
  git: { head: string, dirtyFiles: number },
  reviewed: { decisiveCoverage, decisiveRecords, supportedPrecision, safetyEvidencePrecision, unsafeRefutations, unresolvedRecords, conditionalRecords },
  unseen: { tag, findings, violation, safety, unresolved, decisiveCoverage, conditionalFindings, byPack: Record<string, number> },
  large: null | { tag, admitted, eligible, truncated, findings, violation, safety, unresolved, decisiveCoverage, wallClockMs, maxRssBytes },
  soundness: { held, soundnessFailures, recallRegressions, baseRegressions },
    realAudit: { scan, perturbations, held, survivingRefutations, byPack: Record<string, {applied, survived}>, byPackOutcome?: Record<string, Record<string, {applied, survived, held}>> }
}
```

CLI:
- `node scripts/last_iteration_replay.cjs freeze [--force]` → writes `evaluation/results/last-iteration/baseline.json` (label `baseline`) from the files below; refuses to overwrite without `--force`.
- `node scripts/last_iteration_replay.cjs snapshot --label=<label> [--unseen=<tag>] [--large=<tag>]` → `evaluation/results/last-iteration/snapshot-<label>.json`.
- `node scripts/last_iteration_replay.cjs compare --before=<file> --after=<file>` → `compare-<afterLabel>.json` and `.md`; exit 1 when `regressions.length > 0`.
- Inputs: `evaluation/results/reviewed-alert-ranking.json` (`contractMetrics`), `evaluation/results/external-repository-scan-<unseenTag>.json` (default tag `unseen-c-v53-post12`, `summary`), optional `external-repository-scan-<largeTag>.json`, `evaluation/results/soundness-audit.json` (`summary`), `evaluation/results/real-findings-audit.json`.
- Regression rules (locked): `reviewed.unsafeRefutations` increased; `reviewed.supportedPrecision` or `safetyEvidencePrecision` decreased; `soundness.soundnessFailures > 0`; `realAudit.survivingRefutations > 0`; `reviewed.decisiveCoverage` decreased by more than 0.02 (a small decrease is allowed only because Task 14 can withdraw anchored-ambiguous verdicts — it is still reported as a row).
- Required inputs are `reviewed`, `unseenScan`, `soundness`, and `realAudit`. Missing files, missing metrics, non-finite values, negative counts, and an audit whose `scan` differs from `unseenTag` fail with exit 2 before a baseline or snapshot is written. `compare` validates both snapshots before comparing. A requested `--large=<tag>` requires that file. An omitted large slice requires the selected-target manifest to record `status: unavailable` and a reason for campaign snapshots. Baseline freeze may omit the large slice before target selection.
- Freeze and snapshot record the relative path and SHA-256 of every input plus the code revision. Campaign snapshots additionally require `--manifest=<campaign-inputs.json>` from Task 28. Validate each required artifact against that run's successful step, output hash, scan tag, repository identities and code revision. Reject old outputs even when their metrics match. Preserve the historical unseen scan's recorded provenance in the baseline.

- [ ] **Step 1: Write the failing test** — `scripts/last_iteration_replay_test.cjs`

```js
'use strict';
const assert = require('assert');
const { extractMetrics, compareMetrics, renderMarkdown } = require('./last_iteration_replay.cjs');

const reviewed = { contractMetrics: { decisiveCoverage: 0.36, decisiveRecords: 36, supportedPrecision: 1, safetyEvidencePrecision: 1, unsafeRefutations: 0, unresolvedRecords: 64, conditionalRecords: 7 } };
const unseenScan = { summary: { findings: 1862, evidenceOutcomes: { unresolved: 1605, 'bounded-safety-evidenced': 213, 'violation-supported': 44 }, decisiveEvidenceCoverage: 0.138, conditionalFindings: 275, propertyPacks: { 'extent-range': 1535 } } };
const soundness = { summary: { held: 137, soundnessFailures: 0, recallRegressions: 0, baseRegressions: 0 } };
const realAudit = { scan: 'unseen-c-v53-post12', perturbations: 240, held: 240, survivingRefutations: 0, byOperator: {} };
const git = { head: 'abc', dirtyFiles: 0 };

const before = extractMetrics({ label: 'baseline', reviewed, unseenScan, unseenTag: 'unseen-c-v53-post12', soundness, realAudit, git });
assert.strictEqual(before.reviewed.decisiveCoverage, 0.36);
assert.strictEqual(before.unseen.violation, 44);
assert.strictEqual(before.large, null);

const sameAfter = extractMetrics({ label: 'after', reviewed, unseenScan, unseenTag: 'unseen-c-v53-post12', soundness, realAudit, git });
assert.deepStrictEqual(compareMetrics(before, sameAfter).regressions, []);

const worse = extractMetrics({ label: 'after', reviewed: { contractMetrics: { ...reviewed.contractMetrics, unsafeRefutations: 1, safetyEvidencePrecision: 0.95 } },
    unseenScan, unseenTag: 'unseen-c-v53-post12', soundness, realAudit: { ...realAudit, survivingRefutations: 2 }, git });
const cmp = compareMetrics(before, worse);
assert.ok(cmp.regressions.some(r => /unsafeRefutations/.test(r)));
assert.ok(cmp.regressions.some(r => /safetyEvidencePrecision/.test(r)));
assert.ok(cmp.regressions.some(r => /survivingRefutations/.test(r)));
assert.match(renderMarkdown(cmp, { before: 'baseline', after: 'after' }), /\| reviewed\.unsafeRefutations \| 0 \| 1 \|/);

const slightlyLower = extractMetrics({ label: 'after', reviewed: { contractMetrics: { ...reviewed.contractMetrics, decisiveCoverage: 0.35 } }, unseenScan, unseenTag: 'unseen-c-v53-post12', soundness, realAudit, git });
assert.deepStrictEqual(compareMetrics(before, slightlyLower).regressions, [], 'a 0.01 coverage drop is reported, not a gate failure');
for (const key of ['reviewed', 'unseenScan', 'soundness', 'realAudit']) {
    assert.throws(() => extractMetrics({ label: 'missing', reviewed, unseenScan, unseenTag: 'unseen-c-v53-post12', soundness, realAudit, git, [key]: null }), /required|missing|invalid/i);
}
assert.throws(() => compareMetrics(before, { ...sameAfter, unseen: null }), /required|missing|invalid/i);
assert.throws(() => compareMetrics(before, { ...sameAfter, soundness: {} }), /required|missing|invalid/i);
assert.throws(() => compareMetrics(before, { ...sameAfter, realAudit: { ...sameAfter.realAudit, survivingRefutations: NaN } }), /invalid/i);
assert.throws(() => compareMetrics(before, { ...sameAfter, realAudit: { ...sameAfter.realAudit, scan: 'old-tag' } }), /scan.*tag/i);
console.log('last iteration replay tests passed');
```

Add scripts: `"last-iteration:replay:test": "node scripts/last_iteration_replay_test.cjs"`, `"last-iteration:replay": "node scripts/last_iteration_replay.cjs"`. Run the test: FAIL (module missing).

- [ ] **Step 2: Implement `scripts/last_iteration_replay.cjs`**

```js
'use strict';
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const projectRoot = path.resolve(__dirname, '..');
const results = path.join(projectRoot, 'evaluation', 'results');
const outDir = path.join(results, 'last-iteration');

function readJson(file) {
    if (!fs.existsSync(file)) { throw new Error(`required input missing: ${file}`); }
    return JSON.parse(fs.readFileSync(file, 'utf8'));
}
function validateMetrics(metrics) {
    if (!metrics || !metrics.unseen || !metrics.reviewed || !metrics.soundness || !metrics.realAudit) {
        throw new Error('required metrics missing');
    }
    const fields = {
        reviewed: ['decisiveCoverage', 'decisiveRecords', 'supportedPrecision', 'safetyEvidencePrecision', 'unsafeRefutations', 'unresolvedRecords', 'conditionalRecords'],
        unseen: ['findings', 'violation', 'safety', 'unresolved', 'decisiveCoverage', 'conditionalFindings'],
        soundness: ['held', 'soundnessFailures', 'recallRegressions', 'baseRegressions'],
        realAudit: ['perturbations', 'held', 'survivingRefutations']
    };
    for (const [group, names] of Object.entries(fields)) {
        for (const name of names) {
            const value = metrics[group][name];
            if (!Number.isFinite(value) || value < 0) { throw new Error(`invalid required metric: ${group}.${name}`); }
        }
    }
    if (!metrics.unseen.tag || metrics.realAudit.scan !== metrics.unseen.tag) {
        throw new Error('real audit scan must match the unseen scan tag');
    }
    if (metrics.realAudit.perturbations === 0) { throw new Error('invalid empty real-code audit'); }
}
function gitInfo() {
    const head = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: projectRoot, encoding: 'utf8' }).trim();
    const dirty = execFileSync('git', ['status', '--porcelain'], { cwd: projectRoot, encoding: 'utf8' }).split(/\r?\n/).filter(Boolean).length;
    return { head, dirtyFiles: dirty };
}
function scanMetrics(scan, tag) {
    if (!scan) { return null; }
    const s = scan.summary || {};
    const o = s.evidenceOutcomes || {};
    if (!Number.isFinite(s.findings) || !s.evidenceOutcomes || !Number.isFinite(s.decisiveEvidenceCoverage) || !Number.isFinite(s.conditionalFindings)) {
        throw new Error(`invalid required scan summary: ${tag}`);
    }
    return { tag, findings: s.findings, violation: o['violation-supported'] ?? 0, safety: o['bounded-safety-evidenced'] ?? 0,
        unresolved: o.unresolved ?? 0, decisiveCoverage: s.decisiveEvidenceCoverage, conditionalFindings: s.conditionalFindings,
        byPack: s.propertyPacks || {},
        ...(s.admission ? { admitted: s.admission.admitted, eligible: s.admission.eligible, truncated: s.admission.truncated } : {}),
        ...(s.wallClockMs !== undefined ? { wallClockMs: s.wallClockMs, maxRssBytes: s.maxRssBytes } : {}) };
}
function extractMetrics({ label, reviewed, unseenScan, unseenTag, largeScan, largeTag, soundness, realAudit, git }) {
    const c = reviewed?.contractMetrics || {};
    const byPack = {};
    for (const [name, stat] of Object.entries(realAudit?.byOperator || {})) {
        const pack = stat.pack || 'extent-range';
        byPack[pack] = byPack[pack] || { applied: 0, survived: 0 };
        byPack[pack].applied += stat.applied; byPack[pack].survived += stat.survived;
    }
    const metrics = {
        schemaVersion: 1, label, generatedAt: new Date().toISOString(), git,
        reviewed: { decisiveCoverage: c.decisiveCoverage, decisiveRecords: c.decisiveRecords, supportedPrecision: c.supportedPrecision,
            safetyEvidencePrecision: c.safetyEvidencePrecision, unsafeRefutations: c.unsafeRefutations,
            unresolvedRecords: c.unresolvedRecords, conditionalRecords: c.conditionalRecords },
        unseen: scanMetrics(unseenScan, unseenTag),
        large: scanMetrics(largeScan, largeTag),
        soundness: { ...(soundness?.summary || {}) },
        realAudit: { scan: realAudit?.scan, perturbations: realAudit?.perturbations, held: realAudit?.held,
            survivingRefutations: realAudit?.survivingRefutations, byPack,
            ...(realAudit?.byPackOutcome ? { byPackOutcome: realAudit.byPackOutcome } : {}) }
    };
    validateMetrics(metrics);
    return metrics;
}
function flatten(prefix, value, out) {
    if (value && typeof value === 'object' && !Array.isArray(value)) {
        for (const [k, v] of Object.entries(value)) { flatten(prefix ? `${prefix}.${k}` : k, v, out); }
    } else if (typeof value === 'number') { out[prefix] = value; }
    return out;
}
function compareMetrics(before, after) {
    validateMetrics(before);
    validateMetrics(after);
    const b = flatten('', { reviewed: before.reviewed, unseen: before.unseen, large: before.large, soundness: before.soundness, realAudit: before.realAudit }, {});
    const a = flatten('', { reviewed: after.reviewed, unseen: after.unseen, large: after.large, soundness: after.soundness, realAudit: after.realAudit }, {});
    const keys = [...new Set([...Object.keys(b), ...Object.keys(a)])].sort();
    const rows = keys.map(metric => ({ metric, before: b[metric], after: a[metric],
        delta: a[metric] !== undefined && b[metric] !== undefined ? a[metric] - b[metric] : undefined }));
    const regressions = [];
    const val = (m, k) => m[k] ?? 0;
    if (val(a, 'reviewed.unsafeRefutations') > val(b, 'reviewed.unsafeRefutations')) { regressions.push('reviewed.unsafeRefutations increased'); }
    for (const k of ['reviewed.supportedPrecision', 'reviewed.safetyEvidencePrecision']) {
        if (a[k] !== undefined && b[k] !== undefined && a[k] < b[k]) { regressions.push(`${k} decreased`); }
    }
    if (val(a, 'soundness.soundnessFailures') > 0) { regressions.push('soundness.soundnessFailures > 0'); }
    if (val(a, 'realAudit.survivingRefutations') > 0) { regressions.push('realAudit.survivingRefutations > 0'); }
    if (val(b, 'reviewed.decisiveCoverage') - val(a, 'reviewed.decisiveCoverage') > 0.02) { regressions.push('reviewed.decisiveCoverage dropped by more than 0.02'); }
    return { rows, regressions };
}
function renderMarkdown(cmp, labels) {
    const fmt = v => v === undefined ? '—' : String(Math.round(v * 1000) / 1000);
    const lines = [`| metric | ${labels.before} | ${labels.after} | delta |`, '|---|---:|---:|---:|',
        ...cmp.rows.map(r => `| ${r.metric} | ${fmt(r.before)} | ${fmt(r.after)} | ${fmt(r.delta)} |`)];
    lines.push('', cmp.regressions.length ? `**Regressions:** ${cmp.regressions.join('; ')}` : '**Regressions:** none');
    return lines.join('\n');
}
function arg(name, fallback) { const hit = process.argv.find(a => a.startsWith(`--${name}=`)); return hit ? hit.slice(name.length + 3) : fallback; }
function loadSources(label, unseenTag, largeTag) {
    return { label, unseenTag, largeTag, git: gitInfo(),
        reviewed: readJson(path.join(results, 'reviewed-alert-ranking.json')),
        unseenScan: readJson(path.join(results, `external-repository-scan-${unseenTag}.json`)),
        largeScan: largeTag ? readJson(path.join(results, `external-repository-scan-${largeTag}.json`)) : null,
        soundness: readJson(path.join(results, 'soundness-audit.json')),
        realAudit: readJson(path.join(results, 'real-findings-audit.json')) };
}
function main() {
    const command = process.argv[2];
    fs.mkdirSync(outDir, { recursive: true });
    if (command === 'freeze') {
        const target = path.join(outDir, 'baseline.json');
        if (fs.existsSync(target) && !process.argv.includes('--force')) { console.error(`${target} exists; pass --force to overwrite`); process.exit(2); }
        fs.writeFileSync(target, JSON.stringify(extractMetrics(loadSources('baseline', arg('unseen', 'unseen-c-v53-post12'), arg('large'))), null, 2) + '\n');
        console.log(`baseline written to ${path.relative(projectRoot, target)}`);
    } else if (command === 'snapshot') {
        const label = arg('label');
        if (!label) { console.error('--label=<label> is required'); process.exit(2); }
        const target = path.join(outDir, `snapshot-${label}.json`);
        fs.writeFileSync(target, JSON.stringify(extractMetrics(loadSources(label, arg('unseen', 'unseen-c-v53-post12'), arg('large'))), null, 2) + '\n');
        console.log(`snapshot written to ${path.relative(projectRoot, target)}`);
    } else if (command === 'compare') {
        const before = readJson(path.resolve(arg('before', path.join(outDir, 'baseline.json'))));
        const after = readJson(path.resolve(arg('after')));
        const cmp = compareMetrics(before, after);
        const stem = path.join(outDir, `compare-${after.label}`);
        fs.writeFileSync(`${stem}.json`, JSON.stringify(cmp, null, 2) + '\n');
        fs.writeFileSync(`${stem}.md`, renderMarkdown(cmp, { before: before.label, after: after.label }) + '\n');
        console.log(renderMarkdown(cmp, { before: before.label, after: after.label }));
        process.exit(cmp.regressions.length ? 1 : 0);
    } else {
        console.error('usage: last_iteration_replay.cjs freeze|snapshot|compare'); process.exit(2);
    }
}
if (require.main === module) {
    try { main(); } catch (error) { console.error(error.message); process.exitCode = 2; }
}
module.exports = { extractMetrics, compareMetrics, renderMarkdown };
```

Before using this core as a CLI, implement the input provenance checks specified above in `loadSources`. Use `crypto.createHash('sha256')` over the file bytes and store hashes under `inputs`. Retain Task 15's `byPackOutcome` alongside aggregate `byPack`. Add CLI tests using temporary result directories for a deleted unseen file, a requested missing large file, a stale successful output from an earlier run, a wrong scan tag and a changed hash. Each exits 2 and leaves no successful snapshot. Add a valid manifest test and a baseline-without-large test. The core comparison tests above exercise numeric validation independently of file provenance.

- [ ] **Step 3: Run the test to verify it passes**

Run: `npm run last-iteration:replay:test`
Expected: `last iteration replay tests passed`.

- [ ] **Step 4: Refresh the baseline inputs and freeze**

The frozen inputs must come from the **current** code, not stale files. Run, in order:
1. `npm run evaluation:reviewed` (rewrites `reviewed-alert-ranking.json`).
2. `npm run soundness:audit` (rewrites `soundness-audit.json`).
3. `npm run compile-tests; node scripts/audit_real_findings.cjs D:/FYP/unseen_evaluation/repos_c --scan=unseen-c-v53-post12` (rewrites `real-findings-audit.json`; expected exit 0, `0 surviving refutation(s)`).
4. `node scripts/last_iteration_replay.cjs freeze`

Expected: `baseline written to evaluation\results\last-iteration\baseline.json`; open it and confirm `reviewed.unsafeRefutations` is `0` and `realAudit.perturbations > 0`. If `realAudit.perturbations` is `0`, the repos path is wrong — fix the path, do not freeze an empty audit.

- [ ] **Step 5: Commit and tag**

```bash
git add scripts/last_iteration_replay.cjs scripts/last_iteration_replay_test.cjs evaluation/results/last-iteration/baseline.json evaluation/results/reviewed-alert-ranking.json evaluation/results/soundness-audit.json evaluation/results/real-findings-audit.json package.json
git commit -m "eval: freeze last-iteration baseline and add before/after replay helper"
git tag last-iteration-baseline
```

**Acceptance checks:** `baseline.json` exists with non-null `reviewed`, `unseen`, `soundness`, `realAudit`; `compare` against itself exits 0 with "Regressions: none".

**Do NOT:** freeze from files older than this task's Step 4 runs; tag before the commit.

**Block 1 gate:** `npm run accuracy:gate; npm run soundness:audit; npm run repo-discovery:test; npm run repo-discovery-host:test; npm run scan-batches:test; npm run repo-scan-cancel:test; npm run scan-receipt:test; npm run ai-triage:test; npm run last-iteration:replay:test` — all exit 0.

---

## Block 2 — Memory budgets, CodeQL build preference, virtualized panel, coverage receipt

Numbering follows the File Structure table. `src/extension.ts` is wired inside Tasks 7–11 (those rows), not as a separate task. Task 12 opens Block 3 because the table assigns `findingTypes.ts` / `sarifMapping.ts` columns and snippets to task 12.

### Task 7: Budget inter-procedural local analyses (`src/localAnalysisBudget.ts`)

**Files:**
- Create: `src/localAnalysisBudget.ts`
- Create: `scripts/local_analysis_budget_test.cjs`
- Modify: `src/extension.ts:6473-6495` (the `localSources` loop and the two `analyzeInterprocedural*` calls)
- Modify: `src/report/model.ts` (`ScanSummary.localAnalysis`)
- Modify: `src/report/client/overview.ts`, `src/reportRender.ts` (budget banner)
- Modify: `package.json` (two settings, one script)

**Interfaces:**
- Consumes: admitted `sourceFiles` from Task 2; finding file paths from Semgrep/Cppcheck already in hand.
- Produces (used by Tasks 4 status field `localAnalysisSkipped`, 11, 28):

```ts
export const DEFAULT_LOCAL_ANALYSIS_MAX_FILES = 500;
export const DEFAULT_LOCAL_ANALYSIS_MAX_TOTAL_BYTES = 32_000_000;

export interface LocalAnalysisCandidate {
    file: string;
    byteLength: number;
    hasFinding: boolean;
}
export interface LocalAnalysisBudget {
    maxFiles: number;       // 0 = no file cap
    maxTotalBytes: number;  // 0 = no byte cap
}
export interface LocalAnalysisSelection {
    selected: string[];     // paths, findings-first then localeCompare
    skipped: Array<{ file: string; reason: 'file-cap' | 'byte-cap' }>;
    selectedBytes: number;
    truncated: boolean;
}
export function selectLocalAnalysisSources(
    candidates: readonly LocalAnalysisCandidate[],
    budget: LocalAnalysisBudget
): LocalAnalysisSelection;
export function formatLocalAnalysisSummary(selection: LocalAnalysisSelection): string;
```

- [ ] **Step 1: Write the failing test** — `scripts/local_analysis_budget_test.cjs`

```js
'use strict';
const assert = require('assert');
const { selectLocalAnalysisSources, formatLocalAnalysisSummary,
    DEFAULT_LOCAL_ANALYSIS_MAX_FILES, DEFAULT_LOCAL_ANALYSIS_MAX_TOTAL_BYTES } = require('../out/localAnalysisBudget.js');
let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }
const c = (file, byteLength, hasFinding) => ({ file, byteLength, hasFinding });

check('defaults match the plan', () => {
    assert.strictEqual(DEFAULT_LOCAL_ANALYSIS_MAX_FILES, 500);
    assert.strictEqual(DEFAULT_LOCAL_ANALYSIS_MAX_TOTAL_BYTES, 32000000);
});
check('files with findings are kept ahead of path order', () => {
    const r = selectLocalAnalysisSources([
        c('src/a.c', 10, false), c('src/c.c', 10, true), c('src/b.c', 10, false)
    ], { maxFiles: 2, maxTotalBytes: 0 });
    assert.deepStrictEqual(r.selected, ['src/c.c', 'src/a.c']);
    assert.strictEqual(r.skipped[0].file, 'src/b.c');
    assert.strictEqual(r.skipped[0].reason, 'file-cap');
    assert.strictEqual(r.truncated, true);
});
check('byte cap stops before the next file and names byte-cap', () => {
    const r = selectLocalAnalysisSources([
        c('src/a.c', 100, true), c('src/b.c', 50, true)
    ], { maxFiles: 0, maxTotalBytes: 120 });
    assert.deepStrictEqual(r.selected, ['src/a.c']);
    assert.strictEqual(r.skipped[0].reason, 'byte-cap');
    assert.strictEqual(r.selectedBytes, 100);
});
check('zero caps keep every file', () => {
    const r = selectLocalAnalysisSources([c('src/a.c', 10, false), c('src/b.c', 10, false)], { maxFiles: 0, maxTotalBytes: 0 });
    assert.strictEqual(r.truncated, false);
    assert.strictEqual(r.skipped.length, 0);
});
check('summary names both settings when truncated', () => {
    const r = selectLocalAnalysisSources([c('src/a.c', 10, false), c('src/b.c', 10, false)], { maxFiles: 1, maxTotalBytes: 0 });
    assert.match(formatLocalAnalysisSummary(r), /vulsdetector\.localAnalysisMaxFiles=1/);
    assert.match(formatLocalAnalysisSummary(r), /1 file\(s\) not passed to inter-procedural analysis/);
});
console.log(`local analysis budget tests passed (${passed})`);
```

Add script: `"local-analysis-budget:test": "npm run compile-tests && node scripts/local_analysis_budget_test.cjs"`.
Run: `npm run local-analysis-budget:test`
Expected: FAIL — `Cannot find module '../out/localAnalysisBudget.js'`.

- [ ] **Step 2: Implement `src/localAnalysisBudget.ts`**

Sort key: `hasFinding` descending, then `file.localeCompare`. Walk that order. A file is skipped with `file-cap` when `maxFiles > 0` and `selected.length === maxFiles`. It is skipped with `byte-cap` when `maxTotalBytes > 0` and `selectedBytes + byteLength > maxTotalBytes` (do not partially include a file). `truncated` is `skipped.length > 0`. `formatLocalAnalysisSummary` returns `''` when not truncated; otherwise `Inter-procedural analysis covered N file(s), M byte(s); K file(s) not passed to inter-procedural analysis (vulsdetector.localAnalysisMaxFiles=…, vulsdetector.localAnalysisMaxTotalBytes=…). Those files were still scanned by Semgrep/Cppcheck.` No `vscode` import.

- [ ] **Step 3: Settings**

```json
"vulsdetector.localAnalysisMaxFiles": {
  "type": "number", "default": 500, "minimum": 0,
  "description": "Maximum files held for inter-procedural lifetime/buffer analysis. 0 means no file cap. Files past the cap stay in the scanner report and are counted as not inter-procedurally analysed."
},
"vulsdetector.localAnalysisMaxTotalBytes": {
  "type": "number", "default": 32000000, "minimum": 0,
  "description": "Maximum total bytes held for inter-procedural lifetime/buffer analysis. 0 means no byte cap."
}
```

- [ ] **Step 4: Wire `scanRepository` without retaining the whole tree**

The secret/interval loop (`:6476`) may still `readFileSync` one file at a time. Do **not** `localSources.push` for every file. After Semgrep and Cppcheck:

```ts
const findingFiles = new Set([...semgrepFindings, ...cppcheckFindings].map(f => f.file));
const candidates = sourceFiles.map(file => ({
    file,
    byteLength: fs.statSync(file).size,
    hasFinding: findingFiles.has(file)
}));
const localBudget = selectLocalAnalysisSources(candidates, {
    maxFiles: Math.max(0, config.get<number>('localAnalysisMaxFiles', DEFAULT_LOCAL_ANALYSIS_MAX_FILES)),
    maxTotalBytes: Math.max(0, config.get<number>('localAnalysisMaxTotalBytes', DEFAULT_LOCAL_ANALYSIS_MAX_TOTAL_BYTES))
});
const localSources = localBudget.selected.map(file => ({ file, source: fs.readFileSync(file, 'utf8') }));
```

Pass `localSources` to `analyzeInterproceduralLifetime` / `analyzeInterproceduralBuffers` exactly as today. Add `localAnalysis: { selected: localBudget.selected.length, skipped: localBudget.skipped.length, selectedBytes: localBudget.selectedBytes, truncated: localBudget.truncated }` on `ScanSummary`. Change the Task 4 `deriveScanStatus` call so `localAnalysisSkipped: localBudget.skipped.length` (it was `0`). When `localBudget.truncated`, `showWarningMessage` with `formatLocalAnalysisSummary`. Overview and legacy render: if `summary.localAnalysis?.truncated`, show the same sentence. Extend `scripts/report_overview_test.cjs` and `scripts/report_render_test.cjs` with one assertion each.

- [ ] **Step 5: Run tests and commit**

Run: `npm run local-analysis-budget:test; npm run scan-receipt:test; npm run report-overview:test; npm run compile-tests`
Expected: `local analysis budget tests passed (5)` and the receipt/overview suites still pass.

```bash
git add src/localAnalysisBudget.ts scripts/local_analysis_budget_test.cjs src/extension.ts src/report/model.ts src/report/client/overview.ts src/reportRender.ts scripts/report_overview_test.cjs scripts/report_render_test.cjs package.json
git commit -m "feat(scan): cap inter-procedural analysis by files and bytes"
```

**Acceptance checks:** a 3-file tree with `localAnalysisMaxFiles=1` still shows Semgrep findings for all 3 and `scanStatus` `partial` with an "inter-procedural" reason; `rg -n "from 'vscode'" src/localAnalysisBudget.ts` is empty.

**Do NOT:** drop secret scanning of admitted files to save RAM (read-and-discard is enough); prefer "interesting" files by CWE rank (findings-first, then path order only); pass a skipped file into `analyzeInterproceduralLifetime` with empty source (that looks like a clean file).

---

### Task 8: Make `contextResolutionMaxFiles` real (`src/workspaceContext.ts`)

**Files:**
- Modify: `src/workspaceContext.ts:29-103` (`MAX_FILES`, `build`, `addSource`)
- Modify: `src/extension.ts:3486` (`buildWorkspaceContext` — re-locate by name)
- Create: `scripts/workspace_context_budget_test.cjs`
- Modify: `package.json` (`scripts` only; the setting already exists and defaults to 4000)

**Interfaces:**
- Consumes: `vulsdetector.contextResolutionMaxFiles` (0 = uncapped, per Global Constraints).
- Produces (used by Task 4 `contextIndexTruncated`, Task 11):

```ts
export interface WorkspaceContextOptions {
    maxFiles?: number;      // default 4000; 0 = uncapped
    maxFileBytes?: number;  // default 2_000_000
}
export interface WorkspaceContextStats {
    files: number;
    macros: number;
    declarations: number;
    types: number;
    buildMs: number;
    truncated: boolean;
    skippedOversized: number;
    notIndexed: number;     // eligible inputs not indexed because of maxFiles
}
export class WorkspaceContext {
    constructor(options?: WorkspaceContextOptions);
    build(sources: Iterable<WorkspaceSource>): WorkspaceContextStats;
    addSource(source: string, file: string): void;
}
```

`build` must accept an iterable, not only an array, so the caller can stop reading file bodies.

- [ ] **Step 1: Write the failing test**

```js
'use strict';
const assert = require('assert');
const { WorkspaceContext } = require('../out/workspaceContext.js');
let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }
const src = (file, source) => ({ file, source });

check('default still indexes 4000 and then truncates', () => {
    const many = Array.from({ length: 4002 }, (_, i) => src(`f${i}.c`, 'int x;'));
    const stats = new WorkspaceContext().build(many);
    assert.strictEqual(stats.files, 4000);
    assert.strictEqual(stats.truncated, true);
    assert.strictEqual(stats.notIndexed, 2);
});
check('maxFiles above 4000 is honoured', () => {
    const many = Array.from({ length: 4001 }, (_, i) => src(`f${i}.c`, 'int x;'));
    const stats = new WorkspaceContext({ maxFiles: 4001 }).build(many);
    assert.strictEqual(stats.files, 4001);
    assert.strictEqual(stats.truncated, false);
});
check('maxFiles 0 indexes the whole iterable', () => {
    const stats = new WorkspaceContext({ maxFiles: 0 }).build([src('a.c', 'int x;'), src('b.c', 'int y;')]);
    assert.strictEqual(stats.files, 2);
    assert.strictEqual(stats.truncated, false);
});
check('oversized files are skipped and do not count as indexed', () => {
    const stats = new WorkspaceContext({ maxFiles: 10, maxFileBytes: 4 }).build([src('a.c', 'int too_long;'), src('b.c', 'int;')]);
    assert.strictEqual(stats.files, 1);
    assert.strictEqual(stats.skippedOversized, 1);
    assert.strictEqual(stats.truncated, false);
});
check('a generator is not drained past the cap', () => {
    let pulled = 0;
    function* gen() {
        while (pulled < 10) { pulled++; yield src(`f${pulled}.c`, 'int x;'); }
    }
    const stats = new WorkspaceContext({ maxFiles: 3 }).build(gen());
    assert.strictEqual(stats.files, 3);
    assert.strictEqual(pulled, 4, 'one extra pull proves more input existed, then stop');
    assert.strictEqual(stats.truncated, true);
});
console.log(`workspace context budget tests passed (${passed})`);
```

Add script: `"workspace-context-budget:test": "npm run compile-tests && node scripts/workspace_context_budget_test.cjs"`.
Run it. Expected: FAIL — `notIndexed` undefined, and the 4001-file check indexes only 4000.

- [ ] **Step 2: Implement**

Store `options` on the instance. Resolve `maxFiles` as `options.maxFiles === undefined ? 4000 : Math.max(0, options.maxFiles)` and `maxFileBytes` as `options.maxFileBytes ?? 2_000_000`. In `build`, iterate `for (const entry of sources)`. When `maxFiles > 0` and `indexed >= maxFiles`, pull **one** further entry if you need to know truncation (the generator test pulls exactly 4 for a cap of 3: stop after observing one extra item, do not consume the rest). Set `truncated` when that extra item exists **or** when an array's length exceeds `indexed`. `skippedOversized` counts entries whose `source.length > maxFileBytes` (empty source still skips and does not increment `skippedOversized`). `addSource` uses the same byte cap and, once `maxFiles` is already reached, increments `notIndexed`, sets `truncated`, and does not index. Delete the module-level `MAX_FILES` constant so a later edit cannot silently recap at 4000. Keep `MAX_FILE_BYTES` only as the default number `2_000_000`.

- [ ] **Step 3: Wire `buildWorkspaceContext`**

Re-locate `function buildWorkspaceContext`. Read `contextResolutionMaxFiles` (default 4000). Pass `{ maxFiles }` into `new WorkspaceContext(...)`. Feed sources from a generator over the already-admitted path list that `readFileSync`s one file per `next()`, so a cap of 4000 does not first build a 10_000-string array. Copy `stats.truncated` into the scan's `contextIndexTruncated` flag (Task 4 currently passes `false`). When truncated, warn: `Context index truncated at N files (vulsdetector.contextResolutionMaxFiles). Cross-file capacities may be missing.`

- [ ] **Step 4: Run and commit**

Run: `npm run workspace-context-budget:test; npm run compile-tests`
Expected: `workspace context budget tests passed (5)`.

```bash
git add src/workspaceContext.ts scripts/workspace_context_budget_test.cjs src/extension.ts package.json
git commit -m "feat(context): honour contextResolutionMaxFiles above the old 4000 cap"
```

**Acceptance checks:** `rg -n "const MAX_FILES" src/workspaceContext.ts` is empty; a unit test with `maxFiles: 4001` indexes 4001 files.

**Do NOT:** raise the package.json default above 4000 in this task (0 and higher values must work; the default stays the historical cap so existing scans do not change cost); index files that failed `isSupportedSourceFile`.

---

### Task 9: CodeQL build preference, including `compile_commands.json` (`src/codeqlBuildPlan.ts`)

**Files:**
- Create: `src/codeqlBuildPlan.ts`
- Create: `scripts/codeql_build_plan_test.cjs`
- Modify: `src/compilerFacts.ts:102-108` (export the tokenizer; keep the private name as a wrapper)
- Modify: `src/extension.ts:1362-1493` (`createAutoRepoCodeQLBuildCommand`, `ensureRepoCodeQLDatabase`)
- Modify: `src/repoBuildCommand.ts` only if a pure existence check must move; prefer to keep filesystem probing in the extension and pass booleans into the planner
- Modify: `package.json` (two settings, one script)

**Interfaces:**
- Consumes: `getDefaultRepoBuildCommand` (`src/repoBuildCommand.ts:23`), `tokenize` logic in `compilerFacts.ts`.
- Produces (used by Task 23's harness path and Task 11 timings):

```ts
export type CodeQLBuildMethod =
    | 'configured' | 'compile-commands' | 'build-script' | 'cmake' | 'make'
    | 'auto-powershell' | 'refused';

export interface CodeQLBuildPlanInput {
    configuredCommand: string;
    compileCommandsPath?: string;     // present only when the file exists
    defaultCommand: string;            // getDefaultRepoBuildCommand result, '' if none
    defaultMethod?: 'build-script' | 'cmake' | 'make';
    compilableSourceCount: number;
    autoBuildMaxSources: number;       // default 400
}
export interface CodeQLBuildPlan {
    method: CodeQLBuildMethod;
    command: string;                   // empty when refused or when the extension must emit a script
    reason: string;
    refused: boolean;
}
export function planRepoCodeQLBuild(input: CodeQLBuildPlanInput): CodeQLBuildPlan;
export function tokenizeCompileCommand(command: string): string[];
```

Preference, first match wins: non-empty `configuredCommand` → `compileCommandsPath` → `defaultCommand` (method from `defaultMethod`) → `auto-powershell` only when `compilableSourceCount <= autoBuildMaxSources` → else `refused`.

- [ ] **Step 1: Write the failing test**

```js
'use strict';
const assert = require('assert');
const { planRepoCodeQLBuild } = require('../out/codeqlBuildPlan.js');
const { tokenizeCompileCommand } = require('../out/compilerFacts.js');
let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }
const base = { configuredCommand: '', defaultCommand: '', compilableSourceCount: 10, autoBuildMaxSources: 400 };

check('configured command wins over compile_commands', () => {
    const p = planRepoCodeQLBuild({ ...base, configuredCommand: 'build.cmd', compileCommandsPath: 'D:/repo/compile_commands.json' });
    assert.strictEqual(p.method, 'configured');
    assert.strictEqual(p.command, 'build.cmd');
    assert.strictEqual(p.refused, false);
});
check('compile_commands beats cmake and auto', () => {
    const p = planRepoCodeQLBuild({ ...base, compileCommandsPath: 'D:/repo/compile_commands.json', defaultCommand: 'cmake --build b', defaultMethod: 'cmake' });
    assert.strictEqual(p.method, 'compile-commands');
    assert.strictEqual(p.command, '');
    assert.match(p.reason, /compile_commands\.json/);
});
check('auto-powershell is refused above the source cap', () => {
    const p = planRepoCodeQLBuild({ ...base, compilableSourceCount: 401 });
    assert.strictEqual(p.method, 'refused');
    assert.strictEqual(p.refused, true);
    assert.match(p.reason, /vulsdetector\.repoCodeQLAutoBuildMaxSources=400/);
    assert.match(p.reason, /401/);
});
check('auto-powershell is allowed at the cap', () => {
    const p = planRepoCodeQLBuild({ ...base, compilableSourceCount: 400 });
    assert.strictEqual(p.method, 'auto-powershell');
});
check('tokenizer keeps quoted paths together', () => {
    assert.deepStrictEqual(tokenizeCompileCommand('gcc -I "C:\\\\Program Files\\\\x" -c a.c'),
        ['gcc', '-I', 'C:\\Program Files\\x', '-c', 'a.c']);
});
console.log(`codeql build plan tests passed (${passed})`);
```

Add script: `"codeql-build-plan:test": "npm run compile-tests && node scripts/codeql_build_plan_test.cjs"`.
Run it. Expected: FAIL — module missing, and `tokenizeCompileCommand` is not exported.

- [ ] **Step 2: Implement the planner and the export**

`planRepoCodeQLBuild` is pure: no `fs`, no `vscode`. Reasons are one sentence a toast can show. Refusal reason must say the scan will not start a compile-all, and must name the setting. `compile-commands` returns `command: ''` because the extension writes the replay script (Step 4); `reason` includes the database path.

In `compilerFacts.ts`, rename `commandTokens` to `export function tokenizeCompileCommand` and leave `function commandTokens(command: string): string[] { return tokenizeCompileCommand(command); }` so existing private callers keep working. `compileCommandForFile` stays the only reader of the JSON database.

- [ ] **Step 3: Settings**

```json
"vulsdetector.repoCodeQLAutoBuildMaxSources": {
  "type": "number", "default": 400, "minimum": 0,
  "description": "Maximum compilable sources the auto PowerShell CodeQL build may compile. Above this, CodeQL is refused unless a build command or compile_commands.json exists. 0 disables the auto build entirely."
},
"vulsdetector.repoCodeQLBuildTimeoutMs": {
  "type": "number", "default": 600000, "minimum": 1000,
  "description": "Timeout for the CodeQL database build command. A refused plan never starts this timer."
}
```

- [ ] **Step 4: Wire `ensureRepoCodeQLDatabase`**

Re-locate the function (Task 4 added `signal`). Before any `execFileAsync`:

```ts
const compileCommandsPath = ['compile_commands.json', path.join('build', 'compile_commands.json')]
    .map(rel => path.join(rootPath, rel)).find(p => fs.existsSync(p));
const defaultCommand = getDefaultRepoBuildCommand(rootPath);
const defaultMethod = defaultCommand.includes('build-codeql.ps1') ? 'build-script'
    : defaultCommand.toLowerCase().includes('cmake') ? 'cmake'
    : defaultCommand ? 'make' : undefined;
const plan = planRepoCodeQLBuild({
    configuredCommand: (config.get<string>('repoCodeQLBuildCommand') || '').trim(),
    compileCommandsPath,
    defaultCommand,
    defaultMethod,
    compilableSourceCount: getCompilableCppSources(sourceFiles).length,
    autoBuildMaxSources: Math.max(0, config.get<number>('repoCodeQLAutoBuildMaxSources', 400))
});
```

If `plan.refused`: `showWarningMessage` with `plan.reason`, record `codeqlStatus = 'refused'`, return `null`. Do not call `createAutoRepoCodeQLBuildCommand`. If `plan.method === 'compile-commands'`: write `.vulsdetector-build/build-from-compile-commands.ps1` that reads the JSON and invokes each entry's `command` (or `arguments`) with that entry's `directory` as cwd, using `tokenizeCompileCommand` only if you must split; prefer `arguments` when present. The CodeQL `--command` is that script. If `plan.method === 'auto-powershell'`: keep today's `createAutoRepoCodeQLBuildCommand`. Otherwise use `plan.command`. Pass `config.get('repoCodeQLBuildTimeoutMs', 600000)` as the exec timeout instead of the hardcoded `600000`. On timeout, status `failed: timeout`, not a silent empty database.

- [ ] **Step 5: Run and commit**

Run: `npm run codeql-build-plan:test; npm run compile-tests`
Expected: `codeql build plan tests passed (5)`.

```bash
git add src/codeqlBuildPlan.ts scripts/codeql_build_plan_test.cjs src/compilerFacts.ts src/extension.ts package.json
git commit -m "feat(codeql): prefer compile_commands and refuse unbounded auto-builds"
```

**Acceptance checks:** a plan with 401 sources and no build file has `method: 'refused'` and `ensureRepoCodeQLDatabase` returns `null` without spawning `powershell`; `jansson`'s `compile_commands.json` selects `compile-commands`.

**Do NOT:** treat a missing compiler as a clean CodeQL run; fall back to auto-powershell after a refused plan; parse `compile_commands.json` with a new dependency.

---

### Task 10: Choose the virtualized report panel (`src/reportPanelSelection.ts`)

**Files:**
- Create: `src/reportPanelSelection.ts`
- Create: `scripts/report_panel_selection_test.cjs`
- Modify: `src/extension.ts` (every `useNewReportPanel` read — 17 sites at `:5191` … `:6747`; re-locate with `rg -n "useNewReportPanel" src/extension.ts`)
- Modify: `package.json` (one new setting; **do not** change `vulsdetector.useNewReportPanel` default `false` — `scripts/vsix_smoke_test.cjs` asserts it)

**Interfaces:**
- Produces:

```ts
export type ReportPanelChoice = 'legacy' | 'virtualized';
export interface ReportPanelInspection {
    globalValue?: boolean;
    workspaceValue?: boolean;
    workspaceFolderValue?: boolean;
}
export function selectReportPanel(input: {
    inspected: ReportPanelInspection | undefined;
    findingCount: number;
    autoThreshold: number;   // default 400; 0 = never auto-upgrade
}): { panel: ReportPanelChoice; reason: 'explicit-on' | 'explicit-off' | 'auto-large' | 'auto-small' };
```

An explicit value at any inspection scope wins, including explicit `false`. Auto applies only when all three scopes are `undefined`.

- [ ] **Step 1: Write the failing test**

```js
'use strict';
const assert = require('assert');
const { selectReportPanel } = require('../out/reportPanelSelection.js');
let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

check('unset setting auto-selects virtualized at the threshold', () => {
    const r = selectReportPanel({ inspected: {}, findingCount: 400, autoThreshold: 400 });
    assert.strictEqual(r.panel, 'virtualized');
    assert.strictEqual(r.reason, 'auto-large');
});
check('unset setting keeps legacy below the threshold', () => {
    assert.strictEqual(selectReportPanel({ inspected: {}, findingCount: 399, autoThreshold: 400 }).panel, 'legacy');
});
check('explicit false stays legacy on a huge report', () => {
    const r = selectReportPanel({ inspected: { workspaceValue: false }, findingCount: 9000, autoThreshold: 400 });
    assert.strictEqual(r.panel, 'legacy');
    assert.strictEqual(r.reason, 'explicit-off');
});
check('explicit true stays virtualized on a small report', () => {
    assert.strictEqual(selectReportPanel({ inspected: { globalValue: true }, findingCount: 1, autoThreshold: 400 }).reason, 'explicit-on');
});
check('autoThreshold 0 never auto-upgrades', () => {
    assert.strictEqual(selectReportPanel({ inspected: undefined, findingCount: 5000, autoThreshold: 0 }).panel, 'legacy');
});
console.log(`report panel selection tests passed (${passed})`);
```

Add script: `"report-panel-selection:test": "npm run compile-tests && node scripts/report_panel_selection_test.cjs"`.
Run it. Expected: FAIL — module missing.

- [ ] **Step 2: Implement and add the setting**

```json
"vulsdetector.reportPanelAutoThreshold": {
  "type": "number", "default": 400, "minimum": 0,
  "description": "When useNewReportPanel is unset, finding counts at or above this value open the virtualized report. 0 keeps the legacy panel unless useNewReportPanel is explicitly true. An explicit true or false always wins."
}
```

`selectReportPanel` reads `workspaceFolderValue`, then `workspaceValue`, then `globalValue`. The first that is `boolean` is explicit.

- [ ] **Step 3: One helper, all 17 sites**

Add in `extension.ts` (not exported to the webview):

```ts
function useVirtualizedReport(findingCount: number): boolean {
    const config = vscode.workspace.getConfiguration('vulsdetector');
    const inspected = config.inspect<boolean>('useNewReportPanel');
    const choice = selectReportPanel({
        inspected,
        findingCount,
        autoThreshold: Math.max(0, config.get<number>('reportPanelAutoThreshold', 400))
    });
    return choice.panel === 'virtualized';
}
```

Replace each `config.get<boolean>('useNewReportPanel', false)` / `getConfiguration(...).get('useNewReportPanel', false)` with `useVirtualizedReport(<count>)`. Where the count is not in scope (commands that open an existing model), use `model.findings.length` or `confirmed.length`. Do not change call sites that are tests under `src/test` except where they fail to compile.

- [ ] **Step 4: Run and commit**

Run: `npm run report-panel-selection:test; npm run compile-tests; node scripts/vsix_smoke_test.cjs`
Expected: selection tests pass; smoke still says `useNewReportPanel=false`.

```bash
git add src/reportPanelSelection.ts scripts/report_panel_selection_test.cjs src/extension.ts package.json
git commit -m "feat(report): auto-open the virtualized panel for large finding sets"
```

**Acceptance checks:** `package.json` default of `useNewReportPanel` is still `false`; a scan with 400 findings and an unset override uses the new panel; explicit `false` does not.

**Do NOT:** flip the contributed default to `true` (the smoke test and existing users who never touched the setting must stay on legacy until the count crosses the threshold); duplicate the threshold check at all 17 sites.

---

### Task 11: Write the scan coverage receipt and show its path

**Files:**
- Modify: `src/scanCoverageReceipt.ts` (Task 4 created status only)
- Modify: `scripts/scan_coverage_receipt_test.cjs` (append writer checks; do not delete the status checks)
- Modify: `src/extension.ts` (`scanRepository`, after `deriveScanStatus`)
- Modify: `src/report/model.ts` (`ScanSummary.receiptPath`), `src/report/client/overview.ts`
- Modify: `package.json` (no new script; `scan-receipt:test` already runs this file)

**Interfaces:**
- Consumes: `RepoDiscoveryReceipt` (Task 1), `ScanStatus` (Task 4), `LocalAnalysisSelection` counts (Task 7), context truncation (Task 8), CodeQL plan method (Task 9).
- Produces (used by Tasks 28 and 30):

```ts
export interface EngineTiming {
    engine: 'semgrep' | 'cppcheck' | 'codeql' | 'local-analysis' | 'context-index';
    status: string;
    wallClockMs: number;
    findings: number;
    failures: number;
}
export interface UnanalyzedEntry {
    file: string;
    reason: 'cancelled' | 'engine-failure' | 'budget' | 'not-admitted';
}
export interface ScanCoverageReceipt {
    schemaVersion: 1;
    generatedAt: string;
    status: ScanStatus;
    reasons: string[];
    admission: import('./repoDiscovery').RepoDiscoveryReceipt;
    engines: EngineTiming[];
    unanalyzed: UnanalyzedEntry[];
    localAnalysisSkipped: number;
    contextIndexTruncated: boolean;
    codeqlBuildMethod?: string;
    cleanResultAllowed: boolean;   // true only when status === 'complete'
}
export function buildScanCoverageReceipt(input: Omit<ScanCoverageReceipt, 'schemaVersion' | 'generatedAt' | 'cleanResultAllowed'> & { generatedAt?: string }): ScanCoverageReceipt;
export function writeScanCoverageReceipt(directory: string, receipt: ScanCoverageReceipt): string;
```

- [ ] **Step 1: Append the failing checks** to `scripts/scan_coverage_receipt_test.cjs` (the status checks from Task 4 stay)

```js
const fs = require('fs');
const os = require('os');
const path = require('path');
const { buildScanCoverageReceipt, writeScanCoverageReceipt } = require('../out/scanCoverageReceipt.js');

check('a partial receipt forbids a clean result', () => {
    const receipt = buildScanCoverageReceipt({
        status: 'partial', reasons: ['admission was truncated, so some eligible files were not scanned'],
        admission: { discovered: 3, discoveredIsLowerBound: false, eligible: 3, admitted: 1, notAdmitted: 2, truncated: true,
            skippedUnsupported: 0, skippedByDirectoryRule: 0, skippedTestOrDemo: 0, admissionLimit: 1, excludeGlob: '**', includeGlobs: [] },
        engines: [{ engine: 'semgrep', status: 'ok', wallClockMs: 10, findings: 1, failures: 0 }],
        unanalyzed: [{ file: 'src/b.c', reason: 'not-admitted' }],
        localAnalysisSkipped: 0, contextIndexTruncated: false
    });
    assert.strictEqual(receipt.schemaVersion, 1);
    assert.strictEqual(receipt.cleanResultAllowed, false);
});
check('only a complete scan may say clean', () => {
    const receipt = buildScanCoverageReceipt({
        status: 'complete', reasons: [],
        admission: { discovered: 1, discoveredIsLowerBound: false, eligible: 1, admitted: 1, notAdmitted: 0, truncated: false,
            skippedUnsupported: 0, skippedByDirectoryRule: 0, skippedTestOrDemo: 0, admissionLimit: 10000, excludeGlob: '**', includeGlobs: [] },
        engines: [], unanalyzed: [], localAnalysisSkipped: 0, contextIndexTruncated: false
    });
    assert.strictEqual(receipt.cleanResultAllowed, true);
});
check('writer round-trips the json file', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-receipt-'));
    const receipt = buildScanCoverageReceipt({
        status: 'cancelled', reasons: ['the scan was cancelled before every stage finished'],
        admission: { discovered: 1, discoveredIsLowerBound: false, eligible: 1, admitted: 1, notAdmitted: 0, truncated: false,
            skippedUnsupported: 0, skippedByDirectoryRule: 0, skippedTestOrDemo: 0, admissionLimit: 1, excludeGlob: '**', includeGlobs: [] },
        engines: [], unanalyzed: [{ file: 'src/a.c', reason: 'cancelled' }],
        localAnalysisSkipped: 4, contextIndexTruncated: true, codeqlBuildMethod: 'refused'
    });
    const written = writeScanCoverageReceipt(dir, receipt);
    assert.strictEqual(path.basename(written), 'scan-coverage-receipt.json');
    const back = JSON.parse(fs.readFileSync(written, 'utf8'));
    assert.strictEqual(back.status, 'cancelled');
    assert.strictEqual(back.cleanResultAllowed, false);
    assert.strictEqual(back.codeqlBuildMethod, 'refused');
});
```

Run: `npm run scan-receipt:test`
Expected: FAIL — `buildScanCoverageReceipt` is not a function. Status checks from Task 4 still pass up to that point; if the suite aborts on the missing export, that is the failure this step wants.

- [ ] **Step 2: Implement the builder and writer**

`buildScanCoverageReceipt` sets `schemaVersion: 1`, `generatedAt` to the argument or `new Date().toISOString()`, and `cleanResultAllowed: input.status === 'complete'`. It does not invent engine rows. `writeScanCoverageReceipt` does `fs.mkdirSync(directory, { recursive: true })` and writes `scan-coverage-receipt.json` with a trailing newline. Pretty-print with 2 spaces. No `vscode` import.

- [ ] **Step 3: Wire the scan**

In `scanRepository`, time each engine with `Date.now()` deltas around Semgrep, Cppcheck, local analysis, context index, and CodeQL. After `deriveScanStatus`:

```ts
const receipt = buildScanCoverageReceipt({
    status: scanStatus, reasons: scanStatusReasons, admission: discovery.receipt, engines,
    unanalyzed: [
        ...unanalyzedFiles.map(file => ({ file, reason: signal.aborted ? 'cancelled' as const : 'engine-failure' as const })),
        ...localBudget.skipped.map(s => ({ file: s.file, reason: 'budget' as const }))
    ],
    localAnalysisSkipped: localBudget.skipped.length,
    contextIndexTruncated: contextStats.truncated,
    codeqlBuildMethod: plan?.method
});
const receiptPath = writeScanCoverageReceipt(path.join(root.fsPath, '.vulsdetector'), receipt);
```

Put `receiptPath` on `ScanSummary`. Overview renders one line: `Coverage receipt: <path>` and, when `!cleanResultAllowed`, does not render any "no issues" empty state that the complete scan uses. The zero-findings toast from Task 4 must key off `receipt.cleanResultAllowed` rather than a second boolean.

Not-admitted paths are **counts** in `admission`, not a dump of every path, unless `notAdmitted <= 50`. Above that, write a single unanalyzed entry `{ file: '(admission)', reason: 'not-admitted' }` plus the count already in `admission.notAdmitted`. A 10_000-file receipt must stay small.

- [ ] **Step 4: Run and commit**

Run: `npm run scan-receipt:test; npm run report-overview:test; npm run compile-tests`
Expected: the receipt suite prints a pass line whose count is the Task 4 checks plus 3.

```bash
git add src/scanCoverageReceipt.ts scripts/scan_coverage_receipt_test.cjs src/extension.ts src/report/model.ts src/report/client/overview.ts
git commit -m "feat(scan): write a coverage receipt that forbids a clean result when partial"
```

**Acceptance checks:** cancelled, truncated, budget-skipped, and context-truncated receipts all have `cleanResultAllowed: false`; a complete fixture has `true`; the JSON file exists under `.vulsdetector/` after a scan.

**Do NOT:** delete the receipt on a later successful scan of another folder; put source text in the receipt; show the "No findings in N scanned files" toast when `cleanResultAllowed` is false.

**Block 2 gate:** `npm run accuracy:gate; npm run soundness:audit; npm run local-analysis-budget:test; npm run workspace-context-budget:test; npm run codeql-build-plan:test; npm run report-panel-selection:test; npm run scan-receipt:test; node scripts/vsix_smoke_test.cjs` — all exit 0.

---

## Block 3 — Sink columns, anchor, contract abstention, real-code audit operators

### Task 12: Keep columns and snippets on findings (`findingTypes`, `sarifMapping`)

**Files:**
- Modify: `src/findingTypes.ts:14-73` (`Finding`)
- Modify: `src/sarifMapping.ts:69-80` (`mapSemgrepResults`), `:92-160` (`mapCppcheckSarifPure`), `:219` (`parseCodeQLSarifPure`) and the in-extension CodeQL parser at `src/extension.ts:1340` if it still builds findings itself (re-locate `engine: 'codeql'`)
- Create: `scripts/sarif_columns_test.cjs`
- Modify: `package.json` (`scripts`)

**Interfaces:**
- Produces (consumed by Tasks 13 and 14). `findingCode` is unchanged — it stays the whole line range from `extractLineRangeSource`.

```ts
// added to Finding; all optional so old fixtures still typecheck
startColumn?: number;     // 1-based, as Semgrep col / SARIF startColumn
endColumn?: number;
sinkSnippet?: string;     // the tool's own snippet, not a re-read of the line
```

`sourceRevision` and `sinkAnchor` are **not** added here (Tasks 13 and 14).

- [ ] **Step 1: Write the failing test** — `scripts/sarif_columns_test.cjs`

```js
'use strict';
const assert = require('assert');
const { mapSemgrepResults, mapCppcheckSarifPure, parseCodeQLSarifPure } = require('../out/sarifMapping.js');
let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

check('semgrep keeps col and extra.lines', () => {
    const [f] = mapSemgrepResults({ results: [{ path: 'a.c', start: { line: 2, col: 5 }, end: { line: 2, col: 18 },
        check_id: 'rules.memcpy', extra: { message: 'm', lines: 'memcpy(a, b, n)', metadata: { cwe: 'CWE-120' } } }] }, ['a.c']);
    assert.strictEqual(f.startColumn, 5);
    assert.strictEqual(f.endColumn, 18);
    assert.strictEqual(f.sinkSnippet, 'memcpy(a, b, n)');
    assert.strictEqual(f.startLine, 2);
    assert.strictEqual(f.findingCode, undefined, 'mapping must not invent findingCode');
});
check('cppcheck sarif keeps startColumn and snippet', () => {
    const raw = JSON.stringify({ runs: [{ tool: { driver: { rules: [{ id: 'nullPointer', properties: { security: 'error' } }] } },
        results: [{ ruleId: 'nullPointer', level: 'error', message: { text: 'n' },
            locations: [{ physicalLocation: { artifactLocation: { uri: 'a.c' },
                region: { startLine: 4, endLine: 4, startColumn: 3, endColumn: 9, snippet: { text: '*p' } } } }] }] }] });
    const [f] = mapCppcheckSarifPure(raw, ['a.c'], true);
    assert.strictEqual(f.startColumn, 3);
    assert.strictEqual(f.endColumn, 9);
    assert.strictEqual(f.sinkSnippet, '*p');
});
console.log(`sarif column tests passed (${passed})`);
```

If `parseCodeQLSarifPure` needs a file on disk, add a third check that writes a temp SARIF with `startColumn` / `snippet.text` and asserts the same fields. Match the function's real signature (`rootPath`, `sarifPath`, `allowedFiles`) — read it before writing the check.

Add script: `"sarif-columns:test": "npm run compile-tests && node scripts/sarif_columns_test.cjs"`.
Run it. Expected: FAIL — `startColumn` undefined.

- [ ] **Step 2: Map the fields and nothing else**

Semgrep: `startColumn: r.start?.col`, `endColumn: r.end?.col`, `sinkSnippet: typeof r.extra?.lines === 'string' ? r.extra.lines : undefined`. Omit a field when the source value is missing (do not store `undefined` keys if the surrounding code uses `JSON.stringify` on findings; assigning `undefined` is fine).

Cppcheck and CodeQL: `region.startColumn`, `region.endColumn`, `region.snippet?.text`. If `parseCodeQLSarifPure` and the extension's private parser both exist, update both so a CodeQL finding cannot lose columns on one path. Do not change `findingCode`, fingerprints, or `extractLineRangeSource`.

- [ ] **Step 3: Run and commit**

Run: `npm run sarif-columns:test; npm run compile-tests`
Expected: `sarif column tests passed`.

```bash
git add src/findingTypes.ts src/sarifMapping.ts src/extension.ts scripts/sarif_columns_test.cjs package.json
git commit -m "feat(findings): retain sink columns and tool snippets"
```

**Acceptance checks:** existing `scripts` that snapshot findings still pass (`npm run evidence-contract:test`); no test starts failing because `findingCode` changed.

**Do NOT:** overwrite `findingCode` with the snippet (identity hashes include `findingCode`); parse snippets into a second finding; drop a finding that has no columns.

---

### Task 13: Sink anchor (`src/sinkAnchor.ts`)

**Files:**
- Create: `src/sinkAnchor.ts`
- Create: `scripts/sink_anchor_test.cjs`
- Modify: `package.json` (`scripts`)

**Interfaces:**
- Consumes: Finding columns/snippet from Task 12, plus the current line text and an optional content revision.
- Produces (consumed by Task 14):

```ts
export type SinkAnchorStatus = 'anchored' | 'ambiguous' | 'stale' | 'missing';
export interface SinkAnchor {
    status: SinkAnchorStatus;
    file: string;
    startLine: number;
    endLine: number;
    startColumn?: number;
    endColumn?: number;
    snippet?: string;
    revision?: string;
    band?: 'not-read';
    reason?: string;
}
export interface SinkAnchorInput {
    file: string;
    startLine: number;
    endLine: number;
    startColumn?: number;
    endColumn?: number;
    sinkSnippet?: string;
    findingCode?: string;
    lineText: string;            // current text of startLine..endLine, joined with \n
    sourceRevision?: string;     // revision captured when the finding was built
    currentRevision?: string;    // revision of lineText now
}
export function lineRevision(text: string): string;
export function anchorSink(input: SinkAnchorInput): SinkAnchor;
```

`lineRevision` is SHA-256 hex of the normalised text (`\r\n` → `\n`, no trim). The extension computes it; this module does not call `git`.

- [ ] **Step 1: Write the failing test** — the two review-focus cases plus columns and staleness

```js
'use strict';
const assert = require('assert');
const { anchorSink, lineRevision } = require('../out/sinkAnchor.js');
let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }
const base = { file: 'a.c', startLine: 10, endLine: 10 };

check('two statements on one line and no columns are ambiguous', () => {
    const a = anchorSink({ ...base, lineText: 'memcpy(a, b, n); memcpy(c, d, n);', findingCode: 'memcpy(a, b, n); memcpy(c, d, n);' });
    assert.strictEqual(a.status, 'ambiguous');
    assert.strictEqual(a.band, 'not-read');
    assert.match(a.reason, /column/);
});
check('columns select one statement', () => {
    const a = anchorSink({ ...base, startColumn: 1, endColumn: 16, lineText: 'memcpy(a, b, n); memcpy(c, d, n);', sinkSnippet: 'memcpy(a, b, n)' });
    assert.strictEqual(a.status, 'anchored');
    assert.strictEqual(a.snippet, 'memcpy(a, b, n)');
    assert.strictEqual(a.band, undefined);
});
check('a macro line cannot borrow the expanded neighbour', () => {
    const a = anchorSink({ ...base, lineText: 'COPY(dst, src, n); memcpy(other, src, n);', sinkSnippet: 'memcpy(dst, src, n)' });
    assert.strictEqual(a.status, 'ambiguous');
    assert.strictEqual(a.band, 'not-read');
});
check('revision mismatch is stale and not a neighbour match', () => {
    const line = 'memcpy(a, b, n);';
    const a = anchorSink({ ...base, lineText: line, sinkSnippet: 'memcpy(a, b, n)', sourceRevision: lineRevision('memcpy(z, b, n);'), currentRevision: lineRevision(line) });
    assert.strictEqual(a.status, 'stale');
    assert.strictEqual(a.band, 'not-read');
});
check('a single statement with no columns is anchored', () => {
    const a = anchorSink({ ...base, lineText: 'memcpy(a, b, n);', sinkSnippet: 'memcpy(a, b, n)' });
    assert.strictEqual(a.status, 'anchored');
});
check('empty line text is missing', () => {
    assert.strictEqual(anchorSink({ ...base, lineText: '' }).status, 'missing');
});
console.log(`sink anchor tests passed (${passed})`);
```

Add script: `"sink-anchor:test": "npm run compile-tests && node scripts/sink_anchor_test.cjs"`.
Run it. Expected: FAIL — module missing.

- [ ] **Step 2: Implement the decision, in this order**

1. `lineText` empty after trim → `missing`, band `not-read`, reason `sink line was not read`.
2. Both revisions present and different → `stale`, band `not-read`, reason `sink line changed since the finding was anchored`. Do not look at the neighbour text.
3. Count statement breaks on `lineText` outside strings/comments roughly: a `;` not inside a quote. If the count is ≥ 2 **and** (`startColumn` is missing **or** `sinkSnippet` is missing **or** the snippet does not occur in the column slice) → `ambiguous`.
4. If `sinkSnippet` is set and does not occur in `lineText` (macro expansion sits on the line as a different token) → `ambiguous`, reason `snippet is not on the sink line, so a neighbouring statement must not supply the proof`.
5. Otherwise `anchored`. When columns exist, `snippet` is the column slice of `lineText` if `sinkSnippet` is absent. Never return `anchored` with band set.

Column slice is 1-based and inclusive of `startColumn`, exclusive of `endColumn` when `endColumn` is present (Semgrep's `col` is 1-based inclusive start). Clamp to the line length. A multi-line `lineText` anchors only when `startLine === endLine` **or** columns are present; a multi-line range with no columns and more than one `;` is `ambiguous`.

- [ ] **Step 3: Run and commit**

Run: `npm run sink-anchor:test`
Expected: `sink anchor tests passed (6)`.

```bash
git add src/sinkAnchor.ts scripts/sink_anchor_test.cjs package.json
git commit -m "feat(evidence): abstain when the sink anchor is ambiguous or stale"
```

**Acceptance checks:** the six checks pass; `anchorSink` never returns `anchored` for the two-statement line without columns.

**Do NOT:** call `vscode` or read the file (the caller passes `lineText`); treat "snippet occurs somewhere in the file" as anchored; strip macros by expanding them (expansion is how the neighbour gets borrowed).

---

### Task 14: Abstain in the contract when the anchor is not anchored

**Files:**
- Modify: `src/findingTypes.ts` (add `sourceRevision?` and `sinkAnchor?` on `Finding`)
- Modify: `src/adjudication.ts:15-45` (`AlertInput.sinkAnchor`)
- Modify: `src/evidenceContract.ts:366` (`structuralContext`) and `:1461` (`buildVulnerabilityEvidenceContract`)
- Modify: `src/findingRanking.ts` (the `AlertInput` builder — re-locate `findingCode:` inside ranking)
- Modify: `src/extension.ts` (when a finding is adjudicated, compute `anchorSink` from the line and `lineRevision`)
- Modify: `scripts/evidence_contract_test.cjs` (three checks named below)
- Modify: `scripts/evaluate_external_repositories.cjs` to pass the source range, columns, snippet and scan-time revision through the same anchor builder used by the extension.
- Modify: reviewed-corpus, replay and real-audit alert builders located by `rg -n "buildVulnerabilityEvidenceContract" src scripts` so every entry point supplies the same source identity.
- Create: `scripts/sink_anchor_entry_points_test.cjs` for extension/evaluation parity.

**Interfaces:**
- Consumes: `SinkAnchor`, `anchorSink`, `lineRevision`.
- Produces:

```ts
// AlertInput
sinkAnchor?: import('./sinkAnchor').SinkAnchor;
startColumn?: number;
endColumn?: number;
sinkSnippet?: string;
sourceRevision?: string;
currentRevision?: string;

// Finding
sourceRevision?: string;
sinkAnchor?: import('./sinkAnchor').SinkAnchor;

export function signEvidenceContract(contract: Pick<VulnerabilityEvidenceContract, 'outcome' | 'facts'>): string;
```

`signEvidenceContract` is new. It hashes `outcome` plus each fact's `kind`, `statement`, and range. A decisive outcome (`violation-supported` or `bounded-safety-evidenced`) must not be signed for an unanchored sink because those contracts are never built (step 2). Store the signature on the contract only if a `signature?: string` field can be added without breaking JSON fixtures; if fixtures compare full objects, leave the signature off the object and export the function for tests only. Prefer adding the field — update fixtures that deep-equal the whole contract.

- [ ] **Step 1: Add three failing checks** to `scripts/evidence_contract_test.cjs`

Use the file's existing helper style. Each check builds the smallest alert the suite already uses for a `memcpy` bounded-safety or violation case, then:

1. `two statements on one line abstain` — `findingCode` and `code` are `memcpy(a, b, sizeof(a)); memcpy(c, d, n);` with **no** `sinkAnchor` (or `status: 'ambiguous'`). Expect `outcome === 'unresolved'` and a missing-evidence / abstention string matching `/not-read|ambiguous/`. The contract must not be `bounded-safety-evidenced` even if `sizeof(a)` would have proved the first call.
2. `macro snippet is not the neighbour` — line text `COPY(dst, src, n);` and `sinkAnchor.status === 'ambiguous'`. Expect `unresolved`, not a proof taken from a `memcpy` elsewhere in `code`.
3. `stale anchor abstains` — `sinkAnchor.status === 'stale'`. Expect `unresolved` and `/stale/`.

Run: `npm run evidence-contract:test`
Expected: FAIL on these three. Existing checks still pass.

- [ ] **Step 2: Abstain before pack analysis**

At the start of `buildVulnerabilityEvidenceContract`, after the collector is created:

```ts
const sinkAnchor = alert.sinkAnchor || anchorSink(inputFromAlertSourceRange(alert));
if (sinkAnchor.status !== 'anchored') {
    abstentions.record('not-read', `sink anchor is ${sinkAnchor.status}: ${sinkAnchor.reason || 'the sink statement was not identified'}`, alert.file);
    // return the same unresolved shape used when the sink line cannot be found,
    // including this abstention in missingEvidence. Do not call classifyPropertyPack's analysers.
}
```

Re-read the early-return path that already handles a missing sink and reuse it so coverage fields stay populated. Implement `inputFromAlertSourceRange(alert: AlertInput): SinkAnchorInput` in `sinkAnchor.ts` using a type-only import. Map `alert.code`, `codeStartLine`, sink line range, columns, snippet and captured revision to the exact source range. When the source range is unavailable or its location cannot be established, pass empty `lineText` so the builder returns `missing`. Legacy alerts with sufficient source text receive a derived anchor through this same path. Every caller goes through this check. Pass the derived anchor into the structural-context path.

In `structuralContext`, use the validated anchor's snippet as `sinkText`. A required snippet that cannot be isolated produces an abstention before pack analysis. The single-statement legacy path is supported by deriving its snippet from the source range.

`signEvidenceContract`: `crypto.createHash('sha256').update(JSON.stringify({ outcome, facts: contract.facts.map(f => [f.kind, f.statement, f.range]) })).digest('hex')`. Call it only on the anchored path.

- [ ] **Step 3: Wire the extension and ranking**

Where `scanRepository` / `scanFile` and evaluation scripts build the alert, capture `sourceRevision` from the scan-time source snapshot. Preserve that revision when reading the current sink range for adjudication so an edit can produce `stale`. Build the anchor with the shared `inputFromAlertSourceRange` and `anchorSink` functions. Pass it through `extractFindingRankingFeatures` / the alert literal in `findingRanking.ts`. A ranking change must not alter `compareUnresolved` order except by leaving the outcome `unresolved`.

Add parity tests that send the same two-call line, macro mismatch and stale revision through the extension and external-evaluation alert builders. Each must produce the same `unresolved` outcome and `not-read` abstention. A legacy alert without an explicit anchor must abstain on two calls and preserve a valid single-call verdict when sufficient source is available. Assert that columns isolate the intended call in both paths and that `findingCode` and its fingerprint remain unchanged. Wire `sink-anchor-entry-points:test` into Task 29's gate list.

- [ ] **Step 4: Run and commit**

Run each command and verify exit 0 before continuing. `npm run evidence-contract:test`, `npm run sink-anchor:test`, `npm run sink-anchor-entry-points:test`, then `npm run accuracy:gate`.
Expected: the three new checks pass; `unsafeRefutations` stays 0. If a reviewed-corpus fixture was decisive only by reading the neighbour statement, coverage may drop. A drop larger than 0.02 fails the Task 6 replay regression rule — if that happens, STOP and report the alerts. Do not loosen the anchor to recover the number.

```bash
git add src/findingTypes.ts src/adjudication.ts src/sinkAnchor.ts src/evidenceContract.ts src/findingRanking.ts src/extension.ts scripts/evidence_contract_test.cjs scripts/sink_anchor_entry_points_test.cjs scripts/evaluate_external_repositories.cjs package.json
git commit -m "feat(evidence): refuse a decisive verdict when the sink anchor is not unique"
```

**Acceptance checks:** review-focus item 3 holds in `sink_anchor_test` and `evidence_contract_test`; `rg -n "missingEvidence.push" src/evidenceContract.ts` is still empty.

**Do NOT:** downgrade an already-anchored single-statement alert; use the LLM or message text to pick a sink; allow an absent anchor to bypass source-range validation.

---

### Task 15: Real-code audit operators for each decisive pack and outcome

**Files:**
- Modify: `scripts/audit_real_findings.cjs` (`OPERATORS` at line 70, the result object near the summary)
- Modify: `scripts/audit_real_findings` tests if a node test already imports the operators; otherwise create `scripts/audit_real_operators_test.cjs` that requires the script's exports
- Modify: `package.json` (`scripts` only if a new test script is added). Do **not** point `soundness:real` at the real repos yet (Task 27).

**Interfaces:**
- Consumes: decisive findings, their property pack and their original outcome. Include both `bounded-safety-evidenced` and `violation-supported`.
- Produces: `module.exports = { OPERATORS, packOf }` if not already exported; aggregate `byPack`, `byPackOutcome[pack][outcome]: { applied, survived, held }`, and each `byOperator` entry's `pack` and `outcome`.

Operators to add, each with `applies` true only for its pack so an extent-range proof is not mutated by a null edit:

| name | pack | original outcome | mutation |
|---|---|---|---|
| `null-guard-removed` | `null-dereference` | safety | remove the guarding condition cited by the proof |
| `format-literal-to-identifier` | `format-provenance` | safety | replace a string-literal format argument with an unresolved parameter |
| `allocation-sizeof-widened` | `allocation-arithmetic` | safety | widen the allocation operand and remove any guard that proves the widened expression safe |
| `null-value-to-unknown` | `null-dereference` | violation | replace the proven NULL origin with an unknown pointer parameter while preserving the dereference |
| `format-mismatch-to-compatible` | `format-argument-type` | violation | replace the mismatched conversion/argument with a compatible pair while preserving the format call |

Each operator records its exact pack and original outcome. `applies` returns false when the proof premise or relevant source pattern is absent, so `applied` does not increment. A survivor is `after.outcome === before.outcome` after the specific decisive premise has been invalidated. Store before/after contracts and a source diff for survivors. Prove in the operator test that the mutation invalidates that premise. Merely enlarging an allocation expression may remain safe and cannot automatically count as a counterexample.

The frozen v53 corpus has null violations, format-provenance safety and allocation safety, but no decisive `format-argument-type` findings or null safety findings. Task 27 must supply additional pinned real-code examples for those classes. Add an operator and real-code example for every further observed pack/outcome pair. Fixture-only mutations remain recorded as fixture coverage.

- [ ] **Step 1: Export the table and write the failing test**

```js
'use strict';
const assert = require('assert');
const { OPERATORS } = require('./audit_real_findings.cjs');
let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }
function op(name) { const found = OPERATORS.find(o => o.name === name); assert.ok(found, name); return found; }

check('null guard removal changes the condition', () => {
    const next = op('null-guard-removed').apply('if (p != NULL) { *p = 1; }', {}, {});
    assert.ok(next && !next.includes('p != NULL'));
});
check('format operator refuses a non-literal', () => {
    assert.strictEqual(op('format-literal-to-identifier').applies('syslog(pri, fmt)', {}, { pack: 'format-provenance' }), false);
});
check('format operator rewrites a literal', () => {
    const next = op('format-literal-to-identifier').apply('printf("%s", p);', {}, { pack: 'format-provenance' });
    assert.ok(next.includes('vd_untrusted_fmt'));
    assert.ok(!next.includes('"%s"'));
});
check('allocation operator widens sizeof', () => {
    const next = op('allocation-sizeof-widened').apply('malloc(n * sizeof(int))', {}, { pack: 'allocation-arithmetic' });
    assert.ok(next.includes('sizeof(int) + sizeof(int)'));
});
check('extent operators do not apply to a null pack', () => {
    const extent = OPERATORS.find(o => o.name === 'widened-sizeof-operand');
    assert.strictEqual(extent.applies('memcpy(a, b, sizeof(a))', { destination: 'a' }, { pack: 'null-dereference' }), false);
});
console.log(`audit operator tests passed (${passed})`);
```

The existing `applies(sink, write, base)` signature is `(sink, write, base)`. Put `pack` on `base.pack` so you do not reorder parameters (callers pass the contract summary as the third argument — confirm in the script and adapt the test if the third argument is not `base`).

Run the test. Expected: FAIL — `null-guard-removed` is missing. Also, today's `widened-sizeof-operand` `applies` ignores pack; the fifth check fails until you add `base.pack` gating. Gate the **new** operators on pack. Gate old extent operators with `!base.pack || base.pack === 'extent-range'` so a missing pack (old scan JSON) still audits extent proofs.

- [ ] **Step 2: Record `byPack` and fail closed on an empty repo list only behind a flag**

Add `--require-repos`. When set, exit 2 with `no repositories were read` if every repo was skipped by `existsSync`. Default **off**, so today's `npm run soundness:real` (wrong path, silent skip) stays an exit 0 until Task 27 flips the script. The summary JSON gains `byPack` even when a pack's `applied` is 0. `survivingRefutations` remains the sum of survivors; the script still exits 1 when that sum is non-zero.

- [ ] **Step 3: Run and commit**

Run: `node scripts/audit_real_operators_test.cjs; npm run soundness:audit`
Expected: operator tests pass; reviewed-corpus audit still `0 soundness failures`. Do not run `soundness:real` as a gate.

```bash
git add scripts/audit_real_findings.cjs scripts/audit_real_operators_test.cjs package.json
git commit -m "test(soundness): perturb null, format, and allocation safety proofs"
```

**Acceptance checks:** each new operator's `applies` is false on the other packs; `--require-repos` is off by default.

Add tests for both violation operators, cross-outcome rejection and separate `byPackOutcome` accounting. Preserve the sink in every operator and retarget `soundness:real` in Task 27.

**Block 3 gate:** `npm run accuracy:gate; npm run soundness:audit; npm run sarif-columns:test; npm run sink-anchor:test; npm run evidence-contract:test; node scripts/audit_real_operators_test.cjs` — all exit 0. `npm run soundness:real` is expected to audit nothing until Task 27; do not add it to this gate.

---

## Block 4 — Large-repo target and sized probes

Every probe in Tasks 17–21 uses Task 16's helper. Declaration JSON is a **separate commit before** the probe script runs. The probe writes results JSON in a `finally`, including `decision: "decline"`. Thresholds are the Global Constraints (do not edit them in a probe). No new runtime dependency.

### Task 16: Probe records and the large-repo target

**Files:**
- Create: `scripts/lib/probeRecord.cjs`
- Create: `scripts/probe_record_test.cjs`
- Create: `scripts/select_large_repo_target.cjs`
- Modify: `scripts/evaluate_external_repositories.cjs:102` (`MAX_FILES_PER_REPOSITORY`, add `--max-files=`)
- Modify: `package.json` (`scripts.select-large-repo`, `scripts.probe-record:test`)

**Interfaces:**
- Consumes: `admitRepoSources` from `out/repoDiscovery.js` (Task 1) so "eligible" matches the product.
- Produces:

```js
// scripts/lib/probeRecord.cjs
function assertDeclarationCommitted(declarationPath, gitRoot);
function writeProbeResults(resultsPath, payload);   // mkdir + JSON + trailing newline
function finishProbe({ declarationPath, resultsPath, gitRoot, measure });
module.exports = { assertDeclarationCommitted, writeProbeResults, finishProbe };
```

`finishProbe` reads the declaration, checks `threshold` is a number, calls `assertDeclarationCommitted`, runs `measure()` inside `try/finally`, and always writes:

```json
{
  "schemaVersion": 1,
  "probe": "cwe-467",
  "declaration": "evaluation/probes/cwe-467.declaration.json",
  "threshold": 10,
  "observed": 0,
  "decision": "decline",
  "reason": "observed 0 < threshold 10",
  "rows": [],
  "generatedAt": "2026-11-13T00:00:00.000Z"
}
```

`decision` is `ship` when `observed >= threshold`, otherwise `decline`. `assertDeclarationCommitted` runs `git ls-files --error-unmatch` and `git diff HEAD -- <file>` from `D:/FYP`. A dirty or untracked declaration exits 2 with `commit the declaration before running the probe`.

`--max-files=` on `evaluate_external_repositories.cjs` overrides `MAX_FILES_PER_REPOSITORY`. Absent flag keeps **250** so existing unseen numbers stay comparable to the Task 6 baseline. Also record `admission` (discovered/eligible/admitted/truncated) via `admitRepoSources` when the harness lists files, plus `wallClockMs` and `process.resourceUsage().maxRSS` when Node provides it (Windows may report `0`; store `null`, do not invent a peak).

- [ ] **Step 1: Failing test** for the helper (temp git repo is unnecessary: pass a fixture declaration that is already committed — add `evaluation/probes/probe-record.fixture.declaration.json` with `{ "schemaVersion": 1, "probe": "fixture", "metric": "fixture", "threshold": 1 }` in the same commit as the test, **after** a first commit of the declaration only).

First commit, declaration only:

```bash
git add evaluation/probes/probe-record.fixture.declaration.json
git commit -m "eval: declare probe-record fixture threshold before the helper runs"
```

Then the test calls `finishProbe` twice: `measure` returns `{ observed: 1, rows: [] }` → results `ship`; `measure` throws after setting nothing → `finally` still leaves a results file with `decision: "decline"` and `observed: 0`. A second test copies the declaration to an untracked temp path and expects exit code 2 (call the function in-process and assert it throws; do not `process.exit` from the library — return `{ ok:false, code:2 }` or throw `DeclarationNotCommitted`).

- [ ] **Step 2: Implement the helper** as specified. `writeProbeResults` must not delete an existing results file before the new write succeeds (write `*.json.tmp` then `rename`).

- [ ] **Step 3: `scripts/select_large_repo_target.cjs`**

Candidates, in order, skipping missing directories: `.vulsdetector-tmp/mongoose`, `assimp`, `botan`, `libwebsockets`, `curl`, then `D:/FYP/unseen_evaluation/repos_c/jansson`. Count eligible files with `admitRepoSources` (limit 0, default exclude glob). Select the first whose `eligible > 2000`. If none, `git clone --depth 1 --branch n7.0 https://github.com/FFmpeg/FFmpeg.git` into `.vulsdetector-tmp/ffmpeg` and recount. If clone fails, write `evaluation/results/last-iteration/large-repo-target.json` with `{ "status": "unavailable", "reason": "<stderr>" }` and exit 2. On success write `{ "status": "selected", "path", "eligible", "admitted", "truncated", "admissionLimit": 10000 }` and exit 0. Do not scan the repo in this task.

- [ ] **Step 4: Run and commit**

Run: `npm run probe-record:test; node scripts/select_large_repo_target.cjs`
Expected: helper tests pass; the manifest is either `selected` with `eligible > 2000` or `unavailable` (exit 2). An `unavailable` result does not block later probe tasks that read the reviewed corpus; it blocks only the large-repo slice in Task 28.

```bash
git add scripts/lib/probeRecord.cjs scripts/probe_record_test.cjs scripts/select_large_repo_target.cjs scripts/evaluate_external_repositories.cjs evaluation/probes/probe-record.fixture.declaration.json package.json
git commit -m "eval: record probe declarations before a measurement runs"
```

**Acceptance checks:** untracked declaration cannot produce `decision: "ship"`; `--max-files=10` on a dry listing admits at most 10; default run without the flag still stops at 250.

**Do NOT:** lower a threshold because a candidate repo is small; count raw files instead of `admitRepoSources` eligible files; change the default 250 cap.

---

### Task 17: CWE-467 population probe, then a proof only if it ships

**Files:**
- Create: `evaluation/probes/cwe-467.declaration.json` (**commit this alone first**)
- Create: `scripts/probe_cwe467.cjs`
- Create (only if results say `ship`): `src/pointerSizeofProof.ts`, `scripts/pointer_sizeof_proof_test.cjs`
- Modify (only if `ship`): `src/evidenceContract.ts`, `scripts/abstention_guard.cjs` (add `pointerSizeofProof.ts`)

**Declaration** (commit before the script exists):

```json
{
  "schemaVersion": 1,
  "probe": "cwe-467",
  "metric": "decidable",
  "threshold": 10,
  "corpus": ["evaluation/results/reviewed-alert-ranking.json", "evaluation/results/external-repository-scan-unseen-c-v53-post12.json"],
  "decidableMeans": "sink uses sizeof(<pointer type or pointer object>) as a byte length and the pointed-to object size is a resolved constant",
  "shipIf": "decidable >= 10",
  "onDecline": "do not add pointerSizeofProof and do not emit a CWE-467 decisive verdict"
}
```

- [ ] **Step 1: Commit the declaration** with message `eval: declare CWE-467 decidable threshold before the probe`.
- [ ] **Step 2: Write `scripts/probe_cwe467.cjs`.** Load both corpora, keep findings whose CWE or rule id mentions 467. `observed` = count of sinks matching `sizeof` on a pointer (a declarator `*` or a known pointer typedef is not required: count `sizeof(ptr)` / `sizeof(*ptr)` / `sizeof(void *)` used as the size argument of `memcpy`/`malloc`/`memset`/`memmove`/`strncpy`). Each row is `{ file, line, snippet, decidable }`. Call `finishProbe`.
- [ ] **Step 3: Run** `node scripts/probe_cwe467.cjs`. Expected: `evaluation/results/last-iteration/probes/cwe-467.results.json` exists. If `measure` throws, the results file still exists with `decline`.
- [ ] **Step 4: If `decline`:** do not create `pointerSizeofProof.ts`. Commit the script and the results. **If `ship`:** add `pointerSizeofProof.ts` exporting `assessPointerSizeof(sink: string, facts: { pointedToBytes?: number; pointerBytes?: number }): { verdict: 'violation-supported' | 'unresolved'; band?: 'nothing-established'; statement?: string }`. Verdict is `violation-supported` only when `pointerBytes` and `pointedToBytes` are both finite and `pointerBytes < pointedToBytes` and the sink's size argument is `sizeof` of the pointer. Otherwise `unresolved` with band `nothing-established` when the sizes are missing. Wire it from `buildVulnerabilityEvidenceContract` only for pack classification `CWE-467` (add the pack id to the union only when shipping). Add the module to `abstention_guard.cjs`. Tests: a `memcpy(dst, src, sizeof(ptr))` with `pointedToBytes: 64` and `pointerBytes: 8` is a violation; missing sizes abstain; `sizeof(dst)` where `dst` is the destination array is **not** this proof (returns unresolved, does not steal the extent-range proof).

```bash
git add scripts/probe_cwe467.cjs evaluation/results/last-iteration/probes/cwe-467.results.json
git commit -m "eval: record the CWE-467 population and ship or decline the proof"
```

**Acceptance checks:** results JSON `threshold` is 10; a decline leaves no `pointerSizeofProof.ts`.

**Do NOT:** count every `sizeof` as decidable; ship the proof when `observed < 10`; let this proof return `bounded-safety-evidenced`.

---

### Task 18: Lifetime index (`free_sites` / `field_writes`)

**Files:**
- Create: `src/lifetimeIndex.ts` (the index is evidence, not a decisive pack — it ships either way)
- Create: `scripts/lifetime_index_test.cjs`
- Create: `evaluation/probes/lifetime-index.declaration.json` (commit first)
- Create: `scripts/probe_lifetime_index.cjs`
- Modify: `src/evidenceContract.ts` (attach facts; decisive verdict only if the probe ships)

**Interfaces:**

```ts
export interface LifetimeIndex {
    freeSites: Array<{ file: string; line: number; expression: string }>;
    fieldWrites: Array<{ file: string; line: number; object: string; field: string }>;
}
export function indexLifetime(file: string, source: string): LifetimeIndex;
```

Lexical only: a call named `free` / `g_free` / `kfree`, and an assignment whose left side matches `obj.field` or `obj->field`. No CFG. Strings and comments are masked with `maskCppLexicalText` if requiring it does not create a `vscode` import (it lives in `adjudication.ts` and is safe).

**Declaration** (commit first): `probe: "lifetime-index"`, `metric: "attachable"`, `threshold: 20`, `attachableMeans: "a pointer-lifetime finding whose sink pointer also appears in a free_sites or field_writes row in the same file"`, `onDecline: "still attach the index facts, but do not add a decisive lifetime verdict"`.

- [ ] **Step 1: Commit the declaration.**
- [ ] **Step 2: Failing unit test** — source `p = malloc(4); p->n = 1; free(p);` yields one field write `p.n` (normalise `->` to `.`) and one free site `p`. `free(q)` does not attribute to `p`.
- [ ] **Step 3: Implement the index and test.** `npm run lifetime-index:test` (`compile-tests && node scripts/lifetime_index_test.cjs`).
- [ ] **Step 4: Probe** over the same two corpora as Task 17, findings whose pack or CWE is lifetime / 415 / 416. `observed` = attachable count. `finishProbe`.
- [ ] **Step 5: Wire facts always.** On an unresolved pointer-lifetime contract, append facts `kind: 'semantic'` (do not invent a new `kind` unless the union already has a spare; adding `'lifetime'` to the `kind` union is allowed), `provenance: 'structural'`, statement `free site: <expr> at <file>:<line>` or `field write: <object>.<field>`. If the probe **declined**, stop there. If it **shipped**, a decisive `violation-supported` is allowed only when a `free` site lexically dominates a later dereference of the same name in the same function **and** no assignment of that name sits between them — otherwise stay unresolved and record band `nothing-established`. That dominance rule is the whole proof; do not add a path-sensitive solver.

**Acceptance checks:** index test passes; results JSON exists; decline does not add a new decisive outcome in `evidence_contract_test` fixtures.

**Do NOT:** mark `bounded-safety-evidenced` because no free site was found; parse across files in the index (cross-file stays the context index).

---

### Task 19: Aggregate layout interval probe

**Files:**
- Create: `evaluation/probes/aggregate-layout.declaration.json` (commit first)
- Create: `scripts/probe_aggregate_layout.cjs`
- Create (only if `ship`): `src/layoutInterval.ts`, `scripts/layout_interval_test.cjs`
- Modify (only if `ship`): `src/evidenceContract.ts`, `scripts/abstention_guard.cjs`

**Declaration:** `probe: "aggregate-layout"`, `metric: "interval-decidable"`, `threshold: 20`, `intervalDecidableMeans: "a complete struct or class with every member a scalar or a nested decidable aggregate, no bitfield, no packed attribute or pragma, no flexible array, no union, no system header type"`, `onDecline: "do not guess sizeof; do not add layoutInterval.ts"`.

- [ ] **Step 1: Commit the declaration.**
- [ ] **Step 2: Probe.** Walk `*.h/*.hpp/*.c/*.cc/*.cpp` of the Task 16 target if `status === "selected"`, else the reviewed corpus's files if the JSON lists paths, else `D:/FYP/unseen_evaluation/repos_c/jansson`. Parse top-level `struct` / `class` bodies with a bracket matcher, not a C++ parser. Refuse the record if the body matches `/\bbitfield\b|:\s*\d+|__attribute__\s*\(\s*\(\s*packed|pragma\s+pack|#\s*pragma\s+pack|\[[^\]]*\]\s*;\s*$|\bunion\b/`. `observed` = records not refused whose members are all `char|short|int|long|float|double|bool|size_t|uint*_t|int*_t` or a nested record already counted. `finishProbe`.
- [ ] **Step 3: If `ship`, implement** `layoutInterval(record: string): { min: number; max: number } | { refused: true; band: 'out-of-scope'; reason: string }`. Alignment padding makes `min` the sum of member sizes and `max` that sum plus up to `alignment-1` per member (alignment = natural alignment, cap 8). Never return a single `sizeof`. Tests: `struct { char a; int b; }` → min 5 max 8 (or the function's documented padding rule — pin the numbers in the test and do not change them later); a bitfield returns `refused` with band `out-of-scope`; a union returns `refused`. Wire a fact `kind: 'capacity'` only as the statement `size in [<min>, <max>]` and only when the contract asks for an object size. A contract that needs an exact size stays `unresolved` with band `no-static-bound`.

**Acceptance checks:** results JSON exists; a refused struct never becomes a number; decline skips `layoutInterval.ts`.

**Do NOT:** emit an exact `sizeof`; accept `#pragma pack`; treat a system type (`FILE`, `std::string`) as a known size.

---

### Task 20: CWE-22 ranking facets, no decisive safety pack

**Files:**
- Create: `src/pathProvenance.ts`, `scripts/path_provenance_test.cjs`
- Create: `evaluation/probes/cwe-22.declaration.json` (commit first)
- Create: `scripts/probe_cwe22.cjs`
- Modify: `src/unresolvedRanking.ts` (`RankableUnresolved.pathOrigin`), `src/findingRanking.ts` (fill the feature), `src/report/model.ts` and `src/report/client/overview.ts` (origin counts)
- Modify: `src/evidenceContract.ts` only to attach a non-decisive fact. Do not add a CWE-22 safety outcome.

**Interfaces:**

```ts
export type PathOrigin = 'user-controlled' | 'confined' | 'unknown';
export function classifyPathOrigin(input: { sinkText: string; message?: string }): { origin: PathOrigin; reason: string };
```

`user-controlled` when the path argument is an identifier fed by `argv`, `getenv`, `fgets`, `recv`, `read`, or the message says "user" / "tainted". `confined` when the argument is a string literal or a `snprintf`/`strncpy` into a local whose bound is a constant and the prefix is a literal directory. Everything else `unknown`. This is a facet, not a proof.

**Declaration:** `metric: "decidable-confined"`, `threshold: 20`, `decidableConfinedMeans: "CWE-22 finding classified confined"`, `onDecline: "ship the facet and the ranking tie-break; do not ship a decisive safety pack"`, `onClear: "STOP. Do not implement a safety pack in this task. Escalate to the human."`. Historical expectation ≈ 3/90, so expect `decline`.

- [ ] **Step 1: Commit the declaration.**
- [ ] **Step 2: Failing tests** — `open("/tmp/fixed", ...)` is `confined`; `open(argv[1], ...)` is `user-controlled`; `open(path, ...)` is `unknown`.
- [ ] **Step 3: Implement the classifier.** Add `pathOrigin?: PathOrigin` to `RankableUnresolved`. `unresolvedRankKey` appends one last element: `confined` 2, `unknown` 1, `user-controlled` 0, so confined (still unresolved) sorts above unknown, and user-controlled sorts last among otherwise equal alerts. Do not change earlier key positions (existing `unresolved_ranking_test` must pass unchanged except one new test for the suffix).
- [ ] **Step 4: Probe** CWE-22 / path-traversal findings in the two corpora. If `decision === "ship"`, print `ESCALATE` and exit 3 **without** editing `evidenceContract.ts` outcomes. If `decline`, attach fact statement `path origin: <origin>` with provenance `structural` and leave the outcome `unresolved`. Overview shows counts of the three origins for CWE-22 (add `ReportModel.pathOriginCounts` or compute in the overview from findings — the table names `ReportModel.pathOriginCounts`).

**Acceptance checks:** `npm run unresolved-ranking:test` passes; probe results exist; no CWE-22 fixture becomes `bounded-safety-evidenced`.

**Do NOT:** treat `confined` as `bounded-safety-evidenced`; continue into a safety pack when the probe clears — stop and escalate (Global Constraints).

---

### Task 21: Re-size inter-procedural write length

**Files:**
- Create: `evaluation/probes/interproc-write-length.declaration.json` (commit first)
- Create: `scripts/probe_interproc_write_length.cjs`
- No new `src/` module. The file map does not assign one. A `ship` result stops for a human; it does not grow a solver in this iteration.

**Declaration:** `metric: "all-call-sites-bounded"`, `threshold: 20`, `allCallSitesBoundedMeans: "every call site of the enclosing function passes a length the existing writeLength resolver accepts, and the callee's destination capacity is a resolved constant"`, `onDecline: "document the ceiling and stop"`, `onClear: "STOP and escalate; do not extend writeLength.ts in this task"`.

- [ ] **Step 1: Commit the declaration** (`threshold: 20`).
- [ ] **Step 2: Probe** the Task 16 repo if selected, else the unseen scan JSON. Reuse `resolveWriteLength` from `out/writeLength.js` on each extent-range finding. `observed` = findings where the resolver returns a finite bound **and** the finding's message or path does not say the length comes from an unsized caller. Be conservative: if caller source is absent, the row is not bounded. `finishProbe`.
- [ ] **Step 3: On `ship`, exit 3** with `ESCALATE` and do not edit `writeLength.ts`. On `decline`, commit results only.

**Acceptance checks:** results JSON exists; `writeLength.ts` has no diff from this task.

**Do NOT:** lower the threshold to the observed count; count a single bounded call site when another call site is unseen.

**Block 4 gate:** `npm run accuracy:gate; npm run soundness:audit; npm run probe-record:test; npm run lifetime-index:test; npm run path-provenance:test; npm run unresolved-ranking:test`. Probe scripts are not required to `ship`. Each of `cwe-467`, `lifetime-index`, `aggregate-layout`, `cwe-22`, `interproc-write-length` has a committed declaration **older than** its results file (`git log -1 --format=%ct` on the declaration ≤ the results file's commit, and the declaration commit does not contain the probe script). Confirm with `git log -- evaluation/probes/<name>.declaration.json scripts/probe_<name>.cjs`.

---

## Block 5 — Witnesses: size the surface, guard-page faults only, violation-only contracts

### Task 22: Decisive-surface sizing (D1)

**Files:**
- Create: `evaluation/probes/witness-decisive-surface.declaration.json` (commit first)
- Create: `scripts/size_witness_decisive_v2.cjs`

**Declaration:** `probe: "witness-decisive-surface"`, `metric: "decisive-surface"`, `threshold: 20`, `decisiveSurfaceMeans: "sink is a direct call of memcpy/memmove/memset/strcpy/sprintf/snprintf/read/recv/write, the destination capacity is a resolved constant, and the length argument is not already proven bounded by the evidence contract"`, `onDecline: "do not synthesise harnesses for a population below 20; Task 23 still lands the fault rule and is tested on fixtures"`, `onClear: "Task 23 may run the campaign on this set"`.

- [ ] **Step 1: Commit the declaration.**
- [ ] **Step 2: Implement the counter** by requiring `out/witnessEligibility.js` and `out/evidenceContract.js` if those exports already expose a predicate; if the eligibility helper is not pure, duplicate the three conditions above in the probe and comment the duplication. Input: Task 16 repo if selected, else unseen scan. `finishProbe`. Rows: `{ file, line, ruleId, capacity }`.
- [ ] **Step 3: Commit the script and results** even when `observed` is 0.

**Acceptance checks:** results `threshold` is 20; the script does not invoke `gcc`.

**Do NOT:** start a compile in this task; change `witnessEligibility.ts` to inflate the count.

---

### Task 23: `compile_commands` harness and guard-page-only faults

**Files:**
- Modify: `src/witnessHarness.ts:197` (`isFault`)
- Create: `src/witnessWorkspace.ts`
- Create: `scripts/witness_workspace_test.cjs`
- Create: `scripts/run_workspace_witness_campaign.cjs`
- Create: `evaluation/probes/witness-yield.declaration.json` (commit before the campaign runs, not before the unit tests)
- Modify: `package.json` (`witness-workspace:test`)

**Interfaces:**

```ts
export interface FaultObservation {
    exitCode: number | null;
    signal: string | null;
    faultAddress?: number;
    guardPageStart?: number;
    guardPageEnd?: number;
}
export function isGuardPageFault(obs: FaultObservation): boolean;

export function harnessCompilePlan(input: {
    sourceFile: string;
    workspaceRoot: string;
    compileCommandsPath?: string;
}): { status: 'ready' | 'refused'; compiler?: string; args?: string[]; cwd?: string; reason: string };

export function stubForMissingSymbol(symbol: string): string;
```

`isGuardPageFault` is true only when `faultAddress` is finite and `guardPageStart <= faultAddress < guardPageEnd`. `SIGABRT`, exit `134`, `0xC0000409`, exit `3`, and a fault address outside the page are false. Keep `isFault` as a deprecated wrapper that returns false and is no longer called by `runWitness` (delete the call, do not keep the old disjunction).

`harnessCompilePlan` returns `refused` when `compileCommandsPath` is missing. It does not fall back to `clang -std=c11`. Args come from `compileCommandForFile` (`source: 'compile_commands'` only). `stubForMissingSymbol` returns a definition that `return`s `0` / `NULL` as a value and does not call `abort`. The campaign's refinement loop may append at most 3 stubs, then marks the case `unavailable`.

- [ ] **Step 1: Failing tests** in `scripts/witness_workspace_test.cjs`, with these exact names in the `check(...)` labels:

`stub exits 3, never aborts` — `stubForMissingSymbol('helper')` does not match `/abort\s*\(/`, and a note in the stub comment says the harness process exits 3 when a stub is invoked as the whole program (the generated stub file contains `return 0` and a string `exit-3-if-main`).

`non-guard fault is not witnessed` — `isGuardPageFault({ exitCode: 0xC0000005, signal: null, faultAddress: 0x10, guardPageStart: 0x1000, guardPageEnd: 0x2000 })` is false; the same observation with `faultAddress: 0x1000` is true; `{ exitCode: 134, signal: 'SIGABRT' }` is false; `{ exitCode: 3, signal: null }` is false.

Also: `harnessCompilePlan` without a database is `refused` and the reason names `compile_commands.json`.

- [ ] **Step 2: Implement** until `npm run witness-workspace:test` prints both review-focus labels. `runWitness` sets `outcome: 'witnessed'` only from `isGuardPageFault`. The harness prints `vd: fault <hex> guard <hex> <hex>` on the vectored handler (Windows) and the campaign parses it into `FaultObservation`. A NULL `zero`-role argument must be a `(void *)0` passed through, not dereferenced by the harness preamble.

- [ ] **Step 3: Yield declaration, committed before the campaign:**

```json
{
  "schemaVersion": 1,
  "probe": "witness-yield",
  "metric": "guard-page-witnessed-violations",
  "threshold": 20,
  "shipIf": "observed >= 20",
  "onDecline": "write the concentration table and do not claim external validity"
}
```

Commit that file alone. Then `scripts/run_workspace_witness_campaign.cjs` runs only if Task 22's results `decision` is `ship`; otherwise it writes results with `observed: 0`, `decision: "decline"`, `reason: "decisive surface below threshold"`, and does not call `gcc`. When it runs, group witnessed rows by repository basename. `concentration` is the max repo's share of witnessed rows. `finishProbe` writes `evaluation/results/last-iteration/probes/witness-yield.results.json`.

- [ ] **Step 4: Commit** tests and sources first (`feat(witness): count only guard-page faults`), then the yield declaration, then the campaign results.

**Acceptance checks:** both named checks pass; a `compile_commands`-less plan is `refused`; `isFault`'s old status codes do not witness.

**Do NOT:** let the LLM set `outcome`; witness a NULL dereference; compile with the safe-fallback command from `compilerFacts.ts`.

---

### Task 24: Violation-only witness evidence

**Files:**
- Create: `src/witnessEvidence.ts`, `scripts/witness_evidence_test.cjs`
- Modify: `src/evidenceContract.ts` (provenance union gains `'witness-runtime'`; no other outcome path)

**Interfaces:**

```ts
export interface WitnessApplication {
    outcome: 'violation-supported' | 'unresolved';
    factsAdded: number;
    assumption?: string;
}
export function applyWitnessObservation(input: {
    guardPageFault: boolean;
    unavailable: boolean;
}): WitnessApplication;
```

`guardPageFault` → `{ outcome: 'violation-supported', factsAdded: 1 }` and the contract fact is `{ kind: 'semantic', provenance: 'witness-runtime', statement: 'guard-page fault at the destination', range }`. `unavailable` or a clean run → `{ outcome: 'unresolved', factsAdded: 0, assumption: 'witness-clean: proves nothing' }`. The function's return type has no `bounded-safety-evidenced` member.

- [ ] **Step 1: Failing tests** — fault maps to violation; clean run maps to unresolved with that assumption string; a third call with `guardPageFault: false` and `unavailable: false` is the clean run, not safety.
- [ ] **Step 2: Implement and call** from the contract builder only when the finding carries a witness observation (add optional `alert.witness?: { guardPageFault: boolean; unavailable: boolean }`). Absent witness → today's contract, unchanged. Present + clean → append the assumption to the unresolved contract's assumption list; do not change a `violation-supported` that Job 2 already proved, and do not upgrade `unresolved` to safety.
- [ ] **Step 3: `npm run witness-evidence:test; npm run evidence-contract:test; npm run soundness:audit`.**

```bash
git add src/witnessEvidence.ts scripts/witness_evidence_test.cjs src/evidenceContract.ts package.json
git commit -m "feat(evidence): witnesses may support a violation and cannot prove safety"
```

**Acceptance checks:** `rg -n "bounded-safety-evidenced" src/witnessEvidence.ts` is empty; clean-run assumption text is exact.

**Do NOT:** store a model-written harness as the proof; apply a witness from a non-guard fault (Task 23 already refused those).

**Block 5 gate:** `npm run accuracy:gate; npm run soundness:audit; npm run witness-harness:test; npm run witness-workspace:test; npm run witness-evidence:test`. Yield may be `decline`.

---

## Block 6 — Explainer grounding and context-lookup budgets

### Task 25: Ungrounded `false_positive` is not "safe"; hard ceilings

**Files:**
- Modify: `src/explainerContract.ts:223-225`
- Modify: `src/findingTypes.ts` (`ExplainerOutput.groundingViolation?: boolean`)
- Create: `src/autoExplainBudget.ts`, `scripts/auto_explain_budget_test.cjs`
- Modify: `src/extension.ts` (explain loop around `:6702-6773`, and the `selectFindingsForAutoExplanation` call site)
- Modify: the explainer contract test (re-locate `false_positive` in `scripts/explainer*_test.cjs`)
- Modify: `package.json` settings `vulsdetector.autoExplainHardCeiling` default 25, `vulsdetector.aiTriageHardCeiling` default 50

**Interfaces:**

```ts
export const DEFAULT_AUTO_EXPLAIN_HARD_CEILING = 25;
export const DEFAULT_AI_TRIAGE_HARD_CEILING = 50;
export function clampAdvisoryLimit(requested: number, hardCeiling: number): number;
```

`clampAdvisoryLimit`: a non-positive `requested` ("0 means no cap" in `selectFindingsForAutoExplanation`) returns `hardCeiling`. A positive request returns `min(requested, hardCeiling)`. `hardCeiling` below 1 is treated as 1. Do not change `selectFindingsForAutoExplanation` itself (other callers use `<= 0` as "all"); clamp at the extension call site.

- [ ] **Step 1: Failing explainer check.** A `false_positive` payload with `evidence: []` parses to `verdict === 'uncertain'`, `groundingViolation === true`, and the warnings still mention a citation. A `false_positive` whose only citation spans the entire supplied source (the range equals the whole snippet line span) is also `uncertain` / `groundingViolation`. A `false_positive` with one in-range citation stays `false_positive`.
- [ ] **Step 2: Implement the downgrade** at the existing warning site (`explainerContract.ts:223`). Set `verdict = 'uncertain'` and `groundingViolation = true` instead of only warning. `src/report/reportViewModel.ts:213` and `src/reportRender.ts:104` can keep the "Model considers this alert safe" string: it must not be reachable for the ungrounded case. Add one overview/render assertion if a fixture already renders verdict text; otherwise a unit test on the parser is enough.
- [ ] **Step 3: Budget tests** — `clampAdvisoryLimit(0, 25) === 25`, `clampAdvisoryLimit(100, 25) === 25`, `clampAdvisoryLimit(10, 25) === 10`, `clampAdvisoryLimit(-1, 50) === 50`.
- [ ] **Step 4: Wire** `selectFindingsForAutoExplanation(findings, clampAdvisoryLimit(configLimit, hardCeiling))` and the same clamp around the AI-triage batch size. In the explain loop, `progress.report` at most every 5 findings plus once at the end, not once per finding.
- [ ] **Step 5: Run** `npm run auto-explain-budget:test` and the existing explainer test script. Commit: `feat(explain): ungrounded false positives abstain and advisory calls hit a hard ceiling`.

**Acceptance checks:** empty-evidence `false_positive` cannot remain `false_positive`; `requested <= 0` does not select every finding when the ceiling is 25.

**Do NOT:** add a likely-safe / likely-unsafe field (Global Constraints, no §10 layer); hide the finding; raise the ceiling above the defaults in `package.json`.

---

### Task 26: Context-lookup budgets and no model numbers in Job 2

**Files:**
- Modify: `src/contextLookup.ts` (`buildCandidateCatalog`, `validateProposal`)
- Create: `src/contextLookupLoop.ts`, `scripts/context_lookup_budget_test.cjs`
- Modify: `package.json` (`context-lookup-budget:test`; setting `vulsdetector.contextLookupCatalogBudget` default 40, `vulsdetector.contextLookupAttemptBudget` default 4)

**Interfaces:**

```ts
export const DEFAULT_CATALOG_RECORD_BUDGET = 40;
export function trimCatalog<T extends { candidates: unknown[] }>(catalog: T, budget: number): T;

export type LookupStopReason = 'resolved' | 'unavailable' | 'repeat' | 'budget' | 'model-number-rejected';
export interface LookupStepResult { verified: boolean; modelSuppliedNumber: boolean; factId?: string; }
export function runContextLookupLoop(input: {
    attemptBudget: number;
    retrieve(attempt: number, previousFactId?: string): LookupStepResult;
}): { stop: LookupStopReason; factsAccepted: number };
```

- [ ] **Step 1: Failing tests.** `trimCatalog({ candidates: [1,2,3] }, 2).candidates.length === 2`. Loop: three `verified: true` with distinct fact ids and budget 2 → `stop === 'budget'` and `factsAccepted === 2`. A step with `modelSuppliedNumber: true` → `stop === 'model-number-rejected'` and `factsAccepted` unchanged. Two identical `factId`s → `repeat`. `verified: false` → `unavailable`.
- [ ] **Step 2: `validateProposal` rejects any numeric field** the model adds (`capacity`, `length`, `bound`, `size`, or a number inside `reason`). Rejection disposition stays `schema_rejected` (already in the union). Add one assertion next to the existing proposal tests if `scripts` already cover `validateProposal`; the new budget test must cover it too by exporting the predicate `proposalCarriesModelNumber(value: unknown): boolean`.
- [ ] **Step 3: `buildCandidateCatalog` calls `trimCatalog`** with the configured budget before returning. The loop is what the extension's pilot calls for a single unresolved alert: one fact per attempt, stop on the reasons above. Pass accepted facts only through `executeLookupAndVerify` (already deterministic). Do not copy a model number into `ResolvedCapacityFact` or `EvidenceContractFact`.
- [ ] **Step 4: Run the test and `npm run compile-tests`.** `scripts/abstention_guard.cjs` does not need this file unless you add `reason:` literals — if you do, add `contextLookupLoop.ts` to its list. Commit: `feat(context): budget lookups and reject model-supplied numbers`.

**Acceptance checks:** a proposal `{ decision:'lookup', requests:[{ kind:'allocation', candidateId:'c', symbol:'buf', capacity:64 }] }` is rejected; catalog length never exceeds the budget.

**Do NOT:** feed the rejected number to `evidenceContract.ts` "just as a candidate"; raise the attempt budget above 4 by default.

**Block 6 gate:** `npm run accuracy:gate; npm run soundness:audit; npm run ai-triage:test; npm run auto-explain-budget:test; npm run context-lookup-budget:test` plus the existing explainer test script — all exit 0.

---

## Block 7 — Campaign, the real-code path, gates

### Task 27: Fix `soundness:real` and write the coverage matrix

**Files:**
- Modify: `package.json` script `soundness:real` (today: `.vulsdetector-tmp/unseen-repos --scan=unseen-c-v44`)
- Modify: `scripts/audit_real_findings.cjs` (Task 15's `--require-repos`)
- Create: `scripts/soundness_coverage_matrix.cjs` and `scripts/soundness_coverage_matrix_test.cjs`
- Create: `evaluation/real-code-audit-inputs.json` with repository URL, pinned commit, relative file, source SHA-256, finding location, rule, pack and original outcome for additional real-code findings.

**Script value:**

```json
"soundness:real": "npm run compile-tests && node scripts/audit_real_findings.cjs ../../unseen_evaluation/repos_c --scan=unseen-c-v53-post12 --require-repos --supplemental=evaluation/real-code-audit-inputs.json"
```

- [ ] **Step 1: Run the old script once and record that it audits 0 repos** (expected today). Then change the script. Run `npm run soundness:real`. Expected: exit 0, `perturbations > 0`, `survivingRefutations` 0, `byPack` present. If survivors are non-zero, fix the **operator** (it must represent a broken premise) or the pack proof — do not delete the survivor from the JSON. Re-run until 0.
- [ ] **Step 2: Supply real-code inputs for missing classes.** Find real source examples for the null-safety and format-argument-type-violation gaps and any additional observed class. Pin repository commits and source hashes in `evaluation/real-code-audit-inputs.json`. The auditor verifies each checkout and source hash, rebuilds the base contract through Task 14's shared anchor path, checks the expected pack/outcome, and then applies its premise-invalidating operator. Record supplemental rows separately from the fixed unseen slice so its 250-file denominator remains comparable. A missing example or unreproduced base verdict leaves a coverage gap and a non-zero matrix exit.
- [ ] **Step 3: `scripts/soundness_coverage_matrix.cjs`** writes `evaluation/results/last-iteration/soundness-coverage-matrix.json`. Rows are `(pack, outcome)` pairs for `extent-range`, `null-dereference`, `format-provenance`, `format-argument-type`, `allocation-arithmetic`, `pointer-lifetime`, plus packs shipped by Tasks 17–19. Determine required pairs from decisive results in the reviewed corpus and current unseen scan, plus any shipped proof's declared outcome. Columns are `fixture` (the matching outcome test actually passed), `counter` (a tested operator invalidates that outcome's premise), `realCode` (`byPackOutcome[pack][outcome].applied > 0` with verified real-source provenance), and `human` (the string `closed — 95% upper bound on decisive error rate 16.1% (FINDINGS.md §6.2)`). Exit 1 for a required pair with a missing coverage column or a survivor. Existing observed classes remain required even when a new-pack probe declines. Unobserved, unshipped pairs are recorded as `not-observed`. A decline applies only to the proposed unshipped pack.
- [ ] **Step 4: Test the matrix.** Removing format-argument-type violation coverage must fail even when extent-range has many mutations. Null violation coverage cannot satisfy null safety coverage. Replacing a real input with a synthetic fixture, changing a source hash or losing a base verdict must fail. Confirm both decisive outcomes are audited and survivors for either outcome fail the process. Add `soundness-coverage-matrix:test` to Task 29.
- [ ] **Step 5: Commit** `fix(eval): audit real code by property pack and outcome`.

**Acceptance checks:** `npm run soundness:real` reads jansson/libpng/toybox and the pinned supplemental inputs. Log repository names and commits. The matrix exits 0 only after every required pack/outcome pair has verified real-code coverage and zero survivors.

**Do NOT:** point the script back at `unseen-c-v44`; count a declined pack as a coverage failure; reopen human labels.

---

### Task 28: Accuracy and large-repo campaign

**Files:**
- Create: `scripts/last_iteration_campaign.cjs`
- Create: `scripts/last_iteration_campaign_test.cjs`
- Modify: `package.json` (`"last-iteration:campaign": "node scripts/last_iteration_campaign.cjs"`)

The campaign does not reimplement metrics. It shells to existing scripts and then Task 6's `snapshot` / `compare`.

- [ ] **Step 1: Orchestrate, in order, from `EXT`:**
  1. `npm run evaluation:reviewed`
  2. `npm run soundness:audit`
  3. Unseen scan using the command that produced `unseen-c-v53-post12`, still at 250 files, written to the tag `unseen-c-last-iteration`. Validate its source cap, repository identities and scanner failures.
  4. Audit that new scan with `node scripts/audit_real_findings.cjs ../../unseen_evaluation/repos_c --scan=unseen-c-last-iteration --require-repos --supplemental=evaluation/real-code-audit-inputs.json`. This audit must identify the newly produced scan. Task 27's npm command retains the historical tag for standalone replay.
  5. Run `node scripts/soundness_coverage_matrix.cjs` against the new scan, reviewed results and audit.
  6. Large-repo slice only when `large-repo-target.json` has `status: selected`. Use `--max-files=10000` (or the manifest's `admissionLimit`) and `--tag=large-last-iteration`. A failed selected-target scan fails the campaign. When the target manifest says `unavailable` with a reason, record the skip and `large: null`.
  7. Write `evaluation/results/last-iteration/campaign-inputs.json`, then call `last_iteration_replay.cjs snapshot --label=last-iteration --unseen=unseen-c-last-iteration --manifest=evaluation/results/last-iteration/campaign-inputs.json`. Append `--large=large-last-iteration` only when step 6 succeeded.
  8. `node scripts/last_iteration_replay.cjs compare --after=evaluation/results/last-iteration/snapshot-last-iteration.json`

- [ ] **Step 2: Campaign records** `campaign-inputs.json` contains the run ID, code revision, platform, start/end time for each command, exit status, expected output path and SHA-256, scan tags and repository commits. Each required output must be generated by its successful step during this run. Record input hashes before each step and reject reused stale output. The separate `campaign.json` records each step's exit code, the file caps, probe decisions, comparison regressions and failure reasons. Use `try/finally` so a failed or interrupted run leaves a failure record. Exit non-zero when any required step, selected large scan, output validation, matrix or comparison fails. Mark dependent steps `not-run` after a failure and omit a successful snapshot. A target declared unavailable before its scan is the permitted large-slice skip.

Add subprocess tests with stub step commands and temporary output directories. A failed unseen scan with an old output still present must fail. Cover failed real audit, failed selected large scan, absent/malformed output, wrong scan tag, stale timestamp/hash and a changed code revision. Cover a valid complete run and an unavailable target with an explicit reason. Ensure every failure writes `campaign.json` and exits non-zero. Add `last-iteration:campaign:test` to Task 29. These tests exercise orchestration without running the long scans.

- [ ] **Step 3: Run the campaign.** It is long. Do not abort it to "save time" and hand-write the JSON. Commit the campaign script first (`eval: add the last-iteration campaign runner`), then the result files after a real run (`eval: record last-iteration campaign output`).

**Acceptance checks:** `campaign.json` and its input manifest exist with matching run/code provenance. Every required step passed. Unseen admission is capped at 250 per repository. The large slice either admits more than 2000 files with its truncation receipt or has a prior target manifest declaring `unavailable`. Reviewed unsafe refutations and real-audit survivors are zero. The pack/outcome coverage matrix passes. Deleting any required artifact makes snapshot fail.

**Do NOT:** raise the unseen cap (it would show up as a coverage change against the baseline); edit `baseline.json`; treat a regression as a docs issue and continue.

---

## Block 8 — Gate list and FINDINGS §11

### Task 29: Put the new unit tests on `accuracy:gate`

This is the package.json edit Task 5 deferred. It is not the FINDINGS section (Task 30).

**Files:**
- Modify: `package.json` `scripts.accuracy:gate`

- [ ] **Step 1: Append** these scripts to the existing `accuracy:gate` string, in this order, without removing or reordering the current entries: `ai-triage:test`, `repo-discovery:test`, `scan-batches:test`, `scan-receipt:test`, `local-analysis-budget:test`, `workspace-context-budget:test`, `codeql-build-plan:test`, `report-panel-selection:test`, `sarif-columns:test`, `sink-anchor:test`, `sink-anchor-entry-points:test`, `auto-explain-budget:test`, `context-lookup-budget:test`, `witness-workspace:test`, `witness-evidence:test`, `last-iteration:replay:test`, `soundness-coverage-matrix:test`, `last-iteration:campaign:test`. Skip any name that is already present. Do **not** append probe scripts, `soundness:real`, or `last-iteration:campaign` (they are slow and write result files).

- [ ] **Step 2: Run** `npm run accuracy:gate` and `npm run soundness:audit`. Both exit 0. If a newly added script is red, fix that task's code; do not drop the script from the gate.

```bash
git add package.json
git commit -m "test: run last-iteration unit gates from accuracy:gate"
```

**Acceptance checks:** `accuracy:gate` contains `ai-triage:test` and `sink-anchor:test`; it does not contain `last-iteration:campaign`.

**Do NOT:** set `npm` to ignore a failing script with `|| exit 0`.

---

### Task 30: FINDINGS §11 template, then fill tokens from the campaign

**Files:**
- Modify: `D:/FYP/FINDINGS.md` (append a section; do not edit §§1–10)
- Create: `scripts/fill_findings_section.cjs`, `scripts/fill_findings_section_test.cjs`
- Modify: `package.json` (`"findings:fill": "node scripts/fill_findings_section.cjs"`)

**Interfaces:**

```js
function fillSection(template, campaign, probes);
// returns the section string, or throws MissingToken if a {{TOKEN}} has no source
module.exports = { fillSection };
```

- [ ] **Step 1: Append the template** with placeholders still unresolved. Do not invent measurements. Use this section and no other new section:

```markdown
## 11. Last iteration — large repositories and accuracy (2026-11-13)

Numbers below are filled from `evaluation/results/last-iteration/campaign.json` and the probe results. A token left unfilled means that step did not run. Any precision figure is read next to the standing human bound: 95% upper bound on decisive error rate 16.1% (FINDINGS.md §6.2).

### 11.1 Large-repo coverage

| Item | Value |
|---|---|
| Target | {{LARGE_TARGET}} |
| Eligible / admitted / truncated | {{LARGE_ELIGIBLE}} / {{LARGE_ADMITTED}} / {{LARGE_TRUNCATED}} |
| Scan status | {{LARGE_STATUS}} |
| Wall clock ms | {{LARGE_WALL_MS}} |
| Max RSS | {{LARGE_MAX_RSS}} |
| Unseen cap (kept for baseline compare) | {{UNSEEN_MAX_FILES}} |

### 11.2 Accuracy against the frozen baseline

| Metric | Baseline | This iteration | Delta |
|---|---:|---:|---:|
| Reviewed decisive coverage | {{BASE_DECISIVE}} | {{NEW_DECISIVE}} | {{DELTA_DECISIVE}} |
| Reviewed unsafe refutations | {{BASE_UNSAFE}} | {{NEW_UNSAFE}} | {{DELTA_UNSAFE}} |
| Real-code surviving refutations | {{BASE_SURVIVORS}} | {{NEW_SURVIVORS}} | {{DELTA_SURVIVORS}} |

### 11.3 Probes (ship or measured decline)

| Probe | Threshold | Observed | Decision |
|---|---:|---:|---|
| CWE-467 decidable | {{T_467}} | {{O_467}} | {{D_467}} |
| Lifetime index attachable | {{T_LIFE}} | {{O_LIFE}} | {{D_LIFE}} |
| Aggregate layout interval-decidable | {{T_LAYOUT}} | {{O_LAYOUT}} | {{D_LAYOUT}} |
| CWE-22 decidable confined | {{T_22}} | {{O_22}} | {{D_22}} |
| Inter-proc write length | {{T_WRITE}} | {{O_WRITE}} | {{D_WRITE}} |
| Witness decisive surface | {{T_SURFACE}} | {{O_SURFACE}} | {{D_SURFACE}} |
| Witness yield | {{T_YIELD}} | {{O_YIELD}} | {{D_YIELD}} |

### 11.4 What was declined

{{DECLINE_SENTENCES}}

### 11.5 Witness concentration

{{WITNESS_CONCENTRATION}}

Human validation stayed closed. This section does not reopen batch v3.
```

Commit the template alone: `docs: add FINDINGS section 11 placeholders for the last iteration`.

- [ ] **Step 2: Failing filler test.** A campaign fixture with `large: null` fills `{{LARGE_TARGET}}` as `unavailable` and does not throw. A missing probe file leaves the three cells as `not-run` (that is a value, not a silent blank). A `supportedPrecision` of `1` in the campaign is rendered only if the same paragraph still contains `16.1%`. `fillSection` throws if the template drops that sentence. The test does not read `FINDINGS.md` from disk for the throw case; pass a template string.

- [ ] **Step 3: Implement `fillSection`.** Token map: large target from `campaign.largeTarget` or `unavailable`; metrics from `compare.rows` by metric name (`reviewed.decisiveCoverage`, `reviewed.unsafeRefutations`, `realAudit.survivingRefutations`); probe tokens from each `evaluation/results/last-iteration/probes/<probe>.results.json` (`threshold`, `observed`, `decision`). `{{DECLINE_SENTENCES}}` is one bullet per probe whose `decision` is `decline`, using the declaration's `onDecline` text. `{{WITNESS_CONCENTRATION}}` is the yield result's `concentration` sentence, or `not-run`. Refuse to substitute a number that is not in those JSON files.

- [ ] **Step 4: Run the filler** only after Task 28's `campaign.json` exists: `node scripts/fill_findings_section.cjs`. It rewrites the §11 region between the heading and the final human-validation sentence, then prints the tokens it filled. If the campaign file is absent, exit 2 and leave the placeholders. Commit filler + updated FINDINGS together only when every token is a JSON value: `docs: fill FINDINGS section 11 from the last-iteration campaign`.

**Acceptance checks:** `rg -n "\\{\\{" FINDINGS.md` is empty after a real fill, and still matches before one; the 16.1% sentence is still in §11; §§1–10 diffs are empty (`git diff -U0 -- FINDINGS.md` shows only the new section).

**Do NOT:** type a measured number into the template by hand; delete a decline row; quote precision 1.00 without the 16.1% sentence in the same section.

**Block 8 gate:** `npm run accuracy:gate; npm run soundness:audit; npm run soundness:real; node scripts/fill_findings_section_test.cjs`. Then `node scripts/last_iteration_replay.cjs compare --after=evaluation/results/last-iteration/snapshot-last-iteration.json` exits 0.

---

<!-- PLAN-COMPLETE -->
