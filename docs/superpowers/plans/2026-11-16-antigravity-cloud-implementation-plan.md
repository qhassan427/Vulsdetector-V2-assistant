# Antigravity Cloud Implementation Plan

**Goal** — Complete the agreed large-repository, deterministic accuracy, advisory-LLM and runtime-witness iteration with reproducible measurements and explicit coverage limits.

**Architecture** — Extend the current discovery, snapshot, campaign, recovery and report modules. Feed source-bound findings into deterministic adjudication. Keep advisory model output outside decisive facts. Freeze evaluation inputs before changing scanner behavior, then compare the completed pipeline using verified artifacts.

**Tech stack** — TypeScript, Node.js 24, CommonJS tests, VS Code Extension API, Semgrep 1.168.0, Cppcheck 2.20.0 and CodeQL CLI 2.25.6. Linux is the implementation environment. Windows remains a required desktop acceptance environment.

**Spec** — [Agreed iteration scope](../../2026-11-13-last-iteration-large-repo-and-accuracy.md).

**Execution** — Antigravity implements sequentially in the remote project attached to `i221581/Vulsdetector-V2`. Use available planning, implementation and review skills. Where a skill or local plugin is unavailable, perform the task's written implementation and verification steps directly.

**Precedence** — This plan supersedes the execution order, settings decisions, proof sketches and platform assumptions in the [November 13 plan](2026-11-13-last-iteration-large-repo-accuracy-codex-plan.md). That document remains historical task detail. Resolve source drift against the current owning module and record material deviations in the implementation ledger.

## Starting evidence

Source inspection used `origin/master` at `998bcc1f506d12e8258f827120f24a5ccab0c41f`. Fetch and record the current revision when starting execution.

The cloud conversation reports a clean Debian 12 checkout at `/home/antigravity/i221581/Vulsdetector-V2`, setup exit 0 and `verify.sh --with-codeql` exit 0. Its report records 41 fast release checks, eight provider/report checks and real scanner integration. The evidence directory is `.codex-cloud-evidence/fast-20261116T134923Z-933`. Treat this as prior evidence to inspect during preflight.

The report records Node 24.22.2, npm 11.21.2, Python 3.11.2, GCC/G++ 12.2.0 and CodeQL C/C++ queries 1.6.4. Python 3.12 in the Codespaces configuration is a different environment. Preserve the actual tool versions in each run's manifest.

Unseen repositories still need restoring in the cloud. The header-only PowerShell integration case was skipped on Linux. Native Windows UI, installed-extension checks, sanitizer execution and Windows guard-page witnesses need separate receipts. Live model endpoints and credentials are unconfigured.

## Current source and ownership

Paths in the following table are relative to `vulsdetector-extension/vulsdetector/`.

| Owner | Current behavior and implementation consequence |
|---|---|
| `src/sourceDiscovery.ts` | `discoverSources(roots, options, signal)` returns a `DiscoveryManifest`. It walks local files, applies configurable patterns and supports an optional inventory limit. Reuse it. The repository entry point already uses it. |
| `src/analysisSettings.ts` | `readAnalysisSettings` reads resource-scoped include/exclude patterns, admission limits, database paths, configuration IDs and recovery budgets. Extend its normalization and manifest tests. |
| `src/scanOutcome.ts` | Owns `AnalysisState`, `DiscoveryManifest`, per-engine outcomes, source receipts and `canReportNoFindings`. Keep this as the coverage vocabulary. |
| `src/scanCampaign.ts`, `src/coverageExport.ts` | Build campaigns and export coverage. Add metrics and persistence through these representations. |
| `src/scanSnapshot.ts` | Owns source hashes, receipt validation, bounded result caching, `AnalysisRequestPool` and `ScanAdmissions`. Preserve invalidation and cancellation ownership. |
| `src/extension.ts` | `scanRepository` still has non-cancellable progress. `captureHostScan` already limits individual sources to 16 MiB and aggregate source text to 32 MiB. Source limits and deadlines can leave later files uncaptured. |
| `src/recoveryCoordinator.ts` | Already executes source-bound project analysis with cancellation, per-file recovery and budgets. Integrate repository cancellation here. |
| `src/localEngineCoverage.ts` | Runs captured interval, lifetime, buffer-summary and secret checks, recording per-engine outcomes. It needs explicit interprocedural selection budgets. |
| `src/workspaceContext.ts` | `WorkspaceContext.build` has a hardcoded 4000-file limit and 2,000,000-character source filter. The host reads an array before building it. Make configured bounds effective and disclose omissions. |
| `src/buildConfiguration.ts`, `src/compilerFacts.ts`, `src/repoBuildCommand.ts` | Existing build-profile resolution, command parsing and build-command detection should supply the CodeQL plan. |
| `src/aiTriage.ts`, `src/explainerContract.ts` | Triage accepts empty-evidence opinions and mixed valid/fabricated IDs. An explainer false-positive verdict with zero valid citations currently receives a warning while retaining the verdict. |
| `scripts/evaluate_external_repositories.cjs` | Has its own 250-file collection and contract enrichment. Product and evaluator must share admission and anchoring semantics. |
| `scripts/audit_real_findings.cjs` | Currently filters safety verdicts. Its npm entry point refers to the wrong substrate/tag and can succeed after reading zero repositories. |
| `src/witnessHarness.ts` | `isFault` currently accepts broad crash statuses. Replace decisive use with source-bound guard-page fault evidence. |

## Global constraints

- Keep every scanner finding visible. Ranking, budget selection and AI triage preserve the finding inventory.
- Job 1 finds. Job 2 judges using deterministic evidence. Model text supplies questions and explanations.
- Preserve source hashes, document versions, configuration identity, dependency hashes, raw/recovered provenance and repair-verification receipts.
- Record abstentions through the existing collector and bands. Add new resolver modules to `scripts/abstention_guard.cjs` when applicable.
- Keep reviewed `unsafeRefutations` at 0. Any soundness survivor requires investigation and retained evidence.
- State precision figures beside the existing human-validation qualification, “95% upper bound on decisive error rate 16.1% (FINDINGS.md §6.2)”. Human validation remains closed.
- Commit sizing declarations before measurements. Record successful measurements, measured declines, unavailable inputs and execution failures distinctly.
- A passing population threshold establishes implementation relevance. Each decisive proof additionally needs valid premises and counterexamples.
- Witness evidence supports violations only. A clean execution contributes the assumption `witness-clean: proves nothing`.
- Preserve the reviewed and unseen evaluation populations. The unseen default remains 250 files per repository. Large-target scans have separate tags and denominators.
- Keep runtime dependencies unchanged unless an actual technical dependency is documented and approved. Reuse existing parsing and process helpers.
- Use checkout-relative paths and portable npm scripts. Keep generated tools, corpora, databases, logs and credentials in ignored storage.
- Implement only the scoped iteration. Presentation/deck work can use the final measurements in a later task.

## Settings decisions

These are implementation decisions made for this handoff. Tests must distinguish an omitted setting from an explicit user value.

| Setting | Decision |
|---|---|
| `vulsdetector.analysis.sourceAdmissionLimit` | Reuse the existing setting. Change the default from 0 to 10000. Explicit 0 continues to mean uncapped admission. Include/exclude patterns retain their existing resource scope. |
| `vulsdetector.repoScanConcurrency` | Default 1, normalized integer in [1,8]. Coordinate it with existing process/request pools so limits compose across recovery and scanner subprocesses. |
| `vulsdetector.localAnalysisMaxFiles` | Default 500 for interprocedural selection. |
| `vulsdetector.localAnalysisMaxTotalBytes` | Default 32000000 UTF-8 source bytes for that selection. |
| `vulsdetector.contextResolutionMaxFiles` | Default 4000. Explicit 0 means uncapped file count, subject to disclosed byte/time bounds. |
| `vulsdetector.repoCodeQLAutoBuildMaxSources` | Default 400. An oversized fallback becomes a recorded refusal. |
| `vulsdetector.repoCodeQLBuildTimeoutMs` | Default 600000. Cancellation has an independent immediate signal. |
| `vulsdetector.useNewReportPanel` | Keep manifest default false. Explicit configuration wins. With no explicit override, use the virtualized panel at 300 or more findings. |
| `vulsdetector.autoExplainHardCeiling` | Default 25. Existing selection limit remains operative below this ceiling. |
| `vulsdetector.aiTriageHardCeiling` | Default 50. Existing triage limit remains operative below this ceiling. |
| `vulsdetector.enableRuntimeWitnesses` | Default false. Preserve existing user controls and source trust checks. |

Retain the current snapshot byte ceilings while implementing bounded batches. Measure source-store occupancy independently of analyzer and subprocess RSS. Expose a budget change only where the owning task requires a configurable limit.

## Shared interface decisions

Extend existing types compatibly and keep optional fields readable on historical artifacts. These new pure interfaces define the boundaries used by the tasks. Keep implementation bodies in the owning modules.

```ts
// sourceDiscovery.ts, importing DiscoveryManifest from scanOutcome.ts
export interface AdmissionSelection {
    admittedFiles: string[];
    deferredFiles: string[];
    eligibleLowerBound: number;
    eligibleExact: boolean;
    inventoryComplete: boolean;
}
export function admitDiscoveredSources(manifest: DiscoveryManifest, limit: number): AdmissionSelection;

// localAnalysisBudget.ts
export interface LocalAnalysisCandidate { file: string; bytes?: number; hasFindings: boolean; }
export interface LocalAnalysisSelection {
    files: string[];
    selectedBytes: number;
    skipped: Array<{ file: string; reason: string }>;
}
export function selectLocalAnalysisSources(
    candidates: readonly LocalAnalysisCandidate[],
    budget: { maxFiles: number; maxTotalBytes: number }
): LocalAnalysisSelection;

// reportPanelSelection.ts
export function shouldUseVirtualizedReport(input: {
    findingCount: number;
    explicitOverride?: boolean;
    threshold?: number;
}): boolean;

// witnessWorkspace.ts
export interface FaultObservation {
    runId: string;
    sourceSha256: string;
    harnessSha256: string;
    faultAddress?: bigint;
    guardPageStart?: bigint;
    guardPageEnd?: bigint;
    observationVerified: boolean;
}
export function isGuardPageFault(observation: FaultObservation): boolean;
```

Admission counts cover observed eligible files. They become exact only after complete inventory. An unknown candidate size is disclosed as skipped selection input. The loader rechecks actual bytes when opening a selected file. Serialize machine addresses as hexadecimal strings in JSON and parse them with range validation so 64-bit addresses retain precision. `observationVerified` is set by the trusted runtime collector after validating its process/run binding.

## Review focus

1. Cancellation during a child process preserves completed results and classifies every unfinished enabled engine/file pair. Cover races with a superseding scan and cancellation before discovery returns a file.
2. Source capture and context budgets can omit files after admission. A complete inventory alone cannot produce a clean-result claim. Cover files exceeding byte limits, read failures and retained source snapshots after many findings.
3. Two calls on one line, macros, Unicode columns and edited files must produce identical anchors in the extension, reviewed evaluator, external evaluator and mutation auditor.
4. Missing, stale, mismatched or partially written campaign artifacts fail validation even when an older successful JSON remains present.
5. A crash requires an authenticated observation from the intended harness and guard page. Cover aborts, NULL faults, forged stdout markers, stale binaries and mismatched source hashes.

## Execution and evidence protocol

Create `docs/superpowers/implementation/2026-11-16-antigravity-progress.md` when implementation starts. Each task entry records status, affected paths, code commit, exact commands, exit codes, result paths, limitations and the next task. Status values are `pending`, `in-progress`, `passed`, `measured-decline`, `blocked-external` and `failed`.

Use branch `codex/last-iteration-implementation`, created from the fetched `origin/master`. Reuse that branch on resume after inspecting its work. Preserve unrelated edits. Commit completed coherent tasks and push the feature branch so another cloud conversation can resume it. Prepare a draft PR to `master` after the first coherent phase and keep its status current. A future merge follows the user's integration instruction.

Use `$ROOT` for the resolved checkout and `$EXT` for `$ROOT/vulsdetector-extension/vulsdetector`. Source `$ROOT/scripts/codex/environment.sh` in each shell. Run npm commands from `$EXT`. Use `rtk` when available. Capture full logs in ignored evidence directories and return concise failures to the conversation.

For a task, add regression assertions for its stated failure cases, establish the failure, implement, compile and run the affected suites. Use existing CommonJS tests requiring `out/*.js`. New `<name>:test` scripts follow the repository's compile-tests convention. At each phase boundary run `npm run accuracy:gate` and `npm run soundness:audit`, plus that phase's host checks. A reproducible source regression is part of the task to repair. External credentials and unavailable host capabilities receive explicit pending receipts while independent work continues.

Keep verification inputs stable during each run. Record artifact hashes after their producing command succeeds. Preserve original failed-run evidence when retrying. Export small reproducibility summaries to the repository and retain bulky logs in ignored storage.

## Phase 0 — Establish reproducible inputs

### Task 0 — Inspect and record the cloud baseline

**Files** — Create the implementation ledger and `evaluation/results/last-iteration/preflight.json` under `$EXT`. Read `scripts/codex/{setup,environment,verify}.sh`, the existing RC runner and prior cloud manifest.

- [ ] Record repository root, branch, HEAD, remote HEAD, dirty paths, OS and actual tool versions. Inspect the existing cloud verification manifest and its recorded skips.
- [ ] Fetch `origin/master` and create or resume the implementation branch. Relocate the owning symbols in this plan before editing them.
- [ ] Run `npm run accuracy:gate` and `npm run soundness:audit` on the unmodified implementation baseline. Keep their outputs separate from later campaign artifacts.
- [ ] Record all capability checks, including the skipped header-only PowerShell test, Windows UI and live provider credentials. Commit the preflight summary and ledger.

**Acceptance** — Both baseline gates exit 0, or a reproducible baseline failure has a retained diagnosis and repair before dependent behavior changes. Prior cloud setup success alone is insufficient for this accuracy baseline.

### Task 1 — Restore the pinned unseen substrate and repair the audit entry point

**Files** — Modify `package.json`, `scripts/audit_real_findings.cjs`. Add `scripts/audit_real_inputs_test.cjs`. Reuse `scripts/prepare_repo_build_config.cjs`.

| Repository | Origin | Pinned commit |
|---|---|---|
| jansson | `https://github.com/akheron/jansson.git` | `851a2145e3256f2e67e5dfe24b0e456bf198b741` |
| libpng | `https://github.com/pnggroup/libpng.git` | `d1d0abeffede1cc898ddc3d0e600839cf026d749` |
| toybox | `https://github.com/landley/toybox.git` | `b7ec52ac35e075caffca5d330995d44e8dbfc8c3` |

- [ ] Restore these under `$ROOT/unseen_evaluation/repos_c`, verify their revisions, and generate build configuration with the README's preparation command. Record a Linux-specific build configuration rather than reusing Windows compiler paths.
- [ ] Make the audit require readable declared repositories, matching source revisions and a nonempty audited population. An absent repository, malformed scan or zero checked population exits non-zero with an explicit reason.
- [ ] Make `soundness:real` resolve the substrate relative to `$ROOT`. Use `unseen-c-v53-post12` for the historical replay. Add `--scan=<tag>` support without silently selecting a conflicting duplicate flag.
- [ ] Test a missing root, one missing required repository, wrong revision, unreadable source and a valid nonempty replay. Run `npm run soundness:real` and retain any base verdicts that cannot be reproduced.

**Acceptance** — Logs identify all three repositories and their commits. The audit cannot report success after skipping its inputs. A historical base verdict lost on current code is recorded separately from successful mutations.

### Task 2 — Freeze the baseline and implement artifact validation

**Files** — Create `scripts/last_iteration_replay.cjs`, `scripts/last_iteration_replay_test.cjs`, `evaluation/results/last-iteration/baseline.json`. Add their package scripts.

**Interfaces** — Export `extractMetrics(inputs)`, `compareMetrics(before, after)` and `renderMarkdown(comparison, labels)`. CLI commands are `freeze`, `snapshot`, `compare`. Use the earlier Task 6's metric names and corrected validation tests as the starting contract.

- [ ] Validate required reviewed, unseen, soundness and real-audit artifacts. Require finite nonnegative metrics, valid denominators, matching scan tags and nonzero audit activity. Represent unavailable measurements explicitly.
- [ ] Store a baseline source manifest with artifact SHA-256, repository/tool revisions, settings, source cap, code revision and labels. Keep historical unseen findings labeled with their original scan provenance. Replay their contracts using current code for the baseline audit.
- [ ] Retain metric keys `reviewed.{decisiveCoverage,decisiveRecords,supportedPrecision,safetyEvidencePrecision,unsafeRefutations,unresolvedRecords,conditionalRecords}`, `unseen.{tag,findings,violation,safety,unresolved,decisiveCoverage,conditionalFindings,byPack}`, optional `large.{tag,admitted,eligible,truncated,findings,violation,safety,unresolved,decisiveCoverage,wallClockMs,maxRssBytes}`, `soundness.{held,soundnessFailures,recallRegressions,baseRegressions}` and `realAudit.{scan,perturbations,held,survivingRefutations,byPackOutcome}`. Counts are nonnegative integers and probabilities lie in [0,1]. Add per-repository denominators and unavailable outcome counts so outcome totals reconcile with the finding inventory.
- [ ] Test missing artifacts, wrong tags, NaN, changed hashes, malformed snapshots, missing requested large results and comparison against itself. A partial artifact write must leave the previous valid artifact intact.
- [ ] Refresh reviewed and soundness outputs and real audit on the baseline code. Freeze before Tasks 3–23 change scanning or adjudication. Commit and tag the baseline once. An existing baseline is immutable during normal resume.

**Acceptance** — Self-comparison passes. Deleting or corrupting a required input fails. Regression checks reject increased unsafe refutations, decreased labeled precision, soundness failures, real-audit survivors and a decisive-coverage drop greater than 0.02. The 0.02 allowance reports withdrawn ambiguous verdicts and never licenses a weakened proof.

## Phase 1 — Large-repository execution and honest coverage

### Task 3 — Reuse discovery and settings for admission

**Files** — Modify `src/sourceDiscovery.ts`, `src/analysisSettings.ts`, `src/scanOutcome.ts`, `src/extension.ts`, `package.json`. Extend `scripts/{source_discovery,analysis_settings,scan_outcome}_test.cjs`.

**Interfaces** — Preserve `discoverSources(roots, options, signal): Promise<DiscoveryManifest>`. Add a pure admission projection in the discovery module that returns admitted and deferred canonical paths plus exact-or-lower-bound inventory metadata.

- [ ] Reuse the existing resource-scoped settings and set the omitted admission default to 10000. Preserve explicit 0 and explicit custom patterns. Exercise both single-root and multi-root paths.
- [ ] Distinguish inventory completion from admission. A discovery ceiling gives a lower bound and unknown remainder. An admission cap leaves inventoried deferred files with per-engine skipped coverage.
- [ ] Reuse this projection in repository scanning, threat-model scanning and the external evaluator. Preserve single-file behavior and source identity.
- [ ] Test more than 2000 eligible files, exactly-at-cap inventory behavior, excluded directories, symlink cycles, outside-root links, unreadable paths and deterministic order. Avoid traversing huge excluded trees where policy allows pruning, while labeling unenumerated exclusions honestly.

**Acceptance** — The public repository scan entry point admits more than 2000 eligible sources when configured to do so. Include/exclude settings continue working. All deferred and unknown populations remain visible in coverage.

### Task 4 — Bound source residency and local analysis

**Files** — Modify `src/extension.ts`, `src/scanSnapshot.ts`, `src/localEngineCoverage.ts`, `src/workspaceContext.ts`. Add `src/localAnalysisBudget.ts` and `scripts/local_analysis_budget_test.cjs`. Extend snapshot and scan-pipeline host tests.

**Interfaces** — `selectLocalAnalysisSources(candidates, budget)` returns selected/deferred files, selected UTF-8 bytes and reasons. Candidates include file, known size and whether existing findings prioritize the file. Source receipt ownership remains with `ScanAdmissions`.

- [ ] Apply selection before reading files for interprocedural work. Prioritize existing finding-bearing files, then deterministic path order. Stat/read races and oversized files receive explicit outcomes.
- [ ] Refactor repository orchestration to process admitted sources in bounded captured batches under one parent scan admission. Preserve current 16 MiB per-source and 32 MiB aggregate residency limits. Each batch retains its original hashes and document versions.
- [ ] Separate the parent scan lifetime from per-batch capture and recovery deadlines. A 120-second recovery budget must not silently terminate raw scanner admission for later batches. Record exhausted deadlines with the exact engine/file scope affected.
- [ ] Keep per-file scanner work available across the admitted inventory. Apply the 500-file/32000000-byte budget to interprocedural analyses and disclose their partial scope. Preserve in-memory dirty-buffer behavior and existing restrictions for disk-only engines.
- [ ] Bound retained finding-source snapshots and explainer/repair context. An evicted source proof becomes unavailable for verification until recaptured and validated. Preserve the visible finding and its evidence history.
- [ ] Test aggregate bytes, multibyte text, a growing file, more than one batch, snapshot eviction and stale repair rejection. Measure retained source bytes and analyzer RSS separately.

**Acceptance** — Reading all admitted source text into a single resident array is eliminated from the repository path. Budget-skipped local work stays partial. Existing snapshot, provenance and guarded-repair tests pass through normal entry points.

### Task 5 — Connect repository cancellation to existing ownership

**Files** — Modify `src/extension.ts`, `src/recoveryCoordinator.ts`, `src/semgrepProcess.ts`, relevant Cppcheck/CodeQL process wrappers and `src/scanSnapshot.ts` only where needed. Add `scripts/repo_scan_cancel_host_test.cjs`.

- [ ] Make repository progress cancellable and link the VS Code token to the parent admission. Compose supersession, shutdown and user cancellation through the existing signal model.
- [ ] Propagate the signal to discovery, batch capture, recovery, compiler work and Semgrep/Cppcheck/CodeQL children. Stop retries, queued batches and new advisory requests after cancellation.
- [ ] Retain finished batch findings and classify unfinished engine/file pairs as cancelled. A superseded scan yields ownership to the new scan's diagnostics and report.
- [ ] Test cancellation before the first admitted file, during a long child, between batches, during recovery, and during CodeQL creation. Verify child termination and cancellation propagation on Linux and Windows process trees.

**Acceptance** — A controlled long-child test terminates within the test's declared bound and yields a cancelled receipt with finished results. A normal scanner failure retains its existing recovery policy. Native progress cancellation remains on the Windows acceptance list until exercised there.

### Task 6 — Make context budgets effective

**Files** — Modify `src/workspaceContext.ts`, its host builder in `src/extension.ts`, `src/contextLookup.ts` as needed. Extend `scripts/workspace_context_test.cjs` and add budget-specific cases.

**Interfaces** — Extend `WorkspaceContext.build(sources, options?)` compatibly. Options include `maxFiles`, `maxTotalBytes` and `signal`. Stats disclose attempted/indexed/skipped files, indexed bytes and stop reasons.

- [ ] Replace the hidden 4000 ceiling with the configured maximum. Keep the default 4000 and preserve 0 as uncapped file count.
- [ ] Bound reading and index construction before retaining an oversized source array. Reuse the captured source revision when building per-scan context.
- [ ] Record byte limits, oversized files, read failures and cancellation in context stats and coverage. Distinguish an empty valid index from an unavailable index.
- [ ] Test 4001 indexed files with maxFiles 4001, explicit 0, byte exhaustion, cancellation and malformed/unreadable sources.

**Acceptance** — A request above 4000 takes effect. A truncated index cannot supply a completeness assumption to a proof.

### Task 7 — CodeQL build plans and database provenance

**Files** — Add `src/codeqlBuildPlan.ts`, a portable replay script under `scripts/`, and `scripts/codeql_build_plan_test.cjs`. Modify `src/extension.ts`, reuse `src/buildConfiguration.ts`, `src/compilerFacts.ts` and `src/repoBuildCommand.ts`.

**Interfaces** — `planRepoCodeQLBuild(input)` returns a discriminated ready/refused result with method, executable/arguments or command description, cwd, timeout and input fingerprint. Methods cover configured, compile-commands, CMake, Make, supported platform fallback and refused.

- [ ] Resolve explicit configured builds first, validated compile commands next, detected CMake/Make/project commands next, then a bounded platform fallback. Refuse fallback above 400 sources and explain the remedy.
- [ ] Execute actual compiler invocations under CodeQL tracing. Preserve working directories, include paths, definitions and generated headers. Respect existing workspace trust and compiler allowlists. Handle unsupported shell syntax and response files using existing profile rules.
- [ ] Fingerprint source inventory/content, compilation database, selected profile, generated/forced headers, rules/query suite, tool version and build settings for reuse. Refuse stale, partial or failed databases. Create replacement databases separately and publish only after successful completion.
- [ ] Test paths with spaces, argument arrays and command strings, malformed databases, duplicate translation units, explicit build overrides, zero extracted units, cancellation and concurrent attempts at the same target.
- [ ] Exercise a Linux header-only build path and retain the Windows PowerShell case. Verify flags against the installed 2.25.6 CLI help before introducing new CLI arguments.

CodeQL's `--command` runs a build under instrumentation. A compilation database needs an actual replay/build invocation. The public CLI reference supports this execution model. [CodeQL database creation](https://docs.github.com/en/code-security/codeql-cli/codeql-cli-manual/database-create)

**Acceptance** — A real cloud build extracts C/C++ sources using their declared compilation settings. A refused or failed build becomes explicit CodeQL coverage while other completed engines retain their findings.

### Task 8 — Persist coverage and select the report panel

**Files** — Modify `src/scanOutcome.ts`, `src/scanCampaign.ts`, `src/coverageExport.ts`, `src/report/`, `src/reportRender.ts`, `src/extension.ts`. Add `src/reportPanelSelection.ts` and report-selection tests. Extend existing coverage-export tests.

- [ ] Keep the existing source `ScanReceipt` separate from the persisted campaign coverage export. Add schema-versioned engine timings, admissions, source/context/local budgets, cancellation state and a clean-result decision derived from existing coverage rules.
- [ ] Persist JSON atomically under an ignored report/evidence directory. Use relative file identities where possible. Display the saved path and write errors in both report paths. Cover complete, partial, failed, cancelled, unknown and superseded runs.
- [ ] Select the virtualized panel at 300 findings when no explicit override exists. Use VS Code configuration inspection to distinguish default false from an explicit false at any effective configuration scope. Reuse that selection for refreshes and later explanation updates.
- [ ] Batch explanation/report updates while preserving selected rows, scrolling, filtering, keyboard navigation, detail panels and coverage disclosure.
- [ ] Test 0, 299, 300 and several thousand findings, explicit true/false, cancellation with zero findings, and receipt write failure. Verify `canReportNoFindings` through host entry points.

**Phase acceptance** — Run the accuracy and soundness gates, discovery/settings tests, snapshot/host tests, scan-pipeline tests, cancellation tests, coverage-export tests and report tests. Produce a >2000-file host scan receipt. Record Windows UI acceptance separately.

## Phase 2 — Source-bound adjudication and real-code soundness

### Task 9 — Preserve scanner locations without changing finding identity

**Files** — Modify `src/findingTypes.ts`, `src/sarifMapping.ts` and scanner normalization in the external evaluator. Add `scripts/sarif_columns_test.cjs`.

- [ ] Preserve start/end columns, scanner snippet, source revision and mapping quality from Semgrep and SARIF. Document each scanner's coordinate unit and normalize before slicing JavaScript strings.
- [ ] Preserve the existing `findingCode` text and fingerprint contract. Add fields compatibly for historical finding JSON.
- [ ] Test missing columns, exclusive end positions, multiline ranges, CRLF, Unicode before a call, duplicate statements and recovered-source mappings.

**Acceptance** — The same scanner input retains location information in product and evaluator outputs. Existing finding identity/export tests pass.

### Task 10 — Shared sink anchoring at every contract entry point

**Files** — Add `src/sinkAnchor.ts`, `scripts/sink_anchor_test.cjs`, `scripts/sink_anchor_entry_points_test.cjs`. Modify `src/adjudication.ts`, `src/evidenceContract.ts`, `src/findingRanking.ts`, `src/extension.ts` and every direct evaluator/auditor contract caller found with `rg`.

**Interfaces** — `anchorSink(input): SinkAnchor` returns `anchored`, `ambiguous`, `stale` or `missing`. `inputFromAlertSourceRange(alert)` builds the normalized input. Preserve captured and current revision separately. Reuse `snapshotHash` or a documented normalized-range digest.

- [ ] Build anchors from the captured source range, scanner coordinates/snippet and original revision. Validate a supplied anchor against the actual source identity rather than trusting its status field.
- [ ] Require unambiguous anchors before decisive pack analysis. Derive anchors for legacy callers with adequate source. Insufficient source receives `not-read` abstention.
- [ ] Feed the isolated sink snippet to structural analysis. Preserve finding identity. Bind decisive contract digests to sink identity, source/configuration revision and deterministic facts.
- [ ] Send identical two-call, repeated-call, macro, stale-file and Unicode fixtures through extension, reviewed, external-evaluation and audit builders. Assert identical outcomes and abstention bands. Retain existing valid single-sink behavior.

**Acceptance** — Every caller obeys the same gate. A missing optional field cannot restore legacy proof borrowing. Run evidence-contract, anchoring, ranking-parity and snapshot-host tests plus the phase gates.

### Task 11 — Audit each decisive pack and outcome

**Files** — Modify `scripts/audit_real_findings.cjs`. Add `scripts/audit_real_operators_test.cjs`, `scripts/soundness_coverage_matrix.cjs`, its tests, and `evaluation/real-code-audit-inputs.json`.

- [ ] Extend operators to both `bounded-safety-evidenced` and `violation-supported`. Gate each operator by pack, original outcome and the precise proof premise it invalidates. Record `byPackOutcome[pack][outcome]` and retain aggregates.
- [ ] Add null guard removal, literal-format replacement, invalidation of allocation bounds, known-NULL-to-unknown and incompatible-to-compatible format-argument mutations. A mutation that remains provably safe is outside the operator's counterexample population.
- [ ] Preserve the sink and an interpretable program context. Record source diff, base/mutated contracts, premise invalidation and source revision. A surviving original decisive outcome after a valid counterexample fails the audit.
- [ ] Supplement the fixed unseen corpus with pinned real-source cases for missing required pairs, including null safety and format-argument-type violations. Verify repository commits, source hashes and reproducible base verdicts. Keep supplemental cases outside unseen accuracy denominators.
- [ ] Build the fixture/counterexample/real-code/human coverage matrix by pack and outcome. Require every observed decisive class and every shipped proof's declared decisive class. Retain visible gaps until examples and valid operators exist.
- [ ] Test that extent-range activity cannot satisfy another pack, null violations cannot satisfy null safety, synthetic fixtures cannot satisfy real-code coverage, and a declined proposed pack cannot exempt an existing observed class.

**Acceptance** — Matrix exit 0 requires complete required coverage and zero survivors. Missing source examples, lost base verdicts and missing inputs remain explicit failures or gaps. Run matrix/operator tests and `soundness:real` alongside the phase gates.

## Phase 3 — Grounded and bounded advisory assistance

### Task 12 — AI triage evidence IDs

**Files** — Modify `src/aiTriage.ts`, `scripts/ai_triage_test.cjs` and relevant host tests.

- [ ] Extract cited `E<number>` IDs with token boundaries, retaining a unique ordered set. Validate every referenced ID against the supplied evidence set.
- [ ] Downgrade a decisive advisory opinion with no supplied evidence, no valid citation, fabricated citation or mixed real/fake citations to `needs_context`, low confidence and a specific grounding violation.
- [ ] Test `E1` versus `E10`, duplicate IDs, cached decisions from older evidence, empty rationale and explicitly unresolved model responses.
- [ ] Confirm triage changes leave scanner finding visibility and deterministic contract outcomes intact.

**Acceptance** — `npm run ai-triage:test` and advisory host regression checks pass. Grounding violations remain visible as uncertainty.

### Task 13 — Explainer grounding and advisory ceilings

**Files** — Modify `src/explainerContract.ts`, `src/findingRanking.ts`, `src/extension.ts`, `package.json` and existing explainer/deadline/report tests. Add `src/advisoryBudget.ts` only if a shared pure helper is needed.

- [ ] Downgrade ungrounded `false_positive` explanations to `uncertain`. Validate citations against approved file/range/source revision. Preserve independent repair eligibility and certification checks.
- [ ] Apply the auto-explain ceiling 25 and triage ceiling 50 through normal scan entry points. Preserve explicit lower limits. Existing “0 means no user cap” settings still obey the hard ceiling.
- [ ] Stop queue admission on cancellation, supersession and deadline. Batch UI refreshes. Preserve privacy-mode and provider-selection behavior.
- [ ] Test empty/fabricated/out-of-range/stale citations, requested limits 0/negative/above ceiling, queue cancellation and slow provider responses. Exercise cached explanation invalidation.

**Acceptance** — Existing explainer, repair-certification and provider/report suites pass. Several thousand findings produce a bounded number of advisory requests.

### Task 14 — One-fact context lookup pilot

**Files** — Modify `src/contextLookup.ts`, `src/workspaceContext.ts`, existing context-lookup tests and pilot scripts. Reuse `executeLookupAndVerify`, `validateProposal` and `runContextLookupPilot`.

- [ ] Retrieve one missing caller-capacity fact at a time using approved candidate identities. Bound catalogs, total requests, per-request output and wall-clock duration.
- [ ] Stop on verified resolution, unavailable source, a repeated request, exhausted budget, cancellation or source change. Include the stop reason in pilot output.
- [ ] Reject model-provided capacities, lengths and bounds in proposals. Only deterministic resolver output can populate Job 2 facts.
- [ ] Test a numeric-field injection, repeated candidate, stale source, catalog overflow, provider timeout and an unresolved valid lookup. Use recorded mocks without requiring credentials.

**Phase acceptance** — Run AI triage, explainer/deadline, context-lookup/pilot and ranking tests, then the phase gates. Keep a live-provider receipt pending until an endpoint and credentials are configured.

## Phase 4 — Measured property-pack work

### Task 15 — Probe records and a frozen large target

**Files** — Add `scripts/lib/probeRecord.cjs`, `scripts/probe_record_test.cjs`, `scripts/select_large_repo_target.cjs`, declarations under `evaluation/probes/`, results under `evaluation/results/last-iteration/probes/`. Modify the external evaluator for explicit `--max-files` and repository selection.

- [ ] Check declarations are tracked, committed and unchanged before running measurements. Each declaration includes population definition, threshold, target revisions, exclusions, proof prerequisites and on-clear/on-decline actions.
- [ ] Use results states `ship`, `decline`, `unavailable`, `failed`. Only a successful below-threshold measurement produces `decline`. Always write a result, including on exception or cancellation, using atomic replacement.
- [ ] Select an available repository with more than 2000 eligible sources using product discovery. Inspect local candidate manifests first. If needed, clone FFmpeg tag `n7.0`, resolve its commit and freeze the selected revision/settings before scanning.
- [ ] Preserve the evaluator's default 250-file cap. Add explicit large-target admission, per-repository manifests, engine errors, timings and supported memory measurements. Record parent Node RSS and child metrics with their actual scope and units.
- [ ] Test untracked/changed declarations, measurement exceptions, malformed thresholds, selection failure and cap preservation. Record a large-target `unavailable` result when selection cannot succeed.

**Acceptance** — Every measurement has a prior declaration. The large scan cannot silently substitute a 250-file slice. An unavailable target leaves the large-repository acceptance criterion pending.

### Task 16 — CWE-467 consequence probe

**Files** — Add the CWE-467 declaration and `scripts/probe_cwe467.cjs`. Create `src/pointerSizeofProof.ts` and its tests only when the measurement supports implementation.

- [ ] Declare threshold 10 consequence-decidable findings. Count real affected finding sites on the reviewed/unseen/large populations with deduplication and refusal reasons.
- [ ] Establish pointer identity, target pointer width, pointee/object extent and the operation's harmful consequence using deterministic compiler/source facts.
- [ ] Distinguish allocation followed by an oversized write from a short copy, an intentional partial copy, an array operand and an unevaluated expression. A pointer-width/pointee-size comparison alone cannot produce a violation proof.
- [ ] If the threshold clears, implement only the measured proof domain. Test unknown data model, macros, casts, intentional short copies and proven insufficient allocation before a reachable write. Otherwise record the measured decline.

**Acceptance** — Every new decisive result carries the operation-specific consequence and source-bound facts. The pack and its outcome gain real-code audit coverage in Task 11.

### Task 17 — Lifetime attachment index and proof sizing

**Files** — Add `src/lifetimeIndex.ts`, its tests, a declaration and `scripts/probe_lifetime_index.cjs`. Reuse existing lifetime/compiler-structure modules.

- [ ] Index `freeSites` and `fieldWrites` with canonical file, range, symbol identity and revision. Mask strings/comments and keep shadowed variables distinct. Attach these as structural evidence even when the contract stays unresolved.
- [ ] Declare threshold 20 attachable affected findings. Record both attachable and actually provable populations separately.
- [ ] Permit a new decisive lifetime rule only with verified control-flow dominance, reachable dereference, stable object identity and invalidation/reassignment handling. Source-line ordering and matching names are insufficient.
- [ ] Test conditional free, branches, early return, loops, aliases, reassignment, nested scopes, macros and cross-file unknowns. Reuse an existing sound proof if available. Decline a new decisive rule when those premises cannot be established.

**Acceptance** — Structural attachment never implies safety from an absent free site. Any new decisive lifetime class has counterexamples and real-code audit coverage.

### Task 18 — Aggregate layout interval probe

**Files** — Add the aggregate declaration and `scripts/probe_aggregate_layout.cjs`. Add `src/layoutInterval.ts` and tests only after a successful threshold measurement.

- [ ] Declare threshold 20 finding sites whose needed property can be decided by a justified layout interval. Count relevant affected findings and record candidate declarations separately.
- [ ] Derive width, alignment, padding and tail-padding bounds from an explicit target data model/compiler layout. Refuse unknown ABI, bitfields, packing, flexible arrays, unions, unsupported classes/inheritance, unresolved members and unsupported system types.
- [ ] Use the interval endpoint appropriate to the inequality being proved. Preserve uncertainty for exact-size requirements. A guessed natural-alignment cap cannot supply a sound upper bound.
- [ ] Test multiple target widths, nested aggregates, tail padding and every refused class. Verify supported cases against compiler-produced layouts on the declared target.

**Acceptance** — A layout fact records its target model and range. The proof's decisive population clears the declaration and gains audit coverage, or the probe records decline/unavailability.

### Task 19 — CWE-22 review facets and write-length remeasurement

**Files** — Add `src/pathProvenance.ts`, its tests, separate CWE-22/write-length declarations and probe scripts. Modify ranking/report models narrowly. Reuse existing deterministic path and write-length resolvers.

- [ ] Attach `user-controlled`, `confined` or `unknown` review facets from source-backed facts. Treat message-derived classifications as advisory and keep uncertain alias/canonicalization/symlink behavior unresolved.
- [ ] Apply facets only as documented tie-breaks within the existing unresolved ranking. Verify deterministic ranking and finding visibility.
- [ ] Declare threshold 20 decidable confined path findings. A clear threshold triggers a separate proof-design review before a decisive CWE-22 safety pack.
- [ ] Declare threshold 20 all-call-sites-bounded write-length findings with known destination capacity. Record incomplete call graphs, external callers and unsupported calls. A clear threshold triggers a separate implementation design for extending that resolver.
- [ ] Run both probes against the declared populations and commit results even for measured decline. Preserve existing decisive behavior during these two measurements.

**Phase acceptance** — All five property probes have declarations and results. New packs satisfy proof and real-audit gates. Run probe-record, lifetime-index, path/ranking and shipped-pack tests plus the phase gates.

## Phase 5 — Violation-only runtime witnesses

### Task 20 — Decisive-surface measurement

**Files** — Add `evaluation/probes/witness-decisive-surface.declaration.json`, `scripts/size_witness_decisive_v2.cjs`. Reuse `src/witnessEligibility.ts`.

- [ ] Declare threshold 20 distinct finding sites with a harnessable operation, deterministically established relevant buffer capacity and unresolved length premise. Specify source/destination roles for each operation.
- [ ] Exclude cases whose proof already follows statically. Keep separate counts for candidate, supported, unresolved-capacity and refused populations.
- [ ] Run the sizing probe before harness synthesis. Commit results. A measured decline still permits fixture-level fault-classification hardening in Task 21.

**Acceptance** — Counting requires no witness compilation and cannot increase by weakening capacity provenance or double-counting one site.

### Task 21 — Workspace harnesses and guard-page fault observations

**Files** — Modify `src/witnessHarness.ts`. Add `src/witnessWorkspace.ts`, tests and `scripts/run_workspace_witness_campaign.cjs`. Reuse validated compilation profiles from Task 7.

**Interfaces** — `harnessCompilePlan(input)` produces ready/refused compiler invocations. `isGuardPageFault(observation)` accepts a fault only within `[guardPageStart, guardPageEnd)`, with valid process/run/source binding and trusted observation provenance.

- [ ] Compile harnesses against real project flags, generated headers and dependencies. Bound compile-refine attempts and total runtime. Preserve the intended sink and disclose transformations.
- [ ] Record compiled harness digest, original source/configuration hashes, compiler version, inputs, process run ID, observation mechanism and actual fault address.
- [ ] Implement OS-specific fault capture using Linux guard-page/memory-fault handling and Windows VirtualAlloc/SEH in supported paths. Windows execution remains pending until tested on that host.
- [ ] Ensure the observation mechanism distinguishes the intended guard fault from a fabricated output marker. Refuse missing/partial address information and stale binary/source combinations.
- [ ] Obtain fault addresses from an OS/runner observation or another explicitly verified collection mechanism. Treat target-program stdout as untrusted. Retain the collector's validation evidence so replay can check `observationVerified` and the recorded run/source/harness identities.
- [ ] Test abort/SIGABRT, NULL dereference, unrelated access violation, empty data stubs, clean execution, guard boundary endpoints, timeout, compile failure and missing build configuration. Missing-symbol stubs terminate with explicit unavailable evidence.

**Acceptance** — Existing broad exit-code classification has no path to a decisive witness. Fixture fault classification passes on each implemented host. Unavailable host cases have explicit pending evidence.

### Task 22 — Contract integration and witness yield

**Files** — Add `src/witnessEvidence.ts`, tests and the witness-yield declaration. Modify the contract and witness campaign entry points.

- [ ] Add `witness-runtime` evidence only from a validated Task 21 observation bound to the anchored sink. Preserve existing static decisive evidence and abstentions.
- [ ] Keep clean runs unresolved with `witness-clean: proves nothing`. A clean execution cannot refute a vulnerability.
- [ ] Declare threshold 20 distinct guard-page-witnessed violation sites before the campaign. Run synthesis only when the decisive-surface measurement cleared its threshold.
- [ ] Report yield, refusals, failures and counts per repository/operation. State concentration explicitly. If the surface declined, record yield as unavailable with the dependency reason.

**Phase acceptance** — Witness unit, eligibility, workspace, evidence and phase gates pass. Any decisive runtime gains have source-bound observations. Native-host gaps remain visible in the final acceptance table.

## Phase 6 — Campaign, release evidence and writeup

### Task 23 — Fail-closed campaign orchestration

**Files** — Add `scripts/last_iteration_campaign.cjs`, subprocess tests and package scripts. Reuse Task 2 replay and Task 11 matrix tools.

- [ ] Give each attempt a unique run ID and evidence directory. Record the implementation revision, source snapshot, settings, tool versions and corpus commits. Keep command inputs stable during execution.
- [ ] Execute reviewed evaluation, fixture soundness, the fresh unseen scan at cap 250, real audit for that same unseen tag, the pack/outcome matrix, the separate large scan, snapshot validation and baseline comparison in dependency order.
- [ ] Validate every expected output against the successful producing step, input revisions, tag and SHA-256. Preserve failed-step records. A selected large target whose scan fails fails the run. A declared unavailable target leaves large-repository acceptance pending.
- [ ] Write `campaign.json` and `campaign-inputs.json` even on failure. Mark dependent steps unrun after their prerequisite fails. A failed selected scan cannot reuse a previous successful file.
- [ ] Test failed unseen/large scans, stale audit tags, hash changes, missing JSON, partial writes, interrupted runs, failed matrix, empty populations and a valid complete run. Optional unconfigured provider measurements get explicit capability status.

**Acceptance** — Every required failed command or invalid artifact yields nonzero campaign exit. Historical inputs remain intact. Comparison tables show admitted/excluded/deferred/unread populations, decisive coverage, supported/safety precision, unsafe refutations, pack/outcome coverage, timings, memory scope and witness concentration.

### Task 24 — Gates, documentation and review handoff

**Files** — Modify `package.json`, `FINDINGS.md`, extension README, cloud handoff and the ledger. Add a findings-section filler/test only if generated substitution is used.

- [ ] Add fast deterministic regression suites from completed tasks to `accuracy:gate` without dropping existing entries. Keep long external scans and measurement-writing scripts in their explicit campaign commands.
- [ ] Run the final accuracy/soundness gates, real audit, coverage matrix, replay comparison and cloud verification with CodeQL. Build/package using existing scripts and validate the actual VSIX path with the repository smoke test.
- [ ] Append FINDINGS §11 from validated artifacts. Preserve prior research sections. Explain gains, withdrawals, measured declines, failed/unavailable probes and the unchanged human-validation bound. Keep reviewed, unseen, large and supplemental populations separate.
- [ ] Record a Windows acceptance checklist covering native cancellation, report usability at scale, installed VSIX, PowerShell/header-only CodeQL and Windows witness faults. A cloud mock cannot satisfy a native-host row.
- [ ] Review the final diff for source ownership, cancellation races, finding visibility, numeric provenance, corpus identity and stale artifact acceptance. Correct discovered regressions and rerun affected gates.
- [ ] Push the implementation branch and update the PR with task commits, measured results, source/evidence hashes, remaining external prerequisites and reproduction commands.

**Acceptance** — Cloud implementation completion requires all applicable phase gates and campaigns to pass. Overall iteration acceptance additionally requires the Windows/native and any required live-provider receipts. Any externally blocked row remains pending in the ledger and PR.

## Original task coverage

| November 13 task | Current task |
|---|---|
| 0 preflight | 0 |
| 1–2 admission/discovery | 3 |
| 3–4 batches/cancellation | 4–5 |
| 5 triage IDs | 12 |
| 6 baseline/replay | 2, executed before behavior changes |
| 7 local budgets | 4 |
| 8 context files | 6 |
| 9 CodeQL builds | 7 |
| 10 report selection | 8 |
| 11 coverage receipt | 8 |
| 12 scanner columns | 9 |
| 13–14 anchors/contracts | 10 |
| 15 audit operators | 11 |
| 16 probe records/large target | 15 |
| 17 pointer sizeof | 16 |
| 18 lifetime | 17 |
| 19 aggregate layout | 18 |
| 20 path facets | 19 |
| 21 write-length sizing | 19 |
| 22 witness surface | 20 |
| 23 workspace harness | 21 |
| 24 witness contracts | 22 |
| 25 explainer/ceilings | 13 |
| 26 lookup budgets | 14 |
| 27 real audit/matrix | 1 and 11 |
| 28 campaign | 23 |
| 29–30 gates/FINDINGS | 24 |

## Resume and final report

At the end of a working session, push coherent commits, update the ledger and record active process IDs/jobs with their output directories. A running subprocess remains pending until its exit and artifacts are inspected. On resume, inspect Git state, read the ledger, verify recorded artifact hashes and continue the earliest incomplete dependency.

The final report provides the branch/PR, commit range, task statuses, exact gate results, before/after measurements with their limits, probe decisions, Windows/live-provider pending checks and a reproduction command list. Distinguish measured accuracy changes from completed infrastructure and unit tests.
