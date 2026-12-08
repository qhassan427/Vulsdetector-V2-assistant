# Antigravity Cloud Implementation Progress Ledger (2026-11-16)

- **Branch**: `codex/last-iteration-implementation`
- **Starting `origin/master` SHA**: `1443af0d0c0840bd6e6e2c2bb88e82efb5f40527`
- **Execution Authority**: [2026-11-16-antigravity-cloud-implementation-plan.md](file:///home/antigravity/i221581/Vulsdetector-V2/docs/superpowers/plans/2026-11-16-antigravity-cloud-implementation-plan.md)
- **Protocol**: [ANTIGRAVITY_IMPLEMENTATION_PROMPT.md](file:///home/antigravity/i221581/Vulsdetector-V2/docs/ANTIGRAVITY_IMPLEMENTATION_PROMPT.md)
- **Human-Validation Bound**: `95% upper bound on decisive error rate 16.1% (FINDINGS.md §6.2)`

## Status Legend

`pending` | `in-progress` | `passed` | `measured-decline` | `blocked-external` | `failed`

---

## Task Ledger

### Phase 0 — Establish reproducible inputs

- **Task 0 — Inspect and record the cloud baseline**
  - **Status**: `passed`
  - **Commit**: `cd0a46c8b307603798562882268c21cf7bd08d1e` (`chore(cloud): record Task 0 preflight baseline and implementation ledger`)
  - **Affected Paths**:
    - `vulsdetector-extension/vulsdetector/scripts/evaluate_reviewed_alerts.cjs`
    - `vulsdetector-extension/vulsdetector/evaluation/results/last-iteration/preflight.json`
    - `docs/superpowers/implementation/2026-11-16-antigravity-progress.md`
  - **Commands & Exit Codes**:
    - `npm run accuracy:gate` -> `exit 0` (`.codex-cloud-evidence/preflight/accuracy-gate-after-fix.log`)
      - `corpus:test`: `114/114` passed (`TP=59, TN=36, FP=11, FN=2`)
      - `evaluation`: Validation `25.0%` decisive / `100.0%` selective accuracy; Frozen test `12.5%` decisive / `100.0%` safety precision (`TP=4, FP=0, TN=4, FN=0`)
      - `evaluation:reviewed`: `decisiveCoverage=0.36`, `decisiveRecords=36`, `supportedRecords=17`, `supportedPrecision=1`, `safetyEvidenceRecords=19`, `safetyEvidencePrecision=1`, `unsafeRefutations=0`, `unresolvedRecords=64`, `conditionalRecords=7`, `conditionalCoverage=0.07`, `unavailableRecords=0`, `contextResolution`: `recordsWithCheckout=90`, `indexedCheckouts=62`, `resolvedCapacityFacts=7`; precision qualification `"95% upper bound on decisive error rate 16.1% (FINDINGS.md §6.2)"`
    - `npm run soundness:audit` -> `exit 0` (`.codex-cloud-evidence/preflight/soundness-audit-standalone.log`)
      - `137` held, `86` counter-fixtures (`written: 12`, `generated: 74`), `0` soundness failures, `0` recall regressions, `1117` not applicable, `0` base regressions
  - **Result Paths**:
    - `vulsdetector-extension/vulsdetector/evaluation/results/last-iteration/preflight.json`
    - `.codex-cloud-evidence/results/reviewed-alert-ranking.json` (`sha256:69af5488195ad4618b74154444ee0df5ba7e362f1dbd4dfa79fe6709a1de25e0`)
    - `.codex-cloud-evidence/results/soundness-audit.json` (`sha256:1006e3cc5ccfa93467431bf78d7114d9013cd1d0ecf8f46d109cb61acfb0e314`)
    - `.codex-cloud-evidence/results/adjudication-results.json` (`sha256:a87012961099cd499276a6b45dcf4aa879d8aa15bcaeb4c0e583c1ce36007360`)
  - **Limitations / External Capabilities**:
    - `phase0/repos/` populated `62/63` checkouts (`freetype_freetype2-demos@4f36897cb8a9` unavailable via Savannah reset / GitHub 404 / GitLab interactive auth).
    - `witness_harness_test.cjs` skipped 4 standalone `#include <windows.h>` sub-cases on Linux.
    - `integration_test.cjs` (`testHeaderOnlyCodeQLAutoBuild`) skips on Linux due to absent `powershell`.
    - Windows VS Code UI, installed-VSIX verification, Windows `VirtualAlloc`+SEH guard-page witness, and live LLM provider endpoints/credentials remain pending external environments.
  - **Next Task**: `Task 1`

- **Task 1 — Restore the pinned unseen substrate and repair the audit entry point**
  - **Status**: `passed`
  - **Commit**: `c74d167728aea0d9f375efd2e6e0e54018874688` (`feat(audit): restore unseen substrate and enforce real-code audit input checks`)
  - **Affected Paths**:
    - `vulsdetector-extension/vulsdetector/package.json` (`soundness:real` -> `../../unseen_evaluation/repos_c --scan=unseen-c-v53-post12`; added `audit-real-inputs:test`)
    - `vulsdetector-extension/vulsdetector/scripts/audit_real_findings.cjs`
    - `vulsdetector-extension/vulsdetector/scripts/audit_real_inputs_test.cjs`
    - `docs/superpowers/implementation/2026-11-16-antigravity-progress.md`
  - **Pinned Unseen Substrate (`$ROOT/unseen_evaluation/repos_c`, gitignored)**:
    - `jansson`: `851a2145e3256f2e67e5dfe24b0e456bf198b741` (`compile_commands.json` 36 entries via `gcc`, `.vulsdetector-generated/jansson_config.h`)
    - `libpng`: `d1d0abeffede1cc898ddc3d0e600839cf026d749` (`compile_commands.json` 37 entries via `gcc`, `.vulsdetector-generated/pnglibconf.h`)
    - `toybox`: `b7ec52ac35e075caffca5d330995d44e8dbfc8c3` (`prepare_repo_build_config.cjs` recipe declined as designed)
  - **Code & Repair Summary**:
    - Enforced strict CLI/input validation in `audit_real_findings.cjs` (`parseArgs`, `resolveScanPath`, `loadAndValidateScan`, `resolveGitCommit`, `collectRepoSourceFiles`, `writeJsonAtomic`): fails non-zero on missing `--scan` value, conflicting/duplicate flags, combined `--scan`+`--scan-file`, missing root or required repo, commit mismatch, unreadable source files, or zero applied perturbations; logs every repository and commit; retains `lostBaseVerdicts` separately.
    - Repaired `source-read-claim` operator gating in `audit_real_findings.cjs` to require `base?.claim?.propertyPack === 'extent-range'`, exclude existing `SOURCE_READ_CWES`, recognize `u8"..."` literals, and exclude sinks independently provable safe via `selfSizedRead` (`isIndependentlySourceSelfSized`), resolving 10 spurious false-positive refutations without relaxing soundness checks.
  - **Commands & Exit Codes**:
    - `npm run audit-real-inputs:test` -> `exit 0` (`.codex-cloud-evidence/preflight/task1-audit-real-inputs-test.log`; 10/10 checks passed)
    - `npm run soundness:real` -> `exit 0` (`.codex-cloud-evidence/preflight/task1-soundness-real.log`; `251` held, `0` surviving refutations over `251` perturbations across `jansson` [3], `libpng` [1], `toybox` [209]; `verdictsNotReproduced: 0`, `notApplicable: 812`, `sourceUnreadable: 0`)
    - `npm run accuracy:gate` -> `exit 0` (`.codex-cloud-evidence/preflight/task1-accuracy-gate.log`; reviewed `decisiveCoverage=0.36`, `decisiveRecords=36`, `supportedPrecision=1`, `safetyEvidencePrecision=1`, `unsafeRefutations=0`, `"95% upper bound on decisive error rate 16.1% (FINDINGS.md §6.2)"`)
    - `npm run soundness:audit` -> `exit 0` (`.codex-cloud-evidence/preflight/task1-soundness-audit.log`; `137` held, `86` counter-fixtures, `0` soundness failures, `0` recall regressions)
  - **Result Paths**:
    - `.codex-cloud-evidence/results/real-findings-audit.json` (`sha256:de97f4c52a3286e1c20028e076a37fded29d20fc80c32e9edd104452728f5c46`)
    - `.codex-cloud-evidence/results/reviewed-alert-ranking.json` (`sha256:47a16dbae8a401f3c70cfb2678c78b72ab61c24743627e809a2986c2674bb791`)
    - `.codex-cloud-evidence/results/soundness-audit.json` (`sha256:dd58939f67426a2e95a8fc925eb89f6c9a99ad186c3e6797ae3302419d2103e0`)
    - `.codex-cloud-evidence/results/adjudication-results.json` (`sha256:ab3b8cbc96ebb78f4dd16f16ff13bcda58f627b3a909c87c98f1341b4f3b50f3`)
  - **Limitations / External Capabilities**: Same Linux-only capability exclusions as Task 0 (`windows.h` witness fixtures, PowerShell header-only CodeQL, `freetype2-demos`, Windows UI, live LLM credentials).
  - **Next Task**: `Task 2`

- **Task 2 — Freeze the baseline and implement artifact validation**
  - **Status**: `passed`
  - **Commit**: Tagged `last-iteration-baseline` on current commit on `codex/last-iteration-implementation`
  - **Affected Paths**:
    - `vulsdetector-extension/vulsdetector/package.json` (`last-iteration:replay`, `last-iteration:replay:test`)
    - `vulsdetector-extension/vulsdetector/scripts/last_iteration_replay.cjs`
    - `vulsdetector-extension/vulsdetector/scripts/last_iteration_replay_test.cjs`
    - `vulsdetector-extension/vulsdetector/evaluation/results/last-iteration/baseline.json`
    - `vulsdetector-extension/vulsdetector/evaluation/results/reviewed-alert-ranking.json`
    - `vulsdetector-extension/vulsdetector/evaluation/results/reviewed-alert-ranking.context-on.json`
    - `vulsdetector-extension/vulsdetector/evaluation/results/soundness-audit.json`
    - `vulsdetector-extension/vulsdetector/evaluation/results/real-findings-audit.json`
    - `docs/superpowers/implementation/2026-11-16-antigravity-progress.md`
  - **Commands & Exit Codes**:
    - `npm run last-iteration:replay:test` -> `exit 0` (`.codex-cloud-evidence/preflight/task2-replay-test.log`)
    - `env -u VULSDETECTOR_RESULTS_DIR VULSDETECTOR_WRITE_HISTORICAL_RESULTS=1 npm run evaluation:reviewed` -> `exit 0` (`.codex-cloud-evidence/preflight/task2-freeze-reviewed.log`; `decisiveCoverage=0.36`, `decisiveRecords=36`, `supportedPrecision=1`, `safetyEvidencePrecision=1`, `unsafeRefutations=0`, `"95% upper bound on decisive error rate 16.1% (FINDINGS.md §6.2)"`)
    - `env -u VULSDETECTOR_RESULTS_DIR VULSDETECTOR_WRITE_HISTORICAL_RESULTS=1 npm run soundness:audit` -> `exit 0` (`.codex-cloud-evidence/preflight/task2-freeze-soundness.log`; `137` held, `0` unsafe refutations, `0` recall regressions, `0` base regressions)
    - `env -u VULSDETECTOR_RESULTS_DIR VULSDETECTOR_WRITE_HISTORICAL_RESULTS=1 npm run soundness:real` -> `exit 0` (`.codex-cloud-evidence/preflight/task2-freeze-real.log`; `251` held, `0` surviving refutations over `251` perturbations)
    - `node scripts/last_iteration_replay.cjs freeze --results-dir=evaluation/results` -> `exit 0` (`.codex-cloud-evidence/preflight/task2-freeze.log`)
    - `node scripts/last_iteration_replay.cjs compare --before=evaluation/results/last-iteration/baseline.json --after=evaluation/results/last-iteration/baseline.json --out-dir=../../.codex-cloud-evidence/preflight/task2-self-compare` -> `exit 0` (`.codex-cloud-evidence/preflight/task2-self-compare.log`; `**Regressions:** none`)
    - `npm run compile` -> `exit 0` (`.codex-cloud-evidence/preflight/task2-compile.log`)
  - **Result Paths & SHA-256 Hashes**:
    - `evaluation/results/last-iteration/baseline.json` (`sha256:408cb8b304d24450424dfa132c589405a7f0e24f9afb39e3b5f210c95ace8ad4`)
    - `evaluation/results/reviewed-alert-ranking.json` (`sha256:fd14e822cfbfac775be010e9f4e4a3ecfcbb1d035c99baa7b482a1913fe585eb`)
    - `evaluation/results/reviewed-alert-ranking.context-on.json` (`sha256:fd14e822cfbfac775be010e9f4e4a3ecfcbb1d035c99baa7b482a1913fe585eb`)
    - `evaluation/results/soundness-audit.json` (`sha256:21b5e64ceed5db39862ad235649c1157d72dc4414d3c3afa1f5575777abd6317`)
    - `evaluation/results/real-findings-audit.json` (`sha256:8c2b7cb94e519af71dfac4b54d209cecce8c13d7bf0a89668181c9ba78b49659`)
    - `evaluation/results/external-repository-scan-unseen-c-v53-post12.json` (`sha256:db3f9f925894f51843e2a9ceb7efc7fc616f0157ea3fb410e4f5663d614483b5`, unmodified provenance)
    - Self-compare outputs retained in `.codex-cloud-evidence/preflight/task2-self-compare/`
  - **Limitations / External Capabilities**: `large` is `null` in the baseline until Task 15 freezes a >2000-file target and Task 23 runs the campaign; external Linux exclusions unchanged.
  - **Next Task**: `Task 3`

### Phase 1 — Large-repository execution and honest coverage

- **Task 3 — Reuse discovery and settings for admission**
  - **Status**: `passed`
  - **Commit**: `70fb3a4d1c780042bc46dfbeb17493208be21ceb`
  - **Affected Paths**:
    - `vulsdetector-extension/vulsdetector/package.json` (`sourceAdmissionLimit` default `0` -> `10000`; added `source-discovery:test`)
    - `vulsdetector-extension/vulsdetector/src/sourceDiscovery.ts` (`admitDiscoveredSources`, `discoverAndAdmitScopedRoots`, subtree directory pruning with `ExcludedDirectory` unenumerated disclosure, canonical/cycle/outside-root/deterministic ordering)
    - `vulsdetector-extension/vulsdetector/src/analysisSettings.ts` (default `sourceAdmissionLimit` `10000`, explicit `0` uncapped)
    - `vulsdetector-extension/vulsdetector/src/scanOutcome.ts` (`ExcludedDirectory` and optional `DiscoveryManifest.excludedDirectories`)
    - `vulsdetector-extension/vulsdetector/src/coverageExport.ts` (pruned directory disclosure + safe `markdown()` optional escaping)
    - `vulsdetector-extension/vulsdetector/src/report/coveragePresentation.ts` (pruned unenumerated directory scope notes)
    - `vulsdetector-extension/vulsdetector/src/extension.ts` (reused `admitDiscoveredSources` in `findRepoSourceFiles` & `scanRepository`, `canReportNoFindings(campaign)` clean-result check, scoped multi-root `discoverAndAdmitScopedRoots` in `generateThreatModel`)
    - `vulsdetector-extension/vulsdetector/scripts/evaluate_external_repositories.cjs` (shared `discoverSources` + `admitDiscoveredSources` + `sourceIdentity`, recording `discovery` counts)
    - `vulsdetector-extension/vulsdetector/scripts/{source_discovery,analysis_settings,scan_outcome,campaign_report,threat_coverage_host}_test.cjs`
  - **Commands & Exit Codes**:
    - `npm run setup-analysis:test && npm run coverage-export:test && node scripts/source_discovery_test.cjs && node scripts/scan_outcome_test.cjs && node scripts/campaign_report_test.cjs && npm run smoke` -> `exit 0` (`.codex-cloud-evidence/phase1/task3-tests.log`; `analysis_settings_test`, 12 setup guidance regression checks, 6 setup/host checks, 14 coverage export + 6 campaign parity checks, `source_discovery_test` including `scanRepository` >2000-file admission & capped deferral, `scan_outcome_test`, `campaign_report_test`, `threat_coverage_host_test`, `smoke_test`)
    - `npm run source-discovery:test` -> `exit 0`
  - **Limitations / External Capabilities**: Windows UI progress/picker remains pending Windows desktop verification. In host tests without a Clang compile database, `vulsdetector-structural` honestly reports `partial` (`canReportNoFindings(campaign) === false`) while Semgrep and local engines complete all 2001 admitted files.
  - **Next Task**: `Task 4`
- **Task 4 — Bound source residency and local analysis**
  - **Status**: `passed`
  - **Commit**: `3849eb73ed78e02b1ce570f0e323f297f947bdde` (`feat(scale): bound source snapshot residency and multi-batch local analysis`)
  - **Affected Paths**:
    - `vulsdetector-extension/vulsdetector/package.json` (`localAnalysisMaxFiles` default `500`, `localAnalysisMaxTotalBytes` default `32000000`, `local-analysis-budget:test` script)
    - `vulsdetector-extension/vulsdetector/src/analysisSettings.ts` (`localAnalysisMaxFiles`, `localAnalysisMaxTotalBytes`, explicit `0` support and validation)
    - `vulsdetector-extension/vulsdetector/src/localAnalysisBudget.ts` (new; `selectLocalAnalysisSources`, `collectLocalAnalysisCandidates`, `loadSelectedLocalAnalysisSources` with finding-bearing priority, byte-fit continue-on-skip, multibyte UTF-8 enforcement, and growing-file isolation)
    - `vulsdetector-extension/vulsdetector/src/localEngineCoverage.ts` (`runPerFileLocalEngines`, `runInterproceduralLocalEngines` with `local-analysis-partial-scope` disclosure when any admitted file is skipped/failed, and backward-compatible `runCapturedLocalEngines`)
    - `vulsdetector-extension/vulsdetector/src/scanSnapshot.ts` (`BoundedSourceSnapshotStore` with `maxEntries=500`, `maxBytes=32 MiB`, `maxSingleBytes=16 MiB`, LRU eviction, `.alias()`, `.recapture()` with receipt SHA-256 verification, and `.stats()`)
    - `vulsdetector-extension/vulsdetector/src/recoveryCoordinator.ts` (`recoveryDeadline` on `ProjectAnalysisRequest.options` so expired recovery records `recovery-budget-exceeded` without cancelling or starving raw Semgrep admission)
    - `vulsdetector-extension/vulsdetector/src/workspaceContext.ts` (enforced `MAX_FILES` in `addSource`)
    - `vulsdetector-extension/vulsdetector/src/extension.ts` (metadata-only `HostScanSession` with `initHostScanSession`, `captureNextHostBatch`, `analyzeHostBatch`, `bindBatchFindingSources`, `bindDeferredEngineFindingSources`, `ensureFindingSourceSnapshotAvailable`, `getSnapshotStoreStats`, `configureSnapshotStoreForTest`, multi-batch `scanRepository` and `generateThreatModel`, and fail-closed repair/certificate/cache verification on evicted sources)
    - `vulsdetector-extension/vulsdetector/scripts/{local_analysis_budget,analysis_settings,scan_snapshot,scan_pipeline_integration}_test.cjs`
  - **Commands & Exit Codes**:
    - `npm --prefix vulsdetector-extension/vulsdetector run compile && npm --prefix vulsdetector-extension/vulsdetector run compile-tests` -> `exit 0` (`abstention guard: ok`)
    - `npm --prefix vulsdetector-extension/vulsdetector run local-analysis-budget:test` -> `exit 0` (including multi-batch `scanRepository` + `generateThreatModel` + LRU eviction `store=326B/2 entries, evictedCount=4, rss=224739328B` + preserved visible finding fields + recaptured unchanged source + fail-closed mutated source)
    - `npm --prefix vulsdetector-extension/vulsdetector run setup-analysis:test && npm --prefix vulsdetector-extension/vulsdetector run source-discovery:test && npm --prefix vulsdetector-extension/vulsdetector run coverage-export:test && npm --prefix vulsdetector-extension/vulsdetector run explainer:test && npm --prefix vulsdetector-extension/vulsdetector run recovery:test` -> `exit 0`
    - `node vulsdetector-extension/vulsdetector/scripts/scan_snapshot_test.cjs && node vulsdetector-extension/vulsdetector/scripts/scan_snapshot_host_test.cjs && node vulsdetector-extension/vulsdetector/scripts/scan_pipeline_integration_test.cjs && node vulsdetector-extension/vulsdetector/scripts/repair_snapshot_test.cjs && node vulsdetector-extension/vulsdetector/scripts/new_ui_review_test.cjs` -> `exit 0`
    - `npm --prefix vulsdetector-extension/vulsdetector run smoke && npm --prefix vulsdetector-extension/vulsdetector run integration:fast` -> `exit 0` (`7 Semgrep findings, 5 Cppcheck findings, 0 CodeQL findings`)
  - **Limitations / External Capabilities**: Windows UI and PowerShell header-only auto-build checks remain external on Linux.
  - **Next Task**: `Task 5`
- **Task 5 — Connect repository cancellation to existing ownership**
  - **Status**: `passed`
  - **Commit**: `c2f99e3` (`feat(cancel): connect repository cancellation to admission ownership and process-tree cleanup`)
  - **Affected Paths**:
    - `vulsdetector-extension/vulsdetector/package.json` (`repo-scan-cancel:test`)
    - `vulsdetector-extension/vulsdetector/src/explainDeadline.ts` (`explainExecFile` detached process-group spawning and descendant tree termination for both `explainSignal()` and caller `options.signal`)
    - `vulsdetector-extension/vulsdetector/src/semgrepProcess.ts` (`terminateProcessTree` POSIX process-group + child termination)
    - `vulsdetector-extension/vulsdetector/src/compilerFacts.ts` (`runCompilerFrontend` Windows `taskkill.exe /T /F` and POSIX process-group + child termination)
    - `vulsdetector-extension/vulsdetector/src/extension.ts` (`cancellable: true` and `CancellationToken` wiring in `scanRepository` and `generateThreatModel`, user-cancellation vs supersession ownership handling, `runCppcheckBatched` cancelled batch outcomes, `signal` propagation through `resolveCodeQLQueries`/`ensureRepoCodeQLDatabase`/`runCodeQLDiagnostics`/`analyzeCodeQLWithCacheRecovery`/`runRepoCodeQL`, and `appendStructuralCampaign` cancelled state for unfinished admitted files)
    - `vulsdetector-extension/vulsdetector/scripts/repo_scan_cancel_host_test.cjs` (new; child process-tree termination tests for `runSemgrepCli` and `explainExecFile` plus 6 repository scan cancellation scenarios)
  - **Commands & Exit Codes**:
    - `npm --prefix vulsdetector-extension/vulsdetector run compile` -> `exit 0`
    - `npm --prefix vulsdetector-extension/vulsdetector run repo-scan-cancel:test` -> `exit 0` (`runSemgrepCli=68ms`, `explainExecFile=87ms`, all 6 repository scan cancellation scenarios passed)
    - `node vulsdetector-extension/vulsdetector/scripts/explain_deadline_test.cjs` -> `exit 0`
    - `npm --prefix vulsdetector-extension/vulsdetector run recovery:test` -> `exit 0`
    - `node vulsdetector-extension/vulsdetector/scripts/cppcheck_coverage_host_test.cjs` -> `exit 0`
    - `node vulsdetector-extension/vulsdetector/scripts/scan_snapshot_host_test.cjs` -> `exit 0`
    - `npm --prefix vulsdetector-extension/vulsdetector run smoke` -> `exit 0`
  - **Limitations / External Capabilities**: Windows `taskkill.exe /PID <pid> /T /F` and `semgrepJobRunner.ps1` process-tree cleanup paths are implemented and covered by source, with native Windows execution pending Windows desktop verification.
  - **Next Task**: `Task 6`
- **Task 6 — Make context budgets effective**
  - **Status**: `passed`
  - **Commit**: `24eb0a44d19de1a0c690923672da6455ca2a0c75` (`feat(context): make WorkspaceContext file and byte budgets effective`)
  - **Affected Paths**:
    - `vulsdetector-extension/vulsdetector/package.json` (`vulsdetector.contextResolutionMaxFiles` `minimum: 0`, `scope: "resource"`, uncapped `0` description)
    - `vulsdetector-extension/vulsdetector/src/analysisSettings.ts` (`contextResolutionMaxFiles` default `4000`, `0` uncapped)
    - `vulsdetector-extension/vulsdetector/src/workspaceContext.ts` (`WorkspaceContextOptions`, `WorkspaceContextStats`, `WorkspaceContextStatus`, `WorkspaceContextStopReason`, configurable `maxFiles`/`maxTotalBytes`/`maxFileBytes`/`signal`, `isAvailable`/`isComplete`/`isTruncated`, `recordReadFailure`/`recordOversizedFile`/`recordDeferredFiles`/`finishIncrementalBuild`, and `closedWorld: caller.closedWorld && this.isComplete` gating)
    - `vulsdetector-extension/vulsdetector/src/extension.ts` (streaming `buildWorkspaceContext`, per-scan `WorkspaceContext` configured with `contextResolutionMaxFiles` and `session.admission.signal` in `scanFile` and `scanRepository`, read/oversized/deferred tracking in `captureNextHostBatch` and `scanRepository`)
    - `vulsdetector-extension/vulsdetector/src/contextLookup.ts` (`executeLookupAndVerify` records explicit reason when `effectiveContext.addSource` rejects a candidate due to budget/limits)
    - `vulsdetector-extension/vulsdetector/scripts/workspace_context_test.cjs`
    - `vulsdetector-extension/vulsdetector/scripts/analysis_settings_test.cjs`
  - **Commands & Exit Codes**:
    - `npm --prefix vulsdetector-extension/vulsdetector run compile && npm --prefix vulsdetector-extension/vulsdetector run compile-tests` -> `exit 0` (`abstention guard: ok`)
    - `node vulsdetector-extension/vulsdetector/scripts/workspace_context_test.cjs` -> `exit 0` (all 11 checks passed, including `4001` files under `maxFiles: 4000` vs `4001` vs `0`, byte budget exhaustion, cancellation, empty vs unavailable index, and truncated index withholding `closedWorld`)
    - `npm --prefix vulsdetector-extension/vulsdetector run setup-analysis:test` -> `exit 0`
    - `npm --prefix vulsdetector-extension/vulsdetector run context-lookup:test` -> `exit 0` (`14 passed, 0 failed`)
    - `npm --prefix vulsdetector-extension/vulsdetector run context-lookup-pilot:test` -> `exit 0` (`22 passed, 0 failed`)
    - `node vulsdetector-extension/vulsdetector/scripts/caller_capacity_test.cjs` -> `exit 0`
    - `npm --prefix vulsdetector-extension/vulsdetector run smoke` -> `exit 0`
  - **Limitations / External Capabilities**: None for Task 6 deterministic context indexing.
  - **Next Task**: `Task 7`
- **Task 7 — CodeQL build plans and database provenance**
  - **Status**: `passed`
  - **Commit**: `a34d4afb93423c03c38fd7082501a81ec3a129ab` (`feat(codeql): add deterministic build plans and database provenance`)
  - **Affected Paths**:
    - `vulsdetector-extension/vulsdetector/package.json` (`repoCodeQLAutoBuildMaxSources` default `400`, `repoCodeQLBuildTimeoutMs` default `600000`, `codeql-build-plan:test`)
    - `vulsdetector-extension/vulsdetector/src/buildConfiguration.ts` (exported `tokenizeCommand`)
    - `vulsdetector-extension/vulsdetector/src/compilerFacts.ts` (exported `tokenizeCompileCommand`)
    - `vulsdetector-extension/vulsdetector/src/codeqlBuildPlan.ts` (new; `planRepoCodeQLBuild`, `extractCompileCommandsEntries`, `computeCodeQLDatabaseFingerprint`, `materializeCodeQLBuildCommand`, `readCodeQLDatabaseProvenance`, `writeCodeQLDatabaseProvenance`, `executeReplayPlanManifest`)
    - `vulsdetector-extension/vulsdetector/scripts/replay_compile_commands.cjs` (new; portable compiler invocation replay runner for CodeQL `--command` tracing)
    - `vulsdetector-extension/vulsdetector/src/extension.ts` (wired `planRepoCodeQLBuild`, `materializeCodeQLBuildCommand`, staging database creation and atomic publish, per-root build lock `codeqlBuildLocks`, database provenance verification, and `codeqlLastBuildFailureReason` propagation)
    - `vulsdetector-extension/vulsdetector/scripts/integration_test.cjs` (`testHeaderOnlyCodeQLAutoBuild` portable Linux header-only replay + Windows PowerShell check)
    - `vulsdetector-extension/vulsdetector/scripts/codeql_build_plan_test.cjs` (new; 14 checks including real `compile_commands.json` replay, spaces, `arguments` array, `command` string, duplicate TUs, generated headers, malformed DB, shell operator rejection, provenance fingerprinting, cancellation, Linux header-only build, `jansson` `compile_commands.json`, concurrent build lock serialization, and real CodeQL CLI database creation)
  - **Commands & Exit Codes**:
    - `npm --prefix vulsdetector-extension/vulsdetector run compile` -> `exit 0`
    - `npm --prefix vulsdetector-extension/vulsdetector run codeql-build-plan:test` -> `exit 0` (`14 passed, 0 failed`, including real CodeQL CLI 2.25.6 `database create` with `compile_commands.json` replay)
    - `npm --prefix vulsdetector-extension/vulsdetector run codeql-failure:test` -> `exit 0` (`8 checks`)
    - `npm --prefix vulsdetector-extension/vulsdetector run codeql-query:test` -> `exit 0` (`4 cases`)
    - `npm --prefix vulsdetector-extension/vulsdetector run repo-scan-cancel:test` -> `exit 0`
    - `node vulsdetector-extension/vulsdetector/scripts/analysis_settings_test.cjs` -> `exit 0`
    - `npm --prefix vulsdetector-extension/vulsdetector run smoke` -> `exit 0`
  - **Limitations / External Capabilities**: Windows PowerShell execution of `build-codeql-auto.ps1` remains pending Windows desktop verification (script generation and Linux Node replay under real CodeQL CLI 2.25.6 are verified).
  - **Next Task**: `Task 8`
- **Task 8 — Persist coverage and select the report panel**
  - **Status**: `passed` (**Phase 1 Acceptance Gate passed**)
  - **Commit**: recorded in Task 8 commit on `codex/last-iteration-implementation`
  - **Affected Paths**:
    - `vulsdetector-extension/vulsdetector/package.json` (`report-panel-selection:test`)
    - `vulsdetector-extension/vulsdetector/src/scanOutcome.ts` (`CleanResultDecision`, `CampaignRunState`)
    - `vulsdetector-extension/vulsdetector/src/scanCampaign.ts` (`classifyCampaignRunState`, `cleanResultDecision` carried into campaign summary)
    - `vulsdetector-extension/vulsdetector/src/coverageExport.ts` (`DEFAULT_COVERAGE_RECEIPT_RELPATH`, schema-versioned `CoverageExportRecord` with engine timings, admissions, source/context/local budgets, `runState`/`cancelled`/`superseded`/`cleanResultDecision`/`canReportNoFindings`, relative path conversion, atomic write with best-effort temp cleanup via `persistCampaignCoverageReceipt`, write failure surfacing)
    - `vulsdetector-extension/vulsdetector/src/reportPanelSelection.ts` (new; `selectReportPanel`, `shouldUseVirtualizedReport`, `resolveExplicitReportPanelSetting`, `selectReportPanelForConfig` distinguishing manifest default `false` via VS Code `inspect()` and auto-selecting virtualized panel at `>= 300` findings)
    - `vulsdetector-extension/vulsdetector/src/report/coveragePresentation.ts` & `src/report/client/{main,overview}.ts` (surfaced persisted receipt path & write errors across legacy and virtualized panels; preserved filter, scrollTop, expanded cards, technical details, and focus across live `report/model` updates)
    - `vulsdetector-extension/vulsdetector/src/extension.ts` (persisted coverage receipt across complete/partial/failed/cancelled/superseded/unknown scans including `canReportNoFindings`, reused panel selection mode across updates)
    - `vulsdetector-extension/vulsdetector/scripts/{coverage_export,coverage_interaction,report_panel_selection}_test.cjs`
  - **Commands & Exit Codes**:
    - `npm run compile` & `npm run compile-tests` -> `exit 0` (`abstention guard: ok`)
    - Phase 1 Batch 1 (`.codex-cloud-evidence/phase1/phase1-acceptance-gate-final.log`) -> `exit 0`: `coverage_export_test` (`14` + `6` parity + persistence/cleanup), `finding_export_test`, `g3_s4_host_test`, `threat_coverage_host_test`, `coverage_interaction_test` under `/usr/bin/chromium` (`PASS new overview`, `PASS legacy`), `report_panel_selection_test` (`13 passed`, including `0`, `299`, `300`, `5000`, `cancelled`, write failure, `canReportNoFindings`), `report_client_wiring_test` (`7 passed`), `report_bundle_test` (`3 passed`), `report_panel_filter_test` (`6 checks`), `report_panel_host_test` (`12 passed`), `report_overview_test` (`17 passed`), `report_finding_card_test` (`45 passed`), `report_worklist_test` (`12 passed`), `report_state_test` (`6 passed`), `report_virtual_list_test` (`6 passed`), `report_view_model_test` (`27 passed`), `report_model_test` (`7 passed`), `report_filter_test` (`11 passed`), `setup-analysis`, `source_discovery` (`>2000` files + deferral), `local_analysis_budget`, `scan_snapshot`, `scan_snapshot_host`, `scan_pipeline_integration`, `workspace_context` (`11` checks), `codeql_build_plan` (`14 passed`), `repo_scan_cancel_host` (`6` scenarios + child tree termination).
    - Phase 1 Batch 2 (`.codex-cloud-evidence/phase1/phase1-acceptance-gate-gates.log`) -> `exit 0`:
      - `npm run accuracy:gate` (`corpus:test` `114/114`, `evaluation` Frozen test `12.5%` decisive / `100.0%` selective accuracy, `evaluation:reviewed` `decisiveCoverage=0.36`, `decisiveRecords=36`, `supportedRecords=17`, `supportedPrecision=1`, `safetyEvidenceRecords=19`, `safetyEvidencePrecision=1`, `unsafeRefutations=0`, `unresolvedRecords=64`, `conditionalRecords=7`, `resolvedCapacityFacts=7`, `"95% upper bound on decisive error rate 16.1% (FINDINGS.md §6.2)"`)
      - `npm run soundness:audit` (`137` held, `86` counter-fixtures, `0` unsafe refutations, `0` recall regressions, `0` base regressions)
      - `npm run smoke` & `npm run integration:fast` (`7 Semgrep, 5 Cppcheck, 0 CodeQL`)
    - Retained >2000-file host scan receipt: `.codex-cloud-evidence/phase1/large-host-scan-receipt.json` (`sha256:7fa2598b045175ef18ce4657747b89a2366b94af27bd59f970a67c6e25dfe8a9`).
    - Baseline immutability verified: `evaluation/results/last-iteration/baseline.json` (`sha256:408cb8b304d24450424dfa132c589405a7f0e24f9afb39e3b5f210c95ace8ad4`).
  - **Limitations / External Capabilities**: Native Windows desktop VS Code webview rendering/keyboard focus acceptance and host progress-cancel UI remain pending on Windows desktop (Linux Chromium DOM & mocked host webview suites passed).
  - **Next Task**: `Task 9`

### Phase 2 — Source-bound adjudication and real-code soundness

- **Task 9 — Preserve scanner locations without changing finding identity**
  - **Status**: `passed`
  - **Commit**: `6c342ea23e0f3d267f0766069c677db32ba5effb` (`feat(sarif): preserve scanner columns, snippets, and source revisions`)
  - **Affected Paths**:
    - `vulsdetector-extension/vulsdetector/package.json` (`sarif-columns:test`)
    - `vulsdetector-extension/vulsdetector/src/findingTypes.ts` (`ScannerCoordinateUnit`, `FindingMappingQuality`, optional `startColumn`, `endColumn`, `coordinateUnit`, `scannerSnippet`, `sourceSha256`, `mappingQuality`)
    - `vulsdetector-extension/vulsdetector/src/sarifMapping.ts` (`SCANNER_COORDINATE_UNITS`, `sanitizeScannerSnippet`, `resolveSarifColumnKind`, `convertColumnToUtf16`, `sliceSourceSpan`, `bindFindingLocationToSource`, Semgrep/Cppcheck/CodeQL SARIF + path-node UTF-16 normalization)
    - `vulsdetector-extension/vulsdetector/src/semgrepOutcome.ts` (`coordinateUnit`, `scannerSnippet`, `sourceSha256`, `mappingQuality` extraction and `bindFindingLocationToSource`)
    - `vulsdetector-extension/vulsdetector/src/recoveryCoordinator.ts` (CRLF/Unicode column restoration via `splitSourceLines`/`mapRecoveredColumn`, `recovered-exact` vs `line-only` macro fallback, `sourceSha256`)
    - `vulsdetector-extension/vulsdetector/src/extension.ts` (`bindBatchFindingSources`, `sourcesByFile` / `sourceSha256ByFile` plumbing across Semgrep, Cppcheck, CodeQL)
    - `vulsdetector-extension/vulsdetector/scripts/evaluate_external_repositories.cjs` (product-parity scanner normalization, column-aware dedup key, source binding)
    - `vulsdetector-extension/vulsdetector/scripts/sarif_columns_test.cjs` (11 checks initially; extended to 12 checks in Task 10 review remediation)
  - **Commands & Exit Codes**:
    - `npm --prefix vulsdetector-extension/vulsdetector run sarif-columns:test` -> `exit 0` (`11 passed, 0 failed`, `abstention guard: ok`, `.codex-cloud-evidence/phase2/task9.log`)
    - `node scripts/{semgrep_outcome,finding_export,finding_clusters,recovery_mapping,recovery_coordinator,recovery_semgrep_smoke,repair_snapshot,smoke,scan_pipeline_integration}_test.cjs` + `npm run integration:fast` -> `exit 0` (`.codex-cloud-evidence/phase2/task9.log`; `7 Semgrep, 5 Cppcheck, 0 CodeQL`)
    - `npm --prefix vulsdetector-extension/vulsdetector run accuracy:gate` -> `exit 0` (`.codex-cloud-evidence/phase2/task9-accuracy-gate.log`):
      - `corpus:test`: `114/114` passed; `evaluation:reviewed`: `decisiveCoverage=0.36`, `decisiveRecords=36`, `supportedRecords=17`, `supportedPrecision=1`, `safetyEvidenceRecords=19`, `safetyEvidencePrecision=1`, `unsafeRefutations=0`, `unresolvedRecords=64`, `conditionalRecords=7`; `"95% upper bound on decisive error rate 16.1% (FINDINGS.md §6.2)"`
      - `soundness_audit.cjs`: `137` held, `86` counter-fixtures, `0` unsafe refutations, `0` recall regressions, `0` base regressions
    - `baseline.json` immutability verified (`sha256:408cb8b304d24450424dfa132c589405a7f0e24f9afb39e3b5f210c95ace8ad4`).
  - **Limitations / External Capabilities**: On Linux, legacy backslash Windows path test cases in `scripts/finding_identity_test.cjs` (1 check) and `scripts/sarif_mapping_test.cjs` (4 checks) fail due to POSIX `path.normalize`, while all POSIX cases and `sarif-columns:test` pass.
  - **Next Task**: `Task 10`

- **Post-Review Remediations on Committed Tasks 0–9 (Codex 2026-11-17 Review — Defects #3–#7 + Windows Mock Launch)**
  - **Status**: `passed` (committed on `codex/last-iteration-implementation`, pushed to `origin`)
  - **Commits**:
    - `00892585696246c6be1c55b9b0f680ad901d09b7` (`fix(replay): enforce decisiveCoverage ratio consistency` — **Defect #7**): `scripts/last_iteration_replay.cjs` (`validateMetrics`, `scanMetrics`) now rejects inconsistent `decisiveCoverage` vs `decisiveRecords / totalRecords` (and scan `(violation + safety) / findings`) ratios; regression tests added in `scripts/last_iteration_replay_test.cjs`.
    - `e0bca93551ff5f99c01546561748a7f91dfc21a1` (`fix(scan): record capture omissions and bound open-buffer snapshots` — **Defects #5–#6**): `src/extension.ts` (`initHostScanSession`, `captureNextHostBatch`, `releaseRetainedOpenBufferText`, `releaseAllRetainedOpenBufferText`, `OpenBufferSnapshotStats`, `hostBatchLimits.maxOpenBufferSnapshotBytes`) and `src/localAnalysisBudget.ts` (`OpenAnalysisMetadata`, `LoadLocalAnalysisSourcesOptions.resolveOpenText`) bound retained open-buffer snapshot text, release retained text after batch capture, preserve `version`/`sha256`/`bytes`/`oversized` metadata, and propagate read/oversized omissions into `WorkspaceContext` (`recordReadFailure`/`recordOversizedFile`); regression checks added in `scripts/local_analysis_budget_test.cjs`.
    - `9b37a85b71b065f15a6a4bf2e2774ad17d7f1750` (`fix(codeql): ship replay runner in VSIX and harden DB provenance` — **Defects #3–#4 & Windows `.cmd` launch**): added production asset `resources/replay_compile_commands.cjs` + `scripts/sync_codeql_resources.cjs` (`esbuild.js` copy); `src/codeqlBuildPlan.ts` (`resolveReplayCompileCommandsScriptPath`, `materializeCodeQLBuildCommand` refusing silent PowerShell fallback on Linux or when `preferPowerShell === false`, `collectBuildFileDigests`, `dependencyState`/`dependencySha256`, `canReuseCodeQLDatabase` checking `codeqlVersion`, `rulesSha256`, and `dependencyComplete`); `src/extension.ts` (`resolveCodeQLVersion`, `computeCodeQLRulesSha256`, passing provenance fields); `src/explainDeadline.ts` (`resolveSubprocessLaunch` cmd.exe `.cmd`/`.bat` quoting with `windowsVerbatimArguments`); `scripts/{codeql_build_plan,repo_scan_cancel_host,vsix_smoke,vsix_smoke_unit}_test.cjs`.
  - **Limitations / External Capabilities**: Native Windows `.ps1` execution, live Windows `.cmd` CodeQL cancellation, and `@vscode/vsce` desktop VSIX installation remain external to Linux (synthetic PKZIP VSIX smoke test without `scripts/` passed on Linux; Linux Chromium + mocked host suites passed).

- **Task 10 — Shared sink anchoring at every contract entry point**
  - **Status**: `measured-decline` (**STOP triggered by replay regression rule: raw post-review comparison fails at `reviewed.decisiveCoverage` `0.36 -> 0.28`, delta `-0.08` [`28/100` vs `36/100`]; held uncommitted on `codex/last-iteration-implementation` @ `9b37a85b` and exported to `origin/codex/task10-review` + `.codex-cloud-evidence/phase2/task10-review-v2.patch` awaiting approval of the narrow 8-record exception proposal**)
  - **Affected Paths**:
    - `vulsdetector-extension/vulsdetector/package.json` (`sink-anchor:test`, `sink-anchor-entry-points:test`)
    - `vulsdetector-extension/vulsdetector/src/sinkAnchor.ts` (new; `anchorSink`, `inputFromAlertSourceRange`, `validateSuppliedSinkAnchor`, `lineRevision`, `scanStatementsOutsideStringsAndComments`, `extractColumnIsolatedSlice`, `SinkAnchor`)
    - `vulsdetector-extension/vulsdetector/src/findingTypes.ts` (`sourceRevision`, `currentRevision`, `currentSourceSha256`, `sinkAnchor`)
    - `vulsdetector-extension/vulsdetector/src/adjudication.ts` (`AlertInput` coordinate/snippet/revision/`sinkAnchor` fields)
    - `vulsdetector-extension/vulsdetector/src/sarifMapping.ts` (`normalizeCodeOutsideLiterals` preserving string/char/raw literals byte-for-byte **\[Defect #1\]**; `bindFindingLocationToSource` preserving incompatible scanner snippets)
    - `vulsdetector-extension/vulsdetector/src/evidenceContract.ts` (strict `validateSuppliedSinkAnchor` gate before `classifyPropertyPack`, `not-read` abstention on unanchored sinks, isolated `sinkAnchor.snippet` from captured source fed to pack analysis **\[Defect #1\]**, multi-statement single-line & multi-line rejection unless columns isolate a unique statement **\[Defect #2\]**, source/config/fact-bound `signEvidenceContract` without legacy `missingEvidence.push`)
    - `vulsdetector-extension/vulsdetector/src/findingRanking.ts` (ranking & `assessFinding` attach validated `sinkAnchor` and preserve `finding.findingCode`/fingerprint)
    - `vulsdetector-extension/vulsdetector/src/extension.ts` (`computeAnchoredFindingInput` across live/instant/repository findings + `persistentWorkerIdentity` legacy mock compatibility for `persistent_snapshot_host_test.cjs`)
    - `vulsdetector-extension/vulsdetector/scripts/evaluate_reviewed_alerts.cjs` (`loadPinnedJulietIndex`, `getDefaultPinnedJulietIndex`, `resolvePinnedSource` — resolves `archive/experiments/juliet_codeql_pilot/source` only on cryptographic raw/LF/CRLF SHA-256 match + `source_path` suffix + exact line slice verification — and wires into `buildReviewedAlertInput`/`main()`)
    - `vulsdetector-extension/vulsdetector/scripts/{generate_outcome_batch,evaluate_external_repositories,evaluate_juliet,audit_real_findings,abstention_guard}.cjs` & `scripts/lib/datasetAudit.cjs`
    - `vulsdetector-extension/vulsdetector/scripts/{sink_anchor,sink_anchor_entry_points,sarif_columns,evidence_contract,allocation_arithmetic}_test.cjs`
  - **Commands & Exit Codes**:
    - `rg -n "missingEvidence\.push\(" vulsdetector-extension/vulsdetector/src/evidenceContract.ts` -> empty (`exit 1` / 0 matches)
    - Targeted Defect #1–#7 suites (`.codex-cloud-evidence/phase2/post-review-pinned-juliet/targeted-suites.log`) -> `exit 0`: `sink-anchor:test`, `sink-anchor-entry-points:test` (4-way entry-point parity including string-literal whitespace false-safety probe, broad multi-line two-`memcpy` column probe, and synthetic pinned-Juliet CRLF SHA-256 / mismatch tests), `evidence-contract:test`, `sarif-columns:test` (`12 passed`), `last-iteration:replay:test`, `codeql-build-plan:test` (`19 passed` including real CodeQL CLI 2.25.6 & production `resources/replay_compile_commands.cjs` without `scripts/`), `local-analysis-budget:test`, `workspace_context_test.cjs` (`11 checks`), `repo-scan-cancel:test`, `persistent_snapshot_host_test.cjs`, `allocation-arithmetic:test`, `adjudication:test`, `finding_assessment_test.cjs`, `ranking_parity_test.cjs`, `dataset_audit_integrity_test.cjs` (`22 passed`).
    - `npm --prefix vulsdetector-extension/vulsdetector run package && npm --prefix vulsdetector-extension/vulsdetector run package:vsix:smoke:unit` -> `exit 0` (`12 passed`, synthetic PKZIP VSIX without `scripts/` verified)
    - `bash scripts/codex/verify.sh --with-codeql` -> `exit 0` (`.codex-cloud-evidence/phase2/post-review-pinned-juliet/verify-with-codeql.log`: RC fast profile + Kaggle/provider/panel/bundle suites + real Semgrep `7`, Cppcheck `5`, CodeQL 2.25.6 `3`)
    - **Pre-pinned Post-Review Run** (`.codex-cloud-evidence/phase2/post-review/`): `accuracy:gate` -> `exit 0`, `soundness:real` -> `exit 0` (`251 held, 0 surviving, verdictsNotReproduced=7`), `last_iteration_replay.cjs compare` -> `exit 1` (`reviewed.decisiveCoverage 0.36 -> 0.27`, 9 withdrawals; zero regressions on `unseen`, `soundness`, `realAudit`, or precision)
    - **Post-Pinned-Juliet Run (Current Working Tree)** (`.codex-cloud-evidence/phase2/post-review-pinned-juliet/`):
      - `npm run accuracy:gate` -> `exit 0` (`accuracy-gate.log`): `corpus:test` `114/114` (`TP=59, TN=36, FP=11, FN=2`); Frozen test `12.5%` decisive / `100.0%` safety precision (`TP=4, FP=0, TN=4, FN=0`); `evaluation:reviewed`: `decisiveCoverage=0.28` (`28/100`), `supportedRecords=16` (`supportedPrecision=1`), `safetyEvidenceRecords=12` (`safetyEvidencePrecision=1`), `unsafeRefutations=0`, `unresolvedRecords=72`, `conditionalRecords=7`, `unavailableRecords=0`, `"95% upper bound on decisive error rate 16.1% (FINDINGS.md §6.2)"`; `soundness:audit`: `137` held, `86` counter-fixtures (`12` written, `74` generated), `0` unsafe refutations, `0` recall regressions, `1117` not applicable, `0` base regressions.
      - `npm run soundness:real` -> `exit 0` (`soundness-real.log`): `251` held, `0` surviving refutations over `251` perturbations (`jansson` [3], `libpng` [1], `toybox` [209]), `verdictsNotReproduced=7`, `notApplicable=777`, `sourceUnreadable=0`.
      - `last_iteration_replay.cjs snapshot` -> `exit 0` (`snapshot-task10-postreview-pinned-juliet.json`); `compare` -> `exit 1` (`compare-task10-postreview-pinned-juliet.{json,md}`: `reviewed.decisiveCoverage dropped by more than 0.02 (0.36 -> 0.28)`, delta `-0.08`; `unseen` `0.138 -> 0.138`, `soundness` `137` held, `realAudit` `251` held / `0` surviving, `verdictsNotReproduced` `0 -> 7`).
  - **Root Causes, Recovery & Narrow Exception Proposal**:
    - **Recovered deterministically via pinned SHA-256 (`27 -> 28`)**: `alert-2b42d19f582b` (`false_positive`, `CWE-191`, `allocation-arithmetic`, `src/testcases/CWE416_Use_After_Free/CWE416_Use_After_Free__new_delete_array_char_12.cpp:84`) — `provenance.source_sha256` (`7430d7950ef2b5c1ae529eaf3e41742805544a631ad5d1cd26042c9c446836ed`) matches the CRLF bytes of tracked `archive/experiments/juliet_codeql_pilot/source/102348-v1.0.0/src/testcases/CWE416_Use_After_Free/CWE416_Use_After_Free__new_delete_array_char_12.cpp`, resolving `codeStartLine=66` via `extractEnclosingFunctionContext` and isolating unique line `84` (`memset(data, 'A', 100-1);`) back to `bounded-safety-evidenced` (`vec-acccfeb0f57f360f4355`).
    - **8 residual reviewed withdrawals (`0.36 -> 0.28`, proposed for narrow per-record exception)**: All 8 are `semgrep` `null-dereference` (`CWE-476`) `real_patch` alerts lacking `source_sha256`, `end_line`, `start_col`, `end_col`, and `scanner_snippet`, with **context-relative** `provenance.start_line` and multi-statement `flagged_line` spans (2–85 lines, 2–38 semicolons):
      1. `alert-adc4737c0317` (`false_positive`, `bounded-safety-evidenced -> unresolved`, `minissdpd/minissdpd.c` @ `906689619592`, `prov.start_line=45` vs file line `341`, 7 lines / 4 semicolons)
      2. `alert-de6cbb46f71a` (`false_positive`, `bounded-safety-evidenced -> unresolved`, `src/opf.c` @ `eafc415bc606`, `prov.start_line=17` vs file line `1094`, 57 lines / 27 semicolons)
      3. `alert-957b600c968e` (`false_positive`, `bounded-safety-evidenced -> unresolved`, `minissdpd/minissdpd.c` @ `906689619592`, `prov.start_line=45` vs file line `341`, 8 lines / 5 semicolons)
      4. `alert-6e9e031f8ca7` (`false_positive`, `bounded-safety-evidenced -> unresolved`, `src/opf.c` @ `eafc415bc606`, `prov.start_line=17` vs file line `1094`, 40 lines / 19 semicolons)
      5. `alert-6a21830ae3c4` (**`true_positive`**, `violation-supported -> unresolved`, `src/encode.c` @ `7a6d8ce22d2c`, `prov.start_line=14` vs file line `2426`, 2 lines / 2 semicolons)
      6. `alert-53248a9c9c90` (`false_positive`, `bounded-safety-evidenced -> unresolved`, `lib/gssapi/spnego/accept_sec_context.c` @ `f82cd2e4df74`, `prov.start_line=190` vs file line `658`, 6 lines / 4 semicolons)
      7. `alert-744263334e1a` (`false_positive`, `bounded-safety-evidenced -> unresolved`, `src/opf.c` @ `eafc415bc606`, `prov.start_line=22` vs file line `1099`, 85 lines / 38 semicolons)
      8. `alert-b474de0eb007` (`false_positive`, `bounded-safety-evidenced -> unresolved`, `win32/src/PyACL.cpp` @ `07643ec47274`, `prov.start_line=31` vs file line `722`, 7 lines / 5 semicolons)
    - **7 historical real-audit non-reproductions**: `toybox/toys/pending/lsof.c:252-258` (`rules.cwe-120-strcpy-unsafe`) on pre-Task-9 `unseen-c-v53-post12` — lines hold `case S_IF*: strcpy(...); break;` (2 statements per line) without recorded column offsets (expected to re-anchor cleanly on fresh Task 23 unseen scans with Task 9 column capture).
  - **Result Paths & SHA-256 Hashes**:
    - Immutable baseline & frozen artifacts: `evaluation/results/last-iteration/baseline.json` (`sha256:408cb8b304d24450424dfa132c589405a7f0e24f9afb39e3b5f210c95ace8ad4`), `evaluation/results/reviewed-alert-ranking.json` (`sha256:fd14e822cfbfac775be010e9f4e4a3ecfcbb1d035c99baa7b482a1913fe585eb`), `evaluation/results/external-repository-scan-unseen-c-v53-post12.json` (`sha256:db3f9f925894f51843e2a9ceb7efc7fc616f0157ea3fb410e4f5663d614483b5`), `evaluation/results/soundness-audit.json` (`sha256:21b5e64ceed5db39862ad235649c1157d72dc4414d3c3afa1f5575777abd6317`), `evaluation/results/real-findings-audit.json` (`sha256:8c2b7cb94e519af71dfac4b54d209cecce8c13d7bf0a89668181c9ba78b49659`)
    - Reviewed population JSONLs: `alert_calibration_round2/promoted_v2` (`sha256:3e64af151c79cd4338bbf52ce592289c02fe26a76346063d4462a64f94dcb704`), `alert_calibration_round3/promoted` (`sha256:c64daa18335fe7477d04e25dd79f18533e7b1f9e27b53c77b0dad75b61d422ae`), `counterexample_calibration_round1/promoted` (`sha256:6ac02744ae62d8bc6be1314596dfd14f7907fc27105c95ed96546a3ddd5806b`), `counterexample_calibration_round2/promoted` (`sha256:d52e4f5f5d369621aa6fe0567145d1f3324f1ac2ace2bbc9347d37caa7eaeb4b`), `counterexample_calibration_round3/promoted` (`sha256:5377fdd405eb5bd65b15c2a79bdc327b4627fba6d07a32a07f098cbd8df789c6`)
    - Post-review pre-pinned (`.codex-cloud-evidence/phase2/post-review/`): `reviewed-alert-ranking.json` (`sha256:b55856932350e1d05a4e8639a7014cd882a89bdf6ce0ee46e65a39715d002999`), `soundness-audit.json` (`sha256:38725fdfac7d7d99d3ad26f97e67bb62f1aa79141243017063c097c4119af802`), `real-findings-audit.json` (`sha256:38d35a061ce56a3cb7d0802c7f296bc8515fce5e9d2a6aedc8c73c59c67cf3bf`), `snapshot-task10-postreview.json` (`sha256:5e4c8daed1d69e0ff5f3ed185f3a61180a8e78bb7880cf1b8a251167bf3274d1`), `compare-task10-postreview.json` (`sha256:baae530e9375857b098d369771ebe3765aee8692f3e30e3c7cf6ad51505582a3`)
    - Post-review pinned-Juliet (`.codex-cloud-evidence/phase2/post-review-pinned-juliet/`): `reviewed-alert-ranking.json` (`sha256:05806104b95b91416ff9e34d170513992175e71a8d9d872ece662d0bb2f8d00e`), `soundness-audit.json` (`sha256:a65b8d5b515916d37486f4607696e951d7ec41ec80c584c2d8f8f690ec2dac76`), `real-findings-audit.json` (`sha256:5f8b3e70f37bf6b3383266dd6fc6c63945dd05c3910e3790942fb12bd51b2f4c`), `snapshot-task10-postreview-pinned-juliet.json` (`sha256:caa4866ff5468654fc1a94e7db9e264ed0600b9a9d5c9080013562bfc3a49a33`), `compare-task10-postreview-pinned-juliet.json` (`sha256:7f25f1fa6054b12ae83c163f4f946f76dd448f2637611d1b1f8ba90f627ab51f`)
  - **Limitations / External Capabilities**: Windows native `.cmd`/`.bat` CodeQL cancellation execution, Windows PowerShell `.ps1`/header-only auto-build execution, `@vscode/vsce` packaging & installed-VSIX desktop acceptance, Windows `VirtualAlloc`+SEH witness execution, `freetype2-demos`, and live LLM inference remain pending outside Linux cloud checks. On Linux container hosts, `baseline_tests.mjs` still hits Windows-only path/PowerShell/`-m32`/zombie-reaping environment differences (documented in Task 9/10 pre-review notes).
  - **Next Task**: `Awaiting user / Codex review of narrow 8-record replay exception proposal before committing Task 10 or starting Task 11`
- **Task 11 — Audit each decisive pack and outcome** (`pending`)

### Phase 3 — Grounded and bounded advisory assistance

- **Task 12 — AI triage evidence IDs** (`pending`)
- **Task 13 — Explainer grounding and advisory ceilings** (`pending`)
- **Task 14 — One-fact context lookup pilot** (`pending`)

### Phase 4 — Measured property-pack work

- **Task 15 — Probe records and a frozen large target** (`pending`)
- **Task 16 — CWE-467 consequence probe** (`pending`)
- **Task 17 — Lifetime attachment index and proof sizing** (`pending`)
- **Task 18 — Aggregate layout interval probe** (`pending`)
- **Task 19 — CWE-22 review facets and write-length remeasurement** (`pending`)

### Phase 5 — Violation-only runtime witnesses

- **Task 20 — Decisive-surface measurement** (`pending`)
- **Task 21 — Workspace harnesses and guard-page fault observations** (`pending`)
- **Task 22 — Contract integration and witness yield** (`pending`)

### Phase 6 — Campaign, release evidence and writeup

- **Task 23 — Fail-closed campaign orchestration** (`pending`)
- **Task 24 — Gates, documentation and review handoff** (`pending`)

---

## Task 10 Replay Reconciliation & Acceptance Review (Checkpoint 1 — `codex/antigravity-audit-scale`)

- **Reproduced environment & toolchain check**:
  - Sourced `scripts/codex/environment.sh`: `cppcheck` -> `.codex-cloud-evidence/cppcheck/bin/cppcheck` (`Cppcheck 2.20.0`), `semgrep` `1.168.0`, `codeql` `2.25.6`, `node` `v24.22.3`.
  - Restored `63/63` reviewed `phase0/repos` checkouts (including `freetype_freetype2-demos@4f36897cb8a9`) and `3/3` pinned unseen C repositories (`jansson@851a2145e3256f2e67e5dfe24b0e456bf198b741`, `libpng@d1d0abeffede1cc898ddc3d0e600839cf026d749`, `toybox@b7ec52ac35e075caffca5d330995d44e8dbfc8c3`) without dirtying tracked `phase0/fetch_status.jsonl` or `evaluation/results/`.
- **Preserved raw comparison & STOP gate**:
  - `node scripts/last_iteration_replay.cjs snapshot --label=task10-replay --unseen=unseen-c-v53-post12` -> `.codex-cloud-evidence/task10-replay/snapshot-task10-replay.json`
  - `node scripts/last_iteration_replay.cjs compare --before=evaluation/results/last-iteration/baseline.json --after=../../.codex-cloud-evidence/task10-replay/snapshot-task10-replay.json` -> exit `1` (`**Regressions:** reviewed.decisiveCoverage dropped by more than 0.02 (0.36 -> 0.28)`).
  - Baseline vs replay summary: `reviewed.totalRecords = 100 -> 100`, `reviewed.decisiveRecords = 36 -> 28 (-8)`, `reviewed.safetyEvidenceRecords = 19 -> 12 (-7)`, `reviewed.supportedRecords = 17 -> 16 (-1)`, `reviewed.unresolvedRecords = 64 -> 72 (+8)`, `reviewed.safetyEvidencePrecision = 1 -> 1`, `reviewed.supportedPrecision = 1 -> 1`, `realAudit.verdictsNotReproduced = 0 -> 7` (all 7 in `toybox/toys/pending/lsof.c:252..258`), `soundness.held = 137 -> 137`, `realAudit.held = 251 -> 251`, `realAudit.survivingRefutations = 0 -> 0`.

### Individual Accounting of the 8 Withdrawn Reviewed Findings (`36 -> 28`)

All 8 withdrawals come from `semgrep` CWE-476 multi-statement rules (`cwe-476-malloc-no-null-check`, `cwe-476-calloc-no-null-check`) in `real_patch` entries of `gold_double_reviewed.jsonl` where `source_sha256` is `null`, column offsets are absent, and `provenance.start_line` is context-relative (function snippet line) rather than file-relative. Under Task 9 (`src/sinkAnchor.ts`), all 8 are withdrawn to `unresolved` with `missingEvidence: ["sink anchor is ambiguous: multi-line sink range with multiple statements requires column offsets"]`. Byte-for-byte reconciliation against restored `phase0/repos` checkouts shows:

| Stable ID | Rule (`cwe`) | Label | Old Judgment -> New Judgment (`Contract`) | Repo / File / Pinned Commit / Context vs File Line | Evidence Supporting Withdrawal | Evidence Challenging Withdrawal |
|---|---|---|---|---|---|---|
| `alert-adc4737c0317` | `cwe-476-malloc-no-null-check` (`CWE-476`) | `false_positive` | `bounded-safety-evidenced` (`vec-18f12b8a51c6ec3b2ff8`) -> `unresolved` (`vec-0ce0e97c7f171ec42dc8`), `uncertain` (`0.35`) | `miniupnp` / `minissdpd/minissdpd.c` @ `9066896195927f9ffad4e3708d060c5c666b7bfd` (`ctx:45` = `file:341`) | Multi-statement span (`malloc` to `p->next`), no columns, `source_sha256: null`, context-relative `start_line: 45`. | `minissdpd.c:341-348` unambiguously checks `if (!p) { syslog(...); return -1; }` before `p->next = devlist;`; duplicate site with `alert-957b600c968e`. |
| `alert-957b600c968e` | `cwe-476-malloc-no-null-check` (`CWE-476`) | `false_positive` | `bounded-safety-evidenced` (`vec-2ad22d2c0b6234d49fb6`) -> `unresolved` (`vec-482fb9b8d87da72b1765`), `uncertain` (`0.35`) | `miniupnp` / `minissdpd/minissdpd.c` @ `9066896195927f9ffad4e3708d060c5c666b7bfd` (`ctx:45` = `file:341`) | Same multi-statement provenance gap from calibration round 3 (`needs_review`). | Exact same guarded `updateDevice()` allocation in `minissdpd.c:341-348` as `alert-adc4737c0317`. |
| `alert-de6cbb46f71a` | `cwe-476-calloc-no-null-check` (`CWE-476`) | `false_positive` | `bounded-safety-evidenced` (`vec-e1b03d84e97972b6f7a9`) -> `unresolved` (`vec-8ef47c0a8f2643a1a296`), `uncertain` (`0.35`) | `bfabiszewski/libmobi` / `src/opf.c` @ `eafc415bc6067e72577f70d6dd5acbf057ce6e6f` (`ctx:17` = `file:1094`) | Multi-statement span across function (`calloc` at `file:1094` to later deref), no columns, `source_sha256: null`. | `src/opf.c:1094-1098` checks `if (opf->metadata->dc_meta == NULL) { ... return MOBI_MALLOC_FAILED; }`; duplicate site with `alert-6e9e031f8ca7`. |
| `alert-6e9e031f8ca7` | `cwe-476-calloc-no-null-check` (`CWE-476`) | `false_positive` | `bounded-safety-evidenced` (`vec-970d2b36569ec52919ef`) -> `unresolved` (`vec-aa62b791af155ed985ea`), `uncertain` (`0.35`) | `bfabiszewski/libmobi` / `src/opf.c` @ `eafc415bc6067e72577f70d6dd5acbf057ce6e6f` (`ctx:17` = `file:1094`) | Same multi-statement provenance gap from calibration round 3. | Exact same guarded `mobi_build_opf_metadata()` allocation in `src/opf.c:1094-1098` as `alert-de6cbb46f71a`. |
| `alert-744263334e1a` | `cwe-476-calloc-no-null-check` (`CWE-476`) | `false_positive` | `bounded-safety-evidenced` (`vec-8b312f52e4822deafeeb`) -> `unresolved` (`vec-f499d883510f6127ea45`), `uncertain` (`0.35`) | `bfabiszewski/libmobi` / `src/opf.c` @ `eafc415bc6067e72577f70d6dd5acbf057ce6e6f` (`ctx:22` = `file:1099`) | Multi-statement span (`file:1099` to `x_meta` field deref at `ctx:76`), no columns, `source_sha256: null`. | `src/opf.c:1099-1103` checks `if (opf->metadata->x_meta == NULL) { ... return MOBI_MALLOC_FAILED; }`. |
| `alert-53248a9c9c90` | `cwe-476-calloc-no-null-check` (`CWE-476`) | `false_positive` | `bounded-safety-evidenced` (`vec-de7ba355acdc351b799b`) -> `unresolved` (`vec-0b7000a7b3f1ebc71378`), `uncertain` (`0.35`) | `heimdal` / `lib/gssapi/spnego/accept_sec_context.c` @ `f82cd2e4df74e95e61c5b9df5d2cb4b72b6586b3` (`ctx:190` = `file:658`) | Multi-statement span (`file:658-660`), no columns, `source_sha256: null`. | `accept_sec_context.c:658-660` guards the dereference with `if (name) { name->mech = ...; }` (missed by Semgrep rule exclusion). |
| `alert-b474de0eb007` | `cwe-476-malloc-no-null-check` (`CWE-476`) | `false_positive` | `bounded-safety-evidenced` (`vec-5f91dc614d6ff39cc190`, `likely`, `0.749`) -> `unresolved` (`vec-29414d9da383f88769a2`, `uncertain`, `0.35`) | `mhammond/pywin32` / `win32/src/PyACL.cpp` @ `07643ec47274ee98334c9495a25c892e48a18263` (`ctx:31` = `file:722`) | Multi-statement span (`file:722-728`), no columns, `source_sha256: null`; tier/score also dropped (`likely -> uncertain`). | `PyACL.cpp:722-728` has braceless `if (psacl_padded == NULL) return PyErr_Format(...);` before `psacl_padded->AclSize = required_size;`. |
| `alert-6a21830ae3c4` | `cwe-476-calloc-no-null-check` (`CWE-476`) | `true_positive` | `violation-supported` (`vec-ba977a05b1a74a97609a`) -> `unresolved` (`vec-c06d302e59f5e2e0263f`), `uncertain` (`0.35`) | `LibreDWG/libredwg` / `src/encode.c` @ `7a6d8ce22d2cce223ac98d4eeeee5243740d6c92` (`ctx:14` = `file:2426`) | Multi-statement span (`file:2426-2427`), no columns, `source_sha256: null`. | `src/encode.c:2426-2427` is a genuine unguarded NULL dereference: `_obj->HANDSEED = calloc(1, sizeof(Dwg_Object_Ref)); _obj->HANDSEED->absolute_ref = 0x72E;`. |

### Additional Changed Findings Across All 100 Reviewed Records & Unseen Collateral Impact

- **0 additional outcome changes** among the remaining 92 reviewed records (all 100 `evidenceContractId` and `evidenceSha256` values refreshed under Task 9 contract hashing).
- **14 non-outcome field/score/reason changes** among the remaining 92 reviewed records:
  - **3 unresolved Juliet CWE-476 records** (`alert-7e4b884aa177`, `alert-722b36e1182a`, `alert-24a14b3816c4`): `tier likely -> uncertain`, `score 0.7196 -> 0.35`, `missingEvidence` switched to `"sink anchor is missing: sink line was not read"`.
  - **7 unresolved `real_patch` CWE-476 records**: 4 dropped in advisory tier/score (`alert-dbe810d6268b`, `alert-39f5f0825a99` `0.7196 -> 0.35`; `alert-5997ada211ad`, `alert-f242993cddd7` `0.7696 -> 0.40`, `likely -> uncertain`) and 3 kept `uncertain` (`alert-2b66e58c4dd8`, `alert-29720b6bc5d9`, `alert-d1a14cb81d12`); all 7 switched `missingEvidence` to `"sink anchor is ambiguous: multi-line sink range with multiple statements requires column offsets"`.
  - **1 unresolved `cwe-787-pointer-increment-write` record** (`alert-9005362293a8`, `cJSON.c:52` multi-statement line `default: *ptr2++=*ptr; break;`): `missingEvidence` switched to `"sink anchor is ambiguous: multiple statements share the sink line, so column offsets are required"`.
  - **2 Juliet `unsupportedConstructs` normalizations (`-> []`, verdict/score preserved)**: `alert-2b42d19f582b` (`cwe-191-length-subtraction-as-size`, still `bounded-safety-evidenced`, `allocation-arithmetic`, `0.35`), `alert-6b70584244a1` (`bitwiseOnBoolean`, still `unresolved`).
  - **1 restored checkout (`freetype_freetype2-demos@4f36897cb8a9`)**: `alert-97127da3ef18` (`src/ftgrid.c`, `cwe-120-strcpy-unsafe`) went `contextIndexed: false -> true` (`indexedCheckouts: 62 -> 63`, `recordsWithCheckout: 90 -> 91`), refining `missingEvidence` to `"'p' has 7 declarations in the indexed workspace that disagree about extent or pointer depth"` while staying `unresolved`.
- **Unseen scan collateral impact (`unseen-c-v53-post12`)**:
  - `soundness:real` reported `verdictsNotReproduced = 7`, all in `toybox/toys/pending/lsof.c:252..258` (`rules.cwe-120-strcpy-unsafe`, `case S_IF...: strcpy(...); break;` multi-statement single lines lacking column offsets in the frozen scan).
  - Re-checking the 4 unseen `toybox` Semgrep CWE-476 `violation-supported` findings (`kconfig/lxdialog/menubox.c:70..73`, `scripts/kconfig.c:147..149`, `scripts/mkflags.c:107..109`, `scripts/mkflags.c:107..110`) against `buildVulnerabilityEvidenceContract` likewise withdraws all 4 to `unresolved` with `"sink anchor is ambiguous: multi-line sink range with multiple statements requires column offsets"`, confirming that all Semgrep CWE-476 rules cannot anchor under Task 9 unless focused onto a single dereference sink statement (unlike single-line Cppcheck `nullPointerOutOfMemory`).

### Acceptance Recommendation (For Independent Desktop Review)

- **Decision: HOLD (`COMPARE_EXIT=1` preserved; do NOT weaken `sinkAnchor` and do NOT silently override the STOP gate).**
- **Rationale & remediation path**:
  1. Task 9's single-statement `sinkAnchor` gate is working as designed on columnless / multi-statement spans, and none of the 8 reviewed withdrawals reflect a semantic safety/violation error (all 7 safety cases are genuinely guarded and the 1 violation is a real unguarded dereference).
  2. However, the systemic root cause affects **both** reviewed CWE-476 (`8` withdrawn + `7` unresolved) and unseen `toybox` (`4` CWE-476 Semgrep findings + `7` columnless single-line `lsof.c:252..258` `strcpy` findings): Semgrep's `cwe-476-*` patterns match across allocation-to-dereference multi-statement spans without focusing the reported span onto the dereference statement, while frozen historical JSONs lack column coordinates.
  3. **Recommendation to reviewer**: Keep the `0.36 -> 0.28` STOP gate active during Task 10-15 stabilization. After reviewing this evidence, either **(a) Fix at root cause (preferred)**: focus Semgrep CWE-476 rules onto the single dereference statement and re-capture column-bearing unseen scans before advancing the frozen baseline, **or (b) Formal reviewer baseline waiver**: explicitly sign off on excluding columnless multi-statement historical alerts and rebase `baseline.json` (`0.28`, `0` false judgments) once desktop review accepts the narrowed denominator.

---

## Task 11 Audit Coverage & Soundness Coverage Matrix (Checkpoint 2 — `codex/antigravity-audit-scale`)

- **Operator & harness extensions (`vulsdetector-extension/vulsdetector/scripts/audit_real_findings.cjs`)**:
  - Extended real-code adversarial perturbation beyond safety proofs to `violation-supported` findings across all active property packs, gating every operator strictly by `(pack, expectedOutcome, invalidatedPremise)` so evidence for one pack or outcome cannot satisfy another.
  - Added `--supplemental=<path>` (manifest `evaluation/real-code-audit-inputs.json`, strictly excluding synthetic/Juliet/fixture provenance and keeping supplemental denominators isolated from unseen 250-file scan denominators) and `--require-repos`.
  - Recorded 6 verified pinned real `phase0/repos` supplemental entries (`virglrenderer@a2f12a1b0f95`, `xorg_lib_libXtst@48d2656fa1dd`, `heimdal@f82cd2e4df74`, `bfabiszewski_libmobi@eafc415bc606`, `mhammond_pywin32@07643ec47274`).
- **Real soundness bug caught & fixed (`vulsdetector-extension/vulsdetector/src/nullDereference.ts`)**:
  - Live `null-value-to-unknown` perturbations on `toybox/scripts/mkflags.c` lines `100, 110, 140, 141` initially exposed 4 surviving refutations because `bySink` matched bare identifiers in pointer RHS expressions and `findSubjectAcquisition` fell back to a lone unrelated allocation (`blank = calloc(...)`) even when the sink dereferenced a different variable (`new->...`).
  - Tightened `bySink` to require `findDereference(sink, match[1], 0)` and blocked cross-variable lone-candidate fallback; added regression test in `scripts/null_dereference_test.cjs`.
- **Focused Task 11 checks run & verified**:
  - `npm run null-dereference:test` -> exit `0`
  - `npm run audit-real-inputs:test` -> exit `0` (`10/10`)
  - `npm run audit-real-operators:test` -> exit `0` (`8` unit checks + supplemental provenance rejection check)
  - `npm run soundness-coverage-matrix:test` -> exit `0` (`6/6`, verifying strict pack/outcome isolation, exit `0` only on full non-synthetic coverage, synthetic/Juliet rejection, and atomic failing receipt write)
  - `npm run soundness:real:supplemental -- --out=../../.codex-cloud-evidence/results/real-findings-audit.json` -> exit `0`: `310 held, 0 surviving refutation(s) over 310 perturbations of real code` (`verdicts not reproduced outside the scan: 14` = `7` `lsof.c:252..258` + `4` `toybox` Semgrep CWE-476 + `3` supplemental CWE-476 safety):
    - `extent-range:bounded-safety-evidenced`: `251` (`23 + 70 + 71 + 70 + 17`), `0` survived
    - `format-provenance:bounded-safety-evidenced`: `15`, `0` survived
    - `allocation-arithmetic:bounded-safety-evidenced`: `1`, `0` survived
    - `null-dereference:violation-supported`: `40`, `0` survived
    - `format-argument-type:violation-supported`: `3`, `0` survived
- **Coverage matrix receipt (`vulsdetector-extension/vulsdetector/evaluation/results/last-iteration/soundness-coverage-matrix.json`, exit `1` — genuine evidence gaps)**:
  - `5/11` required pack x outcome cells covered by real-code audit (`2/11` complete across all columns: `extent-range :: bounded-safety-evidenced` and `allocation-arithmetic :: bounded-safety-evidenced`), `0` survivors, `0` synthetic provenance leaks; declined classes (`pointer-lifetime :: bounded-safety-evidenced`, `unsupported :: *`) tracked separately; human validation column carries `closed — 95% upper bound on decisive error rate 16.1% (FINDINGS.md §6.2)`.
  - Exact missing/failing cells (`28` gaps):
    - `null-dereference :: bounded-safety-evidenced`: `realCode:lost-base-verdicts(3)` (`heimdal`, `libmobi`, `pywin32` multi-statement CWE-476 span rejected by `sinkAnchor` — `"sink anchor is ambiguous: column span covers multiple statements without isolating a single sink"`) and `human:gap-withdrawn-in-replay` (all 7 frozen reviewed records withdrawn in Task 10 replay).
    - `extent-range :: violation-supported`, `format-provenance :: violation-supported`, `format-argument-type :: bounded-safety-evidenced`, `allocation-arithmetic :: violation-supported`, `pointer-lifetime :: violation-supported`: `realCode:gap-missing-real-inputs` (`0` reproducible real findings in `unseen-c-v53-post12` or `phase0/repos`), `human:gap-unreviewed-cell`, and no adversarial `soundness_audit.cjs` violation operators/counter-fixtures yet (`fixture:unit-only-no-adversarial-audit`, `counter:unit-counter-only-no-adversarial-audit` or `gap-no-counter-fixtures`).
    - `format-provenance :: bounded-safety-evidenced`: `fixture:gap-no-adversarial-audit-operators` (`33` checked in `soundness-audit.json` are `not-applicable`, `0` held) and `human:gap-unreviewed-cell`.
    - `null-dereference :: violation-supported` and `format-argument-type :: violation-supported`: real code & human cells covered (`40/0s` with `11` reviewed; `3/0s` with `5` reviewed), but lack adversarial operators/counter-fixtures in `soundness_audit.cjs`.

---

## Task 15 Probe Declaration, Result Records & Large-Repository Measurement (Checkpoint 3 — `codex/antigravity-audit-scale`)

- **Probe governance & atomic runner (`vulsdetector-extension/vulsdetector/scripts/lib/probeRecord.cjs`)**:
  - Enforces schema v1 declarations (`schemaVersion: 1`, `probeId`, `populationDefinition`, `targetRevisions` with pinned 40-char commit SHA, `exclusions`, `proofPrerequisites`, `settings`, `threshold`, `onClear`, `onDecline`).
  - `assertDeclarationCommitted` rejects untracked or modified declarations relative to git `HEAD` and binds `declarationSha256`, `declarationGitCommit`, and `declarationGitBlob`.
  - Strictly isolates states `ship | decline | unavailable | failed`: only completed measurements below threshold enter `decline`; missing/non-qualifying targets enter `unavailable` with `selectionEvidence`; runtime errors/timeouts enter `failed` via `try/finally` atomic persistence (`error.measurement` retains partial telemetry when available).
- **Target selection & evaluator scaling (`scripts/select_large_repo_target.cjs`, `scripts/evaluate_external_repositories.cjs`, `scripts/run_large_repo_probe.cjs`)**:
  - Preserves evaluator default `MAX_FILES_PER_REPOSITORY = 250` whenever `--max-files` is omitted; adds explicit `--max-files=<N>`, `--repo=`, `--out=`, `--results-dir=`, `--failed-out=`, `--target-manifest=`, `--cppcheck-jobs=`, and `--scan-timeout-ms=`.
  - Captures per-repository & summary `discoveredFiles`, `eligibleFiles`, `excludedFiles`, `admittedFiles`, `deferredFiles`, `scannedFiles`, `skippedFiles`, `erroredFiles`, `unscannedFiles`, scanner versions (`node`, `semgrep`, `cppcheck`, `interval`, `lifetime`), `wallClockMs`, and memory with explicit byte units and scope (`parent Node.js process.resourceUsage().maxRSS * 1024 on Linux` + child scanner `POSIX RUSAGE_CHILDREN ru_maxrss * 1024`).
  - Pinned declaration committed at `evaluation/probes/large-repo-scan.declaration.json` (and reference schema fixture `evaluation/probes/probe-record.fixture.declaration.json`) prior to measurement; `micropython/micropython@v1.24.1` (`ecfdd5d6f9be971852003c2049600dc7b3e2a838`) cloned into gitignored `.vulsdetector-tmp/large-eval/micropython`.
- **Target screening & live cloud measurement result**:
  - Screened candidate checkouts cleanly out of Git: `systemd v256.8` had `2,252` eligible sources but failed `sourceDiscovery` completeness due to an upstream dangling packaging symlink (`mkosi.images/minimal-base/mkosi.extra/etc/os-release`); `postgres REL_17_2` (`2,069` eligible, `complete: true`) and `gtk 4.16.12` (`2,390` eligible, `complete: true`) exceeded the 10-minute cloud `run_command` ceiling during multi-batch Semgrep.
  - Executed committed probe `large-repo-scan-micropython-v1-24-1` against `micropython/micropython@ecfdd5d6f9be971852003c2049600dc7b3e2a838` (`2,052` discovered = `2,052` eligible, `0` excluded files, `7` excluded directories, `discoveryComplete: true`) with explicit `--max-files=10000`, `batchSize=250`, `cppcheckJobs=2`, and cloud safety cap `--scan-timeout-ms=510000`.
  - **Result receipt (`vulsdetector-extension/vulsdetector/evaluation/results/last-iteration/probes/large-repo-scan.results.json`, exit `1`)**: recorded **`status: "failed"`** (`errorCode: "SCAN_TIMEOUT"` inside Semgrep batch 8/9 after `7` completed batches / `1,750` files Semgrep-scanned; full scan requires >8.5m on the 2-vCPU cloud VM):
    - `discoveredFiles: 2052`, `eligibleFiles: 2052`, `excludedFiles: 0`, `admittedFiles: 2052`, `deferredFiles: 0`, `scannedFiles: 0`, `skippedFiles: 0`, `erroredFiles: 0`, `unscannedFiles: 2052`
    - `tools`: `node v24.22.3`, `semgrep 1.168.0`, `cppcheck Cppcheck 2.20.0`, `interval`, `lifetime`
    - `wallClockMs: 510762` (attempt runtime; full probe envelope `514660 ms`)
    - `memory` (`units: "bytes"`): `parentMaxRssBytes: 81928192`, `childScannerPeakRssBytes: 184737792` (`semgrep` child peak), `maxRssBytes: 184737792` (explicitly scoped to parent Node `ru_maxrss * 1024` + child `RUSAGE_CHILDREN ru_maxrss * 1024`).
- **Focused Task 15 checks verified**:
  - `npm run probe-record:test` -> exit `0` (`7/7`)
  - `npm run large-repo-scale:test` -> exit `0` (`8/8`)
