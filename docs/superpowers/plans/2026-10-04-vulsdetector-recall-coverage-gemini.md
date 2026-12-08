# VulsDetector Recall, Coverage and Parsing - Part B: Antigravity Gemini Flash Implementation Plan

> **For agentic workers:** Execute one bounded task at a time against the Sol-provided branch and frozen contracts. Use failing-then-passing tests and return evidence with the diff. Do not start product implementation until authorized; do not independently refactor the shared core.

**Goal:** Make scan coverage, configuration limitations and recovery results understandable and usable without changing scanner truth.

**Architecture:** Consume `ScanCampaign`, `CampaignCoverage`, `BuildProfile` and `AnalysisIssue` from Sol. Pure adapters create display/export/setup models; Sol wires them into the host and owns final integration. Antigravity's requested Gemini 3.8 Flash is the intended executor; verify the actual selected model in that environment before execution.

**Tech stack:** Existing TypeScript report renderers, VS Code webview, Node/CommonJS test scripts and current extension settings. No LLM/provider calls are needed for these tasks.

**Spec:** [Master design and contracts](D:/FYP/docs/superpowers/plans/2026-10-04-vulsdetector-recall-coverage-master.md). [Sol plan and dependency milestones](D:/FYP/docs/superpowers/plans/2026-10-04-vulsdetector-recall-coverage-sol.md).

## Global constraints and ownership

- Follow all master constraints, including keeping every alert visible and treating missing coverage as unknown.
- Do not modify rules, scanner invocations, parsing/CFG/alias algorithms, receipts, cache identities, certificates, Apply behavior or evaluation labels/thresholds.
- Do not edit `src/extension.ts`, `src/report/model.ts`, `src/findingTypes.ts`, `src/scanOutcome.ts`, `src/buildConfiguration.ts` or existing benchmark locks. Request minimal wiring from Sol in a separate note.
- Allowed production files: existing report renderers/client styles/view-model adapter portions assigned by Sol; new presentation/export/setup/configuration modules listed below. Sol owns the shared model and host integration.
- `package.json` settings subtree is editable only after Sol explicitly assigns it exclusively for G2. Do not change dependencies, scripts or engine flags outside that assignment.
- Prefer current source over old generated `out`/`dist`. Build before tests. Do not redefine shared contract types locally or fabricate successful outcomes to make fixtures pass.
- No automatic build, compiler install, project header generation, model request or upload from setup UI. Provide guidance and configuration controls only.
- Keep old review/plan files intact. Write Gemini completion notes to `task-evidence/recall-coverage-v3/gemini/` within the workspace at execution, not into the October 3 reports.
- Shell examples run from `D:/FYP/vulsdetector-extension/vulsdetector` and are prefixed `rtk`.

## Review focus

| Condition | Expected behavior | Task |
|---|---|---|
| Older report has no campaign | Display coverage unknown, not 0 scanned/fully read | G1/G3 |
| Disabled engine or discovery cap | Distinguish disabled from failed and disclose remaining scope | G1/G2 |
| Missing header/compiler/build profile | Explain specific capability and remedy without running a build | G4 |
| Narrow panel, keyboard disclosure, many coverage issues | Readable text, bounded render, stable navigation/focus | G1/G5 |
| Export/threat model with failed empty scan | Same coverage truth as UI, never “No vulnerabilities found” | G3 |

## G1: Show coverage consistently in both report panels

**Dependency:** Sol S2 complete and contract fixtures delivered. May run alongside Sol S3/S4; do not consume half-finished contracts.

**Files:** Create `src/report/coveragePresentation.ts`, `scripts/coverage_presentation_test.cjs`; modify `src/report/client/overview.ts`, `src/report/client/findingCard.ts`, `src/report/client/styles.css`, `src/reportRender.ts` only in coverage/metadata rendering, and assigned existing report tests. Shared model fields are supplied by Sol.

**Interfaces:** Export `buildCoveragePresentation(campaign: ScanCampaign | undefined): CoveragePresentation` from the new module. Define `CoveragePresentation` with `headline`, `status: 'complete'|'incomplete'|'unknown'`, numeric count rows, enabled/disabled engine labels, scope notes and per-file issue rows; it consumes `summarizeCampaignCoverage` and never recomputes scanner completeness. Export `renderCoveragePresentation(value: CoveragePresentation): string`; escape file/message text using existing safe render helpers.

- [ ] Write failing tests using Sol's `coverage_campaign.cjs`: one-file complete with 200 findings displays 1 file, not 0; one-file complete empty displays no findings from selected checks; failed empty displays incomplete; absent campaign displays `Analysis coverage is unknown for this report.` Exact copy for complete zero results: `No findings from the selected checks. This does not prove the project is free of bugs.`
- [ ] Add exact count tests for three files: one complete, one partial, one failed yields included 3/analyzed 2/complete 1/partial 1/failed 1/scopedComplete false. Multiple engines/configurations for one file do not multiply file count. Disabled CodeQL shows disabled, not failed or clean. Truncated discovery shows `Discovery stopped at the configured limit; additional files may not be listed.` without inventing their number.
- [ ] Render the same presentation in legacy and experimental overview panels. Show original/raw vs recovery mode and named configuration on expanded evidence; preserve existing scanner message/CWE/evidence strength. “Recovered” means a strategy read additional code; it must not imply all configurations or checks succeeded.
- [ ] Add a keyboard-operable coverage disclosure with a button, stable ID, `aria-expanded`, associated region and visible focus. Use text labels alongside color. Preserve open state on rerender and avoid changing existing virtual-list geometry logic. Show first 50 issue rows with explicit `Show more` batches of 50 and total known issue count; no hidden remainder presented as complete.
- [ ] Include URI/path escaping tests, non-ASCII names, very long diagnostics, mixed engine outcomes and partial scan with many retained findings. Do not truncate the accessible full issue message silently; allow wrapped detail text.
- [ ] Run `rtk npm run compile-tests`, `rtk proxy node scripts/coverage_presentation_test.cjs`, `rtk proxy node scripts/report_overview_test.cjs`, `rtk proxy node scripts/report_finding_card_test.cjs`, `rtk proxy node scripts/report_view_model_test.cjs`; require exit 0. Before edits, the targeted new regression should fail against current behavior.
- [ ] Commit G1 only; return allowed-file diff, screenshots if a host is available, test receipts and any shared wiring request. Sol reviews before proceeding.

**Done:** Coverage truth is understandable in both panels, including old/unknown reports.

## G2: Add explicit scope and recovery settings

**Dependency:** S2 and S3 contract freeze. Sol assigns the exact `package.json` settings subtree before mutation.

**Files:** Create `src/analysisSettings.ts`, `scripts/analysis_settings_test.cjs`; modify only assigned configuration properties in `package.json`; document settings in the new setup guide created by G4.

**Interfaces:** Export `readAnalysisSettings(config: ReadonlyConfig): AnalysisSettings`. Define `ReadonlyConfig` as `{ get<T>(key: string, fallback: T): T }`; `AnalysisSettings` contains scope/profile/recovery budgets described below. No import of a runtime `vscode` module in this pure adapter. Sol consumes it in discovery/recovery/build-profile wrappers.

Define the exact adapter result as `{ includePatterns: string[]; excludePatterns: string[]; sourceAdmissionLimit: number; compileDatabasePaths: string[]; configurationIds: string[]; recoveryMode: 'off'|'project'|'save'; perFileTimeoutMs: number; totalTimeoutMs: number; concurrency: number; issues: AnalysisIssue[] }`. Property names differ from contributed-setting prefixes only as shown; do not invent nested result shapes. Sol S2 supplies the canonical default exclusion patterns, covering both current directory exclusions and current test/demo filtering, as an exported constant; G2 reuses it rather than approximating the current policy.

Proposed new settings, reviewed/frozen by Sol before implementation:

| Setting under `vulsdetector.` | Type/default | Meaning |
|---|---|---|
| `analysis.includePatterns` | string[], `['**/*.{c,cc,cpp,cxx,h,hh,hpp,hxx}']` | Requested local source scope |
| `analysis.excludePatterns` | string[], initially existing exclusions | Explicit exclusions shown in report; do not widen scope silently |
| `analysis.sourceAdmissionLimit` | integer, 0 | 0 means no configured source admission cap; limited runs disclose deferred files |
| `analysis.compileDatabasePaths` | string[], [] | Explicit compile database locations; paths relative to the owning workspace root |
| `analysis.configurationIds` | string[], [] | Empty means Sol's disclosed default profile selection; not all configurations |
| `parseRecovery.mode` | enum `off`/`project`/`save`, `project` | Project means explicit file/repo command recovery; save is opt-in; never recovery on each keystroke |
| `parseRecovery.perFileTimeoutMs` | integer, 30000 | Budget 1000-120000 ms |
| `parseRecovery.totalTimeoutMs` | integer, 120000 | Budget 1000-600000 ms |
| `parseRecovery.concurrency` | integer, 2 | Range 1-4 |

Use resource-scoped settings for each workspace root; apply explicit per-root configuration in multi-root projects. Do not add an “enable full accuracy” switch. Initial cache/output limits remain Sol-owned constants/configuration, not additional user settings unless measured need justifies them.

- [ ] Write red tests for exact defaults, valid overrides, malformed arrays/enums, negative/noninteger limits, timeout ranges, independent workspace-root configs and incompatible values. Validate settings into documented defaults/clamps and return issue codes; do not silently mutate saved settings.
- [ ] Implement the pure adapter and manifest descriptions. Existing enabled scanner flags retain their meanings. Unknown or inconsistent profile IDs become actionable setup issues, not an implicit fallback claimed as the selected configuration.
- [ ] Keep initial exclude defaults compatible with the current scan, but show them explicitly and let users include tests/examples/vendor intentionally. Sol owns discovery policy and canonicalization, including source limit/discovery completeness. Gemini only reads/validates config.
- [ ] Run `rtk npm run compile-tests`, `rtk proxy node scripts/analysis_settings_test.cjs`; require exit 0. Validate `package.json` parses and contributed settings match adapter keys/defaults. Do not edit dependency/model/network settings.
- [ ] Commit G2 and send Sol the exact new settings block plus adapter export signature for integration. Sol confirms resource-scoped reads and wiring in S5.

**Done:** Users can choose scope/build/recovery budgets without misleading capability claims.

## G3: Keep exported reports and threat-model coverage consistent

**Dependency:** G1 and S2/S4 outputs. Sol owns host orchestration and the empty-scan decision.

**Files:** Create `src/coverageExport.ts`, `scripts/coverage_export_test.cjs`; modify `src/findingExport.ts` and `src/explanationText.ts` only in coverage sections/metadata adapters, plus assigned existing export tests. Do not modify the host command callback independently.

**Interfaces:** Export `coverageToExport(campaign: ScanCampaign | undefined): CoverageExportRecord` and `renderCoverageMarkdown(record: CoverageExportRecord): string`. `CoverageExportRecord` includes `schemaVersion:1`, status, exact master counts, discovery/configuration scope, known issues and engine outcome rows; unknown input yields unknown fields, not invented zero success. Export `buildThreatModelCoverageNotes(campaign: ScanCampaign | undefined): string` from `src/coverageExport.ts` for Sol host integration.

- [ ] Red tests for complete empty, failed empty, partial with findings, zero selected files, disabled engines, truncated discovery, unknown old reports and mixed configurations. UI and export count/status values must match the same `CoveragePresentation`/master summarizer for identical campaigns.
- [ ] Add JSON coverage/schema/provenance to exports; add a Markdown coverage section and a separate coverage CSV with file/engine/config/state/source mode/issue codes. Keep existing finding CSV columns backward compatible; do not duplicate a finding once per issue. Full issues remain available in export even when UI paginates them.
- [ ] Label complete empty only with the approved selected-checks wording. For incomplete or unknown campaigns, render the actual limitation before any candidate totals. Counts are not exploitability, recall or a threat-model conclusion.
- [ ] Add `buildThreatModelCoverageNotes` without invoking any provider. Host wiring request to Sol: replace the existing failed-empty early return with `canReportNoFindings` and a coverage-only result/warning path. A complete empty vulnerability scan does not decide whether an architectural threat model is needed.
- [ ] Generated threat-model prose must not invent components/trust boundaries from CWE counts; show scanner scope and clearly separate supplied project context from inferred suggestions. Preserve existing strict privacy/provider checks; no changes to request destinations/context collection here.
- [ ] Run `rtk npm run compile-tests`, `rtk proxy node scripts/coverage_export_test.cjs`, `rtk proxy node scripts/finding_export_test.cjs`; require exit 0. Add a host integration case to Sol's S5 wiring request: failed 0-finding scan cannot emit `No vulnerabilities found. Threat model not needed.`
- [ ] Commit G3; return a sample JSON/Markdown/CSV set built from fixture campaigns and the exact host wiring request. Do not create an externally shared threat model.

**Done:** Exported artifacts preserve the same incomplete/unknown truth as the live report.

## G4: Provide setup guidance for build-aware analysis

**Dependency:** S3 frozen issue codes/profile schema and G2 adapter. No automatic build execution.

**Files:** Create `src/setupAnalysisGuidance.ts`, `scripts/setup_analysis_guidance_test.cjs`, `docs/BUILD_AWARE_ANALYSIS.md`; append a concise link/feature boundary to `README.md` only after Sol assigns that portion. `checkSetup` host wiring remains Sol-owned.

**Interfaces:** Export `buildAnalysisSetupGuidance(profiles: BuildProfile[], issues: AnalysisIssue[]): SetupGuidance[]`; `SetupGuidance` fields are code, severity, plain-language message, next action text and optional existing documentation link. No command execution callback. Preserve raw scanning availability independently of compiler/deep-engine readiness.

- [ ] Write red tests for no database, database present but no matching file, missing generated header, unsupported compiler/driver, missing Clang, unknown response-file dependency, multiple profiles and untrusted workspace. Each must produce a specific remedy, never generic “fully configured” success.
- [ ] Implement plain-language diagnostics: `Basic scanning is available. Build-aware analysis is unavailable because ...` with exact known reason. Treat fallback compiler flags as fallback, not project settings. Do not show missing CodeQL as a requirement to use Semgrep.
- [ ] Guide users to their build system's compilation database generation and explicit database-path setting. For CMake, document generation in the user's build directory with the supported compilation-database option after checking official versioned docs. Commands are examples for the user, not automatically executed actions; no compiler/toolchain/project installation from the setup adapter.
- [ ] Explain missing generated headers: generate them through the project's normal documented build/configuration, then rescan. Do not recommend inventing header contents, copying templates blindly, editing source to please the scanner or replacing the project's compiler.
- [ ] Document raw vs selected-configuration preprocessing, how a macro expansion maps to original source, why some branches/dependencies remain unknown, and how to export a local coverage report without uploading code. Include platform-specific GCC/Clang vs MSVC limitations as Sol actually supports them.
- [ ] Run `rtk npm run compile-tests`, `rtk proxy node scripts/setup_analysis_guidance_test.cjs`; require exit 0. Return the pure adapter and a small `checkSetup` integration snippet/request; Sol applies it after review.
- [ ] Commit G4 and evidence. Any unverified API/build-system syntax must be checked against official pinned documentation before adding it to the guide.

**Done:** A user can diagnose incomplete build context while continuing basic scanning.

## G5: Validate UI usability, documentation and packaged resources

**Dependency:** Sol has wired G1-G4; Gemini receives that integrated branch/ref. Coordinate exclusive screen ownership with Sol. Do not control another agent's window concurrently.

**Files:** Create `scripts/coverage_ui_contract_test.cjs`; add focused existing renderer/client tests if necessary. Write a new completion note and screenshots under `D:/FYP/task-evidence/recall-coverage-v3/gemini/`. Sol owns release script changes and final accuracy evaluation.

- [ ] Write contract regression assertions that both panels render coverage states/counts/copy consistently and malicious file/message text is escaped. Legacy model without campaign is unknown. Link every setup issue code to a defined message; missing mapping fails the test rather than showing undefined text.
- [ ] Run `rtk npm run compile-tests`, `rtk proxy node scripts/coverage_ui_contract_test.cjs`, `rtk proxy node scripts/report_overview_test.cjs`, `rtk proxy node scripts/report_worklist_test.cjs`, `rtk proxy node scripts/report_client_wiring_test.cjs` after its required bundled compile. Require exit 0 and retain concise failure output if a gate fails.
- [ ] Use actual isolated VS Code Extension Development Host fixtures supplied by Sol. Confirm 1-file/200-alert counts, empty complete and empty failed differences, partial parse warning with retained findings, discovery-limit notice, disabled engines, unknown old reports and build-profile limitations. Do not install into the normal user profile.
- [ ] Test keyboard-only coverage disclosure, visible focus, narrow panel wrapping, 150 issue rows with accessible Show more, hide/show reconstruction and two expanded cards scrolled out/back. Screenshot each distinct problematic state and record steps. If screen tools cannot expose focus state, label that unverified; do not mark it passed from renderer tests.
- [ ] Verify both panels and export output agree. Trigger no Explain/Apply/network/model/CodeQL action solely to test coverage copy. Sol separately owns real scanner/deep-engine smoke tests and repair guards.
- [ ] Inspect the packaged temporary VSIX resources provided by Sol: report client JS/CSS, rules and new runtime modules available; source-only imports do not leave missing assets. Record the package/bundle hashes and clean-profile screenshots. Compilation/packaging is not accuracy proof.
- [ ] Review docs against actual supported behavior; remove unsupported claims and stale “41 rules/61% files” universal statements. Preserve historical benchmark documents; qualify them through new documentation rather than rewriting their measured results.
- [ ] Return reviewable commits, allowed-file list, test exits, screenshots, remaining limitations and a host wiring checklist. Do not open the final benchmark, alter numeric release gates or publish/merge the release.

**Done:** Sol has bounded, tested UI/setup work and candid acceptance evidence for S8.

## Ready-to-use Antigravity handoff prompt

Use this only after Sol S2/S3 contracts and the branch reference are available. Sol fills the branch/ref and fixture paths in the actual handoff; no message has been sent by this planning task.

> Implement Part B of the VulsDetector recall/coverage/parsing plan using the requested Gemini 3.8 Flash model if available in this Antigravity environment. Read the master design and the Gemini plan first. Work from the Sol-provided branch/reference and preserve all existing changes. Start with G1 only, run its failing-then-passing tests, and return its diff and evidence for review before G2. Follow the exact shared ScanCampaign/BuildProfile interfaces; do not edit scanner logic, parsing/recovery semantics, rules, verification/Apply, benchmarks, or Sol-owned shared files. If a contract or fixture is missing, report that precise dependency instead of inventing it. Add plain-language coverage presentation, then settings/export/setup tasks in their dependency order. Keep source local and make no provider/model requests from the extension. Send a minimal wiring request for host changes to Sol. Return actual test results and clearly labeled UI limitations; do not claim better recall from passing UI tests.

## Completion receipt required from Gemini

| Field | Required content |
|---|---|
| Base | Exact Sol branch/ref and contract hashes |
| Changes | Task IDs, commit SHAs and permitted files changed |
| Validation | Commands, versions, exit codes and relevant outputs |
| UI | Fixture IDs, panel mode, screenshot paths and observed behavior |
| Wiring | Exact pending host/model integration requests for Sol |
| Limitations | Unsupported/unverified states, with no assumed passes |

Gemini completion does not approve a release. Sol independently reviews the work and executes S8.
