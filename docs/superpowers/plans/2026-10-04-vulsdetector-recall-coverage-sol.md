# VulsDetector Recall, Coverage and Parsing - Part A: Sol Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL for Codex execution: `superpowers:executing-plans`, or `superpowers:subagent-driven-development` only if the user selects delegation. Execute checkboxes task by task; this document is not authorization to start implementation.

**Goal:** Improve detection and parser coverage through trustworthy scanner outcomes, project build profiles, mapped recovery and bounded structural analysis.

**Architecture:** Sol implements the shared core and owns integration/accuracy gates. Preserve fast scanning, add project-mode capability, and route every result through immutable receipts and explicit coverage. Gemini consumes frozen serializable outputs and does not own semantic decisions.

**Tech stack:** Current TypeScript extension, Node/CommonJS tests, Semgrep, Clang/GCC, existing Cppcheck/CodeQL.

**Spec:** [Master design, contracts and constraints](D:/FYP/docs/superpowers/plans/2026-10-04-vulsdetector-recall-coverage-master.md). Read it first; its exact definitions apply to every task.

## File responsibility map

Paths below are relative to `D:/FYP/vulsdetector-extension/vulsdetector`. Existing files are named explicitly; files marked Create are proposed.

| File | Responsibility |
|---|---|
| Create `src/scanOutcome.ts` | Shared campaign/coverage contracts and pure summarization |
| Create `src/sourceDiscovery.ts` | Canonical inventory and explicit exclusions/deferred discovery |
| Create `src/semgrepOutcome.ts` | Normalize scanner JSON, errors, skips and expected file outcomes |
| Create `src/buildConfiguration.ts` | Safe compile database resolution and normalized analysis profiles |
| Create `src/recoveryCoordinator.ts` | Recovery strategies, coverage/provenance and finding union |
| Create `src/scanSnapshot.ts` | Immutable text/config/dependency receipts and publication checks |
| Create `src/structuralAnalysis.ts` | Compiler-derived identities and bounded control-flow analysis |
| Create `src/recallEvaluation.ts` | Stable campaign comparison and miss taxonomy |
| Modify `src/compilerFacts.ts`, `src/parseRecovery.ts` | Reuse new build profiles and preserve recovery mapping |
| Modify `src/functionSummaries.ts`, `src/workspaceContext.ts`, `src/callerCapacity.ts` | Identity-aware summaries and structural extent/lifetime propagation |
| Modify `src/extension.ts` | Thin scan/diagnostic/report/verification integration |
| Modify `src/findingTypes.ts`, `src/report/model.ts` | Optional provenance, explicit campaign and compatibility adapter |
| Modify `src/liveScanCoordinator.ts`, `src/persistentScanManager.ts`, `src/semgrepLspWorker.ts` | Lifecycle/snapshot integration |
| Modify `rules/vulsdetector-semgrep-rules-v2.yaml` | Only development-backed targeted rule fixes |
| Modify existing evaluator scripts; Create campaign scripts/tests | Product parity and fresh immutable evaluation outputs |

Do not extract unrelated orchestration or rewrite the whole extension as a prerequisite. Move only responsibilities introduced by this plan. Existing exports continue through wrappers until their callers migrate.

## S1: Freeze the baseline and classify missed bugs

**Files:** Create `src/recallEvaluation.ts`, `scripts/recall_evaluation_test.cjs`, `scripts/evaluate_recall_coverage.cjs`; create `evaluation/recall-coverage-v3/{manifest.json,baseline-lock.json,README.md}` at execution. Read existing `scripts/evaluate_public_fix_benchmark.cjs`, `scripts/evaluate_external_repositories.cjs`, `scripts/evaluate_juliet.cjs` and their lock policy; preserve their existing outputs.

**Interfaces:** Export `classifyDetection(caseRecord: RecallCase, observations: DetectionObservation[], coverage: CampaignCoverage): CaseDetection`; define those types in `src/recallEvaluation.ts`. `RecallCase` includes project/revision/source hash, independently labeled vulnerable/safe status, CWE, source file and origin line intervals. `DetectionObservation` includes engine/rule, canonical source span, configuration and provenance. `CaseDetection` includes compatible origin-region hit, function-only hit and unresolved miss category; never auto-label truth from scanner output. Export `compareCampaigns(baseline: EvaluationRun, candidate: EvaluationRun): EvaluationComparison` with paired-case denominators and per-project changes.

Miss taxonomy: excluded/discovery gap, total parse failure, partial relevant region, missing build input, rule-pattern gap, unavailable cross-function context, unavailable path/type/alias support, scanner failure, unknown. More than one cause may apply; record primary cause plus supporting evidence. A compatible alert elsewhere in a large function is not an origin hit.

- [ ] Write red tests for origin vs unrelated same-function alerts, incomplete-coverage misses, safe negatives, duplicate scanner observations, zero denominators and mismatched case manifests.
- [ ] Run `rtk proxy node scripts/recall_evaluation_test.cjs`; expect failure before implementation. Implement classification/comparison; compile with `rtk npm run compile-tests`, rerun, require exit 0.
- [ ] Assemble fresh project-separated groups: development at least 40 vulnerable/40 reviewed safe cases across at least 3 projects; tuning validation at least 20/20 across 2 different projects; final at least 40/40 across 3 further projects. Deduplicate shared code ancestry/templates/CVEs across groups. If unavailable, report the shortfall and do not claim final generalization.
- [ ] Include macros/conditional branches, same-function bugs, two- and three-hop calls, struct members, lifetime aliases, arithmetic and safe counterparts. Use actual upstream translation units and pinned build configuration, not only isolated function slices. Review labels before scanning; keep arbitrary unrelated alerts out of the denominator until independently labeled.
- [ ] Record source/rule/tool hashes, build profiles, exact included files and wall times. Run raw current implementation once on every group before changes; final outcomes remain sealed to implementers. Prefer a user-controlled/blind final evaluator; a lock file alone cannot create blinding. If Sol can see final outcomes, disclose that and do not tune against them.
- [ ] Preserve existing historical frozen partitions. Lock the master plan's numerical gates, exact observations counted and paired baseline before tuning. Generate the final report only at S8.
- [ ] Commit only S1 changes and baseline manifest in an isolated implementation branch. Deliver the manifest and miss taxonomy to S2/S6/S7.

**Done:** A repeatable baseline with independent truth and clearly separated parser coverage/recall, not a reinterpreted alert count. Baseline runs are measurements, not product improvements.

## S2: Implement outcomes, inventory and the shared contract

**Files:** Create `src/scanOutcome.ts`, `src/sourceDiscovery.ts`, `src/semgrepOutcome.ts`, `scripts/scan_outcome_test.cjs`, `scripts/source_discovery_test.cjs`, `scripts/semgrep_outcome_test.cjs`; modify `src/semgrepRuleFiles.ts`, `src/report/model.ts`, `src/findingTypes.ts`, `src/extension.ts`.

**Interfaces:** Implement all master schema exports. Export `normalizeSemgrepOutcome(raw: unknown, expectedFiles: string[], receiptFor: (file: string) => ScanReceipt): EngineFileOutcome[]`. Export `discoverSources(roots: string[], options: DiscoveryOptions, signal: AbortSignal): Promise<DiscoveryManifest>`; `DiscoveryOptions` specifies include/exclude patterns, optional source admission limit and local path identity policy. Export `makeCoverageFixture(kind: 'complete' | 'partial' | 'failed' | 'unknown' | 'truncated' | 'mixed'): ScanCampaign` from a new test-only `scripts/fixtures/coverage_campaign.cjs` for Gemini.

Export `DEFAULT_ANALYSIS_EXCLUDE_PATTERNS: readonly string[]` from `src/sourceDiscovery.ts`, derived from the existing directory/test/demo exclusion policy and pinned by compatibility tests. An analysis admission limit must not shrink `DiscoveryManifest.includedFiles`; the orchestrator gives deferred included files skipped outcomes. Sol defines the corresponding engine/configuration matrix and stable issue codes before freezing the fixture contract.

- [ ] Write red fixtures for valid empty complete JSON, partial parse with findings, total parse, rule timeout, internal error, invalid JSON, missing result paths, skipped targets and absent expected files. Errors with no attributable file conservatively affect the whole expected batch. Pin the installed Semgrep output version; accept forward-compatible unknown errors as incomplete rather than dropping them.
- [ ] Write discovery tests for 2,001 eligible files, exclusions before admission, Unicode/whitespace paths, multiple roots, symlinks, duplicate paths, inaccessible directories, cancellation and virtual URI rejection. Avoid a hardcoded first-2,000 subset; optional admission limits create skipped/deferred outcomes while inventory remains explicit. If discovery itself is capped, set `discoveryComplete=false` without inventing the undiscovered count.
- [ ] Implement pure normalization/summarization. Required invariants: missing coverage is unknown; findings survive failure; each expected engine/config/file has one terminal outcome; disabled engines do not imply failure; source inventory is not inflated by engine/config multiplicity. Assert the master worst-state ordering with exact fixture counts.
- [ ] Run `rtk npm run compile-tests`, then `rtk proxy node scripts/scan_outcome_test.cjs`, `rtk proxy node scripts/source_discovery_test.cjs`, `rtk proxy node scripts/semgrep_outcome_test.cjs` and `rtk proxy node scripts/parse_error_surfacing_test.cjs`; require exit 0. Red tests must fail on the pre-change implementation.
- [ ] Wire repository and single-file scans to campaigns while preserving finding arrays for old consumers through explicit adapters. Keep legacy historical reports readable; absent legacy fields map to unknown, not complete. Wire Cppcheck/CodeQL failures into the same outcome contract even before deep analysis changes.
- [ ] Add `ScanSummary.campaign?: ScanCampaign` as a migration field; new scan paths must always provide it. `buildReportModel` derives coverage via the new summarizer and exposes legacy coverage only as a compatibility view. Define unknown-copy fixture for older cache/report input. Gemini does not edit this model.
- [ ] Commit S2; hand Gemini G1/G2 an exact branch/ref, shared contract exports, fixture module and serialized example campaigns. Freeze names/types before parallel work.

**Done:** No raw empty array can prove complete analysis; all paths expose scope truth.

## S3: Resolve safe, exact build configurations

**Files:** Create `src/buildConfiguration.ts`, `scripts/build_configuration_test.cjs`, `scripts/fixtures/build-config/`; modify `src/compilerFacts.ts`, `src/parseRecovery.ts`. Integrate the setup adapter produced by Gemini G4 later, not now.

**Interfaces:** Define `BuildProfile` with `id`, `file`, `compiler`, `driver: 'clang'|'gcc'|'clang-cl'|'msvc'|'unsupported'`, `cwd`, `analysisArgs`, `origin: 'database'|'explicit'|'fallback'`, `databaseSha256?`, `dependencyState`, `issues`. Export `resolveBuildProfiles(file: string, options: BuildOptions): Promise<BuildProfile[]>`; `BuildOptions` contains roots, explicitly configured database paths, named selected configuration IDs and Workspace Trust state. Export `prepareAnalysisInvocation(profile: BuildProfile, mode: 'preprocess'|'syntax'|'ast'): AnalysisInvocation | AnalysisIssue`; invocation is executable/args/cwd only, never a shell command. Preserve `compileCommandForFile` as a documented first-profile compatibility wrapper until its callers migrate.

- [ ] Red tests: database in `build/`, explicit absolute/relative paths, multiple matching entries, `arguments` preference over `command`, Windows quoted spaces, GCC/Clang flags, clang-cl/MSVC driver differences, response-file boundaries, malformed entries and missing compiler. Read actual version-pinned tool docs before implementing driver transformations.
- [ ] Separate compilation context from output/build flags. Do not discard every `-o...` token blindly; an unrelated flag beginning with those characters must survive. Strip object/dependency output flags precisely and reject unsupported plugin/loading/build actions. Do not execute `env`, shell wrappers or compound commands; only resolve configured allowlisted compiler/cache wrappers with explicit argument handling.
- [ ] Resolve relative include/forced-include paths against entry directory; preserve target, language, standard, macro definitions, undefines and sysroot. Accept explicit profile selection; default to one selected build configuration and disclose others, never silently choose the first as universal coverage. No automatic matrix expansion beyond selected profiles.
- [ ] Track response-file/forced-header/generated-header hashes; missing dependency gives unknown/incomplete profile. Do not copy a `.prebuilt` template into a project automatically or guess header contents. Offer a setup issue that Gemini displays.
- [ ] Handle C vs C++ `.h` using owning translation-unit/profile context. Direct ambiguous header preprocessing stays unknown. If a driver is unsupported/missing, retain raw scanning and report the capability limitation; do not pass GCC flags to MSVC.
- [ ] Run `rtk npm run compile-tests`, `rtk proxy node scripts/build_configuration_test.cjs`, `rtk proxy node scripts/compiler_facts_test.cjs`, `rtk proxy node scripts/preprocess_slice_test.cjs`; require exit 0. Add real installed-driver smoke probes with exit/version receipts; label unavailable variants skipped rather than passing.
- [ ] Commit; freeze `BuildProfile` and setup-health issue codes for Gemini G2/G4.

**Done:** A reproducible analysis invocation matching the chosen project build, with explicit unsupported cases.

## S4: Recover partial files and merge observations correctly

**Files:** Create `src/recoveryCoordinator.ts`, `scripts/recovery_coordinator_test.cjs`, `scripts/fixtures/parse-recovery/`; modify `src/parseRecovery.ts`, `src/semgrepRuleFiles.ts`, recovery wrappers in `src/extension.ts`, `src/findingTypes.ts`.

**Interfaces:** Define `RecoveryOptions` with selected build profiles, per-file/total deadlines and signal. Export `recoverFile(raw: EngineFileOutcome, options: RecoveryOptions): Promise<RecoveryResult>` where result contains `outcomes: EngineFileOutcome[]`, `findings: Finding[]` and strategy diagnostics. Export `mergeRecoveredFindings(raw: Finding[], recovered: RecoveryObservation[]): Finding[]`; `RecoveryObservation` includes finding, configuration, strategy, original source span and mapping confidence. Add optional `Finding.analysisProvenance` records; keep scanner CWE/rule/engine unchanged.

- [ ] Red tests: partial file with a missed multi-statement region; total failure; zero findings but still partial after retry; raw and rewritten strategies each finding different bugs; duplicate same occurrence; two same-rule occurrences on one line; generated macro-expanded code; header-only matches; CRLF; empty output; invalid line markers; identifiers colliding with rewrite names.
- [ ] Attempt recovery for partial and total parse issues, not arbitrary unrelated scanner errors. Preserve raw candidates throughout. Do not call a retry complete if its own parse errors remain. Keep recovery state per strategy/configuration; a successful configured preprocess run cannot erase raw coverage limitations in unselected branches.
- [ ] Use real preprocessor line markers to map original file locations. Preserve unmapped/internal observations as issues, without editor findings. Never join disjoint extracted source regions into a fake control-flow sequence; retain boundaries/translation-unit context and filter mapped findings to owned source. Restrict macro invocation mapping to an explicit original expansion range; uncertain attribution is unavailable.
- [ ] Union distinct observations rather than taking the largest array. Deduplicate by canonical engine/rule/file/configuration/occurrence identity plus source span and available match identity; do not use report cluster/finding fingerprint alone because it can collapse repeated occurrences. Preserve multiple provenance records on duplicates. Distinct configurations remain distinct evidence even if displayed as one grouped candidate.
- [ ] For identifier rewriting, tokenize C literals/comments; generate names proven not to collide, preserve a reverse identifier map for evidence, and restrict to C profiles. Never infer C from `.h` extension alone. Test that recovered evidence still names the original identifiers.
- [ ] Initial project-mode budgets: per-file recovery 30 seconds, campaign recovery 120 seconds, concurrency 2, maximum recovery source/output 16 MiB per attempt. Exceeding a budget yields partial/skipped/failed outcomes as appropriate; it never discards raw findings. These are proposed configurable defaults, frozen for performance comparisons; no recovery during typing.
- [ ] Run `rtk npm run compile-tests`, `rtk proxy node scripts/recovery_coordinator_test.cjs`, `rtk proxy node scripts/cxx_keyword_rename_test.cjs`, `rtk proxy node scripts/preprocess_slice_test.cjs`, `rtk proxy node scripts/parse_error_surfacing_test.cjs`; require exit 0. Use real compiler/Semgrep fixture integration where installed, with output/version receipts.
- [ ] Commit and deliver recovery provenance examples to Gemini G1/G3. Re-run only the development parsing arm; do not open final evaluation.

**Done:** More usable candidates with accurate original locations and no inflated completeness.

## S5: Integrate snapshots, lifecycle and bounded caching

**Files:** Create `src/scanSnapshot.ts`, `scripts/scan_snapshot_test.cjs`, `scripts/scan_pipeline_integration_test.cjs`; modify `src/liveScanCoordinator.ts`, `src/persistentScanManager.ts`, `src/semgrepLspWorker.ts`, `src/compilerFacts.ts`, `src/extension.ts` and appropriate existing lifecycle tests.

**Interfaces:** Export `captureScanReceipt(input: SnapshotInput): ScanReceipt` and `isReceiptCurrent(receipt: ScanReceipt, current: SnapshotInput): boolean`. `SnapshotInput` includes URI, exact captured text, optional document version, selected profile, rules/tool identities and dependency hashes. Export `runProjectAnalysis(request: ProjectAnalysisRequest): Promise<ScanCampaign>` from `src/recoveryCoordinator.ts`; request contains scan ID assigned at admission, discovery, immutable sources/receipts, enabled engines, profiles, options and signal. Reporting/adjudication consumes the same captured source, never a later document read.

- [ ] Red tests: save then unsaved edit, rapid saves, older slow manual scan, disk/header/rule/profile change, close/deactivate, worker initialization timeout and cancellation between process creation and ownership transfer. Expected: stale results do not publish/cache; known diagnostics remain stale/incomplete until current replacement; failed startup leaves zero child processes.
- [ ] Bind all manual/live scans to admission-time generation and immutable source receipts. Recover captured snapshots under verified dependency/profile context; recheck receipts before publication. Do not clear a newer instant-secret result when an older full scan finishes.
- [ ] Worker factory owns child from spawn through readiness; dispose on failed initialize/startup-idle. Disposed/cancelled manager never launches CLI fallback. Distinguish requested cancellation from crash/timeout failures. Await or observe process-tree termination and temporary cleanup.
- [ ] Cache parser/compiler/summary results using source, transitive known dependencies, rules, build profile, tool version and analysis version. Only reuse complete/current entries; unknown dependencies are non-reusable. Proposed memory cache limit: 128 entries and 32 MiB, LRU eviction; no source text persisted by default. Bound concurrent requests and avoid synchronous large writes on the extension host.
- [ ] Integrate campaign adapters for file/repo/live scans. Live persistent protocol output lacking complete file/version coverage must be unknown/partial; an empty diagnostic notification alone is not full-analysis evidence.
- [ ] Repair boundary: all originating-rule and regression verification must consume explicit complete outcomes and exact receipts. Semgrep certification must bind the verified source/config, not reread new identity at issuance. Compare regression occurrence identities, not rule-ID sets. Do not introduce new auto-Apply routes. Keep new engine Apply disabled until a guarded host transaction and engine-specific replay exist; baseline Problems quick-fix bypass from review F01 must be addressed in the repair workstream before asserting certified safety.
- [ ] Run `rtk npm run compile-tests`, `rtk proxy node scripts/scan_snapshot_test.cjs`, `rtk proxy node scripts/scan_pipeline_integration_test.cjs`, `rtk proxy node scripts/live_scan_test.cjs`, `rtk proxy node scripts/persistent_scan_manager_test.cjs`, `rtk proxy node scripts/semgrep_lsp_failure_test.cjs`, `rtk proxy node scripts/live_diagnostics_test.cjs`, `rtk proxy node scripts/repair_certification_test.cjs`; require exit 0. Capture process cleanup and current-source integration receipts.
- [ ] Commit; send Gemini actual campaigns only, not instructions to reinterpret scanner truth.

**Done:** Recovery/analysis cannot become stale evidence, a hidden failed scan, or unsafe repair permission.

## S6: Improve structural detection across functions

**Files:** Create `src/structuralAnalysis.ts`, `scripts/structural_analysis_test.cjs`, `scripts/fixtures/structural-recall/`; modify `src/compilerFacts.ts`, `src/functionSummaries.ts`, `src/workspaceContext.ts`, `src/callerCapacity.ts`, and Sol-owned host integration.

**Interfaces:** Define `FunctionIdentity` from compiler declaration identity, canonical file, linkage and configuration; do not key globally by plain function name. Define `StructuralOptions` with maximum summary iterations (8), call depth (3), path states/function (64), and signal. Export `analyzeStructuralSources(sources: StructuralSource[], profiles: BuildProfile[], options: StructuralOptions): Promise<{ findings: Finding[]; outcomes: EngineFileOutcome[] }>`; `StructuralSource` carries snapshot text/receipt and available compiler facts. Define versioned `FunctionEffectSummary` with return/parameter ownership, read/write extents, guards, aliases and incomplete reasons. Preserve existing public summary APIs with an adapter while adding compiler-derived facts.

- [ ] Select first two development-supported families from S1: lifetime ownership and buffer extents. Red unsafe/safe pairs include direct/two/three-hop calls, aliased free/reassignment, free on one branch, same-named static helpers in two files, copied struct fields, pointer offsets, source overread, destination overflow and guarded arithmetic. Unsafe and safe examples must have independent expected evidence outcomes.
- [ ] Build small control-flow graphs from available compiler structure. Separate branch states and join conservatively; a freed value on some paths is possibly freed, not definitely freed on every path. Model pointer reassignment/new allocation before further use. Unresolved alias/call/loop behavior remains incomplete; do not treat unknown function calls as harmless.
- [ ] Apply a 30-second per-translation-unit compiler/structural deadline and a 120-second aggregate advanced-analysis budget shared with recovery, concurrency 2. Budget expiry preserves raw findings and produces incomplete outcomes. The project user may opt into a larger explicit budget; no unbounded background pass is introduced.
- [ ] Resolve direct calls using declaration/linkage/configuration identity. Compose parameter/return effects to fixed point within the explicit iteration/depth budgets. Recursive SCCs, function pointers, virtual dispatch, exceptions and unsupported C++ constructs produce explicit incomplete coverage unless individually implemented/tested. At a budget cutoff, retain candidate evidence and mark scope limits.
- [ ] Propagate capacities using compiler record layouts and expression intervals. Respect target data model; never assume pointer width, treat a decayed pointer as a full array, or infer signed overflow as valid arithmetic. Distinguish source readable extent from destination writable extent. Extend existing arithmetic/extent modules rather than bypassing their conservative checks.
- [ ] Map structural candidates to original call/sink spans and include cross-file evidence paths with actual file/line/configuration. Stage new engine names and rule IDs as proposed stable names in tests. They remain candidate alerts with existing adjudication; no new proof solely from naming a detector “structural.”
- [ ] Run `rtk npm run compile-tests`, `rtk proxy node scripts/structural_analysis_test.cjs`, `rtk proxy node scripts/function_summaries_test.cjs`, `rtk proxy node scripts/workspace_context_test.cjs`, `rtk proxy node scripts/caller_capacity_test.cjs`, `rtk proxy node scripts/allocation_arithmetic_test.cjs`, `rtk proxy node scripts/evidence_contract_test.cjs`; require exit 0. Run development campaign and inspect negative counterparts before another family is added.
- [ ] Compare Clang-enabled vs unavailable modes. Missing compiler yields reduced-capability outcomes and preserves Semgrep/other existing detectors. Commit each independently validated family; do not ship a broad partially tested rewrite.

**Done:** Measured gains on named development misses with safe counterparts and bounded unsupported cases. Synthetic success alone does not establish real-project recall.

## S7: Improve rules using the miss taxonomy

**Files:** Modify `rules/vulsdetector-semgrep-rules-v2.yaml`, existing relevant `tests/` fixtures and `scripts/corpus_test.cjs`; create `scripts/rule_recall_regression_test.cjs`, `evaluation/recall-coverage-v3/development-rule-changes.md`; modify evaluator integration to invoke the same new product analysis modules.

**Interfaces:** No new scanner response format. Rules produce existing Finding plus outcome/provenance. `scripts/evaluate_recall_coverage.cjs` runs named arms: baseline, raw-rule-change, recovery-only, structural-only, combined; each writes fresh arm results within the campaign directory.

- [ ] For every proposed rule change, link a development miss and identify the general pattern: wrappers, aliases, allocation/reallocation, indirect index writes or length expressions. Reject CVE-specific symbol lists as evidence of general coverage.
- [ ] Write failing positive and near-miss negative fixtures, including macros, declarations/prototypes, safe guards and reassignment. Validate generated/edited YAML using installed Semgrep's schema/validation support, not regex field presence. Duplicate IDs and invalid rules must not touch the active configured rules file.
- [ ] Implement one small rule family at a time; preserve rule IDs where behavior is compatible, record deliberate changes and update rule hashes. Keep broad syntactic leads advisory. Check configured embedded/custom rules separately; do not silently assume default rules represent all user modes.
- [ ] Run `rtk npm run compile-tests`, `rtk proxy node scripts/rule_recall_regression_test.cjs`, `rtk proxy node scripts/corpus_test.cjs`, `rtk proxy node scripts/adjudication_test.cjs`, `rtk proxy node scripts/evidence_contract_test.cjs`; require exit 0. Run `rtk proxy node scripts/soundness_audit.cjs` under its installed compiler prerequisites and record actual failures/unavailable cases.
- [ ] Run paired development ablations through the new evaluator; score exact origin regions and safe counterparts. More alerts alone is not success. Tune using development/validation only; freeze implementation hashes before S8. Commit bounded changes and their evidence.

**Done:** Improvements generalize within development/validation while preserving negative behavior and adjudication safety.

## S8: Integrate Gemini work and decide release readiness

**Files:** Review/merge Gemini-owned modules, minimal host/settings wiring, existing `scripts/verify_release_candidate.cjs`; create `evaluation/recall-coverage-v3/{implementation-lock.json,final-report.md,final-results.json}` and a release evidence manifest. Do not overwrite old review/evaluation reports.

**Interfaces:** Master schema and all Sol/Gemini exports remain consistent. Final report includes raw candidate recall, strict origin recall, compatible-case false alarms, engine/config/file coverage, known failures, latency and all input/version hashes.

- [ ] Review Gemini diff against its exact allowed file list. Validate adapters cannot fabricate complete coverage, alter scanner evidence, hide alerts or grant Apply. Sol performs shared-file wiring in separate commits and resolves conflicts without discarding user changes.
- [ ] Run `rtk npm run compile` and the targeted task tests once after integration. Run `rtk npm run accuracy:gate` only after confirming its current scripts do not reopen or rewrite historical frozen outputs; if they do, execute its non-frozen constituent gates and record that substitution. Run existing explainer/repair tests because changed outcomes affect certificate eligibility.
- [ ] Exercise real VS Code fixtures: complete empty file, 200-alert file, partial macro file, missing generated header, disabled scanner, 2,001 eligible files, multiple roots, cancellation, save/edit race and malformed tool output. Compare both report panels, Problems and exports. Actual screen test required; CLI-only tests are not UI acceptance.
- [ ] Package into a temporary destination using the existing verified release workflow. Inspect packaged rule/client/runtime resources and clean-profile activation. Do not install into the user's normal profile or publish a release automatically.
- [ ] Freeze current product/rules/profiles/corpus hashes. Run final split once against frozen baseline and candidate; evaluate the master targets without tuning after opening results. If a defect needs a fix afterward, label that split spent and acquire a new final split for renewed generalization claims.
- [ ] Record numerator/denominator by CWE, project, configuration and miss cause. Report how much gain came from discovery, recovery, rules and structural analysis separately. Preserve baseline old alerts unless a documented scanner/rule change explains them. Review false alarms independently; failures and unknowns stay in coverage denominators.
- [ ] Measure paired fast-mode p50/p95 and project-stage durations on the same machine/corpus with warm/cold cache arms, at least 20 repeated fast-mode runs. Verify exact no-orphan/no-stale/incomplete-scan gates. If any release target fails, preserve the implementation/evidence, keep advanced behavior opt-in and report the failure; never weaken the agreed target to call it passed.
- [ ] Commit final evidence and provide a reviewable integration result. Publishing/merging is a separate user decision; the requested artifact here is the plan.

**Done:** A candid release decision supported by fresh independent measurements and actual UI/package checks.

## Sol-to-Gemini handoff checklist

- [ ] S2 branch/ref and shared-contract version plus hash; actual runtime declaration file, not prose alone.
- [ ] Fixture campaigns for complete/partial/failed/unknown/truncated/mixed with expected counts/copy.
- [ ] S3 BuildProfile issue codes, settings types and setup adapter signature.
- [ ] Explicit exclusive file list and minimal host wiring requested from Sol.
- [ ] Exact test commands, expected exits, branch base and preserved dirty-state receipt.
- [ ] No request to tune rules, ground truth, scanner success, proof or certificates.
