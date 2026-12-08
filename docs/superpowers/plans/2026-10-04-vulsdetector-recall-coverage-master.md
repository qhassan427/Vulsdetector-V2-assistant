# VulsDetector Recall, Coverage and Parsing Implementation Plan

> **For agentic workers:** Execute the two owner plans task by task. In Codex, use `superpowers:executing-plans` for Sol implementation unless the user separately chooses subagent execution. Gemini uses its own environment and returns a reviewable branch plus evidence. All tasks use checkbox tracking; this document authorizes planning only.

**Goal:** Find more independently verified C/C++ bugs, read more eligible project code, and report every remaining analysis limitation accurately.

**Architecture:** Preserve fast raw-source scanning and add build-aware recovery and bounded structural analysis. Every engine returns findings plus explicit coverage and immutable input receipts. Sol owns semantics, shared contracts and release decisions; Gemini Flash owns presentation and bounded adapters after those contracts are frozen.

**Tech stack:** Existing TypeScript/Node VS Code extension, Semgrep, Clang/GCC build information, existing Cppcheck/CodeQL integrations, CommonJS test scripts, existing evaluation harnesses. Keep the VS Code minimum at `^1.85.0`; no new commercial scanner, cloud service or model dependency is required.

**Spec:** The user's requested recall/coverage/parsing improvements, formalized in the design and contracts below. [Sol plan](D:/FYP/docs/superpowers/plans/2026-10-04-vulsdetector-recall-coverage-sol.md) and [Gemini plan](D:/FYP/docs/superpowers/plans/2026-10-04-vulsdetector-recall-coverage-gemini.md) are the two implementation parts.

## Scope and constraints

- Preserve both October 3 review reports and all historical benchmark locks/results. Write new campaign outputs under `evaluation/recall-coverage-v3/` at execution time.
- Never improve a metric by hiding scanner alerts, weakening repair checks, changing ground-truth labels after seeing results, or calling partial analysis complete.
- Recovery operates on temporary copies; do not change source, headers, compile databases or the developer's build configuration automatically.
- No LLM is required to discover, classify or certify bugs. Model explanations remain advisory. The requested Antigravity model name is an owner label supplied by the user; this plan does not assert that a callable Gemini 3.8 Flash integration has been verified.
- Restrict initial build-aware implementation to local filesystem workspaces. Remote/virtual filesystems must report unsupported analysis rather than pretending a local compiler read them.
- Run configured compiler/scanner processes with argument arrays, cancellation and bounded output. Respect Workspace Trust. No shell expansion or automatic execution of build scripts from imported compile database entries.
- A complete scan means the declared engines/checks completed on the declared files/configurations, not that the project has no bugs.
- Do not reopen historical held-out cases for tuning. Their already-published results are historical references. Create fresh project-separated development/validation/final groups.
- Keep the existing severity/evidence/repair contracts. New detectors produce candidate findings; they do not grant Apply permission or turn uncertain evidence into proof.
- Preserve pre-existing uncommitted work. At execution, record HEAD and dirty file hashes, use an isolated checkout when practical, and stage only the implementer's changes. Never reset user changes to prepare a commit.
- Shell examples use `rtk`; all working directories below are `D:/FYP/vulsdetector-extension/vulsdetector` unless stated otherwise. New symbols/files are proposed, not claims about current implementation.

## Review focus

| Failure class | Required behavior | Owning tasks |
|---|---|---|
| Partial parse, timeout, malformed scanner JSON or missing scanner output | Retain known findings, report partial/failed/unknown coverage, never clean/certified absence | S2, S4, G1, G3 |
| Macro/header/build flags change while work is running | Reject stale publication/cache/certificate receipts | S3, S5 |
| Recovery changes line numbers or merges different macro configurations | Preserve exact source mapping and separate configuration evidence | S4, S6 |
| Same function name in different files, conditional free, unresolved call/alias | Do not invent a call target or definite lifetime/bounds proof | S6, S7 |
| Large or multi-root project, unusual filenames, disabled engine | Explicit discovery/engine scope and no double-counted files | S2, G1, G2, G4 |

## Current implementation anchors

Verified current source on 2026-10-04, rather than relying on the older GitNexus index:

- [Recovery](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:576) selects only total parse failures; an attempt with remaining partial errors can still be accepted, and the most-findings strategy is selected rather than merging distinct findings.
- [Build command lookup](D:/FYP/vulsdetector-extension/vulsdetector/src/compilerFacts.ts:122) finds ancestor `compile_commands.json`, chooses the first matching entry, strips compiler/output flags and falls back to default Clang flags. Arbitrary build subdirectories and multiple configurations need explicit handling.
- [Batch scans](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:745) already retry failed batches and attempt recovery. Improve this flow rather than creating another private evaluator implementation.
- [Coverage model](D:/FYP/vulsdetector-extension/vulsdetector/src/report/model.ts:71) represents only unread files, and missing `unanalyzed` becomes fully read. [Discovery](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:3442) silently caps results at 2,000.
- [Function summaries](D:/FYP/vulsdetector-extension/vulsdetector/src/functionSummaries.ts:12) already model allocations, frees, uses, writes and calls. Extend their identity/control-flow handling; do not replace working features with another regex pipeline.
- [Saved public-fix benchmark](D:/FYP/vulsdetector-extension/vulsdetector/evaluation/public-fixes/results/project-aware-frozen-summary.md) shows zero origin-region detections on nine validation pairs with zero parse failures. Parser improvements alone cannot close this recall gap.
- The current default rules contain 54 IDs. Historical comments about 14 of 41 rules and 61% scanner errors are not current universal coverage guarantees.

## Design decisions

### D1: Two operating modes

**Fast mode:** raw-source candidates and current inexpensive checks. Enabled by default. No implicit project build/preprocessing during typing. Failed scans preserve previous diagnostics with an explicit stale/incomplete state.

**Project mode:** explicit file/repository command or opted-in save recovery; build-aware recovery, structural passes and optional installed deep engines. Keep raw candidates and add recovered candidates with provenance. Users choose engines independently; absent Clang/CodeQL/Cppcheck leaves Semgrep usable and declares reduced capability.

### D2: Separate file inventory, engine coverage and candidate evidence

A file can be fully read by one engine and partially read by another. Do not collapse that into one universal safety flag. File counts are unique canonical files; engine/configuration counts are separate. Excluded files and deferred budgets belong in the inventory, not in scanner failures. Discovery truncation is a scope limitation even if every selected file scans successfully.

`not-parsed` concerns input readability. `unresolved` concerns a finding's evidence. Neither implies the other. A successful compiler syntax pass does not imply Semgrep or a structural pass examined every relevant construct.

### D3: Build-aware recovery adds evidence without inventing coverage

Use the exact project's compile commands where available. Preserve raw findings and union distinct recovered findings. Failed or unmappable recovered observations stay in internal recovery diagnostics; never attach a guessed source location to the editor. Preprocessing covers only named build configurations and may exclude inactive branches; do not declare all-configuration completeness. Compiler-defined syntax transformations are preferred; identifier rewriting remains narrowly restricted to proven C input and collision-safe temporary names.

### D4: Structural recall work is bounded and evidence-driven

Classify missed development bugs before choosing new rules. Prioritize lifetime ownership/aliases, caller-to-callee buffer sizes, struct/member capacities and guarded arithmetic. Use Clang identities/types when available, with conservative unknowns when unavailable. Start with direct calls and bounded summaries; function pointers, recursion limits, exceptions and missing definitions explicitly reduce coverage. Do not claim a complete C++ analyzer.

### D5: Freeze proposed acceptance targets before implementation

Targets below are release criteria proposed by this plan, not claims of achieved accuracy. S1 creates the baseline and locks these gates before tuning. Missing corpus/tool resources block an accuracy claim; they do not justify inventing a denominator or lowering a gate after seeing results.

| Gate | Proposed release requirement |
|---|---|
| Honest coverage | Every selected file has a terminal state per enabled engine/configuration; every known failure/skip is visible; missing state is unknown |
| Mapping | Zero wrong-file/wrong-line observations in the fixed recovery fixtures; no guessed mapping publication |
| Recall | At least +10 percentage points strict origin-region recall over the same locked baseline on the fresh final split, with numerator/denominator and project-level results reported |
| Negative cases | False-alarm rate on independently reviewed safe cases at most 5%, and no increase over baseline; report raw candidates separately from decisive/confirmed findings |
| Existing safety | Zero new unsafe safety-refutations in the established soundness corpus; all mandatory repair/live regressions pass |
| Parsing | At least 50% relative reduction in total unparsed files among recoverable development fixtures with valid build configuration; report partial/total/configuration coverage separately on final projects |
| Performance | Fast-mode p95 latency at most 1.2 times paired baseline on the same machine/workload; project recovery follows explicit budgets, no orphan processes |

False-alarm rate means safe cases that receive a compatible bug claim divided by all safe cases, not findings divided by files. Do not advertise precision from vulnerable/fixed pairs unless every predicted finding has independent truth labels. Provide project-bootstrap confidence intervals where the number of projects permits; with small samples label the result limited rather than statistically established.

## Shared interface contract, version 1

Sol defines these exports in S2. Gemini consumes them unchanged. Alterations require Sol to update both owner plans and the contract tests before either side proceeds.

```ts
// Proposed src/scanOutcome.ts (type-only Finding import).
type AnalysisState = 'complete' | 'partial' | 'failed' | 'skipped' | 'cancelled' | 'unknown';
type SourceMode = 'raw' | 'preprocessed' | 'c-identifier-rewrite' | 'compiler-ast';
interface ScanReceipt {
  id: string; sourceUri: string; sourceSha256: string; documentVersion?: number;
  configurationId: string; rulesSha256: string; toolIdentity: string;
  dependencySha256?: string; dependencyState: 'complete' | 'partial' | 'unknown';
}
interface AnalysisIssue {
  code: string; message: string; file?: string; ruleId?: string;
  startLine?: number; endLine?: number;
}
interface EngineFileOutcome {
  file: string; engine: string; configurationId: string; state: AnalysisState;
  sourceMode: SourceMode; receipt: ScanReceipt;
  issues: AnalysisIssue[]; findings: Finding[];
  mapping: 'exact' | 'unavailable';
}
interface DiscoveryManifest {
  roots: string[]; includedFiles: string[];
  includePatterns: string[]; excludePatterns: string[];
  excludedFiles: Array<{ file: string; reason: string }>;
  discoveryComplete: boolean; truncationLimit?: number; issues: AnalysisIssue[];
}
interface ScanCampaign {
  schemaVersion: 1; scanId: string; discovery: DiscoveryManifest;
  availableEngines: string[]; enabledEngines: string[]; requestedConfigurationIds: string[];
  outcomes: EngineFileOutcome[];
}
interface CampaignCoverage {
  discoveryComplete: boolean; includedFiles: number; excludedFiles: number;
  analyzedFiles: number; completeFiles: number; partialFiles: number;
  failedFiles: number; skippedFiles: number; cancelledFiles: number; unknownFiles: number;
  scopedComplete: boolean;
}
function summarizeCampaignCoverage(campaign: ScanCampaign): CampaignCoverage;
function canReportNoFindings(campaign: ScanCampaign): boolean;
```

`includedFiles` contains the full discovered eligible scope, including files later deferred by analysis admission budgets; those receive explicit skipped outcomes. `excludedFiles` contains declared policy exclusions, not hidden budget omissions. If discovery itself is bounded, disclose incomplete discovery and do not invent how many files remain.

`analyzedFiles` counts files with at least one completed or partially completed analysis. File buckets use the worst expected terminal outcome across enabled engines/requested configurations; precedence is unknown, cancelled, failed, partial, skipped, complete. Missing expected outcomes count as unknown. `scopedComplete` requires complete discovery and every expected included-file outcome complete. `canReportNoFindings` additionally requires zero candidate findings and at least one included file and enabled engine. It permits only “No findings from the selected checks,” never “No vulnerabilities.” Unknown dependency identity cannot support certificate/cache reuse, even where scanner reading itself completed.

Disabled engines are `availableEngines` minus `enabledEngines`, outside expected outcomes and displayed separately. Availability here means a known selectable engine, not proof its executable is installed; an enabled missing executable produces a failed/skipped capability outcome. Headers examined through translation units count as dependencies with their own mapping/coverage notes, not as independent successful translation-unit scans. Detectors must append their own outcomes when enabled; Clang parse success cannot stand in for detector completeness.

## Ownership and delivery sequence

| Order | Owner / task | Deliverable | Dependency |
|---|---|---|---|
| 1 | Sol S1 | Locked fresh baseline, miss taxonomy and campaign manifest | None |
| 2 | Sol S2 | Contracts, discovery and outcome normalization | S1 |
| 3a | Gemini G1/G2 | Coverage UI and user-facing scope/settings | S2 contract frozen |
| 3b | Sol S3/S4 | Build profiles and correct recovery/mapping | S2 |
| 4 | Sol S5 | Snapshot/lifecycle/cache integration and repair boundary | S3/S4 |
| 5a | Gemini G3/G4 | Export/threat-model adapter and setup guidance | S2, S3 contracts; G1/G2 |
| 5b | Sol S6/S7 | Structural candidates and targeted rule improvements | S1 miss taxonomy, S3/S5 |
| 6 | Gemini G5 | UI/package smoke evidence and documentation | G1-G4 |
| 7 | Sol S8 | Merge review, locked final evaluation and release decision | All tasks |

Only parallelize separate files after interface freeze. Sol owns `src/extension.ts`, `src/report/model.ts`, `src/findingTypes.ts`, shared evaluation contracts, and initially `package.json`; Gemini must not independently edit those files. Gemini submits adapter modules and a small explicit wiring request for Sol. After S3, Sol can assign the documented settings subtree in `package.json` exclusively to G2; nobody else edits it during that task. Share branch/ref plus receipt hashes at every handoff. Do not assume agents use the same checkout.

## Scope deliberately deferred

Full general-purpose C++ symbolic execution, all possible macro configurations, automatic project builds/dependency installation, automatic compiler replacement, a Semgrep commercial upgrade, cloud/GPU inference, and unrelated hook/provider fixes. The review findings around guarded Apply and input receipts remain safety dependencies: additional candidates must not gain automatic Apply eligibility before those boundaries are safe. Sol S5 specifies the integration gate without absorbing every unrelated review fix.

## Practical next action

After the user approves implementation, Sol executes S1/S2 and hands the frozen shared contract plus UI fixture campaign to Gemini. Gemini can then start G1 while Sol works on S3/S4. Do not dispatch Antigravity or edit product code merely because these plan files exist.

## Documentation and provenance

API references: [Clang compilation database](https://clang.llvm.org/docs/JSONCompilationDatabase.html), [VS Code workspace API](https://code.visualstudio.com/api/references/vscode-api), [CMake 3.29 compilation database option](https://cmake.org/cmake/help/v3.29/variable/CMAKE_EXPORT_COMPILE_COMMANDS.html); analysis boundary: [Semgrep per-file/interfile glossary](https://semgrep.dev/docs/writing-rules/glossary). CMake's cited option supports Makefile/Ninja generators; do not describe it as supported by every generator. Context7 lookup for `vscode` did not return the official core extension API, so this plan uses installed declarations plus official documentation; it makes no claim of version-pinned Context7 verification.

This plan was built from current targeted source reads and both review reports. No graph-dependent blast-radius guarantee is claimed. Recheck referenced functions and dirty inputs at execution; line numbers are navigational anchors and can move.
