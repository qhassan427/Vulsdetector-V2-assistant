# Antigravity can begin G2, then G4

S3 is committed at **`998163d13544c75c08f63058536062aacb6f2b23`** on `codex/recall-coverage-sol`. G1 is already integrated and corrected. Start a separate branch/worktree from this exact S3 commit; do not continue from the old Gemini G1 base or modify either existing checkout. The shared repository is `D:/FYP`; the product path within a checkout is `vulsdetector-extension/vulsdetector`.

Read the existing master and Gemini plans under `docs/superpowers/plans/2026-10-04-vulsdetector-recall-coverage-{master,gemini}.md`. This new handoff supplies the previously missing contract and ownership decisions; old reviews/plans remain preserved.

## Frozen inputs

- `src/buildConfiguration.ts`: `BuildProfile`, `BuildOptions`, `AnalysisInvocation`, `resolveBuildProfiles`, `prepareAnalysisInvocation`, `BUILD_CONFIGURATION_ISSUE_CODES`.
- `src/scanOutcome.ts`: import `AnalysisIssue` and campaign types; no local replacements.
- `src/sourceDiscovery.ts`: canonical include/exclude default constants.
- `scripts/fixtures/build-config/setup_profiles.cjs`: presentation fixtures covering all 27 frozen build issue codes. Compile TypeScript before importing this fixture.
- `scripts/fixtures/coverage_campaign.cjs`: previously frozen campaign fixtures.
- `docs/recall-coverage-s3-handoff-2026-10-04/contract-receipt.json`: verify its six source hashes using the documented CRLF-to-LF normalization. Do not rewrite this receipt to make a mismatch pass.

Resolver calls read metadata only. Compiler execution requires Workspace Trust, a selected valid profile and a supported driver/action. GCC/MSVC are never replaced with Clang. The resolver records response/declared-header hashes but still reports partial/unknown transitive dependencies. That does not certify cache reuse, full project coverage or repair safety.

Profiles have `selected`, `workspaceTrusted`, `language`, `dependencies`, `dependencySha256` and optional `translationUnit` in addition to the original planned fields. `configurationIds: []` selects one stable, disclosed default; it does not select all profiles. Nonstandard database `configurationId` labels or explicit profile IDs are accepted; ordinary entries receive stable generated IDs. Relative database paths belong to the file's most specific owning workspace root. IDs are exact and case-sensitive. Duplicate IDs and unknown requested IDs are actionable limitations.

The legacy metadata/preprocess/compiler-fact adapters consume **one** selected profile. An owner translation unit can provide header preprocessing context, but header-only AST facts remain unavailable until origin filtering is implemented. Fallback language flags remain fallback context, not the project's original build. No database, no matching entry, multiple profiles, partial dependency closure and owner context are advisory issue codes; all other build issue codes block compiler invocation. Raw scanner outcomes remain independently reported.

## G2 ownership and exact adapter

Create `src/analysisSettings.ts` and `scripts/analysis_settings_test.cjs`. Export the plan's exact `readAnalysisSettings(config: ReadonlyConfig): AnalysisSettings` shape. No runtime `vscode` import; callers provide a root-scoped config. Import canonical default arrays from `sourceDiscovery`, returning copies.

You have exclusive permission to add **only these nine properties** under `package.json` → `contributes.configuration.properties`, each with `scope: "resource"`:

| Property under `vulsdetector.` | Default / allowed values |
|---|---|
| `analysis.includePatterns` | Canonical include default |
| `analysis.excludePatterns` | Canonical exclude default |
| `analysis.sourceAdmissionLimit` | 0; nonnegative safe integer, 0 means no configured admission cap |
| `analysis.compileDatabasePaths` | [] |
| `analysis.configurationIds` | [] |
| `parseRecovery.mode` | `project`; `off`, `project`, `save` |
| `parseRecovery.perFileTimeoutMs` | 30000; integer 1000–120000 |
| `parseRecovery.totalTimeoutMs` | 120000; integer 1000–600000 |
| `parseRecovery.concurrency` | 2; integer 1–4 |

Descriptions must explain scope limits, one selected default, root-relative database paths, manual project recovery, and opt-in save recovery. Do not edit other manifest properties, scripts, dependencies, activation events or command definitions. Sol will avoid editing this assigned subtree while your task is active.

Validation policy: missing values use defaults; malformed type/enum/array/unsafe integer uses the documented default with `analysis-setting-invalid`. Valid integer budget values outside their ranges are clamped with `analysis-setting-clamped`. Negative source admission limits use default 0 with an invalid issue. Arrays must contain nonempty, non-whitespace strings; preserve the supplied strings, including exact IDs/paths. Empty arrays are intentional and valid. If total timeout is below per-file timeout, reduce the returned per-file timeout to the total timeout and return `analysis-settings-inconsistent`; never increase the total budget or modify saved settings. Put the affected key in the issue message, not the optional source-file field. Do not resolve project IDs or inspect files in this pure adapter; the build resolver reports unresolved IDs.

Return the exact fields from the Gemini plan: includePatterns, excludePatterns, sourceAdmissionLimit, compileDatabasePaths, configurationIds, recoveryMode, perFileTimeoutMs, totalTimeoutMs, concurrency, issues. Unknown extra fields are unnecessary. Test defaults, every override/boundary, wrong types, empty arrays, canonical defaults, independent root configs, manifest parity and timeout interaction. Observe a new failing test before implementation, then fix and rerun your own failures.

Commit G2 separately. Run `rtk npm run compile-tests`, `rtk proxy node scripts/analysis_settings_test.cjs`, and manifest JSON/default parity checks. **Settings are not active in the host yet**: report that pending integration explicitly rather than claiming user-visible behavior.

## G4 ownership and setup guidance

After G2 passes, create `src/setupAnalysisGuidance.ts`, `scripts/setup_analysis_guidance_test.cjs` and product `docs/BUILD_AWARE_ANALYSIS.md`. Permission to edit product `README.md` is limited to appending one short Build-aware analysis paragraph/link; preserve the rest.

Export `buildAnalysisSetupGuidance(profiles: BuildProfile[], issues: AnalysisIssue[]): SetupGuidance[]`. Freeze the result fields as `code: string`, `severity: 'info'|'warning'|'error'`, `message: string`, `nextAction: string`, `documentationLink?: string`. Import `BuildProfile`/`AnalysisIssue` as shared types. No execution callback, model request, filesystem mutation, automatic trust grant, project build, compiler install or generated-header copying. Input objects must remain unchanged.

Map every frozen build issue code plus the three G2 setting issue codes. Provide a defined conservative fallback for an unfamiliar future issue; never emit undefined text or a success claim. Distinguish a fallback/no-match context, missing/oversized headers, response limits/boundaries/cycles, unsupported flags/driver/action, unavailable working directory/compiler, denied tool path, trust, ambiguous header ownership, and multiple/unknown/colliding configurations. Show a concrete remedy without replacing the project's compiler. Preserve the original diagnostic alongside the plain-language explanation.

Build profiles do not prove that Semgrep or another scanner is installed. Explain that compiler limitations do not disable basic scanning; qualify availability when scanner readiness is unknown. Missing CodeQL is not a Semgrep requirement. Never infer complete scanner coverage or safe code from a usable build profile. Partial dependency closure is not an engine parse failure.

Document currently supported behavior and its limits. Core invocations support preprocessing/syntax for GNU and Microsoft drivers, JSON AST only for Clang/clang-cl. MSVC execution is unverified on this machine. The existing host's new settings/setup adapters are pending Sol integration; recovery source mapping, global budgets and stale-result guarantees await S4/S5. Export features await G3 integration: do not document an unimplemented action as available. Check compilation-database generation examples against official versioned build-system documentation before adding them.

Run `rtk npm run compile-tests`, `rtk proxy node scripts/setup_analysis_guidance_test.cjs`, G2 tests and the manifest parity checks. Use all setup fixtures, test unknown codes, simultaneous issues, duplicate issues, multiple selected/unselected profiles, unavailable/ambiguous context and input immutability. Commit G4 separately and return a minimal proposed `checkSetup` wiring note; **do not edit `src/extension.ts` yourself**.

## Completion receipt and boundaries

Return exact base, actual selected Antigravity model, separate task/commit SHAs, permitted-file diff, commands and exit codes, red/green evidence, remaining host wiring and limitations. Use the requested Gemini 3.8 Flash if available; identify the actual model rather than assuming the name. Write new evidence in your checkout's `task-evidence/recall-coverage-v3/gemini/`. Self-review and fix your own reproducible failures before handing work back.

No report panel/host/core/rule/benchmark/certificate/cache/Apply changes in this task. No G1 redo, G3/G5 work, release claim, publishing or merge. G2 pure adapter/manifest tests are not actual settings UI acceptance. G4 guidance tests are not scanner accuracy proof. Sol reviews and performs shared host integration after receiving the commits.

## Paste this into Antigravity

> Implement G2 and then G4 from `D:/FYP/docs/recall-coverage-antigravity-g2-g4-start-2026-10-04.md`, following its exact frozen base, ownership and contract requirements. Use the requested Gemini 3.8 Flash model if available and report the actual selected model. Work in a separate branch/worktree from `998163d13544c75c08f63058536062aacb6f2b23`; preserve the original dirty repository and existing Sol/Gemini G1 checkouts. Read the master/Gemini plans and the new handoff first. Verify the frozen contract hashes. Add the pure analysis-settings adapter and only the nine assigned resource-scoped manifest properties, commit G2 with passing tests, then add setup guidance/docs and commit G4 separately. Observe failing regressions before implementation, fix your own failures, and test all shared setup issue fixtures. Do not edit Sol-owned host/scanner/contract/rule/verification files, execute project builds, generate headers, or claim better recall from adapter tests. Return actual commit SHAs, allowed-file diff, red/green test receipts, the pending host wiring request and honest limitations. Do not redo G1 or begin G3/G5.
