# VulsDetector G2 & G4 Implementation Evidence

## Summary

- **Task Scope**: Complete G2 (analysis settings adapter and manifest properties) and G4 (setup guidance adapter and documentation).
- **Environment Base**: `D:/FYP` on branch `gemini/recall-coverage-g2-g4` in worktree `D:/FYP-worktrees/recall-coverage-gemini-g2-g4`.
- **Frozen Base Commit**: `998163d13544c75c08f63058536062aacb6f2b23`
- **Active Model**: Gemini 3.8 Flash (High)

---

## 1. Frozen Contract Hashes Verification

All 6 contract hashes from `docs/recall-coverage-s3-handoff-2026-10-04/contract-receipt.json` were verified against UTF-8 LF normalized source:

- `src/buildConfiguration.ts`: `69015101392545f4b0eecf2742c8b95fe160fa3e349e424cbcd76fbd2f841ccb` (VERIFIED OK)
- `src/scanOutcome.ts`: `0e0ae7ae6f20228a3027d3d3207e003eec6968d2236fc7c355f0294f88955bcc` (VERIFIED OK)
- `src/sourceDiscovery.ts`: `a8df2c3af50e8ab45bf1382e6797ddccca5d328d016206e3d848cf11dd669db3` (VERIFIED OK)
- `src/compilerFacts.ts`: `92bc2e551619af0bee530224f81bd121b1523834c7fc47cb0bbab56f1aca614a` (VERIFIED OK)
- `src/parseRecovery.ts`: `f6076fdbcaceb411fff5b12cd1761a34533efac5717c0e0479c6e88c5fb9c621` (VERIFIED OK)
- `scripts/fixtures/build-config/setup_profiles.cjs`: `30b8b7937fa57a29da9f452a7d9f22314eec069be54c80883803010e3534d7bd` (VERIFIED OK)

---

## 2. G2: Pure Analysis Settings Adapter & Manifest

- **Commit**: `51ce4d7d2ebf9fa9ec12a7ecf9ef5ee2bab1a7bf`
- **Permitted Files**:
  - `vulsdetector-extension/vulsdetector/package.json`
  - `vulsdetector-extension/vulsdetector/src/analysisSettings.ts`
  - `vulsdetector-extension/vulsdetector/scripts/analysis_settings_test.cjs`
- **Implementation**:
  - Added 9 resource-scoped configuration properties under `vulsdetector.` in `package.json` with descriptions explaining scope boundaries, default configuration selection, root-relative database paths, manual project recovery, and opt-in save recovery:
    1. `vulsdetector.analysis.includePatterns` (string[])
    2. `vulsdetector.analysis.excludePatterns` (string[])
    3. `vulsdetector.analysis.sourceAdmissionLimit` (integer, default 0, min 0)
    4. `vulsdetector.analysis.compileDatabasePaths` (string[], default [])
    5. `vulsdetector.analysis.configurationIds` (string[], default [])
    6. `vulsdetector.parseRecovery.mode` (enum: off, project, save; default project)
    7. `vulsdetector.parseRecovery.perFileTimeoutMs` (integer: 1000–120000, default 30000)
    8. `vulsdetector.parseRecovery.totalTimeoutMs` (integer: 1000–600000, default 120000)
    9. `vulsdetector.parseRecovery.concurrency` (integer: 1–4, default 2)
  - Pure adapter `readAnalysisSettings(config: ReadonlyConfig)` consumes root-scoped configs without importing `vscode`.
  - Reuses canonical default pattern arrays from `sourceDiscovery.ts` (returns copies).
  - Validates types, non-empty string arrays, integer bounds (clamping with `analysis-setting-clamped`), negative limits (reset to 0 with `analysis-setting-invalid`), and timeout inconsistency (clamps `perFileTimeoutMs` down to `totalTimeoutMs` with `analysis-settings-inconsistent`).
- **TDD Red/Green Evidence**:
  - Initial run before implementation failed: `Cannot find module '../out/analysisSettings'`.
  - Passing run: All 8 test suites passed with exit code 0.

---

## 3. G4: Setup Analysis Guidance & Documentation

- **Commit**: `7ec6f3bb016279b4f300fa6cb25408514d1f05a6`
- **Permitted Files**:
  - `vulsdetector-extension/vulsdetector/src/setupAnalysisGuidance.ts`
  - `vulsdetector-extension/vulsdetector/scripts/setup_analysis_guidance_test.cjs`
  - `vulsdetector-extension/vulsdetector/docs/BUILD_AWARE_ANALYSIS.md`
  - `vulsdetector-extension/vulsdetector/README.md`
- **Implementation**:
  - Pure adapter `buildAnalysisSetupGuidance(profiles: BuildProfile[], issues: AnalysisIssue[]): SetupGuidance[]` mapping all 27 frozen build issue codes, 3 settings issue codes, and unknown future fallback codes.
  - Plain English guidance explains limitations and actionable remedies without requiring compiler replacements or running project builds.
  - Preserves original diagnostic messages alongside plain-language explanations.
  - Immutable input handling: does not mutate `profiles` or `issues` (verified with `Object.freeze` test).
  - Deduplicates identical issues across profile and issue collections.
  - Created `docs/BUILD_AWARE_ANALYSIS.md` documenting compilation database generation (CMake, Bear, Meson), supported drivers (Clang, clang-cl, GCC, MSVC), limits, response files, and setting scopes.
  - Appended single short paragraph and link to `vulsdetector-extension/vulsdetector/README.md`.
- **TDD Red/Green Evidence**:
  - Initial run before implementation failed: `Cannot find module '../out/setupAnalysisGuidance'`.
  - Passing run: All 6 test suites passed with exit code 0 against all 27 fixture cases from `setup_profiles.cjs`.

---

## 4. Verification Commands & Results

| Command | Exit Code | Result |
|---|---|---|
| `rtk npm run compile-tests` | 0 | Clean compilation, abstention guard ok |
| `rtk proxy node scripts/analysis_settings_test.cjs` | 0 | 8/8 test suites passed |
| `rtk proxy node scripts/setup_analysis_guidance_test.cjs` | 0 | 6/6 test suites passed |
| `rtk proxy node scripts/coverage_presentation_test.cjs` | 0 | 12/12 presentation tests passed |
| `rtk proxy node scripts/report_overview_test.cjs` | 0 | 17/17 tests passed |
| `rtk proxy node scripts/report_finding_card_test.cjs` | 0 | 45/45 tests passed |
| `rtk proxy node scripts/report_view_model_test.cjs` | 0 | 27/27 tests passed |

---

## 5. Host Wiring Requests for Sol

1. **G2 Analysis Settings**:
   - In `src/extension.ts` (or scan orchestrator), when preparing source discovery or parse recovery for a workspace folder, read the resource-scoped settings:
     ```typescript
     import { readAnalysisSettings } from './analysisSettings';
     const settings = readAnalysisSettings(vscode.workspace.getConfiguration('vulsdetector', resourceUri));
     ```
   - Feed `settings.includePatterns`, `settings.excludePatterns`, and `settings.sourceAdmissionLimit` to `discoverSources`.
   - Feed `settings.compileDatabasePaths` and `settings.configurationIds` to `resolveBuildProfiles`.
   - Feed `settings.recoveryMode`, `settings.perFileTimeoutMs`, `settings.totalTimeoutMs`, and `settings.concurrency` to `parseRecovery`.
   - Pass any `settings.issues` into the scan campaign or setup issues.

2. **G4 Setup Health Guidance**:
   - In `vulsdetector.checkSetup` command handler in `src/extension.ts`, incorporate build configuration issues and guidance:
     ```typescript
     import { buildAnalysisSetupGuidance } from './setupAnalysisGuidance';
     const guidance = buildAnalysisSetupGuidance(resolvedProfiles, issues);
     ```
   - Present `guidance` items in the setup output channel or webview, allowing users to see plain-language limitations, concrete next steps, and links to `docs/BUILD_AWARE_ANALYSIS.md`.

---

## 6. Honest Limitations & Unverified Behavior

- **Host Integration Pending**: Settings and setup guidance adapters are pure modules; they have not yet been wired into `src/extension.ts` or live commands (owned by Sol).
- **No Accuracy / Recall Claims**: Passing adapter unit tests confirms structural correctness and contract compliance, not increased vulnerability recall or reduced false positives.
- **Compiler Availability**: MSVC `cl.exe` execution is unverified on this machine. GNU/Clang compilers require local installation on system `PATH`.
- **G3 & G5**: Export consistent reporting (G3) and UI integration acceptance (G5) remain deferred and unauthorized in this run.
