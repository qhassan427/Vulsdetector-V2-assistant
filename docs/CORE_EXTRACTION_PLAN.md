# Phase 2: VS-Code-free core extraction

Goal: move the analysis pipeline into `vulsdetector-extension/vulsdetector/src/core/`
behind a `CoreHost` interface. The extension calls the core itself, so the later
CLI and MCP server run the same analysis. Extension behaviour must not change.
`archive/feat/high-impact-improvements:…/src/core/*` is the API reference only.
Never merge that branch; it was extracted from an older `extension.ts`.

## Rules for every step
- Move code byte-identically first. Replace only `vscode.*` reads with
  `host.*` reads, and replace module globals with injected objects.
- One commit per step. After each step, all of these must pass:
  - `npx tsc --noEmit -p .`
  - `npm run compile`
  - the golden parity check (`node scripts/golden/check.cjs`)
  - `node scripts/verify_release_candidate.cjs --profile=fast --skip-package`
- `src/core/**` must never import `vscode`, directly or through
  `extension.ts`, `kaggleIntegration.ts`, `editorProofTrail.ts`,
  `report/previewApplyUi.ts` or `ui/*`. `scripts/core_import_guard.cjs`
  enforces this.
- Invariants: every finding stays visible; verified requires
  extension-generated verification; abstentions, incomplete or cancelled
  scans and provenance are preserved; the scan cache stays Semgrep-only.

## CoreHost (src/core/types.ts)
```ts
interface CoreHost {
  config: ReadonlyConfig | ((file?: string) => ReadonlyConfig); // analysisSettings.ReadonlyConfig
  roots: readonly string[];
  workspaceTrusted: boolean;
  openBuffers?: () => Iterable<{ path: string; text: string; version: number; isDirty: boolean }>;
  progress?: (msg: string) => void;
  log?: (level: 'info' | 'warn' | 'error', msg: string) => void;
  warn?: (msg: string) => void; // replaces showWarningMessage, e.g. warnAboutUnanalyzedFiles
  signal?: AbortSignal;
  exec?: ExecRunner;
  scanCache?: ScanResultCache;
}
```
Also define `SnapshotAccess`, which replaces `ensureFindingSourceSnapshotAvailable`
and the module snapshot store.

## Steps (line numbers are for extension.ts at 79497b51)
0. Golden snapshot. Before any refactor, add `scripts/golden/capture.cjs` and
   `check.cjs`. They drive `scanFile` and the repository scan through the
   integration-test vm and vscode mock with real Semgrep and Cppcheck on
   `scripts/fixtures/overflow.c` and `safe.c`. They serialise ranked findings,
   `campaign.outcomes`, `ScanSummary` and the coverage receipt.
   - Normalise: temp roots to `<ROOT>` (forward slashes, lowercase on
     Windows); receipt id, scanId, scanGenerationId, timestamps, durationMs,
     deadline, tool versions and `.vulsdetector-tmp` names. Sort findings by
     file, line and ruleId.
   - Keep verbatim: source sha256, findingCode, sinkAnchor, sourceRevision,
     CWE and engine.
   - Commit the goldens to `scripts/golden/*.json`. `check.cjs` exits non-zero
     on any diff and prints it. Capture twice to prove determinism.
1. Types and guard: `src/core/types.ts`, `scripts/core_import_guard.cjs`, wired
   into compile-tests and the fast profile.
2. Pure leaves: `deduplicateFindings` (5188), `findingIdentityInput`, the
   additional-count helpers (5227-5240), and the data-model logic (5446) taking
   a value. `extension.ts` imports them from core.
3. Config seam: `getToolCommand`, `getSemgrepInvocation` and
   `resolveSemgrepRulesPath` take `ReadonlyConfig` and move to core.
4. Engine runners: `runSemgrepTargets` (1754), `runSemgrepBatched` (1798),
   `runCppcheckTargets` (1905), `runCppcheckBatched` (1992),
   `runGccAnalyzerEngine` (2046), `recoverUnparsedFiles` (1614),
   `warnAboutUnanalyzedFiles` (1872, which now returns warnings).
5. Fact resolution: port the branch's `core/factResolver.ts` fresh, plus a fs
   walker replacing `buildWorkspaceContext`'s `findFiles` (5380).
6. Host session and capture: `initHostScanSession` (1007),
   `captureNextHostBatch` (1100), `currentHostInput` (1266),
   `profilesForSource` (990), `analyzeHostBatch` (1293),
   `analyzeHostStructuralBatch` (5253), `attachCompilerFacts` (5309),
   `bindBatchFindingSources`. Inject openBuffers, roots and trust; session,
   snapshotStore and scanAdmissions become injected objects.
7. `runHeadlessScan`: the shared body of `scanFile` (8410) and
   `scanRepository` (8753). Both commands become host adapters plus UI. Add a
   golden showing that `runHeadlessScan` output equals the extension output
   after normalisation.
8. Verification core, split into two steps:
   - 8a: helpers `repairBuildInputs` (4361), `repairConfigurationSha256`
     (4373), `resolveFixVerificationRulesPath` (3704), `hasUnsavedProjectSource`
     (4214) and `codeqlRepairOptions` (3719).
   - 8b: `runFixContextVerification` (3747), `verifySuggestedFix` (4240),
     `createVerificationCertificate` (4406) and `validateVerificationCertificate`
     (4548) behind `verifyPatchCore` and `mintVerificationCertificateCore`.
   - After each sub-step, run `repair_certification_test`,
     `cache_and_verification_state_test` and `codeql_certificate_receipt_test`.

## Out of scope for phase 2
CodeQL (kept as an extraEngines hook later), AI triage and explainer, report
panels, baselines, diagnostics, apply-patch, the CLI and MCP server, the
challenger, and asyncPool.
