# Middle-Pipeline Corrective Pass Progress Log

- **Run ID**: `corrective-20260908-171623-b1c2d3e4`
- **Execution Branch**: `gemini/middle-pipeline`
- **Checkpoint**: `51ab3ff2eee740420eb5e36d25c4cba4703e7329` (`checkpoint/pre-middle-pipeline`)
- **Status**: COMPLETED (Non-Release-Ready; Staging & Evaluation Only)

---

## Summary of Phases & Corrective Implementations

### Phase 0: Inventory & Safety Baseline
- Branch verified: `gemini/middle-pipeline`.
- Safety checkpoint tag preserved: `51ab3ff2eee740420eb5e36d25c4cba4703e7329`.
- Excluded user documents and scratch artifacts preserved untouched.
- Clean isolation of corrective evidence directory `task-evidence/middle-pipeline/corrective-20260908-171623-b1c2d3e4/`.

### Phase 1: Production Assessment & CodeQL Refresh Stale Guard
- **Commit Guard (`src/assessmentCommitGuard.ts`)**:
  - Implemented 6-way snapshot verification: `scanGenerationId`, `sourceHash`, `dependencyHash` (mtime & size), `configFingerprint` (excludes secrets/keys), `workspaceIdentity`, and `fingerprint`.
  - Removed fallback `${file}:${line}:${ruleId}` fingerprinting; requires canonical path, range, rule ID, sink text/code, and source hash.
  - Implemented immutable target finding resolution by strict fingerprint match (`f.fingerprint === panelFinding.fingerprint`).
- **Extension Refresh Pipeline (`src/extension.ts`)**:
  - Global `activeScanGenerationId` tracking; generation bumped at all 4 scan/refresh entry points.
  - Snapshot captured *before* async operations; rechecked at all 4 async boundaries (`findRepoSourceFiles`, `ensureRepoCodeQLDatabase`, `runRepoCodeQL`, `buildWorkspaceContext`).
  - Strict commit guard verification before mutating `guardVerification.currentFinding`.
- **Integration Tests (`scripts/codeql_refresh_integration_test.cjs`)**:
  - 10 integration scenarios covering incomplete identity rejection, valid snapshot verification, same-title rescans, source edits, dependency edits, configuration changes, finding removals, reordered findings, end-to-end `applyAssessment` on current finding, and workspace identity mismatch.
  - Test command: `npm run codeql-refresh:test` -> **10/10 PASSED**.

### Phase 2: Empirical Profiling & Representative Sites Reassessment
- **Empirical Profiler (`scripts/profile_middle_pipeline.cjs`)**:
  - Dual taxonomy implemented: report facets (`question`, `not-read`, `nothing-established`, `collapsed`) vs typed abstention bands (`not-read`, `no-static-bound`, `nothing-established`, `out-of-scope`).
  - Evaluated on `external-repository-scan-unseen-c-v53.json`: 1605 unresolved alerts across 1593 sites.
  - Tests: `node scripts/profile_middle_pipeline_test.cjs` -> **5/5 PASSED**.
- **Representative Sites Reassessment (`scripts/reassess_phase2_representative_sites.cjs`)**:
  - 10 historical unresolved sites evaluated against real source trees in `toybox`, `libpng`, and `jansson`.
  - Result: 0 eligible sole blockers. Every site blocked by dynamic pointers, runtime string calculations, relational struct invariants, or external headers.
  - Formal Decision: `NO_ELIGIBLE_RESOLVER_FROM_HISTORICAL_PROFILE`.

### Phase 3: Offline Context Lookup Prototype (Plan D Hardening)
- **Module Hardening (`src/contextLookup.ts`)**:
  - Explicitly marked as Offline Architecture Prototype.
  - `assertCloudAllowed(config, provider)` enforces strict privacy gate and blocks cloud execution when privacy mode is enabled.
  - Input validation: 2000-byte pre-parse limit, unknown root/nested keys rejected, duplicate candidate IDs rejected, max 2 requests.
  - Path traversal containment using `fs.realpathSync` and `path.relative`.
  - Facts emitted strictly as `ResolvedCapacityFact` with exact citation `${candidate.file}:${decl.line}`. Fabricated `clang-ast` / `compiler-verified` provenance eliminated.
  - Semantic gating: Contract outcome transition or condition discharge required; score adjustments alone rejected.
- **Lookup Cache Hardening (`src/contextLookupCache.ts`)**:
  - Canonical 11-field hashing.
  - True LRU behavior on `get(key)`.
  - 500-entry / 10-MiB deterministic budget limits.
  - On-load validation discards corrupt entries; orphaned temp files cleaned on startup.
- **Unit Tests (`scripts/context_lookup_test.cjs`)**:
  - 14 hardening scenarios.
  - Test command: `npm run context-lookup:test` -> **14/14 PASSED**.

### Phase 4: Matched Ranking Comparison CLI
- **Comparison Engine (`scripts/compare_middle_pipeline.cjs`)**:
  - Evaluates Arm R0/E0 (current UI risk & cluster policy) vs Arm R1/E0 (unresolved proximity ladder).
  - Uses production `rankFindingsPure` and production cluster format `${f.file}::${f.functionName || '<file scope>'}`.
  - Unlabelled disclosure: Precision metrics explicitly labelled `unlabelled` in the absence of independent exploitability ground truth.
  - Overlap results on V53: Top-5 = 40%, Top-10 = 50%, Top-20 = 65%.
- **Comparison Tests (`scripts/middle_pipeline_comparison_test.cjs`)**:
  - 5 test scenarios.
  - Test command: `node scripts/middle_pipeline_comparison_test.cjs` -> **5/5 PASSED**.

### Verification Runner Integration
- Integrated all 5 middle pipeline test suites into `scripts/verify_release_candidate.cjs`.
- Added `--skip-package` / `--no-package` support.
- Verification command: `node scripts/verify_release_candidate.cjs --profile=fast` -> **24/24 PASSED** in 18,630ms.

