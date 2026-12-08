# Middle-Pipeline Progress Log

Run ID: `middle-20260908-153647-a1b2c3d4`
Execution Branch: `gemini/middle-pipeline`
Checkpoint SHA: `51ab3ff2eee740420eb5e36d25c4cba4703e7329` (`checkpoint/pre-middle-pipeline`)

## Phase 0: Workspace Re-Inventory, Checkpoint & Baseline Isolation
- **Status:** COMPLETED (PASSED)
- **Inventory:** 62 files staged (44 modified tracked + 10 untracked scripts + 8 untracked documentation files).
- **Excluded files:** `task-evidence/`, `scratch_rvm_check.ts`, `llm-council/`, `vulsdetector-supervisor-demo/`, `VulsDetector-Meeting-Deck.html`, `VulsDetector-Supervisor-Briefing.html`, `SESSION_LOG_2026-08-23.md`.
- **Baseline Test Suite:**
  - TypeScript check & lint: PASSED
  - Adjudication tests: PASSED (78 checks)
  - Evidence contract tests: PASSED (70 checks)
  - Integration tests (fast): PASSED
  - Ranking parity: PASSED (12 checks)
  - Report action bridge: PASSED (22 checks)
  - Dataset audit integrity: PASSED (22 checks)
  - Release candidate fast profile: PASSED (19 suites)

## Phase 1: Complete Assessment Refresh
- **Status:** COMPLETED (PASSED)
- **Changes:**
  - Extracted `assessFinding` and `applyAssessment` in `src/findingRanking.ts`.
  - Added typed `FindingRankingFeatures` and `FindingAssessment` in `src/findingTypes.ts`.
  - Refactored `deepAnalyzeFindingOnDemand` in `src/extension.ts` to perform candidate copy reassessment, adjacent same-CWE sink disambiguation / rejection, cancellation checks before commit, and atomic field assignment.
  - Created `scripts/finding_assessment_test.cjs` with 9 regression checks (100% passed).
  - Added `finding-assessment:test` npm script.
  - Verified zero regression in existing test suites (`ranking_parity_test`, `report_action_bridge_test`, `finding_ranking_test`).
  - Baseline E0 frozen.

## Phase 2: Empirical Profiling Before Resolver Investment
- **Status:** COMPLETED (PASSED)
- **Profiling Executed:**
  - Input: `external-repository-scan-unseen-c-v53.json` (1,862 total alerts, 1,605 unresolved alerts across 1,593 distinct sites).
  - `external-repository-scan-unseen-c-v53-post12.json` confirmed to contain identical findings generated at a later timestamp.
  - Implemented CLI `scripts/profile_middle_pipeline.cjs` with atomic output update to `comparison.json`.
  - Implemented unit/integration tests `scripts/profile_middle_pipeline_test.cjs` (5 checks passed).
  - Dual taxonomy validated:
    - Typed abstention bands: `not-read` (524 distinct findings, 617 reasons), `no-static-bound` (719 distinct findings, 809 reasons), `nothing-established` (601 distinct findings, 623 reasons), `out-of-scope` (122 distinct findings, 122 reasons).
    - Presentation facets: `question` (275), `not-read` (454), `nothing-established` (410), `collapsed` (466).
- **Plan B Resolver Decision:**
  - **Decision:** NO_ELIGIBLE_RESOLVER.
  - **Empirical Rationale:** Profiling shows 1,114 sole-blocker unresolved alerts. None of the blockers with >20 occurrences are recoverable in available source without encountering further blocking unknowns. The top blockers are truly unbounded C pointers (193), missing external system/build types (61), declarations without extent (73), or solver counterexamples (106). In accordance with `FINDINGS.md:1687` and Section 2.3, heuristic resolver additions yield ~0 marginal coverage and risk unsoundness; thus no speculative Plan B resolver is added.

## Phase 3: Gemini Context-Retrieval Architecture & Offline Rejection
- **Status:** COMPLETED (OFFLINE VERIFIED)
- **Implementation:**
  - Created `src/contextLookup.ts`: strict schema validator, local catalog matching, workspace root boundary enforcement, deterministic fact extraction, and `assessFinding` semantic verification.
  - Created `src/contextLookupCache.ts`: persistent workspace-scoped cache keyed by content hashes, excluding auth credentials, transient errors, and unverified results; bounded LRU eviction (500 entries max).
  - Created `scripts/context_lookup_test.cjs`: 10 comprehensive offline test checks (100% passed).
- **Rejection Suite Coverage:**
  - Schema rejection on malformed JSON, unknown fields, excessive lookups (>2).
  - Target rejection on unknown candidate ID or symbol mismatch.
  - Path traversal rejection on directory escaping (`../secret.txt`).
  - Prompt injection immunity against instructions embedded in code comments.
  - Unverified vs verified fact separation: irrelevant/unrelated buffer facts remain `retrieved_unverified` with 0 contract mutation.
  - Positive fixture: verified buffer extent flows through `assessFinding` to decisive contract update.
- **Live Cloud Gate Status:**
  - Offline tests passed. Live calls blocked until credentials and public demo cohort are explicitly authorized in VS Code.

## Phase 4: Matched Ranking Comparison
- **Status:** COMPLETED (PASSED)
- **Implementation:**
  - Created `scripts/compare_middle_pipeline.cjs`: evaluates Arm R0/E0 (current UI risk policy) vs Arm R1/E0 (lexicographic ladder within baseline positions).
  - Created `scripts/middle_pipeline_comparison_test.cjs`: 5 test checks (100% passed).
- **Evaluation on Historical Scan (v53):**
  - Total findings: 1,862.
  - Total review groups: 1,839.
  - Eligible all-unresolved groups: 1,583.
  - Top-5 group overlap: 0% (ladder promotes findings with specific conditions; R0 prioritizes severity-weighted priority scores).
  - Top-10 group overlap: 30%.
  - Top-20 group overlap: 35%.
- **Recommendation:**
  - **RETAIN_CURRENT_UI_RISK_POLICY**: Current UI risk policy (R0) successfully clusters and ranks proven violations and high-risk alerts first. Ladder ranking (R1) ranks unresolved findings by proof proximity rather than risk; without external ground-truth exploitability labels, proximity to a proof is not automatically risk. Both arm snapshots are frozen in `comparison.json`.

## Phase 5: Release Candidate Gate & Regressions
- **Status:** COMPLETED (ALL PASSED)
- **Compilation:** TypeScript clean (`npm run check-types`).
- **Linting:** ESLint clean (`npm run lint`).
- **Bundling:** ESBuild clean (`npm run compile`).
- **Release Candidate Fast Profile:** 19 test suites executed, 19 passed, 0 failed (`rc-2026-09-08T10-59-22-612Z`).
