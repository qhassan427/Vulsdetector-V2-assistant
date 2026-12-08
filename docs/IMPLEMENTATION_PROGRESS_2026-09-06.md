# Implementation Progress Ledger (2026-09-06)

- **Implementation Contract**: `docs/GEMINI_IMPLEMENTATION_PLAN_2026-09-06.md`
- **Reference Documents**: Historical council plans (`llm-council/runs/20260830-produce-an-incremental-verifiable-implem-2/final-plan-accepted.md`), `FINDINGS.md`, `README.md`
- **Starting Git Revision**: `013d9b287307d17b896d89f0b7ac07818ef56ebf`
- **Active Task Branch**: `gemini/release-coherence`
- **Pre-existing User Changes / Untracked Files**:
  - Modified tracked files: `FINDINGS.md` (updated human validation counts), `README.md` (updated provider setup, classifier removal clarification, gate description).
  - Untracked files: `SESSION_LOG_2026-08-23.md`, `VulsDetector-Meeting-Deck.html`, `VulsDetector-Supervisor-Briefing.html`, `docs/GEMINI_IMPLEMENTATION_PLAN_2026-09-06.md`, `docs/GEMINI_START_HERE.md`, `llm-council/`, `scratch_rvm_check.ts`, `vulsdetector-extension/vulsdetector/evaluation/phase2-probe/SAMPLE - Copy.md`.
  - Invariant: User changes preserved; not wiped or committed destructively.
- **Historical Refactor Status**: Council modularization refactor (Phases 0-3) is complete in source and commits (`848ab71`, `c82734f`, `3171d89`, `3a64341`, `4a6672c`). Advisory safety-opinion layer declined by sizing experiment (FINDINGS.md §10).

## Task Matrix

| Task ID | Description | Status | Evidence / Notes |
|---|---|---|---|
| P0.1 | Inventory current checkout & establish tracking branch | passed | Branch `gemini/release-coherence`, baseline `013d9b28`, user changes inventoried. |
| P0.2 | Capture validation baseline without overwriting historical evidence | passed | Baseline compile, accuracy:gate, integration, semgrep-batch, vsix-smoke, dynamic ran; original hashes restored. Sanitizers skipped by compiler. |
| P1.1 | Use annotation as the default live evidence mode | passed | `package.json` default set to `annotate`, fallback in `extension.ts` set to `annotate`, `liveDiagnostics.ts` defaults to annotate; filter and off preserved. All live diagnostic tests passed. |
| P1.2 | Correct presentation vocabulary without changing verdicts | passed | `evidenceVocabulary.ts`, `findingCard.ts`, `overview.ts`, `liveDiagnostics.ts` updated to preferred display strings. Contextual glosses for buffer/nullness/format, witness distinction. All vocabulary and report tests passed. |
| P2.1 | Remove silent loss in the dataset audit & structured accounting | passed | Structured accounting v2 schema, Semgrep parsed.errors collection, explicit terminal states, all 15 dataset audit integrity tests passed. |
| P2.2 | Route fresh results to separate run directories & RC verification runner | passed | `resultPaths.cjs` env override wired across all 8 reports; `verify_release_candidate.cjs` runner with refusal to overwrite, manifest, log/artifact isolation verified. |
| P3.1 | Share runtime ranking feature construction | passed | `extractFindingRankingFeatures` in `src/findingRanking.ts` shared with `datasetAudit.cjs`; 11/11 ranking parity fixtures passed; bare node import isolation verified. |
| P3.2 | Honest and inspectable ranking comparison runner | passed | `evaluate_unresolved_ranking.cjs` enhanced with dual arms, P@k/R@k, tie tracking, audit orders; all 8 unit tests passed. |
| P3.3 | Run one bounded ranking measurement without tuning | passed | Single 50-pair PrimeVul measurement recorded to `task-evidence/bounded-ranking-20260906/`; linked from `UNRESOLVED_RANKING_DESIGN.md`. |
| P4.1 | Inventory report parity against legacy panel | passed | Created `docs/REPORT_PARITY.md` covering all 13 required rows; documented decision keeping `useNewReportPanel: false` default due to lack of interactive desktop GUI. |
| P4.2 | Minimal typed action bridge for rebuilt report | passed | Typed action messages in `model.ts`, action dispatch/error handling/stale scan guard in `reportPanel.ts`, wiring in all 4 sites in `extension.ts`, buttons in `findingCard.ts` and `overview.ts`. 20/20 tests passed in `scripts/report_action_bridge_test.cjs`. |
| P4.3 | Verify rebuilt report workflow & visual behavior | partially-verified | 13 report suites (132 assertions) passed. The report now opens one worklist ranked by risk, with a numeric risk score on every alert card. Installed desktop checks passed for Default Light Modern, narrow overview/worklist/expanded evidence, and keyboard traversal. Dark/high-contrast themes remain unverified; panel remains default-off. |
| P5.1 | Create current implementation status document | passed | `docs/CURRENT_STATE.md` (and mirrored in extension docs), cross-linked from root & extension READMEs. Accurately documents settings, metrics breakdown, toolchain failure details, and unverified GUI/install status. |
| P5.2 | Assemble fast and full verification profiles | passed | `scripts/verify_release_candidate.cjs` with `--profile=fast` and `--profile=full` tested and verified. Output isolation to `task-evidence/rc-runs/` with run manifest, logs, and artifacts. Dynamic sanitizers skipped and recorded with exact command and linker error. |
| P5.3 | Build and verify provenance-bound VSIX | passed | Provenance-bound package smoke passed. The VSIX was also installed and activated in a separate VS Code user-data/extension profile, where it scanned a real C++ sample and rendered the expected finding. |
| P6 | Optional research preparation (not release prerequisite) | deferred | Declared out of scope for local release candidate per implementation plan §P6. Ready for post-RC work. |

---

## Post-P5 Gap Resolutions (2026-09-07)

### Gap 1: Scanner Edge Cases & Failure Accounting
- **Malformed Scanner Objects**: In `scripts/lib/datasetAudit.cjs`, scanner output that parses syntactically as JSON but provides an invalid schema (e.g., `results` not an array) is rejected with structured error `type: 'invalid-schema'`. Individual finding items in `results` that are null, non-objects, or missing mandatory keys (`check_id`, `path`, `start.line`, `end.line`) are rejected with `type: 'malformed-finding'`. Validation was further hardened to reject non-integer lines (`NaN`, floats), non-positive lines (`start.line < 1`), inverted line spans (`end.line < start.line`), and empty/whitespace keys.
- **Non-Zero Exit & Signal Termination**: In `runJob1`, non-zero exit codes and signal terminations (`result.signal`, e.g. `SIGKILL`) from Semgrep/analyzers are recorded as structured errors (`type: 'exit-nonzero'`) even when stdout yields parseable JSON. Finding items emitted before exit are retained for diagnostics, but `scannerStatus.ok` is set to `false`, causing downstream terminal state calculation to mark `primaryMetricsValid: false` and `runStatus: 'failed'`.
- **Evaluation Harness Integration**: `evaluate_primevul.cjs`, `evaluate_diversevul.cjs`, and `evaluate_secvuleval.cjs` pass `{ allowFailure: true }` to `runJob1`, ensuring scanner execution and parse errors are captured in `job1Failures`, emitted into diagnostic reports, and properly fail the run with exit code 1 without uncaught exception crashes.
- **Regression Suite**: `scripts/dataset_audit_integrity_test.cjs` expanded to 22 regression checks covering all edge cases (22/22 checks passing).

### Gap 2: Source-Input Manifest & Fingerprint Reconciliation
- **Expanded Input Manifest**: `getInputManifest` in `scripts/verify_release_candidate.cjs` expanded from 8 files to 32 comprehensive project files (including all 11 corpus C/C++ files, test fixtures, soundness fixtures, semgrep test rules, custom CodeQL queries, and baseline locks). Unit test in `scripts/verify_release_candidate_test.cjs` verifies >= 25 entries with valid SHA-256 hashes (4/4 checks passing).
- **Drift Detection & Fingerprint Reconciliation**: `scripts/verify_release_candidate.cjs` checks for working tree drift post-run and asserts equality between `dist/build-info.json` `sourceSnapshotSha256` and the run manifest `sourceTreeSha256`.
- **Smoke Test Path Resolution**: `scripts/vsix_smoke_test.cjs` and `scripts/vsix_smoke_test_unit.cjs` updated to resolve artifact paths relative to either repo root or extension root.

### Gap 3: Documentation Audit & Reproduction Testing
- **Documentation Parity**: Audit completed across `FINDINGS.md`, `README.md`, `docs/CURRENT_STATE.md`, `vulsdetector-extension/vulsdetector/docs/CURRENT_STATE.md`, and `docs/REPORT_PARITY.md`. Stale run directories, broken paths, and outdated test counts corrected.
- **Reproduction Commands**: Hardcoded directory collisions eliminated by documenting timestamped default execution (`node scripts/verify_release_candidate.cjs --profile=fast`) and clean target IDs (`--run-id=rc-release-05`). Reproduction commands verified in PowerShell.
- **Invariants Maintained**: Rebuilt report panel remains default-off (`vulsdetector.useNewReportPanel: false`). Interactive desktop extension installation and visual webview rendering remain explicitly documented as `externally-unverified`. Preserved previous candidates `rc-release-02` and `rc-release-03` intact. Active candidate is `rc-release-04`.
