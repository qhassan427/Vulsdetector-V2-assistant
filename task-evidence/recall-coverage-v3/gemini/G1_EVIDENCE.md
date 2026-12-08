# G1 Implementation Evidence: Scan Coverage Presentation

## Task Summary
Implemented G1 only: improved how VulsDetector displays scan coverage in both legacy (`src/reportRender.ts`) and experimental (`src/report/client/overview.ts`) report panels, and added analysis provenance display to finding cards (`src/report/client/findingCard.ts` and `src/reportRender.ts`).

## Starting Point
- Base repository: `D:/FYP`
- Frozen commit: `0c289d526fe599572790492f75d1f2c4f0f53e8c`
- Worktree: `D:/FYP-worktrees/recall-coverage-gemini-g1`
- Branch: `gemini/recall-coverage-g1`

## Implementation Details

### 1. `src/report/coveragePresentation.ts`
- Implemented `buildCoveragePresentation(campaign: ScanCampaign | undefined): CoveragePresentation`:
  - Consumes `summarizeCampaignCoverage(campaign)` and `canReportNoFindings(campaign)` from `src/scanOutcome.ts`.
  - Accurately tracks unique canonical files (not alerts, engine runs, or configurations).
  - Handles `complete`, `incomplete`, and `unknown` coverage statuses.
  - Generates plain-English headlines:
    - Complete with no findings: `"No findings from the selected checks. This does not prove the project is free of bugs."`
    - Incomplete/failed: Plainly states analyzed vs included file counts with partial/failed/unknown breakdown; never claims clean status.
    - Missing/absent campaign: `"Analysis coverage is unknown for this report."`
  - Gathers per-file issues from both discovery and individual engine outcomes.
  - Lists enabled engines, disabled engines (e.g. CodeQL marked as disabled, not failed), and configurations.
  - Identifies truncated discovery with note: `"Discovery stopped at the configured limit; additional files may not be listed."` without inventing counts.
- Implemented `renderCoveragePresentation(value: CoveragePresentation, options?: CoverageRenderOptions): string`:
  - Renders status banner, scope notes, count summary grid, engine row, and accessible disclosure.
  - Keyboard-accessible coverage disclosure:
    - Real `<button>` with `class="coverage-disclosure-btn"` and visible focus outline (`:focus-visible`).
    - `aria-expanded="true|false"` and `aria-controls` linked to region.
    - Associated region `<div role="region" aria-labelledby="...">`.
    - Paginates in 50-issue initial batch with explicit "Show more" button for subsequent 50-issue batches.
    - Wrapped diagnostic text (`white-space: pre-wrap; word-break: break-word`) preserving full details.
    - Strict HTML escaping for hostile strings and preservation of Unicode filenames.

### 2. Panel Integration
- Experimental overview (`src/report/client/overview.ts`):
  - Integrates `renderCoveragePresentation` when `model.summary.campaign` is present.
  - Preserves legacy coverage block when legacy unanalyzed files exist without campaign.
  - Reports `"Coverage unknown"` if neither campaign nor scanned files exist.
  - Maintains stable disclosure open/closed state across rerenders.
- Legacy overview (`src/reportRender.ts`):
  - Integrates `renderCoveragePresentation` in `renderCoverageWarning(summary)` when `summary.campaign` is present.
  - Displays `"Files analyzed: X of Y"` in `renderSummaryBreakdown`.
  - Preserves existing legacy fallback when unanalyzed files are present.

### 3. Finding Card Provenance
- `src/report/client/findingCard.ts` and `src/reportRender.ts`:
  - Detects `analysisProvenance` (original `raw` vs recovery modes `preprocessed`, `c-identifier-rewrite`, etc.).
  - Displays named configuration and mapping status.
  - Explicit disclosure note for recovered findings:
    `"Recovered analysis read additional code; it does not imply all configurations or checks succeeded."`
  - Preserves every existing alert, CWE, scanner message, severity, and evidence strength.

### 4. Styles (`src/report/client/styles.css`)
- Styled `.coverage-presentation`, `.coverage-stats-grid`, `.coverage-stat`, `.coverage-disclosure-btn`, `.coverage-issue-table`, and `.analysis-provenance`.
- Added `:focus-visible` styling for full keyboard accessibility.

## Validation Results
All tests passed with exit code 0:
1. `rtk npm run compile-tests` -> EXIT 0 (abstention guard: ok)
2. `rtk proxy node scripts/coverage_presentation_test.cjs` -> EXIT 0 (12 passed)
3. `rtk proxy node scripts/report_overview_test.cjs` -> EXIT 0 (17 passed)
4. `rtk proxy node scripts/report_finding_card_test.cjs` -> EXIT 0 (45 passed)
5. `rtk proxy node scripts/report_view_model_test.cjs` -> EXIT 0 (27 passed)
6. `rtk proxy node scripts/report_render_test.cjs` -> EXIT 0 (28 passed)
7. `rtk npm run report-virtual-list:test` -> EXIT 0 (6 passed)
8. `rtk npm run report-worklist:test` -> EXIT 0 (12 passed)
9. `rtk npm run report-filter:test` -> EXIT 0 (11 passed)
10. `rtk npm run report-state:test` -> EXIT 0 (6 passed)

## Minimal Wiring Note for Sol
In `src/report/reportViewModel.ts`:
1. In `ViewModelFinding`, expose optional `analysisProvenance?: Finding['analysisProvenance']`.
2. In `buildDetailModel(f: ViewModelFinding)`, propagate `f.analysisProvenance` to `(detail as any).analysisProvenance` and/or append `{ key: 'sourceMode', value: f.analysisProvenance.sourceMode }`, `{ key: 'configurationId', value: f.analysisProvenance.configurationId }`, and `{ key: 'mapping', value: f.analysisProvenance.mapping }` to `technical`.
