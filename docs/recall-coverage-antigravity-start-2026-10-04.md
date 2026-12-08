# Antigravity can begin G1

The version 1 coverage contract and fixtures are frozen and tested. Start **G1 only** from the Gemini plan. G2, G3 and G4 still depend on Sol's build-profile/settings handoff; `package.json` is not assigned yet.

## Exact starting point

- Shared Git repository: `D:/FYP`.
- Sol implementation branch: `codex/recall-coverage-sol`.
- Frozen code commit: `0c289d526fe599572790492f75d1f2c4f0f53e8c`.
- Sol checkout: `C:/Users/sfaiq/.codex/worktrees/recall-coverage-sol/FYP`.
- Product folder within a checkout: `vulsdetector-extension/vulsdetector`.
- Gemini plan: [Part B](D:/FYP/docs/superpowers/plans/2026-10-04-vulsdetector-recall-coverage-gemini.md).
- Master spec: [Contracts and constraints](D:/FYP/docs/superpowers/plans/2026-10-04-vulsdetector-recall-coverage-master.md).

Create your own isolated worktree/branch from that exact commit. Do not switch or clean the original dirty `D:/FYP` checkout and do not edit Sol's checkout. This commit includes a separate snapshot of existing product changes; review Gemini's eventual diff against the frozen code commit, not against the older project HEAD.

## Frozen inputs

- `src/scanOutcome.ts`: all shared types, `summarizeCampaignCoverage`, `canReportNoFindings`, and browser-safe path identity.
- `src/report/model.ts`: `ScanSummary.campaign?: ScanCampaign`, `ReportModel.campaignCoverage?: CampaignCoverage`, and legacy coverage state.
- `scripts/fixtures/coverage_campaign.cjs`: `makeCoverageFixture('complete'|'partial'|'failed'|'unknown'|'truncated'|'mixed')`.
- `docs/recall-coverage-handoff-2026-10-04/`: six serialized campaign examples and `contract-receipt.json`, in the frozen commit.

Counts are files, not alerts or engine runs. Mixed fixture: 3 included, 2 analyzed, 1 complete, 1 partial, 1 failed. Complete fixture: 1 included/complete file. Unknown/missing campaign means unknown coverage. Unknown dependencies prohibit reuse/certification but do not automatically mean a scanner failed to read a file. Preserve disabled-engine and discovery-limit disclosures.

## Assigned G1 files

Create `src/report/coveragePresentation.ts` and `scripts/coverage_presentation_test.cjs`. Modify only coverage/metadata rendering in `src/report/client/overview.ts`, `src/report/client/findingCard.ts`, `src/report/client/styles.css`, `src/reportRender.ts`, and their directly relevant existing tests. Sol owns host integration, shared models/types, scanner/build/recovery code and `package.json`. Submit any shared-file wiring needed as a small separate note.

Follow G1's tests and keyboard/pagination requirements. Return your branch, commit, allowed-file diff, test evidence and wiring note. Write completion evidence under `task-evidence/recall-coverage-v3/gemini/` in your checkout. Do not overwrite old reviews or plans.

## Current Sol progress and limits

Implemented: paired evaluation infrastructure, frozen numerical gates, explicit campaign contracts, local source discovery without a hidden 2,000-file cap, Semgrep error/skip normalization, manual file/repository campaign wiring, and legacy unknown coverage. Known findings survive partial/interrupted output and malformed error metadata. Both report models can consume the contract.

Verified: TypeScript/abstention checks; full compile/lint/bundle; 14 focused scripts including actual Semgrep 1.168.0 coverage smoke; repair certification regression. Independent Sol review found three important defects, each reproduced and fixed with regression tests. Original copied product inputs are byte-identical in `D:/FYP` after this work. Directory-junction cases ran; privileged Windows file-symlink creation was unavailable (`EPERM`). Actual UI acceptance is still pending.

S1's fresh independently reviewed upstream corpus is not assembled; accuracy baseline is not measured. No improved recall percentage or release readiness is claimed. S3–S8 remain pending. Current legacy engine adapters report successful runs as unknown when detailed coverage receipts are absent. The new UI must explain this honestly.

## Paste into Antigravity

> Use the requested Gemini Flash model if available. Implement G1 only from `D:/FYP/docs/superpowers/plans/2026-10-04-vulsdetector-recall-coverage-gemini.md`, following the master spec and this handoff. Start in your own isolated worktree from commit `0c289d526fe599572790492f75d1f2c4f0f53e8c` in repository `D:/FYP`. Read the frozen `src/scanOutcome.ts`, report model and fixture campaigns first. Build the shared coverage presentation and use it consistently in both report panels, including unknown/partial/failed/truncated states, correct unique-file counts, disabled engines, escaped paths, keyboard disclosure and 50-row issue batches. Preserve every alert and existing severity/evidence. Only edit the assigned G1 files. Do not edit shared/scanner/build/recovery files or `package.json`; return minimal host wiring requests to Sol in a separate note. Run G1's tests and provide a reviewable branch, commit and evidence. G2/G3/G4 wait for the next Sol handoff. Do not alter old reviews or plans.
