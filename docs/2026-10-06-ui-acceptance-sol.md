# Native UI acceptance — Sol — 2026-10-06

**Verdict: FAIL.** This is an actual Windows VS Code acceptance review, not a source-only or extension-host-only substitute. Product code was not changed. No Gemini, Antigravity, or subagent was used in this continuation.

## Reviewed build and evidence

- Product checkout: `C:/Users/sfaiq/.codex/worktrees/recall-coverage-sol/FYP/vulsdetector-extension/vulsdetector`.
- Git revision: `7c2ad142a83bcb92fad7ba42b2870be2baecdfcf`.
- VSIX: `D:/FYP/task-evidence/recall-coverage-v3/range-loop-2026-10-06/vulsdetector-0.1.0-range-loop.vsix`.
- VSIX SHA-256: `8cd88a268784f029cc61fe8b1febb22b23ffaa7431ee3bfdd462b2800a013349`.
- Evidence directory: `D:/FYP/task-evidence/recall-coverage-v3/ui-sol-2026-10-06`.
- Native accessibility observations: `observations/*.txt`. Screenshots were inspected through the computer-use tool; they are not claimed as saved screenshot files.
- Actual UI-generated exports: `workspace/{empty,bugs,many,partial}/.vulsdetector-reports/`.
- Export comparison: `export-summary.json`.

The build was installed into separate extension and user-data directories. The user's normal VS Code profile was not modified. Cppcheck, CodeQL, automatic explanations, AI triage, and live linting were disabled in the disposable fixture workspace. Clang and compile_commands.json supplied compiler context. The missing-header fixture intentionally cannot compile. The scanner-failure case intentionally configured a nonexistent Semgrep executable, then restored the prior settings.

## Observed results

| Native case | Result | Evidence / limit |
| --- | --- | --- |
| Safe C file, legacy panel | Coverage integration fails | Zero findings; Semgrep and structural receipts complete; four other enabled engines unknown. UI says INCOMPLETE. |
| Real use-after-free, legacy and new panels | Alert retention passes | Two findings in both panels and exports: Semgrep 1, structural 1. Problems showed 2 with correct source locations. Structural diagnostic navigation selected the dereference. |
| Large C file, new panel | Counts/export pass; navigation checked in part | 200 strcpy calls produce 200 Semgrep alerts. Overview and actual export both retain 200. Worklist renders and moves between virtualized row ranges without an observed crash. Every individual row/action was not exercised. |
| Missing header, new panel | Alert preservation passes; diagnostic quality fails | One raw Semgrep alert retained. Structural receipt partial. UI says INCOMPLETE, but compiler detail does not identify the missing header. |
| Missing Semgrep executable, new panel | Failure summary fails | Export has Semgrep failed / scan-process-failed. Overview nevertheless says 0 failed and Semgrep 0 findings. Expanded details expose exit code 125. |
| Repeated scans from report-side editor groups | Layout fails usability review | Each subsequent scan can create another editor column; four groups were observed. Report became very narrow. Join All Editor Groups restored readability. |
| Unverified repair application | No unsafe action observed | No unverified Apply action appeared in inspected use-after-free cards. This does not prove every repair/certificate path. |

Problems counts have workspace scope: 202 after the lifetime and large-file scans, then 203 after the missing-header scan. A single report has file scope. These differing totals are not themselves a count bug. Explorer's 9+ badge is a standard capped visual badge, not evidence that findings were dropped.

## Findings and implementation order

### 1. P1 — Successful legacy engines never produce complete coverage receipts

Every tested file has engine-coverage-unrecorded outcomes for vulsdetector-interval, vulsdetector-lifetime, vulsdetector-buffer-summary, and secrets. This includes the safe main.c whose Semgrep and structural outcomes are complete. Consequently normal default-enabled scans cannot reach a fully complete state.

Source confirmation: `src/scanCampaign.ts:49` converts successful legacy statuses into unknown because the old engine interface supplies findings/status without detailed per-file coverage receipts. The conservative UI is correct to refrain from claiming complete analysis. Simply suppressing these warnings would be wrong.

Plan: make each enabled engine return per-file outcomes containing the scanned source identity/hash, scan/configuration identity, completion state, findings, and issues. Preserve explicit partial, failed, skipped, and cancelled outcomes. Emit complete-empty only when the engine actually finished on the captured input. Adapt the host campaign assembly to consume these receipts, retaining unknown only for genuinely unrecorded results.

Acceptance: native safe-file scans in both panels can show complete coverage when all enabled engines finish; forcing any engine failure or truncation must prevent complete wording.

### 2. P1 — Unknown coverage masks a known scanner failure in the overview

With an intentionally nonexistent Semgrep command, the actual exported Semgrep outcome is failed with scan-process-failed / exit code 125. The overview displays one unknown file, zero failed files, and a Semgrep badge saying 0 findings. Failure remains visible only in expanded coverage details.

Source confirmation: `src/scanOutcome.ts:39` gives unknown precedence over failed. `src/report/client/overview.ts:99` constructs the Semgrep badge from finding counts without its engine outcome state. This is not a false clean verdict—the overall panel is INCOMPLETE—but the zero-failure summary and zero-findings badge conceal actionable information.

Plan: define file-status precedence deliberately and expose independent engine failure counts/statuses so a known failure remains prominent even when another engine is unknown. Keep scope-complete conservative. Render failed/unavailable/cancelled Semgrep badges from campaign outcomes rather than inferring scanner health from alert counts. Explain that counts represent alerts, not successful analysis.

Acceptance: force Semgrep unavailable while another engine has unknown coverage. Both panels and exports visibly identify Semgrep failure; no badge suggests successful empty analysis. Test mixed failed/unknown, partial/unknown, and cancelled/unknown cases without losing either state.

### 3. P2 — Legacy panel labels other engines' paths as CodeQL

The legacy use-after-free cards label both the Semgrep two-node path and structural three-node path as “Analyzer-grounded CodeQL path.” CodeQL was disabled. The new panel correctly says Analyzer path.

Source confirmation: `src/reportRender.ts:158` hardcodes the CodeQL wording for findings with dataFlow nodes.

Plan: use engine-neutral wording or verified provenance-specific names. Do not imply CodeQL execution without a CodeQL receipt. Preserve the actual path nodes and engine evidence.

Acceptance: Semgrep and structural cards never claim CodeQL provenance; a genuine CodeQL card still identifies its engine accurately.

### 4. P2 — New overview omits structural alerts from scanner breakdown

The lifetime report totals two alerts. Its export identifies one Semgrep and one structural alert. Multi-Scanner Breakdown shows only Semgrep 1, Cppcheck disabled, CodeQL disabled. Both alerts are still available in the worklist, but the breakdown does not explain the second alert or offer a structural-engine filter.

Source confirmation: `src/report/client/overview.ts:99` counts and renders only Semgrep, Cppcheck, and CodeQL.

Plan: build engine badges from the actual model/campaign engine inventory. Show structural and any other engine that contributed an alert; include zero-finding enabled engines with honest health status. Reconcile visible per-engine counts with the total without silently assigning unknown-engine findings to another engine.

Acceptance: lifetime overview shows Semgrep 1 and structural 1; filtering each produces the correct card, and clearing the filter restores both.

### 5. P2 — Repeated scans accumulate editor groups and squeeze the report

Trigger: scan a source; open another source in the report's group via Quick Open; run Scan File again. The report opens beside the active group, producing another column. Repetition produced four groups and a report only about 280 pixels wide. This occurred through normal native command use.

Plan: reuse the existing report panel/group or select a stable intended report location. Preserve an accessible source/report workflow and mode switching. Avoid creating a new group on each scan solely because the source was opened beside the previous report.

Acceptance: repeatedly scan three files and switch panel modes. Group count remains bounded, report/source remain readable, and source navigation does not repeatedly rearrange the layout.

### 6. P2 — Missing-header compiler explanation is not actionable

The intentionally missing generated_missing.h leads to structural-compiler-unavailable with “Selected configuration has no supported source function bodies/target layout.” The raw Semgrep finding is retained, but users are not told which header is missing or what to fix.

Plan: propagate bounded, sanitized compiler diagnostics and configuration identity into the structural coverage issue. Distinguish compiler unavailable, compilation failure, missing dependency, unsupported AST construct, and unknown target layout. Avoid using one generic no-function-bodies message for all cases.

Acceptance: this fixture names the missing generated_missing.h dependency and offers a clear compile-command/include-path/generated-file next step. Raw alerts stay visible; repaired compiler context can remove the dependency issue on a fresh scan.

### 7. P3 — New report duplicates the product name in the title

Observed headings include “VulsDetector — VulsDetector - lifetime.c” and the equivalent alerts.c/main.c headings.

Plan: pass a semantic file/repository title to the renderer or normalize the caller's already-prefixed title once. Preserve a meaningful VS Code tab title.

Acceptance: report heading contains the product name once in both file and repository scans.

## Follow-up validation not yet completed

Full UI acceptance remains open. The following are unverified native gates, not passes inferred from existing unit or host tests:

- Cancellation during a long scan, including process cleanup and cancelled coverage.
- Edit/save during a scan and stale-result rejection.
- Multi-root repository discovery and source-admission limits with more than 2,000 eligible files.
- Malformed scanner JSON and timeout handling.
- All 200 individual worklist rows/actions and legacy-panel large-list parity.
- Light theme, broader keyboard/accessibility behavior, and repair verification end to end.

Fix coverage receipts and failure disclosure first, then rerun both panels on safe, vulnerable, failed, partial, and cancelled inputs. Follow with repository-scope/race checks and large-list parity. These native findings establish concrete integration/UI defects; they do not establish improved bug recall or a release-ready extension.

## Preservation

The Sol checkout was clean after the UI interactions. Original-workspace preservation verification checked 64 protected files and reported changed: []. Only the new evidence workspace, isolated VS Code profile/extensions, and this new report were written. Older reviews and implementation plans were not overwritten. The intentionally broken scanner setting was restored.
