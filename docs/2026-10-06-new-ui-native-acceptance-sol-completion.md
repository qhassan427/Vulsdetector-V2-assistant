# VulsDetector new UI — implementation and native acceptance

Date: 2026-10-06. Product checkout: `C:/Users/sfaiq/.codex/worktrees/recall-coverage-sol/FYP/vulsdetector-extension/vulsdetector`. Base revision: `7c2ad142a83bcb92fad7ba42b2870be2baecdfcf`. Branch: `codex/recall-coverage-sol`.

All ten NUI findings are fixed in code. No NUI implementation finding is partially fixed or open. Native acceptance passed the targeted scenarios below, with explicit limits. This is not exhaustive product certification or a recall/accuracy result.

Only the NEW report panel was tested. `vulsdetector.useNewReportPanel=true` remains enabled in the isolated test workspaces. The original D:/FYP product checkout, Gemini checkout, normal VS Code profile, original review and previous reports/plans were preserved. No delegation was used. Shared scanner and repair receipt changes are included because native tests exposed defects affecting the new panel.

## Findings, in requested order

| Issue | Status | Change | Validation |
|---|---|---|---|
| NUI-01 | Fixed | Local interval, lifetime, buffer and secret checks emit per-file captured-input receipts. Unsupported input is partial, mismatched input unknown, errors failed and aborted work cancelled. Cppcheck records command/configuration, input hash and SARIF failures/diagnostics. Successful CodeQL queries remain explicitly unknown when extraction/source snapshot coverage is unproven. | Native safe case has six complete enabled checks; Cppcheck mixed case records success separately from failed Semgrep. Unsupported C++ and real Kilo input remain partial. Focused tests cover absent receipts, stale disk, unsupported input and aborts. |
| NUI-02 | Fixed | Known scanner failure wins the coverage headline. Genuine unknown and cancelled counters remain visible and can overlap. Engine health is separate from finding count. | Native failed/unknown, malformed JSON and timeout cases show INCOMPLETE with zero alerts. Mixed case retains Cppcheck alerts alongside Semgrep failure. |
| NUI-03 | Fixed | Breakdown includes campaign and contributing engines, including structural and local checks. Primary counts explain the total; supporting counts explicitly overlap. Engine filters match provenance exactly. | Native structural, Semgrep and supporting-lifetime filters show the correct subset. Real CodeQL finding retains supporting lifetime evidence. Export primary-engine totals match alert counts. |
| NUI-05 | Fixed | Bounded sanitized compiler messages include build profile and distinguish missing header, compiler absence, layout failure and unsupported AST. Missing-header advice names include-path/compile_commands recovery. | Native missing generated_missing.h is visible and actionable. Restoring it removes that issue on the next scan; unrelated limitations remain partial. |
| NUI-04 | Fixed | New scans replace the previous new report in a remembered editor group. Source navigation opens the source group and selects the reported range. | Repeated scans, supersession and source navigation retain two editor groups. Separate workspace roots navigate to the correct same.c file and select the exact expression. |
| NUI-07 | Fixed | Basename and line stay together; directory text can shrink. Full path remains accessible and in navigation metadata. | Narrow light-theme 200-alert list remains readable. Long-path same.c files in two workspace roots navigate correctly. |
| NUI-08 | Fixed | Active engine/CWE/status/search scope and filtered/total counts are visible, including empty results and Clear filter. Filter state persists. | Native Semgrep 1/2, structural 1/2, supporting lifetime 1/2, CWE-416 2/2, Secrets 0/2, cleared 2/2 and 200/200 were tested. Export keeps all alerts. |
| NUI-09 | Fixed | Supporting scanner/path evidence, inconclusive contract adjudication, advisory model assessment and independent repair verification have distinct wording. Existing Apply authorization remains independent. | Real lifetime/CodeQL alert shows supporting evidence alongside unresolved adjudication. Explicit SYNTHETIC presentation matrix shows violation-supported, unresolved and bounded-safety states. Invalid synthetic patch fails real compiler verification and cannot Apply. Valid synthetic patch passes real compiler/CodeQL checks, receives a certificate, applies and is freshly reverified. |
| NUI-10 | Fixed | Show/Hide labels, aria-expanded and aria-controls follow expansion state; the controlled region persists and focus is restored. | Native mouse expansion and Space collapse, including a scrolled large-list row, passed. Accessibility labels and controlled regions plus focused regression checks were recorded. Spoken screen-reader output was not tested. |
| NUI-06 | Fixed | The overview supplies the product name once while retaining useful file/repository titles. | Native file and repository headings contain one product prefix. |

## Additional defects found and corrected during native testing

1. Windows cancellation killed the launcher but could leave its Python scanner worker alive. The owned process tree is now terminated before the root, with a bounded wait. Native supersession retests observed worker termination, including a 314 ms cleanup observation. The timeout worker also terminated. This is owned scan-process cleanup, not an unrelated process kill.
2. An older scan completion could mark a newer scan's diagnostics stale. Generation checks now prevent that mutation. Supersession ends with no stale diagnostics; genuine editing during a scan still invalidates its results. Native edit-race cleanup completed in 108 ms in the recorded run.
3. A capped repository scan said 1,999 of 2 files were incomplete. The notification now uses the 2,001 included-file denominator. Final native report says 2 analyzed, 2 complete and 1,999 skipped, and remains INCOMPLETE.
4. Light-theme coverage numbers were faint. New-panel styles now use readable foreground/error colors; light-theme overview and narrow list were checked. Shared old-panel styles were not changed.
5. CodeQL repair certificates compared an exact raw-source receipt with a newline-normalized hash. This rejected a valid Windows CRLF repair. Certificate creation now compares raw bytes with the existing exact receipt. No verification condition was removed. The regression test first reproduced rejection, then accepted the exact receipt while rejecting normalized receipts and changed source bytes. The final native flow certified, applied and reverified the repair.

## Evidence

Current evidence: `D:/FYP/task-evidence/recall-coverage-v3/ui-new-acceptance-sol-2026-10-06`.

Earlier new-panel evidence, preserved and reused for unchanged scenarios: `D:/FYP/task-evidence/recall-coverage-v3/ui-new-fixes-sol-2026-10-06`. Earlier review evidence and fixtures remain in their original directories.

| Scenario | Native evidence/result |
|---|---|
| Safe, vulnerable, partial, missing/restored header, failed plus unknown, engine/CWE/empty filters, repeated scans, expansion/collapse | Earlier completion report and observations 01–28; current mixed/real CodeQL and large-list checks extend them. |
| Cancelled by supersession | native-cancellation-after.txt, driver run timestamps, cancellation-process-observation.json. The before-fix failure is retained. Replacement report is a separate completed scan, not a relabelled cancelled campaign. |
| Malformed scanner output | native-malformed.txt; zero alerts with failed/incomplete coverage, exported. |
| Scanner timeout | native-timeout.txt and timeout-cleanup.json; zero alerts with failed/incomplete coverage, worker gone, exported. |
| Edit during scan | native-edit-race.txt; old input invalidated, stale diagnostics retained for the genuine edit, owned worker gone. |
| More than 2,000 sources | native-bulk-final.txt/.jpg; 2,001 synthetic source files, intentional admission limit 2, 1,999 skipped. This tests accounting/admission boundaries, not analysis of all 2,001 files. |
| Multiple workspace roots and equal long-path basenames | native-multi-root-* evidence; each chosen root produces 3 alerts, and navigation selects the correct same.c expression. Product scans the selected root; no all-roots scan is claimed. |
| 200 alerts | native-200-overview.txt/.jpg and native-200-list-light.txt/.jpg; all 200 retained, 200/200 visible, export has 200 rows. Earlier evidence records representative scrolling, expansion/collapse and exact line-102 source selection. |
| Real source | native-real-kilo.txt/.jpg and real-source-receipt.json; exact copy of antirez/kilo commit 0099562d0e79aea0c6deedfa1ee0ef4a3a8883b7, 49 Semgrep alerts retained. POSIX/compiler/parser limitations remain partial. This is one real upstream file, not a recall benchmark. |
| Distinct adjudication presentations | native-synthetic-stage-matrix.txt/.jpg; explicitly synthetic production-webview presentation fixture. It does not establish real adjudication correctness. |
| Repair rejection and certification | native-repair-unverified.*, native-repair-invalid.*, native-repair-certified.txt/.jpg. Local synthetic model response cannot grant Apply. Real CMake/compiler and CodeQL verification grant the final certificate. |
| Apply and fresh verification | native-repair-applied.txt/.jpg contains the native “Applied and reverified” notification and changed source. Repair export has fixReady=true only after certification. Source before and after is in the disposable repair workspace/evidence. |
| Export parity | export-parity.json and check_exports.py; 11 native export sets pass JSON/findings-CSV row parity, primary-engine totals, CWE totals and coverage-CSV outcome/summary parity. Counts include 200, 49, 3, 1 and failed/incomplete zero-alert cases. |

Build and validation: `npm run compile` and `npm run compile-tests` passed. All 23 focused scripts in focused-tests.json passed; individual logs are saved. These checks support, and do not replace, native acceptance. `git diff --check` passed with only Windows line-ending notices. No old-panel test suite was run.

Native testing used actual installed Windows VS Code with dedicated `--user-data-dir` and `--extensions-dir` beneath the evidence directory. Final installed production bundles match the built files; SHA-256 receipts are in final-build-receipt.json. Temporary diagnostic instrumentation was removed before the final build and native repair test. No normal-profile extension installation or external model service was used. The loopback fixture provider supplied deliberately synthetic advisory responses; real scanners and verification tools made their own decisions.

## Reproduction

Read the original review and existing driver before running fixtures. Launch VS Code with the current evidence `profile` and `extensions` directories and the relevant disposable workspace. Keep the new panel enabled and live lint disabled. Current driver shortcuts Ctrl+Alt+1 through 8 cover safe, lifetime, missing header, restored header, 200 alerts, failed scanner, mixed engines and supersession. Ctrl+Alt+9 covers malformed output, Ctrl+Alt+0 timeout, and Ctrl+Alt+E edit-race. Ctrl+Alt+R scans a repository; Ctrl+Shift+F9 scans the focused source editor. Ctrl+Shift+F10 opens only the explicitly synthetic stage presentation fixture. Ctrl+Shift+F8 reloads the isolated window. Do not use Ctrl+Alt+S: it conflicts with this machine's HP utility.

Exports are generated using the visible new-panel Export Report action. Run check_exports.py to compare saved JSON and CSV. Repair reproduction uses the saved local fixture provider, repair workspace, CMake/Ninja/Clang and real CodeQL configuration; the provider must be started explicitly. It is not a production AI provider or accuracy test.

## Remaining limitations

- All 200 individual row actions were not exercised. Representative virtual-list scrolling, expansion/collapse and exact navigation plus all-alert export parity were tested.
- Spoken screen-reader announcements were not tested; native accessibility trees and automated ARIA checks were tested.
- Cancellation acceptance covers native supersession and timeout. Production progress currently has no direct user Cancel button, so no Cancel-button flow is claimed.
- Large real multi-file projects were not benchmarked. The 2,001-file case is a synthetic admission-boundary test, and the real upstream case is one Kilo file.
- Supported/unresolved/bounded-safety stage variants were tested as explicitly synthetic presentation fixtures. Real end-to-end adjudication for every variant is not established.
- Successful scan-time CodeQL query execution still has honest unknown extraction/source-snapshot coverage. Independent repair verification has its own validated receipts; its success does not upgrade scan coverage.
- Native stale-source rejection at the moment of Apply was not separately exercised after the final CRLF fix. Focused certificate/snapshot tests cover changed source rejection, and the native edit-during-scan case covers stale scan input.

No genuine unknown coverage was suppressed, no incomplete scan was called complete, and no advisory verdict enabled Apply. The remaining items are explicit acceptance limits, not claims of failure or hidden clean results.

The user authorized pushing this branch. The branch push receipt (commit and remote comparison) is saved separately under the current evidence directory after the push. No main-branch merge, force push, normal-profile installation or product publication is part of this work.
