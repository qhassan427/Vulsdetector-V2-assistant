# VulsDetector new UI fixes — Sol completion report

Date: 2026-10-06. Product: C:/Users/sfaiq/.codex/worktrees/recall-coverage-sol/FYP/vulsdetector-extension/vulsdetector.
Reviewed and current HEAD: 7c2ad142a83bcb92fad7ba42b2870be2baecdfcf. The checkout was clean before implementation; changes are uncommitted. No push or publication.

Fixed in code: NUI-01 through NUI-10. Partially implemented NUI findings: none. Open implementation NUI findings: none. Native acceptance is partial, for the limits explicitly recorded below.

All ten requested defects have code fixes. Acceptance is qualified by the explicit limits below; this is not a claim that every native scenario passed. The original review, previous plans, original D:/FYP product, and Gemini checkout were preserved. Only the new panel was exercised, with vulsdetector.useNewReportPanel=true throughout.

| Order | Issue | Fix status | Change and evidence |
|---|---|---|---|
| 1 | NUI-01 | Fixed, with conservative CodeQL coverage | Captured-text local engines now emit per-file execution receipts. Unsupported constructs are partial; mismatched snapshots unknown; failures/cancellation keep their actual states. Cppcheck records command/configuration, captured hash, SARIF diagnostics and invocation failures. CodeQL returned queries get an explicit unknown extraction-snapshot receipt rather than a false complete claim. Safe native report: six enabled checks complete; real Cppcheck native mixed case: complete receipt. Focused tests cover missing receipts, stale disk, unsupported input and pre-aborted work. |
| 2 | NUI-02 | Fixed | Known failure takes precedence for the file headline; independent unknown/cancelled counters remain visible and may overlap. Engine badges include failure health. Native failed+unknown case retains both states; final mixed case shows Semgrep failed and Cppcheck complete. Zero alerts remains INCOMPLETE after scanner failure. |
| 3 | NUI-03 | Fixed | Breakdown derives engine inventory from the campaign and alert provenance. Primary counts explain the total; separately labeled supporting counts may overlap. Exact engine filters include supporting engines. Native lifetime report: Semgrep 1 + structural 1 = 2; Lifetime summaries has 1 supporting alert and its filter shows 1 of 2. |
| 4 | NUI-05 | Fixed | Coverage details carry bounded sanitized compiler diagnostics and build-profile identity. Missing headers, unavailable compiler, unknown target layout and unsupported AST have distinct reasons. Native missing-header details name generated_missing.h and explain include-path recovery. Restoring the header clears that issue on a fresh scan; a separate unknown-call limitation correctly remains partial. |
| 5 | NUI-04 | Fixed | New reports reuse a remembered editor group and replace the prior new panel. Three sequential source scans, including sources opened in the prior report group, retained two editor groups. Source navigation targets the source group. Old renderer behavior was not edited or tested. |
| 6 | NUI-07 | Fixed for tested long-path layout | Collapsed cards reserve space for basename and line; directory portions shrink. Full path remains in tooltip/accessibility and navigation data. Native long-path 200-alert list remained readable. Opening the line-102 call selected the exact 19-character strcpy expression in the correct source. Multi-root acceptance remains unverified. |
| 7 | NUI-08 | Fixed | Worklist shows the active engine/CWE/status/search scope, filtered/total counts and Clear filter. Native Semgrep 1/2, structural 1/2, supporting lifetime 1/2, CWE-416 2/2, Secrets 0/2, clear 2/2 and large list 200/200 were exercised. Filtering does not delete exported alerts. |
| 8 | NUI-09 | Fixed; scenario coverage limited | Copy explicitly names contract adjudication, scanner/path support and independent repair verification. Native lifetime evidence shows supportive memory-lifetime path separately from inconclusive adjudication. Verdicts and independent Apply authorization are unchanged. Full native supported/uncertain/contradicted adjudication matrix and verified repair are unverified. |
| 9 | NUI-10 | Fixed | Expansion changes Show the evidence to Hide the evidence and sets aria-expanded/aria-controls on a persistent controlled region. Focus is restored after render. Native mouse expansion and Space collapse worked, including a scrolled large-list row. Accessibility tree confirms labels/controlled region; spoken screen-reader announcements were not tested. |
| 10 | NUI-06 | Fixed | Overview owns the product prefix once, preserving useful tab identity. Native file heading contains VulsDetector once. Native repository heading also contains the product once; evidence is recorded below. |

## Evidence and checks

New evidence directory: D:/FYP/task-evidence/recall-coverage-v3/ui-new-fixes-sol-2026-10-06. Existing evidence directories were inputs and were not overwritten.

- Build: npm run compile (TypeScript, ESLint, bundles) and npm run compile-tests passed. git diff --check passed; Git only emitted line-ending normalization warnings.
- Fifteen focused scripts passed; names and status are in focused-tests.json, with one log each. new_ui_review_test.cjs includes twelve regression assertions; cppcheck_coverage_host_test.cjs exercises the real local Cppcheck executable. The separate Semgrep process cleanup test also passed. These are supporting checks, not native acceptance substitutes.
- Native Windows VS Code used its actual installed executable with dedicated --user-data-dir and --extensions-dir under the evidence directory. Bundles were copied only to that extension directory; matching SHA-256 hashes are in build-receipt.json. No normal-profile installation.
- Native observations 01–19 are in observations/. Additional observations 20–28 and representative screenshots are at the evidence root. The final text-engine adjustment conservatively marks unsupported C++/control-flow constructs partial even when another function is recognized. It does not change the C fixtures used for native acceptance. Disposable native-driver commands open actual source documents and invoke production scanFile. Findings come from real local scanners; the delayed cancellation wrapper is explicitly synthetic test infrastructure.
- Native Export Report produced JSON, findings CSV, coverage CSV and Markdown. export-parity.json checks JSON finding count against CSV row count and exported engine totals. Safe=0; failed=0 with incomplete coverage; restored missing-header=1 with remaining partial coverage; lifetime=2; large fixture=200; repository=204. Every exported fixture had zero fixReady alerts.
- Representative large-list scrolling, evidence expansion/collapse and exact source selection were exercised; all 200 individual actions were not tested.

## Cancellation and remaining acceptance limits

Native supersession started a delayed real Semgrep scan, waited for its process marker, then invoked a second scan. The replacement safe report showed zero alerts and retained two groups. The cancelled campaign was not relabeled complete; the visible complete report belonged to the second scan. Driver timestamps are in workspace/native-driver-runs.jsonl; observation 19 records the replacement report.

Immediate descendant cleanup is NOT accepted: the delayed Python process was observed alive shortly after supersession and later gone after its delay. The focused process-tree suite passes, but that does not override the native observation. A direct user Cancel-button flow is unverified; the current production scan progress has no cancellable button. The source still showed one incomplete-parse diagnostic after this exercise; absence of stale diagnostics under supersession is therefore not accepted. No cleanup/stale-diagnostic fix is claimed here.

Real CodeQL database extraction/hash coverage remains unknown by design and has no native acceptance claim. Native verified Apply, full lifetime adjudication variants, multiple workspace roots, light theme, edit-during-scan rejection, malformed JSON/timeout UI, more than 2,000 sources, large real repositories, and all 200 row actions remain unverified. Synthetic fixtures establish presentation and coverage accounting behavior, not real-world recall or accuracy.

During testing, a recommendation notification intercepted a click and installed the C/C++ extension pack in the disposable profile. It was uninstalled; CLI --list-extensions subsequently listed only the acceptance driver and VulsDetector. Recommendations were disabled to prevent further overlay interference. The normal profile was untouched.

## Reproduction

Open the evidence workspace using its isolated profile/extension directories. Keep the new-panel setting true. Ctrl+Alt+1 through Ctrl+Alt+8 run safe, lifetime, missing-header, restored-header, 200-alert, failed-scanner, mixed-engine and supersession cases respectively. Export through the visible new report. Read driver source before running the synthetic delayed case. Test outcomes and receipts, rather than inferring scanner success from alert count.

## Repository native follow-up

The final native production repository scan analyzed eight included files and displayed 204 alerts, keeping all eight files partial rather than claiming complete coverage. The heading was VulsDetector — Repository — workspace. The report and source still occupied two editor groups. Observation 24 and its screenshot record the overview; native export is under workspace/.vulsdetector-reports/.

Two fixtures have the basename same.c under identity/first and identity/second, each below a long directory name. The supporting lifetime filter showed 3 of 204 alerts. Observation 25 and screenshot preserve both full accessibility identities and readable same.c:2 labels. Observations 26–27 record navigation to each correct directory and selected source range. Multiple workspace roots remain unverified.

Final native smoke test after the last bundle reload: safe main.c showed zero alerts, six enabled engines complete, no editor problems and two groups. Observation 28 and screenshot record this. The new-panel setting remains enabled.
