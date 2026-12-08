# New UI only — detailed native review — 2026-10-06

## Result and scope

**Acceptance: failed. Ten defects or usability issues are documented below. None was fixed during this review.**

The active disposable VS Code workspace has `vulsdetector.useNewReportPanel: true`. All interactions in this follow-up used the new panel. Old panels were not reopened for testing. The user's normal VS Code profile and product source were not changed.

Reviewed product revision: `7c2ad142a83bcb92fad7ba42b2870be2baecdfcf`. Installed VSIX SHA-256: `8cd88a268784f029cc61fe8b1febb22b23ffaa7431ee3bfdd462b2800a013349`.

Fresh native observations are in `D:/FYP/task-evidence/recall-coverage-v3/ui-new-only-2026-10-06/observations/`. The fresh use-after-free export is copied to `fresh-lifetime-export.json` in that directory. Its original UI-generated export is `D:/FYP/task-evidence/recall-coverage-v3/ui-sol-2026-10-06/workspace/bugs/.vulsdetector-reports/2026-10-06T10-52-52-179Z-VulsDetector---lifetime.c.json`.

Earlier tests that already used the new UI supply the missing-header, nonexistent-scanner, and repeated-group evidence. Those results are identified explicitly below; they are not claimed as fresh reruns. Their full evidence is retained under `D:/FYP/task-evidence/recall-coverage-v3/ui-sol-2026-10-06/`. No issue is inferred solely from an old-panel screenshot.

## Tests and positive results

- Fresh Scan File on valid lifetime.c: new overview totals two alerts; fresh export contains Semgrep 1 and structural 1.
- Clicking Semgrep's engine badge gives one card. Back to Overview followed by All Alerts gives two cards again. Filtering did not delete the other alert.
- Opening both cards shows distinct two-step and three-step analyzer paths. The structural card correctly identifies Compiler AST, default configuration, and exact mapping.
- New panel uses Analyzer path rather than incorrectly claiming CodeQL provenance.
- Large-list overview/export retain 200 alerts. This follow-up opened an alert in a scrolled virtualized range, inspected its evidence/actions, and used Open in editor. The editor revealed its source around line 64. Its cursor remained at line 1; exact selection was not demonstrated by that action.
- Expanding and collapsing cards works, although the button wording does not reflect the state.
- No unverified Apply action appeared in the inspected un-explained cards. Explain & fix and Run deep CodeQL were not invoked; no remote explanation or repair-verification success is claimed.

## Detailed findings

### NUI-01 — P1: Enabled engines lack coverage receipts

**Evidence:** Fresh lifetime overview and export. Semgrep and structural complete their checks, but interval, lifetime, buffer-summary, and secrets each contribute engine-coverage-unrecorded / unknown. The overview shows zero complete files and one unknown file. Earlier safe-file evidence confirms the same limitation on a complete-empty input.

**Reproduce:** With the fixture's enabled default local engines, scan a valid C file, open coverage details, then export the report and compare engine outcomes.

**Expected:** Each enabled engine reports what it actually completed on the captured input. Complete-empty is possible when every selected engine completes.

**Actual / impact:** Legacy successes do not carry per-file receipts, so default scans remain incomplete. Users cannot distinguish ordinary successful execution from unrecorded analysis without opening details. The UI's conservative incomplete verdict is appropriate; hiding unknown outcomes would weaken honesty.

**Source:** `src/scanCampaign.ts`, successful LegacyEngineRun adapter. Successful status defaults to unknown.

**Suggested fix:** Add per-file outcome/receipt contracts to these engines, including source hash/version, engine/configuration identity, findings, and complete/partial/failed/skipped/cancelled states. Consume them in campaign assembly; keep genuinely missing receipts unknown.

**Retest:** Valid safe, vulnerable, unsupported, cancelled, and failed inputs. Complete-empty must require all selected engines to finish on the same source snapshot.

### NUI-02 — P1: Known scanner failure is obscured by unknown coverage

**Evidence:** Earlier native new-panel missing-executable case. Export records Semgrep failed / scan-process-failed / exit 125; overview says zero failed, one unknown, and Semgrep 0 findings. Expanded details contain the failure.

**Reproduce:** In a disposable workspace set semgrepCommand to a nonexistent executable, scan safe main.c, compare overview, details, and export; restore the setting afterward.

**Expected:** A scanner that did not run is prominently failed/unavailable. Zero alerts must not look like successful empty scanner output.

**Actual / impact:** Unknown outcomes from other engines take precedence over failed in the file summary. The overall INCOMPLETE warning prevents a clean claim, but the failure counter and engine badge conceal the actionable error.

**Source:** `src/scanOutcome.ts:39` gives unknown precedence over failed. `src/report/client/overview.ts:99` renders Semgrep count without its outcome health.

**Suggested fix:** Preserve independent per-engine failure information; define file-state precedence explicitly; show failed/unavailable/cancelled badges from campaign outcomes. Do not resolve this by dropping unknown states.

**Retest:** Mixed failed+unknown, failed+partial, and cancelled+unknown campaigns. Failure must remain visible at overview level and exports must agree.

### NUI-03 — P2: Structural engine missing from the breakdown

**Evidence:** Fresh lifetime report: total 2, Semgrep badge 1, no structural badge. Fresh export: engines semgrep and vulsdetector-structural. Both cards are in All Alerts.

**Reproduce:** Scan lifetime.c and inspect Multi-Scanner Breakdown; export and inspect finding engines.

**Expected:** Visible engine counts explain the total; structural alerts have an engine filter.

**Actual / impact:** The hardcoded three-engine breakdown omits the second alert's engine, making count reconciliation and engine-specific review difficult.

**Source:** `src/report/client/overview.ts:99` only counts/renders Semgrep, Cppcheck, CodeQL.

**Suggested fix:** Derive badges from actual campaign/model engine inventory, including structural and other contributing engines. Represent unavailable engines honestly and handle unknown engine names explicitly.

**Retest:** Semgrep 1 + structural 1 -> total 2. Each badge opens its matching card; Back/All restores both. Repeat with structural-only findings.

### NUI-04 — P2: Repeated scans create increasingly narrow editor columns

**Evidence:** Earlier new-panel native scans grew from two to three to four groups. The report became roughly 280 pixels wide. Native Join All Editor Groups restored readability. Fresh follow-up scan from the joined source group opened a second group as expected.

**Reproduce:** Scan source A; Quick Open source B in the report's group; scan B; repeat with source C.

**Expected:** Reuse a stable report location without repeatedly adding another column.

**Actual / impact:** Beside-active-group placement accumulates columns, wraps summaries, and makes actions harder to use.

**Suggested fix:** Reuse the report's existing group/panel, or explicitly choose a stable source/report layout. Do not create a new group solely because the active source was opened in the prior report group.

**Retest:** Three sequential source scans and source navigation keep group count bounded and report usable at normal window width.

### NUI-05 — P2: Missing-header explanation does not identify the missing header

**Evidence:** Earlier native new-panel missing.c with absent generated_missing.h. Raw Semgrep alert remains visible; structural outcome is partial with structural-compiler-unavailable and the generic no-supported-function-bodies/target-layout explanation.

**Reproduce:** Scan a source including generated_missing.h without generating/providing that header; expand coverage details.

**Expected:** Tell the user which dependency/compiler step failed and how to repair the build context.

**Actual / impact:** Generic wording suggests an unsupported function or target problem rather than the missing header, making recovery harder.

**Suggested fix:** Propagate bounded sanitized compiler diagnostics and build-profile identity. Distinguish missing headers, unavailable compiler, unsupported AST, and unknown ABI. Preserve raw scanner findings while compiler checks are incomplete.

**Retest:** Missing-header detail names generated_missing.h. After restoring it, a fresh scan clears that issue without reusing stale results.

### NUI-06 — P3: Product name appears twice in the heading

**Evidence:** Fresh heading: VulsDetector — VulsDetector - lifetime.c; earlier new headings repeat the same pattern.

**Reproduce:** Run Scan File and inspect the overview heading.

**Expected:** Product name once, followed by the source/repository identity.

**Actual / impact:** Duplicated text wastes horizontal space and wraps unnecessarily in narrow groups.

**Suggested fix:** Give the renderer an unprefixed semantic title or normalize prefix ownership once.

**Retest:** File and repository headings each contain VulsDetector once; tab names remain useful.

### NUI-07 — P2 usability: Long paths hide the filename and line number

**Evidence:** Fresh native large-list and lifetime views at both full and split width. The location chip preserves the beginning of a long absolute path and truncates its right-hand end. In the split lifetime panel it displays approximately d...; the filename/line cannot be read in the collapsed row. Accessibility text retains the full location.

**Reproduce:** Scan a file under a long directory path, open All Alerts, inspect collapsed rows in a standard split pane.

**Expected:** The distinguishing filename and line number remain visible without expanding every alert.

**Actual / impact:** Many alerts look identical. The 200-alert fixture is difficult to navigate by location even though data is retained.

**Suggested fix:** Display workspace-relative paths or basename plus line/column, keeping a full-path tooltip/accessibility label. Use middle truncation for directory portions and reserve width for the line number.

**Retest:** Long paths, equal basenames in different folders, multiple roots, and narrow panes. Filename/line remain visible, full identity stays available, and navigation targets the correct file.

### NUI-08 — P3 usability: Filtered list has no visible filter identity/count

**Evidence:** Fresh Semgrep badge click produces one card. The destination starts with Back to Overview but no visible Semgrep filter label, filtered-count/total comparison, or clear-filter control. All Alerts looks like the same destination with two cards.

**Reproduce:** Click the Semgrep badge, inspect destination header, then return and click All Alerts.

**Expected:** Show Semgrep · 1 of 2 alerts and an obvious way to reset the filter.

**Actual / impact:** The filter works but users may mistake a subset for the entire report.

**Source:** `src/report/client/worklist.ts:119` navigation renders the Back control; the inspected destination lacks visible filter context.

**Suggested fix:** Add a readable list heading, active filter, filtered/total count, and Clear filter. Give engine/category filter destinations consistent wording.

**Retest:** Engine, CWE, and empty-result filters. Returning to All retains every alert and clearly changes the displayed scope.

### NUI-09 — P3 clarity: Same lifetime wording describes conflicting analysis stages

**Evidence:** Both fresh lifetime card summaries say the check for pointer lifetime ran but found no usable fact to decide validity. Expanded evidence says Memory lifetime check: The code accesses p after it is released. The structural card has compiler AST provenance and a three-step path. The summary adds that other checks can still support the alert, but does not identify which lifetime check was inconclusive versus supportive.

**Reproduce:** Scan lifetime.c, compare a collapsed card's summary with its expanded supporting evidence.

**Expected:** Explain each stage separately: candidate scanner/structural evidence, contract adjudication, and fix verification.

**Actual / impact:** Two different stages use almost the same check name, creating an apparent contradiction. This is a presentation clarity finding, not proof that either underlying verdict is incorrect.

**Source:** `src/report/evidenceVocabulary.ts:111` and reason description near line 128 supply inconclusive wording. Supporting evidence uses the memory-lifetime label separately.

**Suggested fix:** Name the inconclusive adjudication stage explicitly, preserve the supporting evidence, and explain the missing condition needed for a final verdict. Keep repair verification separate and do not upgrade the decision simply to eliminate confusing wording.

**Retest:** Supported, uncertain, and contradicted lifetime cases. A user can tell which engine observed the path, which adjudicator abstained, why, and whether any repair was verified.

### NUI-10 — P3: Expand control does not describe collapse state

**Evidence:** Fresh native card expansion leaves the button labeled Show the evidence. Clicking it again collapses the card. Accessibility output also keeps the same button name.

**Reproduce:** Click Show the evidence, then inspect/click that same control again.

**Expected:** Hide the evidence/Collapse after expansion, with programmatic expanded state and controlled-region identity.

**Actual / impact:** The action works but its label misdescribes the next operation, especially for keyboard/screen-reader navigation.

**Source:** `src/report/client/findingCard.ts:29` supplies a constant Show the evidence label.

**Suggested fix:** Render state-aware text and aria-expanded/aria-controls; preserve focus when toggling.

**Retest:** Mouse and keyboard expansion/collapse, focus persistence, announced state, and scrolling with multiple expanded cards.

## Additional improvement, not counted as a defect

The large alert's Code at this location block shows a long function starting at its beginning inside a separately scrolling code box. Open in editor revealed the relevant source region but did not visibly select the offending span. Add a compact, line-numbered sink-centered excerpt and highlight the exact matched range when available; retain access to full function context. This would reduce the effort of identifying one call among 200 repeated calls.

## Fix order and remaining test limits

1. Complete engine receipts and make known failures prominent (NUI-01/02).
2. Reconcile engine counts and fix build-context diagnostics (NUI-03/05).
3. Stabilize report placement and location readability (NUI-04/07).
4. Improve filter context, stage wording, expansion state, and title (NUI-06/08/09/10).
5. Rerun native new-panel tests on safe, vulnerable, partial, failed, and cancelled inputs, then expand to races/multi-root/large repositories.

Cancellation/process cleanup, edit-during-scan stale rejection, malformed JSON, timeout, more than 2,000 eligible sources, multi-root discovery, light theme, all 200 individual row actions, and complete repair verification remain unverified in this review. Existing unit/host tests do not make these native gates pass. This report proves observed UI behavior on controlled fixtures, not improved recall on unseen code.

Product Git status remained clean after testing. The new-panel setting was already true and remains true in the isolated workspace. Older reviews/plans were preserved.
