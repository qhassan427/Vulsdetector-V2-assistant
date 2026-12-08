# Gemini G1 integration review — 2026-10-04

Reviewed candidate: `gemini/recall-coverage-g1`, commit `2db020770a06f6a1c7da2a5ea5326d4c8224764f`, based on the frozen S2 contract `0c289d526fe599572790492f75d1f2c4f0f53e8c`.

Gemini stayed within its permitted files and supplied useful coverage presentation, escaping and regression tests. Its existing tests and build passed when rerun. The candidate required integration corrections before acceptance: string-based HTML tests did not demonstrate working interactions. No scanner recall improvement has been measured.

## Findings and corrections

| Finding | Evidence at the candidate | Correction in Sol integration |
|---|---|---|
| Show more did not display more issues | Real Edge DOM: 50 rows before and 50 after clicking. The handler only incremented a variable. | Shared interaction controller appends bounded 50-row pages. Tested 50 → 100 → 125. |
| Two coverage handlers disagreed | The existing main handler appended “No unread files were recorded” while the new campaign listed 125 issues. | Main client owns disclosure state; the older gap-list painter only handles older reports. Removed module-level document listener. |
| Legacy controls were not wired | Legacy HTML contained buttons and a hidden region, but its script had no matching handler; the new CSS shipped only to the experimental client. | Added a bundled legacy controller and shared stylesheet under the existing nonce CSP. |
| Missing coverage became false zero counts | Absent campaign rendered Included 0, Analyzed 0 and Enabled engines none. Some older reports showed no coverage warning at all. | Unknown scope omits numeric claims and states that engine/configuration and diagnostic details were not recorded. |
| Discovery failures looked like configured caps | All `discoveryComplete=false` campaigns received the configured-limit sentence, including access failure. | Only a recorded cap/truncation issue uses that sentence; other failures show incomplete discovery and retain their actual diagnostics. |
| Provenance required host wiring | Gemini acknowledged this dependency in its receipt. The actual detail-model builder discarded `analysisProvenance`. | Added typed provenance through the real model path; removed the new `as any` workaround. Compiler AST is labelled as compiler analysis. |
| Empty legacy reports overstated safety | The existing host template said “No vulnerabilities detected” even with incomplete coverage. This was a pre-existing integration gap. | Complete selected checks use scoped “No findings” wording; incomplete/unknown coverage remains explicit. |
| Keyboard focus disappeared on refresh | New browser regression reproduced focus moving away from the coverage button during model replacement. | The experimental client restores the equivalent coverage button without jumping the scroll position. |

Configuration IDs are now visible on each diagnostic row, including later pages. Newly added rows use DOM text nodes. Hostile HTML and Unicode remain literal diagnostic text.

## Validation

- Seven integration regressions fail against Gemini's unchanged compiled candidate and pass against the Sol integration. Unknown reports also preserve the saved disclosure state.
- Twelve targeted scripts passed: coverage presentation/integration, overview, finding card, view model, legacy rendering, virtual list, worklist, filter, saved state, panel host and scan outcomes.
- Compile-tests, full compile/type checking/lint and release bundling passed during integration. Real browser tests cover both panels, keyboard disclosure, pagination, refresh state, webview reload state and diagnostic escaping, plus experimental coverage focus and the legacy host's nonce CSP. The final browser run used production bundles.
- `vsce ls` includes `dist/coverageClient.js`, `dist/coverageClient.css`, both existing report-client assets and `dist/extension.js`.
- The frozen S2 contract, finding contract and shared fixtures are unchanged. All 64 original product input hashes still match the baseline. Gemini's source branch remains unchanged.
- Native VS Code testing completed with Luna at maximum effort in a disposable Extension Development Host. Both actual compiled panels displayed 50 → 100 → all 125 issues. Experimental refresh retained the expanded disclosure and all 125 rows. The legacy finding displayed `Recovered (preprocessed)`, configuration `debug`, mapping `exact` and the incomplete-evidence disclaimer. Long diagnostics wrapped; hostile HTML and Japanese text remained literal. Receipt and screenshots: `D:/FYP/task-evidence/recall-coverage-g1-review-2026-10-04/luna-ui.md`. These synthetic presentation tests ran no scanners, providers or inference models.

Evidence directory: `D:/FYP/task-evidence/recall-coverage-g1-review-2026-10-04`. It contains the original interaction probe/results, candidate build/test logs, failing and passing regression logs, browser receipts and native screenshots. The temporary profile/workspace belongs only to this test fixture.

## Review limits and next dependency

GitNexus indexed the exact Gemini candidate. Context/impact queries exposed the unchanged main-client and legacy-host callers that needed source inspection. Compare-mode detection counted 11 changed files but mapped zero changed symbols because the index covered the nested product while the Git root contains its path prefix. That result is a mapping limitation, not evidence of safety. Rendering/interaction findings were established through source inspection and real DOM execution; the graph's empty taint results were not treated as an XSS proof.

G1 is a presentation milestone. S1's independent corpus/baseline remains unfinished; S3–S8 remain pending. Gemini G2/G4 still wait for Sol's S3 build-profile contract. Preprocessing recovery, broader detector coverage and an independently measured recall improvement have not been completed by this integration.
