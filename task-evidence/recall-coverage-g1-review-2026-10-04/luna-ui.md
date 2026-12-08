# G1 Browser Report UI Receipt

Date: 2026-10-04. Tested in the disposable Extension Development Host and fixture workspace. No real scanners, providers, or models were run.

Both report commands opened from the VS Code command palette. Ctrl+W hid Experimental; after reopening it, the Legacy command opened its own tab. Ctrl+W hid Legacy and returned to Experimental. The host remains open.

Coverage disclosure passed in both panels: the table showed 50 of 125, then 100 of 125, then all 125 issues. Ctrl+End reached the pagination control. After G1 Fixture: Refresh Reports, Experimental coverage remained open with all 125 rows; the webview returned focus at the VulsDetector Results document root and keyboard scrolling still worked. The viewport returned to the top.

Rendering: the long first diagnostic wrapped within the message column. The Japanese file path wrapped across two lines at the current window width. The literal <img src=x onerror=alert(1)> text and Japanese characters appeared as text; no horizontal overflow was visible.

Legacy finding: the single CWE-120 card showed EVIDENCE: UNRESOLVED, SEVERITY: UNKNOWN, and PRIORITY: 0%. Its provenance read Recovered (preprocessed), configuration: debug, mapping: exact, followed by the note that recovered analysis does not imply all configurations or checks succeeded.

First-run extension activation and Legacy fixture setup errors were repaired before the final screenshots; no production source was changed for the fixture repair.

Evidence screenshots:

- Experimental collapsed: [g1-experimental-collapsed.jpg](g1-experimental-collapsed.jpg)
- Experimental 50 / 100 / 125 rows: [50](g1-experimental-coverage-50.jpg), [100](g1-experimental-coverage-100-bottom.jpg), [125](g1-experimental-coverage-125.jpg)
- Experimental after refresh: [g1-experimental-refresh-preserved.jpg](g1-experimental-refresh-preserved.jpg)
- Legacy 50 / 100 / 125 rows: [50](g1-legacy-coverage-50.jpg), [100](g1-legacy-coverage-100.jpg), [125](g1-legacy-coverage-125.jpg)
- Legacy finding provenance: [g1-legacy-finding-provenance.jpg](g1-legacy-finding-provenance.jpg)