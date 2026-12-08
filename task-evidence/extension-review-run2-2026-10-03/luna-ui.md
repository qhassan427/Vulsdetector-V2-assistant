# Luna UI review — run 2

Date: 2026-10-03. Tested the already-open isolated VS Code Extension Development Host and its disposable `review.cpp` fixture. Strict Privacy Mode was Ollama-only; Explain, Apply, CodeQL, and Cppcheck actions were not invoked. No extension source or user settings were changed.

The overview reports `0 files scanned · 200 alerts · nothing hidden` for the single-file fixture, and repeats the product name in `VulsDetector — VulsDetector - review.cpp`. These are reproduced UI inconsistencies. The remaining counts agree: Semgrep 200, CWE-120 100, CWE-134 100, and VS Code reports 200 problems/warnings.

The CWE-134 overview chip opened a filtered worklist: all 28 currently rendered rows were CWE-134 and none were CWE-120. Scrolling changed the 28-row rendered window. Two cards could remain expanded together; after scrolling past both and returning, both evidence blocks reappeared. Back to Overview returned to the same totals. No stuck scroll, clipping, or lost expanded state was reproduced.

Tab showed a visible focus ring on Back to Overview. A second Tab moved the report view into card content, but the accessibility snapshot continued to identify only the outer VS Code RootWebArea; the internal focus order could not be verified. The visible overview exposed scanner and CWE chips but no search, sort, or grouping control. The fixture had findings in both categories and its other scanners were disabled, so an empty-results state was unavailable to test.

Screenshots: [overview](screenshots/01-overview-top.png), [alert detail](screenshots/02-alert-detail.png), [two expanded cards](screenshots/06-two-expanded-cards.png), [restored after scrolling away and back](screenshots/07-scroll-return-restored.png), [CWE-134 filter](screenshots/08-cwe134-category-filter.png), [final overview](screenshots/09-final-overview.png).
