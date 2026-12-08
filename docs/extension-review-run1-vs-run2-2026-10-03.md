# VulsDetector run 1 vs run 2

[Run 1 review and plan](D:/FYP/docs/extension-review-2026-10-03.md) is preserved. [Run 2 review and plan](D:/FYP/docs/extension-review-run2-2026-10-03.md) contains the new evidence and revised sequence.

## What changed in the assessment

Source/rules/package files covered by run 1's input manifest matched at run 2 admission. This comparison measures additional investigation, not an implementation change or fixes completed between reviews.

| Dimension | Run 1 | Run 2 |
|---|---|---|
| Existing validation | Fresh compile + 26 suites | Fresh compile + 33 suites; all passed |
| Adversarial baseline | 12 controlled probes reproduced | Same 12 reproduced again against fresh compilation |
| Screen agents | Luna UI audit and panel check | Luna maximum effort; two expanded evidence cards survived scrolling out of and back into the rendered window |
| Source agents | Root review | Independent Luna maximum effort + Sol boundary review, root verification |
| Existing findings | 13 prioritized findings | All retained with original reproduction/source-risk boundaries |
| Added assessment | Initial UI and host gaps | Nine additions/expansions, including hooks, rules, Git scope, threat-model coverage and startup/repair receipts |

## Additions

| Run 2 ID | Added observation | Evidence level | Relationship to run 1 |
|---|---|---|---|
| R2-01 P1 | Existing pre-commit rejection becomes success | Actual extracted installer + real Bash/Git fixture | New domain |
| R2-02 P2 | Reinstall removes backup hook invocation | Same fixture, two installations | New domain; same installer as R2-01 |
| R2-03 P2 | Malformed AI-generated YAML accepted and persisted | Actual normalization/append functions | New configuration-integrity gap |
| R2-04 P2 | Git-quoted Unicode filename fails changed scope | Real Git diff + actual parser/matcher | New presentation/diagnostic scope gap |
| R2-05 P2 | Failed empty scan says no vulnerabilities in threat-model command | Actual callback + controlled failed outcome | Expands F04 incomplete-analysis impact |
| R2-06 P2 | Timed-out worker startup leaves process alive | Luna fake LSP + actual worker; explicit cleanup | Distinct from F11 teardown/fallback |
| R2-07 P2 | Regression comparison ignores new same-rule occurrences | Verified current source | Extends repair verification coverage analysis |
| R2-08 P1 | Semgrep issuance lacks verified input receipt | Verified current source; no complete bypass claimed | Extends F03/F06/F12 identity concerns |
| R2-09 P2 | Repository discovery silently caps eligible matches at 2,000 | Verified current source; no large UI fixture | New repository coverage gap |

Nine entries are not nine independently proven end-to-end failures: R2-01/02 share an installer; R2-05 extends F04; R2-07/08/09 remain source-backed risks. Do not use finding count as a quality score.

## Plan differences

Run 1 prioritized guarded Apply, complete scanner outcomes, redirects, tool identity and immutable live snapshots. Run 2 retains that order and adds preservation of existing Git policy plus verified repair receipts to the first batch.

The scan-state stage now explicitly owns failed startup children, coverage reporting in threat-model generation and occurrence-level regression identity. Configuration adoption gains validation of generated YAML before atomic activation. Git scope needs filename decoding and incomplete-scope handling. Experimental UI promotion still depends on observed scroll/focus/grouping acceptance; successful ordinary scrolling is not proof of every virtual-list boundary.

The recommended implementation structure is shared invariants rather than many isolated patches: one guarded Apply transaction, one immutable verification receipt, one scanner outcome contract, one canonical artifact/filename identity, and one lifecycle owner from process creation through disposal. Each invariant needs adversarial acceptance cases listed in run 2.

## Limits

Neither review establishes broad scanner/model accuracy, real complete CodeQL extraction/repair, production GPU inference reliability, or a packaged clean-profile release gate. A Sol experiment was interrupted before it produced final validation output; its proposed end-to-end repair claims were not adopted. Root retained only independently inspected source risks. Unexecuted boundary-probe code is not test evidence.
