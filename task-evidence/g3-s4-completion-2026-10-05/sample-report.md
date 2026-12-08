# G3-S4 development example

## Analysis coverage

Analysis coverage incomplete: 2 of 3 files analyzed (1 complete, 1 partial, 1 failed).

- Coverage status: incomplete
- Included files: 3; excluded files: 0; analyzed files: 2
- Complete files: 1; partial files: 1; failed files: 1
- Skipped files: 0; cancelled files: 0; unknown files: 0
- File discovery: complete
- Selected checks: semgrep
- Disabled checks: cppcheck, codeql
- Requested configurations: default
- Observed configurations (including supplemental recovery): default

Coverage describes selected checks and configurations. It does not measure recall or prove that code is safe.

- Discovery roots: /fixture
- Include patterns: \*\*/\*.{c,cpp,h}
- Exclude patterns: \*\*/tests/\*\*

| File | Check | Configuration | State | Source mode | Mapping | Receipt |
| --- | --- | --- | --- | --- | --- | --- |
| /fixture/a.c | semgrep | default | complete | raw | exact | receipt-mixed-0 |
| /fixture/b.c | semgrep | default | partial | raw | exact | receipt-mixed-1 |
| /fixture/c.c | semgrep | default | failed | raw | exact | receipt-mixed-2 |

### Coverage limitations

- fixture-partial: Analysis is partial. (/fixture/b.c / semgrep / default)
- fixture-failed: Analysis is failed. (/fixture/c.c / semgrep / default)


- Target: C:\Users\sfaiq\AppData\Local\Temp\vd-export-example-bcDJYG
- Files scanned: 3
- Flagged locations: 1
- Findings with decisive bounded evidence: 0
- Ranked by risk: 1
- Suppressed by VulsDetector: 0
- Explained: 0
- Semgrep raw findings: 1
- Cppcheck: disabled
- Cppcheck additional findings after Semgrep deduplication: 0
- CodeQL: disabled
- Evidence ranking: development fixture
- Explainer: none

## Dashboard

- Status: needs-review 1
- CWE counts: CWE-416 1
- Engine counts: semgrep 1
- Top files: /fixture/b.c 1/1 non-uncertain/total
- CodeQL-only findings: none

## Findings

### Ranked by risk: CWE-416 - /fixture/b.c:5

- Engine: semgrep
- Rule: development-uaf
- Security severity: unknown
- Evidence outcome: unresolved
- Checked property: no supported property contract
- Evidence summary: insufficient evidence
- Review priority: 0%
- Baseline state: not compared
- Stable fingerprint: unavailable
- Alert cluster: 1 underlying scanner alert(s)
- Message: Development example only
