# Expanded supervisor demo evaluation — 2026-10-09

Four new C fixtures were added to `D:/FYP/vulsdetector-supervisor-demo-v2/src`,
each with a safe comparison. They were included in CMakeLists.txt and documented
in README.md. GCC C11 syntax checks passed for all four; vulnerable functions
were not executed. Existing source files were not patched during this test.

## Actual extension test

Used the installed VulsDetector 0.1.0 extension in the actual Windows VS Code
new report UI. Ran **VulsDetector: Scan Repository**, chose **Semgrep only**,
then requested **Explain & fix** sequentially for each new vulnerability and
the safe indexed-write control. Provider: remote Ollama,
`qwen3.8:27b-q4_K_M`. No generated patch was applied.

Scan: **9/9 files analyzed, 14 alerts, nothing hidden**. Semgrep reported 13
primary findings; Cppcheck reported one primary and four supporting findings.
CodeQL was skipped. The UI retained "Some files could not be fully checked.
Results are incomplete." Several supporting engines reported partial coverage.

| New case | Detected | Model assessment | Final repair result | Observed completion upper bound |
|---|---|---|---|---:|
| 06: unbounded sprintf | Yes, CWE-119 | Correct overflow explanation | Blocked: independent bounds/allocation evidence unavailable for snprintf repair | 113 s |
| 07: unbounded sscanf %s | Yes, CWE-120; Semgrep + Cppcheck | Correct overflow explanation | Blocked: bounds evidence unavailable despite proposed %7s width | 128 s |
| 08: input passed to system | Yes, CWE-78 | Correct shell-injection explanation | Blocked: exact strcmp allowlist not recognized; scanner occurrence remained | 120 s |
| 09: unchecked array index | Yes, CWE-787 | Correct negative/out-of-range index explanation | Blocked: originating rule still reports after explicit range guard | 118 s |
| 09: guarded array index control | False-positive scanner alert, CWE-787 | Correctly considers alert safe; cites guard and four-element capacity | No unnecessary patch proposed | 55 s |

Times include UI polling and observation delay; they are upper bounds, not
precise latency benchmarks. The four repair requests each visibly entered an
automatic repair retry. No transport/service-contract errors occurred in these
five requests. These are one-shot synthetic cases, not an accuracy benchmark.

## Assessment and follow-up

- Detection found all four intended new issues, but also one of their four safe controls.
- The model distinguished the unsafe and guarded indexed writes correctly.
- Automatic repair usability was poor in this sample: 0/4 repairs certified.
- Bounds adjudication said capacity was unknown even with `int values[4]` in
  the displayed function. Investigate fact extraction for initialized arrays.
- Extend independent repair evidence for bounded snprintf and scanf field widths.
- Investigate guard-sensitive scanning/verification for early-return range checks
  and exact-string command allowlists. Do not relax certification merely because
  a model describes its own patch as safe.
- The command repair's two UI reasons differ: the verification line says no
  strict allowlist, while the disabled Apply reason says a scanner occurrence was
  introduced. Preserve both when debugging reason selection.

## Evidence

- `native-ui-results.json`: captured accessibility text of each completed result.
- `semgrep-new-fixtures.json`: supplemental shipped-rule scan of the new files.
- Full extension export:
  `D:/FYP/vulsdetector-supervisor-demo-v2/.vulsdetector-reports/2026-10-08T19-28-29-799Z-VulsDetector-Repo---vulsdetector-supervisor-demo-v2.json`
  (UTC filename; local test date is October 9). Matching Markdown, CSV and
  coverage CSV exports are alongside it.
