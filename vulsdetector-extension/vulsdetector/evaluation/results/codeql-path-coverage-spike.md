# CodeQL path coverage over undecided Juliet alerts

Generated: 2026-08-28T07:26:59.377Z
Evidence source: evaluation\results\juliet-static-tools.json
Corpus root: ..\..\..\..\vulsdetector-extension\vulsdetector\.vulsdetector-tmp\juliet-cpp-1.3
Query suite: codeql/cpp-queries:codeql-suites/cpp-security-extended.qls
Line tolerance: 3
Groups: 84 / 84

16 of 206 undecided alerts (7.8%) carry a path.

## Read this before quoting the number above

**The population is a snapshot, not a live figure.** "Undecided" describes what the judge could not settle when this evidence was frozen on 2026-07-28T10:39:48.378Z (0 of 206 decisive at that point). The judge has changed since. Say "undecided as of 2026-07-28", never "currently undecided", and re-freeze the evidence before quoting this against a current build.

**This is a lower bound, and it mostly measures query-suite overlap.**

- 186 of 206 alerts (90.3%) are `no-codeql-result`: CodeQL produced **no result at all** at that location. They are not "found, but pathless".
- Restricted to the 20 alert(s) where CodeQL did report something, 16 (80.0%) carry a path. Path *extraction* is not the bottleneck; suite *overlap* is.
- Only the standard suite ran (`codeql/cpp-queries:codeql-suites/cpp-security-extended.qls`). The project's custom query pack was excluded by design, so a different suite could move this number substantially.

**16 path-carrying alerts is not 16 independent findings.** A result within 3 lines of an alert is credited to it, so one CodeQL result can back two neighbouring alerts. Measured from this run's SARIFs:

- The 16 alerts trace to **11 distinct CodeQL results** from **4 queries** (5 result(s) credited to two alerts each).
- Per query — `cpp/redundant-null-check-simple` 4 result(s) → 8 alert(s); `cpp/non-constant-format` 3 result(s) → 3 alert(s); `cpp/double-free` 2 result(s) → 3 alert(s); `cpp/use-after-free` 2 result(s) → 2 alert(s).
- So the alert-level rate is 7.8%, while the independent-witness rate is 11/206 = 5.3%. Quote whichever the claim needs, and say which one it is.

**A path proves reachability, never magnitude.** For buffer-overflow families a taint path shows a value reaches a sink; it can never show a write exceeds a bound. Expect structural zeros there, and read the per-family table below rather than the aggregate:

- 93 alert(s) across 4 families returned **zero** paths: CWE121_Stack_Based_Buffer_Overflow, CWE122_Heap_Based_Buffer_Overflow, CWE126_Buffer_Overread, CWE190_Integer_Overflow.
- 16 of 113 alert(s) in the remaining families carry paths: CWE134_Uncontrolled_Format_String 3/4, CWE415_Double_Free 3/22, CWE416_Use_After_Free 2/6, CWE476_NULL_Pointer_Dereference 8/81.

## Outcome counts

| Outcome | Count |
| --- | --- |
| no-codeql-result | 186 |
| path-found | 16 |
| result-found-no-path | 4 |

## By family

| Family | Path found | Total |
| --- | --- | --- |
| CWE121_Stack_Based_Buffer_Overflow | 0 | 34 |
| CWE122_Heap_Based_Buffer_Overflow | 0 | 37 |
| CWE126_Buffer_Overread | 0 | 18 |
| CWE134_Uncontrolled_Format_String | 3 | 4 |
| CWE190_Integer_Overflow | 0 | 4 |
| CWE415_Double_Free | 3 | 22 |
| CWE416_Use_After_Free | 2 | 6 |
| CWE476_NULL_Pointer_Dereference | 8 | 81 |

## Failures

(none)
