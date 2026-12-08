# Extensive Testing Results

## Summary
- **Total Tests:** 22
- **True Positives (TP):** 12
- **True Negatives (TN):** 9
- **Base Scanner False Positives (FP):** 1
- **False Negatives (FN):** 0

> **Architecture Note on Scanner FP vs. Adjudication Layer:**
> The single base scanner FP (`pt_safe_1`) occurs because Semgrep emits a low-confidence alert (`cwe-22-fopen-non-literal-path`) on non-literal `fopen()`. Under project design, base scanner alerts are **never deleted or suppressed** when refuted; instead, the adjudication layer ranks the alert as `likely_false_positive` with a `refutes` verdict (low priority). Thus, for `pt_safe_1`: **scanner layer:** alert; **ranking layer:** refuted/low priority.

## Detailed Results

| Test | Category | Expected | Actual | Result | Details | Tier | Verdict |
|---|---|---|---|---|---|---|---|
| fs_vuln_1 | formatStrings | Alert | Alert | Pass (TP) | cwe-134-printf-non-literal-format | uncertain | inconclusive |
| fs_vuln_2 | formatStrings | Alert | Alert | Pass (TP) | cwe-134-printf-non-literal-format | uncertain | inconclusive |
| fs_safe_1 | formatStrings | Clean | Clean | Pass (TN) | none | none | none |
| fs_safe_2 | formatStrings | Clean | Clean | Pass (TN) | none | none | none |
| fs_safe_3 | formatStrings | Clean | Clean | Pass (TN) | none | none | none |
| pt_vuln_1 | pathTraversal | Alert | Alert | Pass (TP) | cwe-22-fopen-non-literal-path | likely | supports |
| pt_safe_1 | pathTraversal | Clean | Alert | Fail (scanner FP) | cwe-22-fopen-non-literal-path | likely_false_positive | refutes |
| pt_safe_2 | pathTraversal | Clean | Clean | Pass (TN) | none | none | none |
| pt_vuln_2 | pathTraversal | Alert | Alert | Pass (TP) | cpp-path-injection-ifstream | likely | supports |
| pt_deceptive_1 | pathTraversal | Alert | Alert | Pass (TP) | cpp-path-injection-ifstream | likely | supports |
| pt_deceptive_2 | pathTraversal | Alert | Alert | Pass (TP) | cpp-path-injection-ifstream | likely | supports |
| ml_vuln_1 | memoryLeaks | Alert | Alert | Pass (TP) | memleak | uncertain | inconclusive |
| ml_safe_1 | memoryLeaks | Clean | Clean | Pass (TN) | none | none | none |
| ml_safe_2 | memoryLeaks | Clean | Clean | Pass (TN) | none | none | none |
| io_vuln_1 | integerOverflow | Alert | Alert | Pass (TP) | vulsdetector-separated-allocation-multiplication, cwe-190-malloc-multiplication, vulsdetector-separated-allocation-multiplication | uncertain, uncertain, uncertain | inconclusive, inconclusive, inconclusive |
| io_safe_1 | integerOverflow | Clean | Clean | Pass (TN) | none | none | none |
| io_vuln_stale | integerOverflow | Alert | Alert | Pass (TP) | cwe-190-stale-allocation-size-guard | likely | supports |
| uaf_vuln_1 | useAfterFree | Alert | Alert | Pass (TP) | cpp-indexed-use-after-free | likely | supports |
| uaf_vuln_read | useAfterFree | Alert | Alert | Pass (TP) | cpp-indexed-use-after-free | likely | supports |
| uaf_vuln_later_reassign | useAfterFree | Alert | Alert | Pass (TP) | cpp-indexed-use-after-free | likely | supports |
| uaf_safe_1 | useAfterFree | Clean | Clean | Pass (TN) | none | none | none |
| uaf_safe_reassign | useAfterFree | Clean | Clean | Pass (TN) | none | none | none |
