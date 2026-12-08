# Controlled C/C++ Corpus Results

Generated: 2026-10-06T08:05:16.972Z

Scope: Controlled synthetic C/C++ corpus; scanner and synthetic ranking metrics reported separately.

## Summary Metrics

### Scanner Metrics (Real Scans Only)
- Total Real Scanner Cases: 108
- Vulnerable Scanner True Positives (TP): 59
- Safe Scanner True Negatives (TN): 36
- Scanner False Positives (FP): 11
- Scanner False Negatives / Unsupported: 2

### Synthetic Ranking Metrics
- Total Synthetic Cases: 4
- Synthetic Cases Passed: 4/4

### Deterministic Ranking Metrics
- Verdict Failures: 0
- Ranked Supports: 53
- Ranked Refutes: 12
- Ranked Inconclusive: 13

## Unsupported Scanner Limitations / False Negatives
- **null-vuln-member** (null-dereference): Synthetic ranking probe (scanner miss)
- **null-deceptive-unrelated-branch** (null-dereference): Synthetic ranking probe (scanner miss)

## Full Case Inventory

| Family | Case | Kind | Mode | Expected Alert | Actual Findings | Ranking Verdict | Result |
|---|---|---|---|---|---|---|---|
| lifetime | lifetime-vulnerable | vulnerable | Real | CWE-416 alert | CWE-416 cwe-416-use-after-free-deref | likely (supports, 0.76) | Pass |
| lifetime | lifetime-safe | safe | Real | No alert | None | N/A | Pass |
| lifetime | lifetime-reassigned | deceptive | Real | No alert | None | N/A | Pass |
| command-injection | command-external | vulnerable | Real | CWE-78 alert | CWE-78 cwe-78-system-non-literal | likely (supports, 0.80) | Pass |
| command-injection | command-literal | safe | Real | No alert | None | N/A | Pass |
| command-injection | command-fixed-local | deceptive | Synthetic | No alert | None | likely_false_positive (refutes, 0.02) | Pass |
| out-of-bounds-write | bounds-unchecked | vulnerable | Real | CWE-787 alert | CWE-787 cwe-787-unbounded-indexed-write-increment | likely (supports, 0.72) | Pass |
| out-of-bounds-write | bounds-valid-guard | safe | Synthetic | No alert | None | likely_false_positive (refutes, 0.00) | Pass |
| out-of-bounds-write | bounds-stale-guard | deceptive | Real | CWE-787 alert | CWE-787 cwe-787-stale-bounds-indexed-write | likely (supports, 0.74) | Pass |
| out-of-bounds-write | bounds-unchecked-direct | vulnerable | Real | CWE-787 alert | CWE-787 cwe-787-direct-indexed-write | likely (supports, 0.72) | Pass |
| out-of-bounds-write | bounds-valid-guard-direct | safe | Real | CWE-787 alert | CWE-787 cwe-787-direct-indexed-write | likely_false_positive (refutes, 0.00) | Pass |
| out-of-bounds-write | bounds-stale-guard-direct | deceptive | Real | CWE-787 alert | CWE-787 cwe-787-direct-indexed-write | likely (supports, 0.74) | Pass |
| out-of-bounds-write | bounds-safe-const-index | safe | Real | No alert | None | N/A | Pass |
| out-of-bounds-write | bounds-safe-unsigned-guard | safe | Real | CWE-787 alert | CWE-787 cwe-787-direct-indexed-write | likely_false_positive (refutes, 0.00) | Pass |
| out-of-bounds-write | bounds-safe-signed-guard | safe | Real | CWE-787 alert | CWE-787 cwe-787-direct-indexed-write | likely_false_positive (refutes, 0.00) | Pass |
| out-of-bounds-write | bounds-deceptive-wrong-cap | deceptive | Real | CWE-787 alert | CWE-787 cwe-787-direct-indexed-write | likely (supports, 0.72) | Pass |
| out-of-bounds-write | bounds-deceptive-wrong-var | deceptive | Real | CWE-787 alert | CWE-787 cwe-787-direct-indexed-write | likely (supports, 0.72) | Pass |
| out-of-bounds-write | bounds-deceptive-after-sink | deceptive | Real | CWE-787 alert | CWE-787 cwe-787-direct-indexed-write | likely (supports, 0.72) | Pass |
| out-of-bounds-write | bounds-vuln-write-before-reassign | vulnerable | Real | CWE-787 alert | CWE-787 cwe-787-direct-indexed-write | likely (supports, 0.72) | Pass |
| out-of-bounds-write | bounds-safe-nested-shadowed | safe | Real | No alert | None | N/A | Pass |
| out-of-bounds-write | bounds-multiple-writes | vulnerable | Real | CWE-787 alert | CWE-787 cwe-787-direct-indexed-write<br>CWE-787 cwe-787-direct-indexed-write | likely (supports, 0.72) | Pass |
| integer-allocation-size | integer-unchecked | vulnerable | Real | CWE-190 alert | CWE-190 cwe-190-malloc-multiplication<br>CWE-190 vulsdetector-separated-allocation-multiplication | likely (supports, 0.72) | Pass |
| integer-allocation-size | integer-valid-guard | safe | Real | No alert | None | N/A | Pass |
| integer-allocation-size | integer-stale-guard | deceptive | Real | CWE-190 alert | CWE-190 cwe-190-stale-allocation-size-guard | likely (supports, 0.73) | Pass |
| format-string | format-external | vulnerable | Real | CWE-134 alert | CWE-134 cwe-134-printf-non-literal-format | uncertain (inconclusive, 0.40) | Pass |
| format-string | format-external-varargs | vulnerable | Real | CWE-134 alert | CWE-134 cwe-134-printf-non-literal-format | uncertain (inconclusive, 0.40) | Pass |
| format-string | format-literal | safe | Real | No alert | None | N/A | Pass |
| format-string | format-literal-varargs | safe | Real | No alert | None | N/A | Pass |
| format-string | format-fixed-local | deceptive | Real | No alert | None | N/A | Pass |
| path-traversal | path-external | vulnerable | Real | CWE-22 alert | CWE-22 cwe-22-fopen-non-literal-path | likely (supports, 0.65) | Pass |
| path-traversal | path-relative-contained | safe | Real | CWE-22 alert | CWE-22 cpp-path-injection-ifstream | likely_false_positive (refutes, 0.00) | Pass |
| path-traversal | path-naive-prefix | deceptive | Real | CWE-22 alert | CWE-22 cpp-path-injection-ifstream | likely (supports, 0.65) | Pass |
| memory-leak | leak-early-return | vulnerable | Real | CWE-401 alert | CWE-401 memleak | uncertain (inconclusive, 0.35) | Pass |
| memory-leak | leak-cleanup | safe | Real | No alert | None | N/A | Pass |
| memory-leak | leak-ownership-transfer | deceptive | Real | No alert | None | N/A | Pass |
| path-traversal | path-deceptive-1 | deceptive | Real | CWE-22 alert | CWE-22 cpp-path-injection-ifstream | likely (supports, 0.65) | Pass |
| path-traversal | path-deceptive-2 | deceptive | Real | CWE-22 alert | CWE-22 cpp-path-injection-ifstream | likely (supports, 0.65) | Pass |
| integer-allocation-size | integer-stale-stale | vulnerable | Real | CWE-190 alert | CWE-190 cwe-190-stale-allocation-size-guard | likely (supports, 0.73) | Pass |
| integer-allocation-size | integer-wrapper-unchecked | vulnerable | Real | CWE-190 alert | CWE-190 cwe-190-wrapper-allocation-multiplication | likely (supports, 0.72) | Pass |
| integer-allocation-size | integer-wrapper-valid-guard | safe | Real | No alert | None | N/A | Pass |
| integer-allocation-size | integer-wrapper-stale-guard | deceptive | Real | CWE-190 alert | CWE-190 cwe-190-wrapper-allocation-multiplication | likely (supports, 0.72) | Pass |
| integer-allocation-size | integer-wrapper-cast-max-guard | safe | Real | No alert | None | N/A | Pass |
| out-of-bounds-read | read-nul-lookahead-unchecked | vulnerable | Real | CWE-125 alert | CWE-125 cwe-125-nul-pointer-lookahead | uncertain (inconclusive, 0.35) | Pass |
| out-of-bounds-read | read-nul-lookahead-guarded | safe | Real | No alert | None | N/A | Pass |
| out-of-bounds-read | read-nul-lookahead-late-check | deceptive | Real | CWE-125 alert | CWE-125 cwe-125-nul-pointer-lookahead<br>CWE-125 cwe-125-nul-pointer-lookahead | uncertain (inconclusive, 0.35) | Pass |
| out-of-bounds-read | read-countdown-nonconverging | vulnerable | Real | CWE-125 alert | CWE-125 cwe-125-nonconverging-countdown | uncertain (inconclusive, 0.35) | Pass |
| out-of-bounds-read | read-countdown-converging | safe | Real | No alert | None | N/A | Pass |
| out-of-bounds-read | read-countdown-wrong-operand | deceptive | Real | No alert | None | N/A | Pass |
| lifetime | lifetime-vuln-read | vulnerable | Real | CWE-416 alert | CWE-416 cpp-indexed-use-after-free | likely (supports, 0.76) | Pass |
| lifetime | lifetime-vuln-write | vulnerable | Real | CWE-416 alert | CWE-416 cpp-indexed-use-after-free | likely (supports, 0.76) | Pass |
| lifetime | lifetime-vuln-later-reassign | vulnerable | Real | CWE-416 alert | CWE-416 cpp-indexed-use-after-free | likely (supports, 0.77) | Pass |
| double-free | df-vuln-basic | vulnerable | Real | CWE-415 alert | CWE-415 cwe-415-double-free<br>CWE-415 vulsdetector-call-site-double-free | likely (supports, 0.77) | Pass |
| double-free | df-vuln-unrelated | vulnerable | Real | CWE-415 alert | CWE-415 cwe-415-double-free<br>CWE-415 vulsdetector-call-site-double-free | likely (supports, 0.77) | Pass |
| double-free | df-vuln-alias | vulnerable | Real | CWE-415 alert | CWE-415 cwe-415-double-free-alias | likely (supports, 0.76) | Pass |
| double-free | df-vuln-use-between | vulnerable | Real | CWE-415 alert | CWE-415 cwe-415-double-free<br>CWE-415 vulsdetector-call-site-double-free | likely (supports, 0.77) | Pass |
| double-free | df-safe-realloc | safe | Real | No alert | None | N/A | Pass |
| double-free | df-safe-null-reset | safe | Real | No alert | None | N/A | Pass |
| double-free | df-safe-two-pointers | safe | Real | No alert | None | N/A | Pass |
| double-free | df-deceptive-branches | deceptive | Real | No alert | None | N/A | Pass |
| double-free | df-deceptive-label | deceptive | Real | CWE-415 alert | CWE-415 cwe-415-double-free<br>CWE-415 vulsdetector-call-site-double-free | likely (supports, 0.77) | Pass |
| double-free | df-deceptive-comment | deceptive | Real | No alert | None | N/A | Pass |
| double-free | df-deceptive-alias-reassign | deceptive | Real | No alert | None | N/A | Pass |
| double-free | df-deceptive-source-order | deceptive | Real | No alert | None | N/A | Pass |
| double-free | df-alias-reassigned-between | safe | Real | No alert | None | N/A | Pass |
| double-free | df-alias-branch-exclusive | deceptive | Real | CWE-415 alert | CWE-415 cwe-415-double-free-alias | uncertain (inconclusive, 0.35) | Pass |
| double-free | df-alias-null-reset | safe | Real | No alert | None | N/A | Pass |
| double-free | df-alias-two-allocations | safe | Real | No alert | None | N/A | Pass |
| double-free | df-alias-original-reassigned-between | safe | Real | No alert | None | N/A | Pass |
| null-dereference | null-vuln-unchecked | vulnerable | Real | CWE-476 alert | CWE-476 cwe-476-malloc-deref-star | likely (supports, 0.72) | Pass |
| null-dereference | null-vuln-reassigned-untrusted | vulnerable | Real | CWE-476 alert | CWE-476 cwe-476-malloc-reassigned-untrusted | likely (supports, 0.73) | Pass |
| null-dereference | null-vuln-explicit-null | vulnerable | Real | CWE-476 alert | CWE-476 nullPointer | likely (supports, 0.75) | Pass |
| null-dereference | null-vuln-member | vulnerable | Synthetic | No alert | None | likely (supports, 0.72) | Pass |
| null-dereference | null-vuln-indexed | vulnerable | Real | CWE-476 alert | CWE-476 cwe-476-malloc-deref-index | likely (supports, 0.72) | Pass |
| null-dereference | null-safe-early-return | safe | Real | CWE-476 alert | CWE-476 cwe-476-malloc-deref-star | likely_false_positive (refutes, 0.00) | Pass |
| null-dereference | null-safe-if-branch | safe | Real | No alert | None | N/A | Pass |
| null-dereference | null-safe-recheck | safe | Real | No alert | None | N/A | Pass |
| null-dereference | null-safe-alloc-check | safe | Real | No alert | None | N/A | Pass |
| null-dereference | null-safe-member-check | safe | Real | No alert | None | N/A | Pass |
| null-dereference | null-safe-indexed-check | safe | Real | CWE-476 alert | CWE-476 cwe-476-malloc-deref-index | likely_false_positive (refutes, 0.00) | Pass |
| null-dereference | null-deceptive-comment | deceptive | Real | CWE-476 alert | CWE-476 cwe-476-malloc-deref-star | likely (supports, 0.72) | Pass |
| null-dereference | null-deceptive-check-after | deceptive | Real | CWE-476 alert | CWE-476 cwe-476-malloc-deref-star | likely (supports, 0.72) | Pass |
| null-dereference | null-deceptive-different-ptr | deceptive | Real | CWE-476 alert | CWE-476 cwe-476-malloc-deref-star | likely (supports, 0.72) | Pass |
| null-dereference | null-deceptive-unrelated-branch | deceptive | Synthetic | No alert | None | uncertain (inconclusive, 0.35) | Pass |
| null-dereference | null-deceptive-proves-null | deceptive | Real | CWE-476 alert | CWE-476 nullPointerRedundantCheck | likely (supports, 0.72) | Pass |
| null-dereference | null-deceptive-invalidation | deceptive | Real | CWE-476 alert | CWE-476 cwe-476-malloc-reassigned-untrusted | likely (supports, 0.73) | Pass |
| null-dereference | null-deceptive-guard-closes-early | deceptive | Real | CWE-476 alert | CWE-476 cwe-476-malloc-deref-star | likely (supports, 0.72) | Pass |
| null-dereference | null-safe-reassigned-trusted | safe | Real | No alert | None | N/A | Pass |
| null-dereference | null-safe-reassigned-checked | safe | Real | No alert | None | N/A | Pass |
| unsafe-memory-copy | copy-vuln-const-overflow | vulnerable | Real | CWE-119 alert | CWE-119 cwe-119-memcpy-no-bounds | likely (supports, 0.77) | Pass |
| unsafe-memory-copy | copy-vuln-user-unbounded | vulnerable | Real | CWE-119 alert | CWE-119 cwe-119-memcpy-no-bounds | likely (supports, 0.72) | Pass |
| unsafe-memory-copy | copy-vuln-sizeof-src | vulnerable | Real | CWE-119 alert | CWE-119 cwe-119-memcpy-no-bounds | likely (supports, 0.65) | Pass |
| unsafe-memory-copy | copy-vuln-strcpy-fixed | vulnerable | Real | CWE-120 alert | CWE-120 cwe-120-strcpy-unsafe | likely (supports, 0.79) | Pass |
| unsafe-memory-copy | copy-vuln-strcat-fixed | vulnerable | Real | CWE-120 alert | CWE-120 cwe-120-strcat-unsafe | likely (supports, 0.79) | Pass |
| unsafe-memory-copy | copy-vuln-sprintf-fixed | vulnerable | Real | CWE-119 alert | CWE-119 cwe-119-sprintf-unsafe | likely (supports, 0.79) | Pass |
| unsafe-memory-copy | copy-vuln-guard-reassigned | vulnerable | Real | CWE-119 alert | CWE-119 cwe-119-memcpy-no-bounds | likely (supports, 0.74) | Pass |
| unsafe-memory-copy | copy-safe-const-fit | safe | Real | CWE-119 alert | CWE-119 cwe-119-memcpy-no-bounds | likely_false_positive (refutes, 0.00) | Pass |
| unsafe-memory-copy | copy-safe-guarded | safe | Real | CWE-119 alert | CWE-119 cwe-119-memcpy-no-bounds | likely_false_positive (refutes, 0.00) | Pass |
| unsafe-memory-copy | copy-safe-snprintf | safe | Real | No alert | None | N/A | Pass |
| unsafe-memory-copy | copy-safe-sizeof-dst | safe | Real | No alert | None | N/A | Pass |
| unsafe-memory-copy | copy-safe-strncpy-nullterm | safe | Real | No alert | None | N/A | Pass |
| unsafe-memory-copy | copy-deceptive-guard-outside | deceptive | Real | CWE-119 alert | CWE-119 cwe-119-memcpy-no-bounds | likely (supports, 0.72) | Pass |
| unsafe-memory-copy | copy-deceptive-guard-exceeds | deceptive | Real | CWE-119 alert | CWE-119 cwe-119-memcpy-no-bounds | likely (supports, 0.72) | Pass |
| unsafe-memory-copy | copy-deceptive-guard-diff-var | deceptive | Real | CWE-119 alert | CWE-119 cwe-119-memcpy-no-bounds | likely (supports, 0.72) | Pass |
| unsafe-memory-copy | copy-deceptive-dst-reassigned | deceptive | Real | CWE-119 alert | CWE-119 cwe-119-memcpy-no-bounds | uncertain (inconclusive, 0.35) | Pass |
| unsafe-memory-copy | copy-deceptive-comment-api | deceptive | Real | CWE-119 alert | CWE-119 cwe-119-memcpy-no-bounds | likely (supports, 0.77) | Pass |
| unsafe-memory-copy | copy-deceptive-nested-args | deceptive | Real | CWE-119 alert | CWE-119 cwe-119-memcpy-no-bounds | likely (supports, 0.77) | Pass |
| unsafe-memory-copy | copy-deceptive-sizeof-ptr | deceptive | Real | CWE-467 alert | CWE-467 pointerSize | likely (supports, 0.71) | Pass |
| unsafe-memory-copy | copy-deceptive-off-by-one | deceptive | Real | CWE-170 alert | CWE-170 cwe-170-strncpy-no-null-term | uncertain (inconclusive, 0.35) | Pass |
| unsafe-memory-copy | copy-safe-strncpy-post-terminated | safe | Real | CWE-170 alert | CWE-170 cwe-170-strncpy-no-null-term | likely_false_positive (refutes, 0.00) | Pass |
| unsafe-memory-copy | copy-vuln-strncpy-long-literal | vulnerable | Real | CWE-170 alert | CWE-170 cwe-170-strncpy-no-null-term | likely (supports, 0.74) | Pass |
| unsafe-memory-copy | copy-safe-strncpy-short-literal | safe | Real | CWE-170 alert | CWE-170 cwe-170-strncpy-no-null-term | likely_false_positive (refutes, 0.00) | Pass |
| unsafe-memory-copy | copy-deceptive-strncpy-terminator-before | deceptive | Real | CWE-170 alert | CWE-170 cwe-170-strncpy-no-null-term | uncertain (inconclusive, 0.35) | Pass |
| unsafe-memory-copy | copy-deceptive-strncpy-other-buffer | deceptive | Real | CWE-170 alert | CWE-170 cwe-170-strncpy-no-null-term | uncertain (inconclusive, 0.35) | Pass |
| unsafe-memory-copy | copy-deceptive-strncpy-comment-terminator | deceptive | Real | CWE-170 alert | CWE-170 cwe-170-strncpy-no-null-term | uncertain (inconclusive, 0.35) | Pass |
