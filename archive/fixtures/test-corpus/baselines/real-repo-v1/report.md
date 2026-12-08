# VulsDetector Real Repo - cJSON

- Repository: https://github.com/DaveGamble/cJSON.git
- Commit: fb16e5c
- Local path: D:/FYP/real-repos/cJSON
- Files scanned/discovered: 99
- Semgrep raw findings: 0
- CodeQL raw findings: 6
- Confirmed: 0
- Filtered: 6
- Explained: 0
- Classifier: Not run - no confirmed VulsDetector security candidates
- Explainer: Not run - no confirmed findings

## Dashboard

- Status: filtered 6
- CWE counts: CWE-unknown 6
- Engine counts: codeql 6
- Top files: cJSON_Utils.c 3/3 filtered/total, cJSON.c 3/3 filtered/total
- CodeQL-only findings: cpp/loop-variable-changed cJSON_Utils.c:139 filtered, cpp/loop-variable-changed cJSON_Utils.c:385 filtered, cpp/long-switch cJSON_Utils.c:1154 filtered, cpp/equality-on-floats cJSON.c:616 filtered, cpp/fixme-comment cJSON.c:1917 filtered, cpp/long-switch cJSON.c:3102 filtered

## Findings

### Filtered: cpp/loop-variable-changed - cJSON_Utils.c:139

- Engine: codeql
- CWE: CWE-unknown
- Message: Loop counters should not be modified in the body of the [loop](1).
- Reason: CodeQL quality/maintainability result without a CWE security mapping.

### Filtered: cpp/loop-variable-changed - cJSON_Utils.c:385

- Engine: codeql
- CWE: CWE-unknown
- Message: Loop counters should not be modified in the body of the [loop](1).
- Reason: CodeQL quality/maintainability result without a CWE security mapping.

### Filtered: cpp/long-switch - cJSON_Utils.c:1154

- Engine: codeql
- CWE: CWE-unknown
- Message: Switch has at least one case that is too long: [... << ... (44 lines)](1).
Switch has at least one case that is too long: [... << ... (60 lines)](2).
- Reason: CodeQL quality/maintainability result without a CWE security mapping.

### Filtered: cpp/equality-on-floats - cJSON.c:616

- Engine: codeql
- CWE: CWE-unknown
- Message: Equality checks on floating point values can yield unexpected results.
- Reason: CodeQL quality/maintainability result without a CWE security mapping.

### Filtered: cpp/fixme-comment - cJSON.c:1917

- Engine: codeql
- CWE: CWE-unknown
- Message: FIXME comment: Can overflow here. Cannot be fixed without breaking the API
- Reason: CodeQL quality/maintainability result without a CWE security mapping.

### Filtered: cpp/long-switch - cJSON.c:3102

- Engine: codeql
- CWE: CWE-unknown
- Message: Switch has at least one case that is too long: [... << ... (37 lines)](1).
- Reason: CodeQL quality/maintainability result without a CWE security mapping.
