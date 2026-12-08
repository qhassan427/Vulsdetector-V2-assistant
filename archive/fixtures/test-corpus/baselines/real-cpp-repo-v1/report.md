# VulsDetector Real C++ Repo - tinyxml2

- Repository: https://github.com/leethomason/tinyxml2.git
- Commit: 8224e42
- Local path: D:/FYP/real-repos/tinyxml2
- Files scanned: 2
- Flagged locations: 13
- Confirmed: 0
- Filtered: 13
- Explained: 0
- Semgrep raw findings: 11
- CodeQL: 7 raw findings
- Classifier: HuggingFace / graphcodebert-vuln-classifier
- Explainer: Auto / Groq then Gemini

## Dashboard

- Status: filtered 13
- CWE counts: CWE-unknown 7, CWE-119 5, CWE-22 1
- Engine counts: codeql 7, semgrep 6
- Top files: tinyxml2.cpp 0/9 confirmed/total, tinyxml2.h 0/4 confirmed/total
- CodeQL-only findings: CWE-unknown tinyxml2.cpp:1349 filtered, CWE-unknown tinyxml2.h:937 filtered, CWE-unknown tinyxml2.h:166 filtered, CWE-unknown tinyxml2.cpp:1023 filtered, CWE-unknown tinyxml2.cpp:987 filtered, CWE-unknown tinyxml2.cpp:956 filtered, CWE-unknown tinyxml2.h:1990 filtered

## Findings

### Filtered: CWE-119 - tinyxml2.cpp:194
- Engine: semgrep
- Rule: cwe-119-memcpy-no-bounds
- Confidence: MEDIUM
- Message: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.

### Filtered: CWE-119 - tinyxml2.cpp:330
- Engine: semgrep
- Rule: cwe-119-memcpy-no-bounds
- Confidence: MEDIUM
- Message: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.

### Filtered: CWE-unknown - tinyxml2.cpp:956
- Engine: codeql
- Rule: cpp/stack-address-escape
- Message: A stack address which arrived via a [parameter](1) may be assigned to a non-local variable.
### Filtered: CWE-unknown - tinyxml2.cpp:987
- Engine: codeql
- Rule: cpp/stack-address-escape
- Message: A stack address which arrived via a [parameter](1) may be assigned to a non-local variable.
### Filtered: CWE-unknown - tinyxml2.cpp:1023
- Engine: codeql
- Rule: cpp/stack-address-escape
- Message: A stack address which arrived via a [parameter](1) may be assigned to a non-local variable.
### Filtered: CWE-unknown - tinyxml2.cpp:1349
- Engine: codeql
- Rule: cpp/commented-out-code
- Message: This comment appears to contain commented-out code.
### Filtered: CWE-22 - tinyxml2.cpp:2327
- Engine: semgrep
- Rule: cwe-22-fopen-non-literal-path
- Confidence: LOW
- Message: CWE-22: fopen() called with non-literal path. If path contains user input, validate against base directory and reject "../" sequences.

### Filtered: CWE-119 - tinyxml2.cpp:2468
- Engine: semgrep
- Rule: cwe-119-memcpy-no-bounds
- Confidence: MEDIUM
- Message: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.

### Filtered: CWE-119 - tinyxml2.cpp:2647
- Engine: semgrep
- Rule: cwe-119-memcpy-no-bounds
- Confidence: MEDIUM
- Message: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.

### Filtered: CWE-unknown - tinyxml2.h:166
- Engine: codeql
- Rule: cpp/stack-address-escape
- Message: A stack address which arrived via a [parameter](1) may be assigned to a non-local variable.
### Filtered: CWE-119 - tinyxml2.h:302
- Engine: semgrep
- Rule: cwe-119-memcpy-no-bounds
- Confidence: MEDIUM
- Message: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.

### Filtered: CWE-unknown - tinyxml2.h:937
- Engine: codeql
- Rule: cpp/stack-address-escape
- Message: A stack address which arrived via a [parameter](1) may be assigned to a non-local variable.
### Filtered: CWE-unknown - tinyxml2.h:1990
- Engine: codeql
- Rule: cpp/stack-address-escape
- Message: A stack address which arrived via a [parameter](1) may be assigned to a non-local variable.