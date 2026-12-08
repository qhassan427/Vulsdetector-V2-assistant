# VulsDetector Repo Fixture

Small local repository for testing repo-level VulsDetector scans.

Expected behavior:

- `src/vuln_copy.cpp` should produce CWE-120 and CWE-119 style findings.
- `src/vuln_lifetime.cpp` should produce CWE-415 and CWE-416 style findings.
- `src/vuln_command.cpp` should produce CWE-78 and CWE-119 style findings.
- `src/vuln_parser.cpp` should produce CWE-787 and CWE-121 style findings.
- `src/safe_*.cpp` and `include/safe_api.h` should stay clean.
- `vendor/` and `build/` are intentionally ignored by repo scan.

