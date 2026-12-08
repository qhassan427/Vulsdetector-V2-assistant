VulsDetector real-repo baseline v1

Repository:
- Name: cJSON
- URL: https://github.com/DaveGamble/cJSON.git
- Commit scanned: fb16e5c
- Local path: D:\FYP\real-repos\cJSON

Why this repo:
- Small real-world C library.
- Buildable locally on this machine with gcc.
- Useful clean/low-noise evidence beyond the synthetic fixture repository.

Commands/evidence:
- Semgrep ran with D:\FYP\vulsdetector-semgrep-rules-v2.yaml.
- CodeQL database was created with D:\FYP\real-repos\cJSON\build-codeql.ps1.
- CodeQL query suite: codeql/cpp-queries:codeql-suites/cpp-security-and-quality.qls.

Verified summary:
- Supported C/C++ files discovered for baseline context: 99
- Semgrep raw findings: 0
- CodeQL raw findings: 6
- Confirmed security findings: 0
- Filtered findings: 6
- Explained findings: 0
- Fix-ready suggestions: 0

Interpretation:
- The current VulsDetector Semgrep security rules did not flag cJSON.
- CodeQL reported quality/maintainability findings:
  - cpp/equality-on-floats
  - cpp/fixme-comment
  - cpp/long-switch
  - cpp/loop-variable-changed
- These CodeQL findings have no CWE security mapping in the extension, so this baseline records them as filtered.
- Classifier and explainer were not run because there were no confirmed VulsDetector security candidates.

Satisfaction assessment:
- Partially satisfactory as real-repo evidence.
- Satisfactory for proving CodeQL database creation, CodeQL SARIF export, report generation, dashboard fields, and clean UTF-8 exports on a real C project.
- Not satisfactory as the main real-world vulnerability-detection evidence because the current Semgrep rule file uses `languages: [cpp]`, so the official rules do not meaningfully scan cJSON's `.c` implementation files.
- A temporary experiment changing the rules to `languages: [c, cpp]` caused Semgrep to scan `cJSON.c`, but produced many noisy matches on normal library internals. That suggests the next engineering step should be C-aware rule tuning, not simply adding `c` globally.
- Keep this baseline, but describe it as a clean/quality real-repo baseline rather than a vulnerable real-repo demo.

Manual source review notes:
- CodeQL's `cpp/equality-on-floats` points to a deliberate numeric formatting comparison in `cJSON.c`.
- CodeQL's `cpp/fixme-comment` points to an acknowledged API-size overflow comment, not an automatically confirmed exploitable finding.
- CodeQL's long-switch and loop-variable findings are maintainability/style findings.
- None of the CodeQL findings in this baseline should be sent to the explainer as confirmed vulnerabilities without additional security evidence.

Files:
- report.md
- report.json
- report.csv
- raw-semgrep.json
- raw-codeql.sarif

Encoding check:
- Baseline report/raw files are UTF-8.
