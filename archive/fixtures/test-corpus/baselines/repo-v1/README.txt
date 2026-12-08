VulsDetector repo-scan v1 baseline
Date: 2026-07-04

Fixture repository:
D:\FYP\vulsdetector-repo-fixture

Original exported report set:
D:\FYP\vulsdetector-repo-fixture\.vulsdetector-reports\2026-07-04T13-40-23-379Z-VulsDetector-Repo---vulsdetector-repo-fixture.md
D:\FYP\vulsdetector-repo-fixture\.vulsdetector-reports\2026-07-04T13-40-23-379Z-VulsDetector-Repo---vulsdetector-repo-fixture.json
D:\FYP\vulsdetector-repo-fixture\.vulsdetector-reports\2026-07-04T13-40-23-379Z-VulsDetector-Repo---vulsdetector-repo-fixture.csv

Archived baseline files:
- report.md
- report.json
- report.csv

Scan configuration:
- Target: vulsdetector-repo-fixture
- Mode: repository scan
- Engines: Semgrep + CodeQL
- Classifier: HuggingFace / graphcodebert-vuln-classifier
- Explainer: Auto / Groq then Gemini

Summary:
- Files scanned: 8
- Semgrep raw findings: 16
- CodeQL raw findings: 3
- CodeQL additional after deduplication: 1
- Merged flagged locations: 14
- Confirmed vulnerabilities: 8
- Filtered findings: 6
- Explained vulnerabilities: 8

Merged findings by engine:
- Semgrep: 13
- CodeQL: 1

Merged findings by CWE:
- CWE-78: 1
- CWE-119: 4
- CWE-120: 2
- CWE-190: 4
- CWE-415: 1
- CWE-416: 1
- CWE-787: 1

Validation notes:
- The exported Markdown had no mojibake matches for common broken UTF-8 sequences.
- The report includes per-finding model attribution through the "Explained by" field.
- This export was produced before the richer export fields were added, so future exports include additional taint-flow and fix-verifier details in CSV/JSON/Markdown.
