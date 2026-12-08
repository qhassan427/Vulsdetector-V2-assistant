VulsDetector real C++ repo baseline v1

Repository:
- Name: tinyxml2
- URL: https://github.com/leethomason/tinyxml2.git
- Commit scanned: 8224e42
- Local path: D:\FYP\real-repos\tinyxml2

Why this repo:
- Small real-world C++ project.
- Matches the current Semgrep rule language (`languages: [cpp]`) better than the earlier C-only cJSON repo.
- Useful production-code clean baseline after test/demo files were excluded from repo scanning.

Scan scope:
- tinyxml2.cpp
- tinyxml2.h
- Test/demo/support code such as xmltest.cpp, docs, examples, test folders, and contrib folders are excluded by default repo-scan hygiene.

Verified summary:
- Files scanned: 2
- Flagged locations after deduplication: 13
- Confirmed vulnerabilities: 0
- Filtered findings: 13
- Explained findings: 0
- Semgrep raw findings: 11
- CodeQL raw findings: 7
- Additional CodeQL findings after deduplication: 7
- Classifier: HuggingFace / graphcodebert-vuln-classifier
- Explainer setting: Auto / Groq then Gemini

Interpretation:
- This is a satisfactory clean real-world C++ baseline.
- Semgrep flagged candidate memcpy/fopen patterns in production TinyXML2 code.
- CodeQL flagged production-code quality/lifetime-shape issues such as commented-out code and stack-address-escape.
- The classifier filtered all 13 flagged locations, so no explanations or fixes were generated.
- This is good evidence that the pipeline can scan a real C++ project with Semgrep + CodeQL and avoid over-reporting test/demo noise.

Files:
- report.md
- report.json
- report.csv
- raw-semgrep-production.json
- raw-codeql.sarif

Encoding check:
- Baseline report/raw files are UTF-8.
