# Broaden & Baseline — comparison table

## Our measured results (adjudication: decide a found alert)

| Dataset | Audited | Sound decisive coverage | Candidate unsafe refutations (UPPER BOUND) | Statement-hit rate | LLM-judge coverage | LLM refutes-on-vuln (candidate FP refutations) |
|---|---|---|---|---|---|---|
| primevul | 433 | 9.1% | 57 | — | 93.3% | 214 |
| diversevul | 500 | 8.4% | 49 | — | 80.0% | 184 |
| secvuleval | 500 | 4.4% | 17 | 23.5% | 88.3% | 218 |

## Published LLM reference (detection: find the vuln — DIFFERENT task, context only)

| System | Reported figure | Guarantee |
|---|---|---|
| BugLens (2504.11711) | precision 0.10 → 0.72 via LLM heuristic (drops true positives) | none |
| Project-scale study (2026) | 85.3% false-discovery rate; recall 21.09% C/C++ | none |
| SecVulEval best LLM (2505.19828) | 23.83% F1 | none |
| **VulsDetector (this work)** | **sound abstention; 0 confirmed unsafe refutations** | **sound** |
