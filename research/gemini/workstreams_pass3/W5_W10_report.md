# Workstreams W5 & W10: Benchmarks, Datasets & SAST Evaluations on C/C++ (Pass 3)

## 1. Benchmark Catalogue & Quality

*   **PrimeVul:**
    *   **Paper:** Vulnerability Detection with Code Language Models: How Far are We?
    *   **Authors:** Yangruibo Ding, Yanjun Fu, Omniyyah Ibrahim, Chawin Sitawarin, Xinyun Chen, Basel Alomair, David A. Wagner, Baishakhi Ray, Yizheng Chen.
    *   **Venue/Year:** ICSE 2025
    *   **DOI:** 10.1109/ICSE55347.2025.00038
    *   **Details:** Introduces ~7,000 vulnerable and 229,000 benign C/C++ functions. Addresses data quality by performing rigorous deduplication and chronological splitting to mitigate leakage. Note that F1 scores of Code LMs collapse dramatically (e.g., from ~68% to ~3%) under realistic chronological splits and evaluation metrics (VD-Score).

*   **CyberForge:**
    *   **Paper:** CyberForge: Verified Vulnerability Injection at Repository Level for Cybersecurity Agent Training
    *   **Authors:** Amine Lbath, Manan Suri, Aurelien Delaitre, Vadim Okun, Massih-Reza Amini, Ram D. Sriram, Dinesh Manocha
    *   **Venue/Year:** arXiv, August 2026 (arXiv:2608.06471)
    *   **Details:** Addresses dataset scarcity for training agents. Generates repo-level injected vulnerabilities with PoV (Proof-of-Vulnerability) validation. 1,034 validated vulnerabilities across 80 projects.

*   **SecVulEval:**
    *   **Paper:** SecVulEval: A context-aware benchmark for statement-level vulnerability detection
    *   **Authors:** Md Basim Uddin Ahmed, Nima Shiri Harzevili, Jiho Shin, Hung Viet Pham, Song Wang
    *   **Venue/Year:** ACM AIware 2026 (Received Best Benchmark/Dataset Paper Award)
    *   **Details:** Evaluates statement-level vulnerability detection. 25,440 function samples covering 5,867 CVEs (1999-2024). Models struggle with precise localization (best agent F1: 23.83%).

*   **VulEval:**
    *   **Paper:** VulEval: Towards Repository-Level Evaluation of Software Vulnerability Detection
    *   **Authors:** Xin-Cheng Wen, Xinchen Wang, Yujia Chen, Ruida Hu, David Lo, Cuiyun Gao
    *   **Venue/Year:** arXiv:2404.15596 (2024)
    *   **Details:** Emphasizes inter-procedural (repository-level) vulnerability detection over single-function. Features temporal splits showing performance degradation on modern solutions.

*   **BUGSC++:**
    *   **Venue/Year:** ASE 2023 (not 2024 as commonly queried)
    *   **Details:** 209 real-world bugs from 22 open-source C/C++ projects, containerized in Docker for reproducible execution. Highly used for APR and fault localization.

*   **BigVul:**
    *   **Paper:** A C/C++ Code Vulnerability Dataset with Code Changes and CVE Summaries
    *   **Authors:** Jiahao Fan, Yi Li, Shaohua Wang, Tien N. Nguyen
    *   **Venue/Year:** MSR 2020
    *   **Details:** 3,754 real-world C/C++ code vulnerabilities from 348 GitHub projects, including code before and after fixes.

*   **Devign:**
    *   **Paper:** Devign: Effective Vulnerability Identification by Learning Comprehensive Program Semantics via Graph Neural Networks
    *   **Authors:** Yaqin Zhou, Shangqing Liu, Jingkai Siow, Xiaoning Du, Yang Liu
    *   **Venue/Year:** NeurIPS 2019
    *   **Details:** Introduces Graph Neural Networks for C vulnerability identification.

*   **DiverseVul:**
    *   **Paper:** DiverseVul: A New Vulnerable Source Code Dataset for Deep Learning Based Vulnerability Detection
    *   **Authors:** Yizheng Chen et al.
    *   **Venue/Year:** RAID 2023
    *   **Details:** Over 350,000 C/C++ functions (approx. 16k–19k vulnerable), collected from sources like CVEFixes and Snyk, providing high diversity of CWEs.

*   **CVEFixes:**
    *   **Paper:** CVEfixes: Automated Collection of Vulnerabilities and Their Fixes from Open-Source Software
    *   **Authors:** Guru Prasad Bhandari, Amara Naseer, Leon Moonen
    *   **Venue/Year:** PROMISE '21 (2021)
    *   **Details:** Automated curation from NVD and fixing commits. Relational DB of 5000+ CVEs.

*   **Juliet (NIST SARD):**
    *   **Details:** Over 57,000 synthetic C/C++ test cases. Standard for SAST tool evaluation. Focuses on True Positive/False Negative rates. Pairs vulnerable and patched code blocks.

*   **OWASP Benchmark:**
    *   **Details:** Primarily focuses on web application security (Java/Python) for SAST/DAST. Limited utility for core C/C++ system-level evaluations.

*   **Magma:**
    *   **Paper:** Magma: A Ground-Truth Fuzzing Benchmark
    *   **Authors:** Ahmad Hazimeh, Adrian Herrera, Mathias Payer
    *   **Venue/Year:** POMACS 2020
    *   **DOI:** 10.1145/3428334
    *   **Details:** Injects real-world historical bugs into modern targets. Instruments ground-truth for fuzzer evaluations (AFL, honggfuzz).

*   **SV-COMP:**
    *   **Details:** Software Verification Competition suites. Focuses on formal methods, model checking, reachability, and memory safety properties for C/C++ programs.

## 2. Critique of Dataset Quality

*   **Croft et al. (ICSE 2023):**
    *   **Paper:** Data Quality for Software Vulnerability Datasets
    *   **DOI:** 10.1109/ICSE48619.2023.00022
    *   **Details:** Evaluated 4 major datasets. Discovered extensive label noise (20-71%) and data duplication (17-99%), severely invalidating downstream ML model evaluations.

*   **Chakraborty et al. (IEEE TSE 2022):**
    *   **Paper:** Deep Learning Based Vulnerability Detection: Are We There Yet?
    *   **DOI:** 10.1109/TSE.2021.3087402
    *   **Details:** Criticizes Deep Learning for Vulnerability Prediction (DLVP) data collection practices. Demonstrates performance drops when best practices are followed.

*   **PrimeVul F1 Collapse:**
    *   **Details:** Ding et al. (ICSE 2025) demonstrate that when evaluated on strict, deduplicated, chronologically-split data, code LMs face catastrophic F1 collapse (e.g., 68.26% dropping to 3.09%). Performance on accurately predicting paired vulnerable/patched states remains abysmally low (<12%).

## 3. SAST Tool Evaluations

*   **NIST SATE IV/V/VI:**
    *   **Details:** Non-competitive empirical expositions of SAST tools by NIST/SAMATE. SATE IV published in SP 500-297. SATE VI introduced a mobile track. Relies on datasets like Juliet to benchmark real-world and synthetic finding accuracy.

*   **Cppcheck Empirical Evaluations:**
    *   **Details:** Empirical studies consistently position Cppcheck as a high-precision, low-noise SAST tool. While it exhibits lower recall (misses some complex paths compared to commercial analyzers), its low false-positive rate makes it a standard for CI/CD pipelines. Frequently evaluated using Juliet Test Suite.

*   **Semgrep Benchmark Studies (C Memory Safety):**
    *   **Details:** For C/C++, Semgrep OSS is constrained by its single-file AST matching, limiting complex inter-procedural memory safety (use-after-free, double-free) detection. However, community-driven memory safety rule packs and the newer "Pro" engine (handling multi-file analysis) are increasingly benchmarked as effective baseline or triage layers for identifying vulnerability variants.

---
*Generated by Antigravity.*
