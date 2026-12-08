# Workstreams W1 and W9 (LLM + Static Analysis & Industrial State of the Art) - Pass 3 Research Report

## 1. Academic Systems

### IRIS
- **Primary Source:** ICLR 2025
- **Authors:** Ziyang Li, Saikat Dutta, and Mayur Naik
- **Title:** IRIS: LLM-Assisted Static Analysis for Detecting Security Vulnerabilities
- **Role:** Neuro-symbolic framework. Static analysis tool CodeQL is augmented.
- **LLM in Decisive Path:** Yes, LLM infers taint specifications (sources/sinks) and performs contextual analysis to filter false-positive vulnerable paths.
- **Soundness:** Combines LLM with deterministic static analysis, improving precision.
- **Benchmark & Numbers:** Evaluated on CWE-Bench-Java (120 vulnerabilities). IRIS with GPT-4 detected 55 vulnerabilities (vs CodeQL's 27). Improved CodeQL's average false discovery rate by 5 percentage points. Identified 4 zero-days.

### ZeroFalse
- **Primary Source:** arXiv:2510.02534 (2025)
- **Authors:** Mohsen Iranmanesh et al.
- **Title:** ZeroFalse: Improving Precision in Static Analysis with LLMs
- **Role:** Post-processing SAST outputs.
- **LLM in Decisive Path:** Yes, used to enrich structured contracts with flow-sensitive traces, contextual evidence, and CWE-specific knowledge to filter false positives.
- **Soundness:** Improves precision without compromising much recall.
- **Benchmark & Numbers:** Evaluated on OWASP Java Benchmark (F1-score 0.912) and OpenVuln (F1-score 0.955), with recall and precision maintained above 90%.

### LLM4PFA
- **Primary Source:** arXiv (June 2025)
- **Authors:** Xueying Du et al.
- **Title:** Minimizing False Positives in Static Bug Detection via LLM-Enhanced Path Feasibility Analysis
- **Role:** Agent-based constraint reasoning and context-aware analysis for path feasibility.
- **LLM in Decisive Path:** Yes, LLM agents determine path feasibility.
- **Soundness:** Enhances standard path feasibility.
- **Benchmark & Numbers:** Filters out 72% to 96% of false positives. Outperformed baselines by 41.1% to 105.7%.

### LLMDFA
- **Primary Source:** NeurIPS 2024 / OpenReview 2024
- **Title:** LLMDFA (Large Language Model-powered Data-Flow Analysis)
- **Role:** Performs compilation-free data-flow analysis using LLMs decomposed into Source/Sink Identification, Function Summarization, and Path Feasibility Checking.
- **LLM in Decisive Path:** Yes, heavily relies on LLMs and neuro-symbolic integration.
- **Soundness:** Relies on LLM reasoning augmented with theorem provers.

### LLift
- **Primary Source:** OOPSLA 2024 (SPLASH 2024)
- **Authors:** Haonan Li, Yu Hao, Yizhuo Zhai, Zhiyun Qian
- **Title:** Enhancing Static Analysis for Practical Bug Detection: An LLM-Integrated Approach
- **Role:** Post-constraint guidance for UBITect.
- **LLM in Decisive Path:** Yes, resolves uncertainties in static analysis warnings.
- **Soundness:** Focuses on Use-Before-Initialization (UBI) bugs.
- **Benchmark & Numbers:** 50% precision rate on Linux kernel; found new UBI bugs missed by standard tools.

### VulTrial / Mock-court
- **Primary Source:** ICSE 2026
- **Authors:** Ratnadira Widyasari et al.
- **Title:** Let the Trial Begin: A Mock-Court Approach to Vulnerability Detection using LLM-Based Agents
- **Role:** Multi-agent framework (Security Researcher, Code Author, Moderator, Review Board).
- **LLM in Decisive Path:** Yes, agents autonomously debate and decide on vulnerabilities.
- **Soundness:** Employs adversarial and collaborative reasoning.
- **Benchmark & Numbers:** Significantly outperforms single and multi-agent baselines.

### LaM4Inv
- **Primary Source:** ASE 2024
- **Authors:** Guangyuan Wu, Weining Cao, Yuan Yao, Hengfeng Wei, Taolue Chen, Xiaoxing Ma
- **Title:** LLM Meets Bounded Model Checking: Neuro-symbolic Loop Invariant Inference
- **Role:** Query-filter-reassemble pipeline combining LLMs with BMC (ESBMC).
- **LLM in Decisive Path:** Proposes invariants, verified by BMC.
- **Soundness:** Soundly verified by ESBMC.

### Quokka
- **Primary Source:** COLM / ICLR 2026 (Preprints 2025)
- **Authors:** Anjiang Wei et al. (Stanford/DeepMind)
- **Role:** Loop invariant synthesis using LLMs with evaluation-centric validation.
- **LLM in Decisive Path:** Generates invariants which are strictly verified.
- **Benchmark & Numbers:** Evaluated on InvBench (866 eval instances). Outperforms LEMUR and Clause2Inv.

### Sifting the Noise
- **Primary Source:** ISSTA 2026
- **Authors:** Yunpeng Xiong, Ting Zhang
- **Title:** Sifting the Noise: A Comparative Study of LLM Agents in Vulnerability False Positive Filtering
- **Role:** Comparative evaluation of Aider, OpenHands, SWE-agent for FP filtering in SAST.
- **LLM in Decisive Path:** Yes, agents filter SAST outputs.

### SAILOR
- **Primary Source:** April 2026
- **Authors:** Md Shafiuzzaman, Achintya Desai, Wenbo Guo, Tevfik Bultan
- **Title:** Static Analysis Informed and LLM-Orchestrated Symbolic Execution
- **Role:** Automates symbolic execution harnesses.
- **Benchmark & Numbers:** Found 379 previously unknown memory-safety vulnerabilities in 10 C/C++ projects.

### MemHint
- **Primary Source:** 2026
- **Title:** MemHint
- **Role:** Detects memory leaks in C/C++ using LLM to generate function summaries validated by Z3 SMT solver, then injected into CodeQL/Infer.
- **Soundness:** Path feasibility checked by Z3.
- **Benchmark & Numbers:** Evaluated on 3.6M LOC, found dozens of unique memory leaks.

### RepoAudit
- **Primary Source:** ICML 2025
- **Authors:** Jinyao Guo, Chengpeng Wang, Xiangzhe Xu, Zian Su, Xiangyu Zhang
- **Title:** RepoAudit: An Autonomous LLM-Agent for Repository-Level Code Auditing
- **Role:** Compilation-free, function-by-function analysis with an SMT-like "validator" module.
- **Benchmark & Numbers:** Detected 40 true bugs across 15 real-world projects (78.43% precision). Found 185 new bugs in OSS.

### CodeCureAgent
- **Primary Source:** FSE 2026
- **Authors:** Pascal Joos, Islem Bouzenia, Michael Pradel
- **Role:** Agent to classify and repair SonarQube warnings.
- **LLM in Decisive Path:** Yes, suppresses FPs and fixes true positives.
- **Benchmark & Numbers:** 96.8% plausible fix rate on 1,000 SonarQube warnings in 106 Java projects.

### AdaTaint
- **Primary Source:** 2025
- **Title:** AdaTaint
- **Role:** Adaptive LLM-driven taint analysis framework combined with symbolic program analysis.
- **Benchmark & Numbers:** Reduced FPs by 43.7% and improved recall by 11.2% over CodeQL and Joern.

### DeepVulGuard
- **Primary Source:** ICSE 2025
- **Authors:** Benjamin Steenhoek et al.
- **Title:** Closing the Gap: A User Study on the Real-world Usefulness of AI-powered Vulnerability Detection & Repair in the IDE
- **Role:** VS Code extension for vulnerability detection and repair.
- **Benchmark & Numbers:** User study with 17 Microsoft developers highlighted challenges with FPs and non-applicable fixes.

### Su & McMillan (EMSE 2026)
- **Primary Source:** Empirical Software Engineering (EMSE) March 2026
- **Authors:** Chia-Yi Su, Collin McMillan
- **Title:** Do Code LLMs Do Static Analysis?
- **Role:** Investigates whether code LLMs inherently perform static analysis when doing code intelligence tasks.

## 2. Industrial Tools

### Semgrep Assistant (Semgrep Pro)
- **Features:** Semgrep Pro provides deterministic cross-file dataflow analysis. Assistant adds an AI layer to analyze context.
- **Memories:** AI feature that learns from triage decisions (e.g., custom sanitizers) via natural language to suppress future false positives without writing custom YAML rules.

### Snyk DeepCode AI
- **Features:** Hybrid AI approach combining symbolic AI (rule-based) with neural/ML-based generative AI.
- **Role:** Semantically parses code to AST/event graphs to find vulnerabilities (XSS, SQLi). Snyk Agent Fix suggests and validates fixes using symbolic AI.

### GitHub CodeQL + Copilot Autofix
- **Features:** Automatically suggests fixes for code scanning alerts identified by CodeQL (SQLi, XSS).
- **Integration:** Enabled by default in GitHub Advanced Security. Targets new alerts and historical security debt.

### SonarQube AI CodeFix
- **Features:** Uses LLMs (GPT-4o, Claude Sonnet) to suggest code corrections for static analysis findings.
- **Remediation Agent:** Moving towards autonomous remediation using a test-driven Foundation Agent to verify fixes.

### Veracode Fix
- **Features:** AI-powered code remediation for Veracode SAST. Generates secure code patches from SAST results.
- **Role:** Helps address security debt efficiently. Trained on a proprietary curated dataset of security remediations.

### Google Big Sleep
- **Event:** Oct/Nov 2024. Autonomous AI agent by Project Zero and DeepMind.
- **Achievement:** Discovered an exploitable stack buffer underflow in SQLite (`seriesBestIndex` function mishandling `iColumn = -1`). First public example of an AI agent finding a zero-day memory safety issue in real-world software.

### DARPA AIxCC
- **Event:** DEF CON 32 (2024) Semifinals, Finals in 2025.
- **Objective:** Develop autonomous "Cyber Reasoning Systems" to find and patch vulnerabilities in OSS (Linux kernel, SQLite3).
- **Result:** Seven teams advanced, each receiving $2 million (e.g., Trail of Bits, Shellphish, Theori).
