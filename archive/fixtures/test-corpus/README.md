# VulsDetector Test Corpus

30 test files for evaluating the Semgrep + LLM pipeline.
Files are matched to actual rules in vulsdetector-semgrep-rules-v2.yaml.

## Layout

```
test-corpus/
├── synthetic/          14 files, one per covered CWE class
├── cve-samples/        8 files derived from real CVEs
├── clean/              8 properly-written files (false-positive control)
└── evaluate.ps1        eval harness — runs full pipeline, writes CSV
```

## CWE → Rule coverage (what WILL produce findings)

| File | CWE | Triggering rule |
|---|---|---|
| cwe78_cmd_injection.cpp | CWE-78 | cwe-78-system-non-literal |
| cwe119_sprintf.cpp | CWE-119 | cwe-119-sprintf-unsafe |
| cwe120_strcpy.cpp | CWE-120 | cwe-120-strcpy-unsafe |
| cwe121_gets.cpp | CWE-121 | cwe-121-alloca-unbounded |
| cwe122_heap_overflow.cpp | CWE-122 | cwe-119-memcpy-no-bounds |
| cwe125_oob_read.cpp | CWE-125 | cwe-125-memcpy-src-unbounded |
| cwe134_format_string.cpp | CWE-134 | cwe-134-printf-non-literal-format |
| cwe190_int_overflow.cpp | CWE-190 | cwe-190-malloc-multiplication |
| cwe191_underflow.cpp | CWE-191 | cwe-191-length-subtraction-as-size |
| cwe22_path_traversal.cpp | CWE-22 | cwe-22-fopen-non-literal-path |
| cwe415_double_free.cpp | CWE-415 | cwe-415-double-free |
| cwe416_uaf.cpp | CWE-416 | cwe-416-use-after-free-deref |
| cwe476_null_deref.cpp | CWE-476 | cwe-476-malloc-no-null-check |
| cwe787_oob_write.cpp | CWE-787 | cwe-787-memset-overflow |

## What each tier measures

| Folder | Purpose | Pass criteria |
|---|---|---|
| `synthetic/` | Recall per CWE class | Each file should produce ≥1 Semgrep finding |
| `cve-samples/` | Real-world generalization | At least one finding per file (any CWE) |
| `clean/` | False-positive rate | Semgrep should produce 0 hits, or classifier should filter |

## How to run

1. Copy `test-corpus/` to `D:\FYP\test-corpus\`
2. Run the fast local comparison:
   `powershell -ExecutionPolicy Bypass -File D:\FYP\test-corpus\evaluate.ps1 -Providers semgrep,huggingface`
3. To include the old Ollama classifier too, start Ollama and run:
   `powershell -ExecutionPolicy Bypass -File D:\FYP\test-corpus\evaluate.ps1 -Providers semgrep,huggingface,ollama`

Results go to `eval-results.csv`, `eval-findings.csv`, and `eval-summary.csv`.

## How to interpret results

- **Synthetic detection rate** = your Semgrep rule recall
- **CVE detection rate** = real-world generalization
- **Clean FP rate** = precision before classifier; **classifier-filtered FP rate** = precision after classifier (your headline FYP metric)
- **eval-results.csv** = one row per file/provider
- **eval-findings.csv** = one row per finding/provider, including the classifier decision reason
- **eval-summary.csv** = aggregate side-by-side totals
