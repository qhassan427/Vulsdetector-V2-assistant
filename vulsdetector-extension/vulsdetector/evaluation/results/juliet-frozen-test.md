# Juliet C/C++ static-tools benchmark

Suite commit: `f88433e3443648a17671398797a04ea1f8e1a274`

Frozen manifest: `7adb42cc06b7d94b37bc921c64f9b06a714455fb6ecc8763e97e1fecea8eaf4e`

Files: **56**; labeled functions: **204**

| CWE family | TP | FP | TN | FN | Precision | Recall | Specificity | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CWE121_Stack_Based_Buffer_Overflow | 2 | 7 | 6 | 6 | 22.2% | 25.0% | 46.2% | 23.5% |
| CWE122_Heap_Based_Buffer_Overflow | 0 | 4 | 11 | 8 | 0.0% | 0.0% | 73.3% | n/a |
| CWE126_Buffer_Overread | 2 | 4 | 10 | 6 | 33.3% | 25.0% | 71.4% | 28.6% |
| CWE190_Integer_Overflow | 4 | 0 | 30 | 4 | 100.0% | 50.0% | 100.0% | 66.7% |
| CWE191_Integer_Underflow | 0 | 0 | 28 | 8 | n/a | 0.0% | 100.0% | n/a |
| CWE415_Double_Free | 0 | 0 | 28 | 8 | n/a | 0.0% | 100.0% | n/a |
| CWE416_Use_After_Free | 5 | 0 | 20 | 3 | 100.0% | 62.5% | 100.0% | 76.9% |

## Overall candidate discovery

Combined: precision **46.4%**, recall **23.2%**, F1 **31.0%**.

Semgrep: precision **25.0%**, recall **8.9%**.

Cppcheck: precision **100.0%**, recall **7.1%**.

Interval analyzer: precision **100.0%**, recall **7.1%**.

Lifetime analyzer: precision **n/a**, recall **0.0%**.

## Evidence contract

Decisive coverage: **32.3%**.

Violation-supported precision: **100.0%**.

Safety-evidence precision: **100.0%**.

Scanner parser/error records: Semgrep **0**, Cppcheck **0**.

Juliet is synthetic. These metrics test known weakness patterns and must not be presented as production-repository accuracy.
