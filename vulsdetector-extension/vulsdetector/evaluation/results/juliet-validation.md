# Juliet C/C++ static-tools benchmark

Suite commit: `f88433e3443648a17671398797a04ea1f8e1a274`

Frozen manifest: `7adb42cc06b7d94b37bc921c64f9b06a714455fb6ecc8763e97e1fecea8eaf4e`

Files: **49**; labeled functions: **165**

| CWE family | TP | FP | TN | FN | Precision | Recall | Specificity | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CWE121_Stack_Based_Buffer_Overflow | 2 | 13 | 5 | 7 | 13.3% | 22.2% | 27.8% | 16.7% |
| CWE122_Heap_Based_Buffer_Overflow | 0 | 2 | 2 | 1 | 0.0% | 0.0% | 50.0% | n/a |
| CWE126_Buffer_Overread | 4 | 8 | 7 | 3 | 33.3% | 57.1% | 46.7% | 42.1% |
| CWE190_Integer_Overflow | 1 | 0 | 26 | 5 | 100.0% | 16.7% | 100.0% | 28.6% |
| CWE191_Integer_Underflow | 2 | 0 | 22 | 3 | 100.0% | 40.0% | 100.0% | 57.1% |
| CWE415_Double_Free | 1 | 0 | 18 | 5 | 100.0% | 16.7% | 100.0% | 28.6% |
| CWE416_Use_After_Free | 3 | 0 | 20 | 5 | 100.0% | 37.5% | 100.0% | 54.5% |

## Overall candidate discovery

Combined: precision **36.1%**, recall **31.0%**, F1 **33.3%**.

Semgrep: precision **20.7%**, recall **14.3%**.

Cppcheck: precision **100.0%**, recall **9.5%**.

Interval analyzer: precision **100.0%**, recall **7.1%**.

## Evidence contract

Decisive coverage: **24.3%**.

Violation-supported precision: **100.0%**.

Safety-evidence precision: **100.0%**.

Scanner parser/error records: Semgrep **1**, Cppcheck **0**.

Juliet is synthetic. These metrics test known weakness patterns and must not be presented as production-repository accuracy.
