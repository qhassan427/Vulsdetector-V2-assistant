# Juliet C/C++ static-tools benchmark

Suite commit: `f88433e3443648a17671398797a04ea1f8e1a274`

Frozen manifest: `7adb42cc06b7d94b37bc921c64f9b06a714455fb6ecc8763e97e1fecea8eaf4e`

Files: **161**; labeled functions: **591**

| CWE family | TP | FP | TN | FN | Precision | Recall | Specificity | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CWE121_Stack_Based_Buffer_Overflow | 0 | 9 | 27 | 21 | 0.0% | 0.0% | 75.0% | n/a |
| CWE122_Heap_Based_Buffer_Overflow | 3 | 19 | 29 | 23 | 13.6% | 11.5% | 60.4% | 12.5% |
| CWE126_Buffer_Overread | 2 | 4 | 47 | 18 | 33.3% | 10.0% | 92.2% | 15.4% |
| CWE190_Integer_Overflow | 4 | 4 | 68 | 14 | 50.0% | 22.2% | 94.4% | 30.8% |
| CWE191_Integer_Underflow | 2 | 0 | 82 | 17 | 100.0% | 10.5% | 100.0% | 19.0% |
| CWE415_Double_Free | 6 | 0 | 84 | 16 | 100.0% | 27.3% | 100.0% | 42.9% |
| CWE416_Use_After_Free | 3 | 0 | 70 | 19 | 100.0% | 13.6% | 100.0% | 24.0% |

## Overall candidate discovery

Combined: precision **35.7%**, recall **13.5%**, F1 **19.6%**.

Semgrep: precision **20.0%**, recall **5.4%**.

Cppcheck: precision **33.3%**, recall **1.4%**.

Interval analyzer: precision **100.0%**, recall **4.1%**.

Lifetime analyzer: precision **100.0%**, recall **2.7%**.

## Evidence contract

Decisive coverage: **61.4%**.

Violation-supported precision: **100.0%**.

Safety-evidence precision: **100.0%**.

Scanner parser/error records: Semgrep **3**, Cppcheck **0**.

Juliet is synthetic. These metrics test known weakness patterns and must not be presented as production-repository accuracy.
