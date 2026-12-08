# Juliet C/C++ static-tools benchmark

Suite commit: `f88433e3443648a17671398797a04ea1f8e1a274`

Frozen manifest: `7cf90c764788f7b390658b90fe503a1b3dbf2768738275e710f254927e251216`

Files: **45**; labeled functions: **122**

| CWE family | TP | FP | TN | FN | Precision | Recall | Specificity | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CWE121_Stack_Based_Buffer_Overflow | 8 | 7 | 6 | 3 | 53.3% | 72.7% | 46.2% | 61.5% |
| CWE122_Heap_Based_Buffer_Overflow | 0 | 0 | 14 | 7 | n/a | 0.0% | 100.0% | n/a |
| CWE126_Buffer_Overread | 1 | 4 | 10 | 4 | 20.0% | 20.0% | 71.4% | 20.0% |
| CWE190_Integer_Overflow | 1 | 0 | 26 | 4 | 100.0% | 20.0% | 100.0% | 33.3% |
| CWE191_Integer_Underflow | 0 | 0 | 22 | 5 | n/a | 0.0% | 100.0% | n/a |

## Overall candidate discovery

Combined: precision **47.6%**, recall **30.3%**, F1 **37.0%**.

Semgrep: precision **45.0%**, recall **27.3%**.

Cppcheck: precision **n/a**, recall **0.0%**.

Interval analyzer: precision **100.0%**, recall **3.0%**.

Lifetime analyzer: precision **n/a**, recall **0.0%**.

## Evidence contract

Decisive coverage: **19.0%**.

Violation-supported precision: **n/a**.

Safety-evidence precision: **100.0%**.

Scanner parser/error records: Semgrep **2**, Cppcheck **0**.

Juliet is synthetic. These metrics test known weakness patterns and must not be presented as production-repository accuracy.
