# Juliet C/C++ static-tools benchmark

Suite commit: `f88433e3443648a17671398797a04ea1f8e1a274`

Frozen manifest: `7cf90c764788f7b390658b90fe503a1b3dbf2768738275e710f254927e251216`

Files: **30**; labeled functions: **77**

| CWE family | TP | FP | TN | FN | Precision | Recall | Specificity | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CWE121_Stack_Based_Buffer_Overflow | 0 | 0 | 8 | 4 | n/a | 0.0% | 100.0% | n/a |
| CWE122_Heap_Based_Buffer_Overflow | 0 | 0 | 11 | 1 | n/a | 0.0% | 100.0% | n/a |
| CWE126_Buffer_Overread | 0 | 0 | 13 | 4 | n/a | 0.0% | 100.0% | n/a |
| CWE190_Integer_Overflow | 0 | 0 | 14 | 5 | n/a | 0.0% | 100.0% | n/a |
| CWE191_Integer_Underflow | 1 | 0 | 14 | 2 | 100.0% | 33.3% | 100.0% | 50.0% |

## Overall candidate discovery

Combined: precision **100.0%**, recall **5.9%**, F1 **11.1%**.

Semgrep: precision **n/a**, recall **0.0%**.

Cppcheck: precision **n/a**, recall **0.0%**.

Interval analyzer: precision **100.0%**, recall **5.9%**.

Lifetime analyzer: precision **n/a**, recall **0.0%**.

## Evidence contract

Decisive coverage: **100.0%**.

Violation-supported precision: **100.0%**.

Safety-evidence precision: **n/a**.

Scanner parser/error records: Semgrep **0**, Cppcheck **0**.

Juliet is synthetic. These metrics test known weakness patterns and must not be presented as production-repository accuracy.
