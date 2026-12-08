# Juliet C/C++ static-tools benchmark

Suite commit: `f88433e3443648a17671398797a04ea1f8e1a274`

Frozen manifest: `7cf90c764788f7b390658b90fe503a1b3dbf2768738275e710f254927e251216`

Files: **30**; labeled functions: **78**

| CWE family | TP | FP | TN | FN | Precision | Recall | Specificity | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CWE121_Stack_Based_Buffer_Overflow | 0 | 5 | 3 | 4 | 0.0% | 0.0% | 37.5% | n/a |
| CWE122_Heap_Based_Buffer_Overflow | 0 | 3 | 6 | 4 | 0.0% | 0.0% | 66.7% | n/a |
| CWE126_Buffer_Overread | 0 | 0 | 8 | 4 | n/a | 0.0% | 100.0% | n/a |
| CWE190_Integer_Overflow | 0 | 0 | 16 | 4 | n/a | 0.0% | 100.0% | n/a |
| CWE191_Integer_Underflow | 0 | 0 | 16 | 5 | n/a | 0.0% | 100.0% | n/a |

## Overall candidate discovery

Combined: precision **0.0%**, recall **0.0%**, F1 **n/a**.

Semgrep: precision **0.0%**, recall **0.0%**.

Cppcheck: precision **n/a**, recall **0.0%**.

Interval analyzer: precision **n/a**, recall **0.0%**.

Lifetime analyzer: precision **n/a**, recall **0.0%**.

## Evidence contract

Decisive coverage: **100.0%**.

Violation-supported precision: **n/a**.

Safety-evidence precision: **100.0%**.

Scanner parser/error records: Semgrep **0**, Cppcheck **0**.

Juliet is synthetic. These metrics test known weakness patterns and must not be presented as production-repository accuracy.
