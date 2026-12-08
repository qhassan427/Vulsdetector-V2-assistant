# Juliet C/C++ static-tools benchmark

Suite commit: `f88433e3443648a17671398797a04ea1f8e1a274`

Frozen manifest: `dd8a0222002bcaeb076d614e356a6450a9374891fd4a9575a42ffa4399127d0a`

Files: **300**; labeled functions: **1185**

| CWE family | TP | FP | TN | FN | Precision | Recall | Specificity | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CWE121_Stack_Based_Buffer_Overflow | 12 | 22 | 32 | 18 | 35.3% | 40.0% | 59.3% | 37.5% |
| CWE122_Heap_Based_Buffer_Overflow | 14 | 21 | 31 | 16 | 40.0% | 46.7% | 59.6% | 43.1% |
| CWE126_Buffer_Overread | 6 | 12 | 54 | 24 | 33.3% | 20.0% | 81.8% | 25.0% |
| CWE134_Uncontrolled_Format_String | 3 | 1 | 147 | 41 | 75.0% | 6.8% | 99.3% | 12.5% |
| CWE190_Integer_Overflow | 0 | 4 | 94 | 31 | 0.0% | 0.0% | 95.9% | n/a |
| CWE191_Integer_Underflow | 0 | 0 | 104 | 34 | n/a | 0.0% | 100.0% | n/a |
| CWE415_Double_Free | 20 | 0 | 102 | 10 | 100.0% | 66.7% | 100.0% | 80.0% |
| CWE416_Use_After_Free | 6 | 0 | 90 | 24 | 100.0% | 20.0% | 100.0% | 33.3% |
| CWE476_NULL_Pointer_Dereference | 21 | 8 | 83 | 9 | 72.4% | 70.0% | 91.2% | 71.2% |
| CWE78_OS_Command_Injection | 0 | 0 | 60 | 31 | n/a | 0.0% | 100.0% | n/a |

## Overall candidate discovery

Combined: precision **54.7%**, recall **25.6%**, F1 **34.9%**.

Semgrep: precision **40.2%**, recall **13.4%**.

Cppcheck: precision **78.6%**, recall **13.8%**.

## Evidence contract

Decisive coverage: **0.0%**.

Violation-supported precision: **n/a**.

Safety-evidence precision: **n/a**.

Scanner parser/error records: Semgrep **4**, Cppcheck **0**.

Juliet is synthetic. These metrics test known weakness patterns and must not be presented as production-repository accuracy.
