# Live Scan Performance Benchmark

Generated: 2026-07-26T22:48:17.065Z

Measurement: fresh Semgrep process from invocation to parsed JSON output. Platform: win32-x64. Samples per target: 5.

| Target | File | Bytes | Findings | p50 ms | p95 ms |
|---|---|---:|---:|---:|---:|
| small | `tests/corpus/format_string.cpp` | 367 | 2 | 2551.4 | 2897.0 |
| medium | `tests/corpus/path_traversal.cpp` | 1342 | 5 | 2726.8 | 2827.1 |
| largest-corpus-file | `tests/corpus/unsafe_memory_copy.cpp` | 3469 | 33 | 2635.3 | 3081.6 |

These timings include external-process startup and are machine-specific. They are performance evidence, not detection-accuracy metrics.
