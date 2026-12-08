# Public Security-Fix Pair Benchmark

Generated: 2026-07-27T07:32:53.394Z

Fixed ranking threshold: 0.71. Each scanner target contains only the enclosing production function(s) touched by the upstream fix.

| Split | File pairs | Scanner detected | Scanner missed | Recall | Semgrep parse errors | Patched alerts persist | Detected above threshold | All-uncertain |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Development | 13 | 8 | 5 | 61.5% | 8 | 7 | 3/8 | 2 |
| Untuned validation | 9 | 0 | 9 | 0.0% | 4 | 0 | 0/0 | 0 |

## Per project

| Project | File pairs | Detected | Missed | Recall | Patched alerts persist | Above threshold |
|---|---:|---:|---:|---:|---:|---:|
| assimp | 5 | 4 | 1 | 80.0% | 4 | 0/4 |
| curl | 5 | 2 | 3 | 40.0% | 2 | 1/2 |
| libexpat | 3 | 2 | 1 | 66.7% | 1 | 2/2 |
| libsndfile | 9 | 0 | 9 | 0.0% | 0 | 0/0 |

## Interpretation constraints

- A scanner miss cannot be repaired by ranking and is counted separately.
- Semgrep parser failures are surfaced explicitly and never relabelled as clean scans.
- A post-fix alert is a persistence signal requiring inspection; it is not automatically a false positive because a file can contain other nearby defects.
- Validation consists solely of libsndfile and is not used for rule or threshold changes.
- This benchmark excludes the sealed libarchive pilot data.
- Every underlying scanner alert remains visible regardless of score or tier.
