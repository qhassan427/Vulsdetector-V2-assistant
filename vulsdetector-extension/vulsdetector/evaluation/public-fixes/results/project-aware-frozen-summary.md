# Frozen Project-Aware Public-Fix Accuracy Summary

Generated: 2026-07-27T09:05:37.803Z

Threshold: 0.71. Validation used frozen rules 3abf78c9f94e and adjudication 69f356dbcb91.

| Split | File pairs | Function detected | Function recall | Origin region detected | Origin recall | Parse-error files | Target parse failures | Patched origin alerts | Above threshold |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Development | 13 | 8 | 61.5% | 7 | 53.8% | 10 | 6 | 4 | 1/8 |
| Untuned validation | 9 | 1 | 11.1% | 0 | 0.0% | 0 | 0 | 0 | 0/1 |

## Interpretation

- Origin-region recall is the stricter headline scanner metric; function-level alerts may be unrelated to the public fix.
- The benchmark contains known vulnerable revisions and their fixes, so it measures recall and post-fix persistence rather than a full precision/recall confusion matrix.
- The libsndfile validation outcome was generated once after rules, adjudication, and threshold were frozen.
- No validation outcome was used to change rules or ranking.
- Ranking never hides scanner alerts.
