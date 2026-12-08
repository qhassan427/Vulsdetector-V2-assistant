# Real-World Pilot Ranking Evaluation

Generated: 2026-09-08T17:57:52.112Z

Policy: Separated likelihood and priority policy with no CWE-only likelihood override; fixed threshold 0.71; validation labels frozen before scoring; sealed test excluded.

## Split summary

| Split | N | TP | FP | TN | FN | Precision | Recall | F1 | Accuracy | Abstain | Semantic inconclusive | Overrides |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Development | 20 | 5 | 0 | 15 | 0 | 100.0% | 100.0% | 100.0% | 100.0% | 11 (55.0%) | 11 (55.0%) | 0 |
| Validation | 10 | 0 | 0 | 8 | 2 | 0.0% | 0.0% | 0.0% | 80.0% | 9 (90.0%) | 9 (90.0%) | 0 |

## Development by project

| Group | N | TP | FP | TN | FN | Precision | Recall | F1 | Mean score | Abstain | Tiers |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| assimp | 10 | 1 | 0 | 9 | 0 | 100.0% | 100.0% | 100.0% | 0.326 | 5 | likely_false_positive:3, likely:2, uncertain:5 |
| memcached | 10 | 4 | 0 | 6 | 0 | 100.0% | 100.0% | 100.0% | 0.511 | 6 | uncertain:6, likely:4 |

## Development by CWE

| Group | N | TP | FP | TN | FN | Precision | Recall | F1 | Mean score | Abstain | Tiers |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| CWE-119 | 2 | 0 | 0 | 2 | 0 | 0.0% | 0.0% | 0.0% | 0.350 | 2 | uncertain:2 |
| CWE-125 | 3 | 0 | 0 | 3 | 0 | 0.0% | 0.0% | 0.0% | 0.351 | 1 | likely_false_positive:1, likely:1, uncertain:1 |
| CWE-134 | 1 | 0 | 0 | 1 | 0 | 0.0% | 0.0% | 0.0% | 0.350 | 1 | uncertain:1 |
| CWE-190 | 1 | 1 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.728 | 0 | likely:1 |
| CWE-22 | 2 | 0 | 0 | 2 | 0 | 0.0% | 0.0% | 0.0% | 0.375 | 2 | uncertain:2 |
| CWE-401 | 2 | 2 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.741 | 0 | likely:2 |
| CWE-415 | 1 | 0 | 0 | 1 | 0 | 0.0% | 0.0% | 0.0% | 0.350 | 1 | uncertain:1 |
| CWE-416 | 1 | 0 | 0 | 1 | 0 | 0.0% | 0.0% | 0.0% | 0.000 | 0 | likely_false_positive:1 |
| CWE-476 | 5 | 2 | 0 | 3 | 0 | 100.0% | 100.0% | 100.0% | 0.521 | 3 | uncertain:3, likely:2 |
| CWE-787 | 1 | 0 | 0 | 1 | 0 | 0.0% | 0.0% | 0.0% | 0.000 | 0 | likely_false_positive:1 |
| CWE-788 | 1 | 0 | 0 | 1 | 0 | 0.0% | 0.0% | 0.0% | 0.350 | 1 | uncertain:1 |

## Development by engine

| Group | N | TP | FP | TN | FN | Precision | Recall | F1 | Mean score | Abstain | Tiers |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| cppcheck | 11 | 5 | 0 | 6 | 0 | 100.0% | 100.0% | 100.0% | 0.533 | 6 | likely:5, uncertain:6 |
| semgrep | 9 | 0 | 0 | 9 | 0 | 0.0% | 0.0% | 0.0% | 0.278 | 5 | likely_false_positive:3, likely:1, uncertain:5 |

## Development by tier

| Group | N | TP | FP | TN | FN | Precision | Recall | F1 | Mean score | Abstain | Tiers |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| likely | 6 | 5 | 0 | 1 | 0 | 100.0% | 100.0% | 100.0% | 0.720 | 0 | likely:6 |
| likely_false_positive | 3 | 0 | 0 | 3 | 0 | 0.0% | 0.0% | 0.0% | 0.000 | 0 | likely_false_positive:3 |
| uncertain | 11 | 0 | 0 | 11 | 0 | 0.0% | 0.0% | 0.0% | 0.368 | 11 | uncertain:11 |

## Validation by project

| Group | N | TP | FP | TN | FN | Precision | Recall | F1 | Mean score | Abstain | Tiers |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| libwebsockets | 10 | 0 | 0 | 8 | 2 | 0.0% | 0.0% | 0.0% | 0.380 | 9 | uncertain:9, likely:1 |

## Validation by CWE

| Group | N | TP | FP | TN | FN | Precision | Recall | F1 | Mean score | Abstain | Tiers |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| CWE-119 | 1 | 0 | 0 | 1 | 0 | 0.0% | 0.0% | 0.0% | 0.350 | 1 | uncertain:1 |
| CWE-125 | 1 | 0 | 0 | 1 | 0 | 0.0% | 0.0% | 0.0% | 0.350 | 1 | uncertain:1 |
| CWE-190 | 1 | 0 | 0 | 1 | 0 | 0.0% | 0.0% | 0.0% | 0.350 | 1 | uncertain:1 |
| CWE-22 | 3 | 0 | 0 | 3 | 0 | 0.0% | 0.0% | 0.0% | 0.451 | 2 | likely:1, uncertain:2 |
| CWE-401 | 1 | 0 | 0 | 0 | 1 | 0.0% | 0.0% | 0.0% | 0.350 | 1 | uncertain:1 |
| CWE-476 | 1 | 0 | 0 | 1 | 0 | 0.0% | 0.0% | 0.0% | 0.350 | 1 | uncertain:1 |
| CWE-787 | 1 | 0 | 0 | 1 | 0 | 0.0% | 0.0% | 0.0% | 0.350 | 1 | uncertain:1 |
| CWE-788 | 1 | 0 | 0 | 0 | 1 | 0.0% | 0.0% | 0.0% | 0.350 | 1 | uncertain:1 |

## Validation by engine

| Group | N | TP | FP | TN | FN | Precision | Recall | F1 | Mean score | Abstain | Tiers |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| cppcheck | 3 | 0 | 0 | 1 | 2 | 0.0% | 0.0% | 0.0% | 0.350 | 3 | uncertain:3 |
| semgrep | 7 | 0 | 0 | 7 | 0 | 0.0% | 0.0% | 0.0% | 0.393 | 6 | likely:1, uncertain:6 |

## Validation by tier

| Group | N | TP | FP | TN | FN | Precision | Recall | F1 | Mean score | Abstain | Tiers |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| likely | 1 | 0 | 0 | 1 | 0 | 0.0% | 0.0% | 0.0% | 0.652 | 0 | likely:1 |
| uncertain | 9 | 0 | 0 | 7 | 2 | 0.0% | 0.0% | 0.0% | 0.350 | 9 | uncertain:9 |

## Interpretation boundaries

- Every scanner alert remains visible. A threshold-negative or abstaining result is a ranking outcome, not suppression.
- The uncertain tier is counted as ranker abstention. Semantic-inconclusive coverage counts alerts for which all selected validators were inconclusive.
- Development labels are AI-assisted primary-review labels. Validation labels were independently reviewed, adjudicated, and frozen before this run.
- This 30-alert pilot is small and contains some test or bundled third-party locations. Results are controlled pilot evidence, not universal accuracy.
- The sealed libarchive split was not read or evaluated.
