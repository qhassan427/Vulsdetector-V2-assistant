# Expanded Real-World Accuracy Evaluation

Generated: 2026-07-26T23:58:08.671Z

Fixed threshold: 0.71. All scanner alerts remain visible.

| Split | N | TP | FP | TN | FN | Precision | Recall | F1 | Abstentions |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Development | 20 | 2 | 0 | 18 | 0 | 100.0% | 100.0% | 100.0% | 10 |
| Frozen validation | 10 | 0 | 1 | 9 | 0 | 0.0% | N/A | N/A | 8 |

## Per project

| Project | Role | N | TP | FP | TN | FN | Precision | Recall | F1 | Abstentions |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| leveldb | development | 10 | 2 | 0 | 8 | 0 | 100.0% | 100.0% | 100.0% | 5 |
| arduinojson | development | 10 | 0 | 0 | 10 | 0 | N/A | N/A | N/A | 5 |
| jsoncpp | validation | 10 | 0 | 1 | 9 | 0 | 0.0% | N/A | N/A | 8 |

## Interpretation

- Development results are tuned regression evidence and are not a generalization claim.
- JSONCPP labels were frozen before ranking and were not used to modify the evaluated ranker.
- JSONCPP contains no labeled true positives, so it measures false-positive control only; recall is not applicable.
- The earlier frozen libwebsockets validation and sealed libarchive split are not read or modified by this evaluator.
- A threshold-negative or abstaining result changes ranking only. It never hides a scanner alert.
