# VulsDetector Adjudication Evaluation

Generated: 2026-12-08T10:08:12.912Z

Evidence source: deterministic invariant evidence, analyzer paths, and engine agreement

## Split policy

Splits are project-disjoint. frozen_test labels and results must not be used to tune validators or thresholds.

Validation projects: validation-alpha, validation-beta, validation-gamma, validation-delta  
Frozen-test projects: frozen-omega, frozen-sigma, frozen-theta, frozen-kappa

## Threshold selection

Threshold 0.71 selected using validation data only (F1 100.0%).

## Frozen test

| Precision | Recall | F1 | FNR | TP | FP | TN | FN |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 100.0% | 100.0% | 100.0% | 0.0% | 4 | 0 | 4 | 0 |

## Categorical evidence contract

The contract abstains when it cannot prove the reported property. Coverage and precision are therefore reported together.

| Split | Decisive coverage | Selective accuracy | Violation precision | Safety precision | Unresolved | Unavailable |
|---|---:|---:|---:|---:|---:|---:|
| Validation | 25.0% | 100.0% | 100.0% | 100.0% | 6 | 0 |
| Frozen test | 12.5% | 100.0% | n/a | 100.0% | 7 | 0 |

## Ablations

| Configuration | Precision | Recall | F1 | FNR |
|---|---:|---:|---:|---:|
| full | 100.0% | 100.0% | 100.0% | 0.0% |
| withoutSemanticValidators | 0.0% | 0.0% | 0.0% | 100.0% |
| withoutAnalyzerPaths | 100.0% | 75.0% | 85.7% | 25.0% |
| withoutEngineAgreement | 100.0% | 100.0% | 100.0% | 0.0% |
