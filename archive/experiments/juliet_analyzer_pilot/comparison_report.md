# Juliet Semgrep vs Cppcheck Controlled Pilot

## Scope

- Testcases: 90
- Ground-truth locations: 100
- C: 65
- C++: 25
- Semgrep input: frozen findings from the completed full Juliet scan
- Cppcheck: Cppcheck 2.21.0
- Cppcheck settings: warning checks, inconclusive findings, normal check level

## Candidate-generation comparison

| Analyzer | Raw alerts | CWE/security alerts | Target matches | Location recall | Testcase recall | FP candidates* |
|---|---:|---:|---:|---:|---:|---:|
| Semgrep | 234 | 234 | 13 | 12.0% | 7.8% | 9 |
| Cppcheck | 97 | 31 | 19 | 19.0% | 21.1% | 0 |
| Union | - | - | - | 26.0% | 23.3% | - |

`*` These are target-CWE-compatible alerts in validated Juliet good regions. They are review candidates, not automatically proven intrinsic false positives.

## Recall by CWE

| CWE | Ground truth | Semgrep | Cppcheck | Union |
|---|---:|---:|---:|---:|
| CWE-121 | 10 | 0 | 0 | 0 |
| CWE-122 | 10 | 5 | 5 | 5 |
| CWE-126 | 5 | 5 | 0 | 5 |
| CWE-134 | 10 | 0 | 0 | 0 |
| CWE-135 | 5 | 0 | 0 | 0 |
| CWE-190 | 10 | 0 | 0 | 0 |
| CWE-191 | 10 | 0 | 0 | 0 |
| CWE-415 | 10 | 1 | 6 | 7 |
| CWE-416 | 10 | 1 | 0 | 1 |
| CWE-476 | 10 | 0 | 8 | 8 |
| CWE-78 | 10 | 0 | 0 | 0 |

## Alert-level dataset viability

- Automatically supported positive alert records: 32
- False-positive candidates requiring review: 9
- Unlabeled/ambiguous alerts: 290
- CWE families with target-positive alerts: 6
- Generated review queue: 81
- Pilot verdict: **viable for a manual label-quality pilot**

The pilot can establish benchmark target matches automatically, but intrinsic false-positive labels still require contextual review. The next gate is therefore label audit quality and review throughput, not raw alert volume.

## Interpretation

- Cppcheck contributes 14 target locations missed by Semgrep in this pilot; retain it in the quick analyzer layer.
- Audit the generated review queue with full source context before treating any false-positive candidate as a negative label.
- Use target matches as benchmark positives, while keeping intrinsic validity as a separate field.
- Measure review agreement and alerts-per-hour before scaling beyond this pilot.
- Do not train a new model until the audited labels beat the deterministic baseline data quality gate.

## Manual sanity audit

All nine false-positive candidates were manually inspected. Each is a
defensible intrinsic false positive from Semgrep's `cwe-120-strcpy-unsafe` rule:
the destination is allocated as `strlen(data) + 1` immediately before the copy.
However, all nine are near-duplicates from one Juliet family. The schema and
review context are therefore viable, but this sample is not diverse enough to
train a classifier. See `manual_label_sanity_audit.md`.
