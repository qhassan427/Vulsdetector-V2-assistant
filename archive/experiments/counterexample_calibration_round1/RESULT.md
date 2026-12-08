# Counterexample calibration round 1

## Outcome

The batch improved within-engine label coverage, but the real development data
is **not balanced enough to train an alert-level classifier**.

## Leakage-safe inventory and selection

- Source: 1,107 unresolved records from the 1,000-pair expansion.
- Eligible after prior-record, duplicate, incomplete-context, parse-warning,
  and held-out-repository exclusions: 408 records.
- Eligible Semgrep: 369 records across 59 repository groups.
- Eligible Cppcheck: 39 records across only 8 repository groups.
- Blind batch: 30 Semgrep TP-targeted candidates and 11 Cppcheck FP-targeted
  candidates across 25 total repository groups.
- Repository cap: 2 records per group; rule cap: 5 records per rule.
- Overlap with the frozen unseen-repository evaluation: zero groups and zero
  content fingerprints.
- Selection scores exist only in `audit_manifest.jsonl`; they are absent from
  the blind packet, promoted records, and model input.

The requested 30-record Cppcheck batch could not be produced honestly. Strict
caps yielded only 11 candidates; increasing the caps would repeatedly sample a
small number of repositories and rules rather than add independent evidence.

## Independent review

- Primary decisions: 12 TP, 12 FP, 17 uncertain.
- Blind audit decisions: 12 TP, 13 FP, 16 uncertain.
- Agreement: 40/41 (97.6%).
- Cohen's kappa: 0.963.
- Gold double-reviewed: 24 records (12 TP / 12 FP).
- Uncertain: 16; disputed: 1; both remain excluded from binary training.

New gold by engine:

| Engine | TP | FP |
|---|---:|---:|
| Semgrep | 5 | 8 |
| Cppcheck | 7 | 4 |

The four new Cppcheck false positives cover three repositories but only one
rule. Thus they break the previous zero-FP cell, but do not establish broad
Cppcheck false-positive behavior.

## Training gate

The gate requires at least 30 records and 8 repository groups in every
engine/label stratum. After combining this gold batch with the separate
32-record real development set:

| Stratum | Records | Repository groups | Rules | Gate |
|---|---:|---:|---:|---|
| Semgrep TP | 15 | 7 | 6 | Fail |
| Semgrep FP | 26 | 16 | 9 | Fail (volume) |
| Cppcheck TP | 11 | 7 | 5 | Fail |
| Cppcheck FP | 4 | 3 | 1 | Fail |

Decision: **do not train yet**. The next data acquisition must add new
repositories and, especially, new Cppcheck rule families. The current
1,000-pair expansion is nearly exhausted for repository-diverse Cppcheck
counterexamples, so rescoring the same pool is not an adequate next step.

## Artifacts

- `inventory.json`: unused-candidate inventory and exclusion counts.
- `review_batch.jsonl`: blind 41-record packet.
- `audit_manifest.jsonl`: private selection metadata and provenance.
- `primary_reviews.jsonl`, `blind_audit.jsonl`: independent reviews.
- `agreement_report.json`: agreement statistics and the single dispute.
- `promoted/`: gold, uncertain, and disputed tiers.
- `training_balance_report.json`: final within-engine training gate.
