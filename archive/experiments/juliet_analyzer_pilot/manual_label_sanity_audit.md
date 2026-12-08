# Manual label sanity audit

## Scope

This audit inspects all nine records automatically placed in the
`false_positive_candidate` bucket by the controlled 90-testcase pilot. It asks
whether the analyzer alert is intrinsically valid, independently of whether it
matches the seeded Juliet vulnerability.

## Result

- Reviewed candidates: 9/9
- Intrinsic false positives: 9
- Intrinsic true positives: 0
- Uncertain: 0
- Analyzer/rule represented: Semgrep `cwe-120-strcpy-unsafe` only
- Code pattern represented: one near-duplicate Juliet CWE-121/CWE-135 family

In every record, Semgrep flags `strcpy(dest, data)` merely because `strcpy` is
present. The surrounding code computes `strlen((char *)data)`, allocates
`dataLen + 1` bytes, and then copies the same string. Within the shown Juliet
path, the destination is large enough for the string and terminator. These are
therefore defensible false-positive examples for this specific rule.

## Viability decision

The alert schema and review context are sufficient to make alert-level labels,
so the **data-generation process is viable**. The present sample is **not yet a
viable training dataset** because all audited negatives come from one rule and
one near-duplicate code family. Scaling must add cross-rule, cross-CWE, and
real-project diversity before model training.

## Dataset safeguards

Before any record is used as model input:

1. Remove Juliet path names, function names such as `good`/`bad`, and comments
   such as `FIX` or `POTENTIAL FLAW`; they leak the answer.
2. Split by testcase family or repository before sampling records, so variants
   of the same template cannot cross train/test boundaries.
3. Keep `benchmark_match` separate from `intrinsic_validity`; a nonmatch is not
   automatically a false positive.
4. Retain an `uncertain` label and exclude uncertain records from ordinary
   binary training until they are independently resolved.

## Next gate

Collect and review a stratified batch of alerts from multiple rules and at least
one real project. Do not launch a full-dataset scan yet. The next sample should
be selected for diversity rather than raw volume.
