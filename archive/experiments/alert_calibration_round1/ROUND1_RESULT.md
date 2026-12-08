# Calibration round 1 result

## Outcome

The calibration gate **failed**, so these labels are not promoted to training
data.

- Primary reviews: 40/40 schema-valid
- Primary decisions: 7 true positive, 26 false positive, 7 uncertain
- Independent audit: 12 records (30%)
- Raw agreement: 8/12 (66.7%)
- Cohen's kappa: 0.40
- Required thresholds: 80% raw agreement and kappa >= 0.60

## Data-quality finding

Before review, content-level fingerprinting found 37 exact duplicates among the
193 unresolved candidates. The calibration batch was regenerated after removing
them and contains no exact duplicates. Exact-content deduplication is now also
part of the main stratified dataset builder.

## Disagreement analysis

The four disagreements were not random:

1. Destination capacity was absent for an accumulated `memcpy` sequence.
2. A large partial-parsed function omitted the diagnostic location, although a
   reviewer later reconstructed the initialization path.
3. A local address escaped through a caller-owned argument, but reviewers used
   different standards for whether later consumption had to be shown.
4. A buffer was initialized from an unavailable macro, so remaining capacity
   could not be calculated.

The adjudication packet therefore lacks enough context for some alerts, and the
rubric did not define the proof threshold tightly enough.

## Decision

Do not scale to the remaining 153 unresolved records yet. Build a second,
smaller calibration round with the revised rubric and stronger context packets.
Keep raw round-1 reviews and disagreements unchanged for methodological audit.
