# Calibration round 2 result

## Outcome

Round 2 **passed** the frozen calibration gate.

- Primary reviews: 20/20 schema-valid
- Primary decisions: 1 true positive, 7 false positive, 12 uncertain
- Independent audit: 10 records (50%)
- Raw agreement: 10/10 (100%)
- Cohen's kappa: 1.00
- Required thresholds: 80% raw agreement and kappa >= 0.60

## Why agreement improved

Round 2 excluded every round-1 record, exact duplicate, parse-warning record,
missing flagged location, and real-patch record without fixed-code/patch evidence.
It also supplied reconstructed flagged lines, expanded sanitized Juliet context,
and rubric v2's explicit proof requirements.

## Important limitation

Twelve of twenty records (60%) remain uncertain. This is not a failure of the
rubric; it shows that isolated function and patch context still cannot establish
caller contracts, helper semantics, macro values, or buffer capacities for many
real alerts. Those records must not be forced into binary training labels.

## Decision

The labeling process is viable when it supports abstention and evidence-quality
filters. Scale only context-complete records. Double-reviewed decisive records
are gold; decisive single-reviewed records remain lower-weight silver; uncertain
records stay outside binary training.
