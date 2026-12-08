# Calibration review round 2

Use `D:\FYP\alert_calibration_round1\REVIEW_RUBRIC_V2.md` as the controlling
rubric. Review the specific reported weakness from code semantics, not from the
rule name or patch metadata alone.

Fill these fields while preserving every other field:

- `review_decision`: `true_positive`, `false_positive`, or `uncertain`
- `review_confidence`: numeric value from 0.0 to 1.0
- `review_reason`: two to five sentences covering every material condition
- `evidence_lines`: minimal non-empty array of relevant code lines

Use `expanded_context` when the shorter context is insufficient. For a bounds
alert, identify both the access/copy length and the relevant capacity. For an
arithmetic alert, identify operand types or ranges. If a required macro, caller
contract, capacity, helper contract, or diagnostic location is still absent,
the answer is `uncertain`.

The batch is fresh and content-deduplicated. Do not inspect round-1 decisions.
