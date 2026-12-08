# Gemini calibration review — round 1

Review every record in `gemini_review_batch.jsonl` by reading the supplied code
context. Do not write a heuristic adjudication script and do not label from the
rule name, CWE, analyzer identity, patch disappearance, or parse-warning flag
alone.

For each record, fill these existing fields and preserve every other field:

- `review_decision`: exactly `true_positive`, `false_positive`, or `uncertain`
- `review_confidence`: a number from 0.0 to 1.0
- `review_reason`: two to five sentences explaining the concrete code semantics
- `evidence_lines`: an array containing the minimal relevant code lines

Decision meanings:

- `true_positive`: the specific weakness claimed by this alert genuinely exists
  in the supplied path/context and is security-relevant.
- `false_positive`: the claimed weakness is absent, safely bounded/validated,
  unreachable, or only a non-security quality warning in this context.
- `uncertain`: the supplied snippet lacks types, callers, macro definitions,
  value ranges, or path evidence needed to decide responsibly.

Important boundaries:

1. A dangerous API call is not automatically vulnerable.
2. A patched line or matching dataset CWE is supporting evidence, not proof.
3. A parse warning lowers available evidence but does not automatically make an
   alert false or uncertain.
4. Judge the reported weakness, not whether some different vulnerability may
   exist nearby.
5. Use `uncertain` instead of guessing.
6. Do not infer Juliet `good`/`bad` labels; those tokens were intentionally
   removed.

Write exactly 40 JSONL records to:

`D:\FYP\alert_calibration_round1\gemini_reviews.jsonl`

Do not modify `audit_manifest.jsonl`. Append a short completion note to
`D:\FYP\shared_gemini_output.md` with decision counts only.
