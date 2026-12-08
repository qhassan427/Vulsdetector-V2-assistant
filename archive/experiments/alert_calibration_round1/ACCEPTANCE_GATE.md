# Calibration acceptance gate

Round 1 is a rubric-calibration exercise, not training data by default.

The batch advances only when:

1. All 40 reviews pass `validate_alert_reviews.py` with no schema or coverage
   errors.
2. Codex independently audits at least 20% of records, including disagreements,
   both analyzers, both source types, and parse-warning records.
3. Raw agreement on the audited subset is at least 80% and Cohen's kappa is at
   least 0.60. If either threshold fails, revise the rubric and repeat a new
   calibration batch rather than scaling labels.
4. No label is based solely on rule name, analyzer identity, dataset CWE, patch
   disappearance, or Juliet naming.
5. `uncertain` is retained as a valid outcome. It must not be forced into a
   binary class merely to balance the dataset.

After Gemini writes its output, validate it with:

```powershell
python D:\FYP\finetune_v2\validate_alert_reviews.py --batch D:\FYP\alert_calibration_round1\gemini_review_batch.jsonl --reviews D:\FYP\alert_calibration_round1\gemini_reviews.jsonl
```
