# Reviewed-alert ranking status

`npm run evaluation:reviewed` scores already double-reviewed records from calibration rounds 2 and 3. Its first run evaluated 54 decisive records.

| Stratum | Records | Mean evidence score | Main outcome |
|---|---:|---:|---|
| Semgrep true positive | 5 | 0.360 | all uncertain |
| Semgrep false positive | 17 | 0.407 | 15 uncertain, 2 likely |
| Cppcheck true positive | 29 | 0.373 | 28 uncertain, 1 likely |
| Cppcheck false positive | 3 | 0.350 | all uncertain |

This is not a successful discrimination result. It shows that the current focused invariants have low coverage on these real, heterogeneous alert families. That is expected: they are intentionally narrow and must not pretend to classify every static-analysis alert.

The correct next experiment is to add one invariant family at a time, create matched tests, and re-run this report without tuning against frozen data. The existing alert ordering remains safe because it retains every finding regardless of score.
