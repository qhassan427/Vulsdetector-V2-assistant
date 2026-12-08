## Result

Model cache is saved, but faster cached inference startup remains blocked by Kaggle input attachment. No cached GPU run was launched. Cache settings remain unset; the working uncached inference draft was restored as Version 24 without running.

## Evidence

- Private dataset: faiqimtiaz/vulsdetector-model-cache, 17,741,872,132 payload bytes. Previous completed preparation verified every blob and Linux symlink reuse.
- Downloaded only the 903-byte dataset manifest through the authenticated Kaggle API. SHA256 matches the frozen manifest: 25b843619e944cd0ae6069f94ff4e5e26a16e109ccbc0a66a0f05979ed70098e. Dataset access and manifest integrity are confirmed; this is not a new full-blob verification.
- CPU batch probe Version 4 included first-line flushed progress logging. After roughly 13 minutes it still had no logs or outputs; cancelled it. Persisted CLI logs returned an empty array.
- Interactive CPU session with the same dataset explicitly showed Draft Session: Adding data for 16 minutes, before executing Python. Cancelled it. Screenshot: kaggle-cache-mount-stalled.png. This confirms an attachment-stage delay for the interactive test, without establishing its underlying Kaggle-side cause.
- Exact mount root copied from Kaggle UI: /kaggle/input/vulsdetector-model-cache. Models path: /kaggle/input/vulsdetector-model-cache/models.
- Prepared cached inference Version 23 without running; dataset attachment visible. Preserved notebook-entry.py and kernel-metadata.json under task-evidence/kaggle-cached-inference. Screenshot: kaggle-cache-attached-v23.png.
- Uncached Version 22 completed successfully, startup 346.299 seconds, registry pull 144.781 seconds, warm-up 106.298 seconds. Full model VRAM residency recorded. Cleanup left zero owned processes alive. Metrics: kaggle-v22-startup/supervisor-metrics.json.

## Retry

The cache candidate is complete locally and can be retried once Kaggle input attachment works. First validate with the CPU probe; then run the cached GPU notebook and compare total time from launch to readiness, including attachment. Do not claim savings merely because registry pull is skipped. To regenerate the candidate, run prepare-manual-kaggle.cjs --cache. This does not persist global extension settings.
