# Kaggle secret launch comparison

- CPU only, private notebook `faiqimtiaz/vulsdetector-inference`, internet enabled.
- Draft editor console: both secret labels available; session stopped.
- CLI versions 4 and 5: COMPLETE, both labels unavailable, HTTP 400 wrapped as ConnectionError.
- Web Save & Run All version 6: COMPLETE, same diagnostic, both labels available, passed true.
- Secret values and raw error response bodies were never recorded. Diagnostic records availability, lengths, and safe error categories only.
- Installed public ApiSaveKernelRequest and CLI kernels_push implementation expose no secret attachment field. Official CLI secret documentation requires UI definition; issue 582 requests push support.
- This establishes a launch-path difference, not the private Kaggle backend's exact cause. No supported CLI repair was found. Automatic inference remains disabled, and saved-run CLI preflight remains false.
- Original inference source restored by a no-run push after the diagnostic. No model, GPU or inference tunnel was launched.

Sources: https://github.com/Kaggle/kaggle-cli/blob/main/docs/kernels.md ; https://github.com/Kaggle/kaggle-cli/issues/582

Results: `kaggle-secrets-output-v5-2026-10-02/secret-availability.json` and `kaggle-secrets-output-v6-web-2026-10-02/secret-availability.json`.
