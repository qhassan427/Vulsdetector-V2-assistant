# Saved-run feasibility result, 2026-10-02

Authenticated CLI pull confirmed private notebook `faiqimtiaz/vulsdetector-inference` with internet enabled. GPU quota reported28.49h remaining. Those three preflight checks were recorded true; no ngrok plan/account quota or policy decision was inferred.

A CPU-only version2 ran a minimal secret-availability script without opening a tunnel, starting Ollama or allocating GPUs. CLI status confirmed COMPLETE. Its269-byte output reported `ConnectionError` for both `KAGGLE_SERVICE_TOKEN` and `NGROK_AUTHTOKEN`; neither secret value was saved or printed. Raw result: `kaggle-secrets-output-2026-10-02/secret-availability.json`.

Inference source was restored as version3 using `--no-run`. `secrets_attached_in_saved_run` remains false and automatic inference remains blocked. The failure does not distinguish missing UI attachments from lack of secret propagation into CLI-started runs. Installed CLI/SDK expose no secret-attachment option; [Kaggle CLI issue582](https://github.com/Kaggle/kaggle-cli/issues/582) is an open enhancement request for secrets on push. Interactive editor access must be compared before concluding account misconfiguration or adopting a manual-launch workflow.

No secret embedding, private dataset workaround, credential handoff service, or inference tunnel was used. Policy/account preflight remains unresolved for tunnel launches.

## Editor comparison
Both secret checkboxes were visibly checked. CPU draft console retrieved KAGGLE_SERVICE_TOKEN and NGROK_AUTHTOKEN successfully (available: True for both). Values were never displayed. Draft session was stopped and showed off. No inference cell, model download, or tunnel was started. CLI saved-run availability remains unverified after the previous ConnectionError; preflight remains false. Screenshot: kaggle-editor-secrets-2026-10-02.jpg
