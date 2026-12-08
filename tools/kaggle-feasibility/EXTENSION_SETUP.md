# One-time setup and test sequence

Current personal-test override: `skip_policy_account_preflight: true` in your local record skips the policy/account checklist in the extension and notebook. This is an explicit user-requested override, not evidence that those checks passed. Authentication, pinned model/runtime checks, resource limits, watchdogs and automatic-start benchmark acceptance remain enforced. Set the override false to restore the checklist.

This is personal testing infrastructure. Local tests do not establish Kaggle policy permission, GPU availability, or model performance. The supplied plan requires a resolved policy decision before a tunnel launch; personal use alone does not supply that evidence.

## One-time account setup

1. Install the Kaggle CLI on your Windows host and authenticate with `kaggle auth login`. The extension calls the executable configured in `vulsdetector.kaggleCommand`.

   Compatibility requirement: `kaggle kernels push --help` must list `--no-run`. The PyPI2.2.4 release inspected on2026-10-02 does not support it. The official source revision `b139309f3d4599d81febbb7c594d60ec25a1f909` does; the local installation was replaced with that pinned revision using `py -m pip install --force-reinstall --no-deps https://github.com/Kaggle/kaggle-cli/archive/b139309f3d4599d81febbb7c594d60ec25a1f909.zip`. Check dependencies and help before using this maintenance workaround elsewhere. Never omit `--no-run` as a workaround: ordinary push runs the notebook.
2. Obtain your assigned fixed HTTPS ngrok domain and review your account's agent/domain/traffic quotas. The notebook installs its pinned Linux ngrok agent automatically.
3. Copy `preflight.example.json` to your own record. Record only verified prerequisites. Resolve `policy_decision` and `policy_reviewed` using the policy/support review required by the plan. Never put credentials in this JSON.
4. In VS Code run **VulsDetector: Set Up Kaggle Inference** and enter your private `owner/kernel-slug`, fixed domain, and preflight path. Then run **VulsDetector: Save Kaggle Notebook Without Running**.
5. In the saved Kaggle notebook attach secrets named `KAGGLE_SERVICE_TOKEN` and `NGROK_AUTHTOKEN`. Use a long random service token. Run **VulsDetector: Set Kaggle Inference Token** in VS Code with the same service token. SecretStorage holds it outside workspace settings.
6. Verify the notebook is private and has internet enabled. Record each verified prerequisite in your preflight. The initial CPU saved-run discovery may leave only `secrets_attached_in_saved_run` false; it still requires actual secrets inside the run. A prior local authenticated dummy tunnel test is required before any notebook tunnel launch.

## Testing

### Connect to a manually launched session

After resolving the existing policy/account prerequisites, save a **GPU inference for manual Kaggle launch** notebook using **VulsDetector: Save Kaggle Notebook Without Running**. This command only saves; it consumes no GPU time. Verify the two Secrets remain enabled, then use Kaggle **Save & Run All**. The notebook still enforces its preflight and runtime locks. The web secret diagnostic validates web-run secret availability only; it does not validate CLI automatic launch.

Once the service is ready, run **VulsDetector: Connect to Running Kaggle Session**. It authenticates with the existing SecretStorage token and checks the pinned model, manifest, context/output limits, nonthinking renderer, notebook identity and two-T4 allocation before selecting the Ollama provider. CPU dummy sessions cannot connect for Explain. Automatic startup is disabled. Each Explain checks the connected session identity; reconnect after a notebook restart. Stop this manually launched notebook in Kaggle when finished; the extension does not take ownership of it. After VS Code reload, run Connect again to restore the in-memory identity check.

### Current saved-run secret blocker (2026-10-02)

On the configured private notebook, both Secrets checkboxes are enabled and a CPU draft console retrieves both values successfully. CLI-pushed CPU diagnostics (versions 4 and 5) instead receive HTTP 400 for both labels, wrapped by Kaggle's client as `ConnectionError`. The installed public `ApiSaveKernelRequest` has no secret-attachment field. Re-entering tokens is not an established fix. Keep `secrets_attached_in_saved_run` false until the actual CLI launch path succeeds; never embed tokens in uploaded source as a workaround.

Evidence: `D:/FYP/task-evidence/kaggle-secrets-output-v5-2026-10-02/secret-availability.json`. The identical diagnostic passed through web **Save & Run All** (version 6): `D:/FYP/task-evidence/kaggle-secrets-output-v6-web-2026-10-02/secret-availability.json`. This validates a manual web launch option only. The current extension's automatic CLI launch is not validated and must remain disabled. Supporting a manually launched session requires an explicit connection flow before using this alternative; do not treat the CPU diagnostic as an inference-service test.

1. With resolved preflight run **VulsDetector: Start Kaggle Test Session**, selecting **CPU connection test**. This tests attached secrets, authenticated transport and cleanup; it does not generate real explanations. Inspect the VulsDetector Kaggle output channel and safe supervisor metrics. Run **VulsDetector: Stop Kaggle Session** and verify CLI completion.
2. Record the successful saved-run secret check. Select **GPU model benchmark** on the same start command. It explicitly requests T4x2, verifies the pinned model/runtime and switches the configured provider to the remote Ollama gateway after authenticated readiness. Use Explain on a public test file. Existing privacy and source-sharing controls still apply.
3. Use **GPU watchdog cleanup test** separately for the frozen 60-second idle / 180-second maximum watchdog checks. The benchmark session uses 600-second idle / 7200-second maximum budgets; neither profile constitutes production hosting.
4. From the extension source directory export the actual frozen prompts with `node scripts/kaggle_benchmark.cjs --export PATH`. To collect nine full Explain actions, set `VULSDETECTOR_KAGGLE_ENDPOINT` and `VULSDETECTOR_OLLAMA_TOKEN` in the current process environment and run `node scripts/kaggle_benchmark.cjs --run RESULTS_PATH`. This is an extension-host harness with a workspace stub, not a real VS Code UI test.
5. Collect the remaining actual lifecycle, retry-path, HTTP admission, output hygiene and two GPU-probe measurements at least three hours apart. See `README.md` and `acceptance-gates.json`. Missing or failing measurements remain failures.
6. Run **VulsDetector: Enable Kaggle Automatic Inference** with the completed raw evidence JSON. Every frozen gate is rechecked before enabling and before subsequent automatic starts. Explain then starts or reuses a verified session; warm Explain actions remain bounded at 300 seconds. Stop explicitly when finished. Exit cleanup is enabled by default, with notebook watchdogs as the fallback.

Notebook credentials, account policy/quotas, live model fit and benchmark acceptance have not been configured or measured by this implementation. The generated upload bundle contains code and sanitized prerequisites only.
# Reusable private model cache

The inference notebook can reuse a private Kaggle dataset containing the pinned
Ollama model store. This removes the 17.7 GB registry download on each session.
GPU scheduling, runtime installation, full blob hashing and warm-up still occur.

One-time preparation (CPU only, no secrets or tunnel):

1. Generate a preparation script with `build_model_cache.py --out <directory>
   --kernel-id <owner>/vulsdetector-model-cache-prep` and push that directory using
   `kaggle kernels push -p <directory> -t 1800`.
2. Wait for successful completion. In its output, `cache-preparation.json` must
   show `complete: true` and `linux_symlink_reuse_passed: true`.
3. Create a **private** dataset from this notebook's outputs. Keep the `models`
   directory structure, including `blobs` and `manifests`. Do not attach secrets.
4. Set `vulsdetector.kaggleModelDataset` to `owner/dataset-slug` and
   `vulsdetector.kaggleModelCachePath` to the actual mounted model directory,
   for example `/kaggle/input/dataset-slug/models`. Check the mounted path in
   Kaggle; some layouts also include the owner in the path.
5. Run **Save Private Kaggle Notebook Without Running** and choose GPU inference.
   Launch it using Kaggle Save Version / Save & Run All as before.

Configured caches fail closed if absent, incomplete, changed or corrupt.
You can also attach the completed preparation notebook's saved output directly:
set `vulsdetector.kaggleModelCacheNotebook` to its `owner/kernel-slug`, leave
`kaggleModelDataset` blank, and set `kaggleModelCachePath` to the actual mounted
`models` directory. This avoids waiting for a separate dataset to activate.
They never silently fall back to a fresh download. Leave both cache sources
and the cache path blank
to use the existing registry-download workflow. Every blob and manifest remains
bound to the packaged model lock; even a newer dataset version cannot substitute
a different model. The inference notebook links verified read-only blobs into
writable `/tmp` metadata and never saves the weights again as inference output.
