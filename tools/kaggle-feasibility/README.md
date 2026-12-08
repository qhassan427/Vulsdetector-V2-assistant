# Kaggle inference feasibility harness

This Python 3 stdlib-only harness freezes the feasibility thresholds and checks recorded evidence. Its registry command fetches only the model manifest JSON over HTTPS; it never downloads blobs. It does not access Kaggle/ngrok or launch notebooks, GPUs, or tunnels. All runtime gates remain unverified until evidence is recorded from the actual CLI-launched environment.

## Frozen test inputs

`acceptance-gates.json` contains the thresholds, the reported model payload size (17,741,872,132 bytes), and three C++ source cases. Keep these cases and thresholds fixed for the initial benchmark. Each case must have three explicitly `phase: "warm"` samples. Lifecycle evidence is a separate object, max-retry evidence is a separate non-empty array, and GPU evidence requires two timestamped two-T4 probes at least three hours apart. Every measurement must be finite and non-negative; each gate is checked independently. Results establish infrastructure/model feasibility only, not explainer accuracy.

## Commands

Run tests using only the standard library:

```powershell
python -m unittest discover -s tools/kaggle-feasibility/tests -v
```

Fetch the current Ollama registry manifest and save the raw JSON metadata (config and layer digests/sizes) without reading blobs:

```powershell
python tools/kaggle-feasibility/harness.py capture-manifest --out tools/kaggle-feasibility/registry-manifest.json
```

The command uses HTTPS and enforces a 2 MiB metadata response bound. It records the content digest and total metadata size. A size mismatch is saved as evidence and exits failed; it does not alter the lock.

Inspect the captured metadata against the lock:

```powershell
python tools/kaggle-feasibility/harness.py inspect-manifest manifest.json
```

The checked-in lock pins the manifest and all config/layer SHA-256 digests from the captured snapshot. After independently reviewing a fresh registry metadata snapshot, explicitly pin its metadata:

```powershell
python tools/kaggle-feasibility/harness.py inspect-manifest manifest.json --pin
```

Subsequent inspection compares all config/layer digests, sizes, model name, total bytes, and manifest digest to that lock. `--pin` records metadata only; it never fetches blobs.

Evaluate JSON evidence with this shape: `samples` contains nine warm rows (`case_id`, `phase: "warm"`, and every `warm_sample_metrics` field); `lifecycle` contains every `lifecycle_metrics` field; `retry_samples` contains each maximum retry-path run with all retry metrics; and `gpu_probes` contains exactly two rows with timezone-aware ISO timestamps, `gpu_model: "Tesla T4"`, `gpu_count: 2`, and `queue_seconds`. Missing values fail closed. The evaluator checks every row and never averages away a failure:

```powershell
python tools/kaggle-feasibility/harness.py evaluate results.json --out evaluation.json
```

Capture preflight evidence without storing secret values. Input is JSON; keys named for credentials, secrets, tokens, passwords, authorization, or API keys are replaced, and common bearer/token forms in text are redacted. The decision is authorized only when the record explicitly says `policy_decision: "allow"` and every prerequisite is `true`:

```powershell
python tools/kaggle-feasibility/harness.py preflight preflight.json --out preflight-safe.json
```

Preflight prerequisites: `policy_reviewed`, `kaggle_auth_confirmed`, `private_kernel_confirmed`, `internet_enabled_confirmed`, `ngrok_plan_reviewed`, `ngrok_quota_confirmed`, `dummy_tunnel_test_passed`, and `secrets_attached_in_saved_run`. A preflight pass is only an authorization record for a later, separately controlled operator action. The harness itself has no launch operation.

## Captured evidence and live status

`registry-manifest.json` and `model-lock.json` hold the live registry metadata capture: the total size matched 17,741,872,132 bytes, and the manifest digest is pinned alongside every config/layer digest. No model blobs were fetched. Current Kaggle policy interpretation, authenticated CLI lifecycle, secrets inside a saved CLI-launched run, ngrok plan and quotas, dummy tunnel behavior, GPU availability, model fit, latency, output hygiene, and cleanup remain unverified. Record each actual run and preserve failures. Never represent absent measurements as passing.

## Authenticated service and saved-run supervisor

`service.py` exposes authenticated `/health` and `/api/chat` on localhost:8787. `KAGGLE_SERVICE_TOKEN` is required. It pins context4096, output cap1000 and thinking disabled; smaller positive output limits support triage. Wrong model/shape returns400, authentication401, oversized body413, context overflow422, concurrent generation409 and draining503. No request bodies or credentials are logged. GPU admission reads tokenizer metadata from the fully hash-verified model GGUF and counts the complete owned text-only ChatML rendering before generation. The pinned Qwen35 pre-tokenizer, BPE vocabulary/merges, template SHA and model control markers must match; unsupported inputs fail closed. CPU dummy tests retain conservative byte-based admission.

`qwen_raw_backend.py` forwards the already rendered prompt to Ollama `/api/generate` with `raw:true` and `think:false`, preventing a second renderer from adding uncounted tokens. Its nonthinking prefix follows the [official Qwen3.8 template](https://huggingface.co/Qwen/Qwen3.8-27B/blob/main/chat_template.jinja). It translates results back to the chat response envelope and rejects hidden thinking, uncompleted requests and a runtime prompt counter that differs from the pinned tokenizer. Text histories up to eight messages are supported; images, tools and literal model control markers are rejected. Live runtime equivalence remains a mandatory warmup and benchmark check.

The installer loads the locked `regex2026.9.29` CPython wheel into private scratch, verifying its official PyPI size/SHA without system pip changes. Unsupported Python/platform combinations fail closed. See [one-time extension setup](EXTENSION_SETUP.md).

Run all service, supervisor and bundle checks locally without GPU/tunnel/model downloads:

```powershell
python -m unittest discover -s tools/kaggle-feasibility -p "test_*.py"
```

`supervisor.py` defaults to CPU dummy responses. It reads attached `KAGGLE_SERVICE_TOKEN` and `NGROK_AUTHTOKEN` through Kaggle's secrets client inside the saved run, and writes only secret lengths, timings, device sizes, exit counts and classified failures to `/kaggle/working/supervisor-metrics.json`. It requires a reviewed policy/account preflight before opening any tunnel. GPU mode additionally requires the reviewed pinned model lock, exactly two T4 GPUs, and at least25GiB scratch outside output storage. It installs hash-verified official runtime packages into private `/tmp` scratch, owns its Ollama/ngrok process groups, disables ngrok inspection/pooling, pulls the fixed model, checks manifest/config/layer and actual blob digests, warms it, and attaches owned cleanup to the service watchdog. System packages and Debian maintainer scripts are never executed. Ollama's `.tar.zst` currently requires the runtime's preinstalled `zstd` decompressor and fails closed if it is absent.

The checked-in `notebook-entry.py` is a self-contained CPU bundle with a denied preflight. Rebuild after changing source or reviewing preflight/lock; the builder embeds source and sanitized prerequisite records, never secrets. Build a CPU artifact with the fixed assigned domain:

```powershell
python tools/kaggle-feasibility/build_notebook.py --preflight preflight-safe.json --domain YOUR_ASSIGNED_DOMAIN
```

For a separately authorized GPU run, add `--gpu` and use the T4 metadata template. Both templates keep the kernel private and internet enabled; the CPU template disables GPU. Copy the chosen template to `kernel-metadata.json` in the upload directory, replace `REPLACE_OWNER`, and place the generated `notebook-entry.py` beside it. Upload through the authenticated Kaggle CLI using `kaggle kernels push -p UPLOAD_DIRECTORY`. The template alone does not establish that Kaggle allocated two T4 GPUs: select the supported accelerator through the validated CLI workflow and preserve the supervisor's runtime check. This repository has not pushed either artifact.

The supervisor terminates only children it created. Cleanup sends TERM then KILL with bounded waits; HTTP drain is at most20s and upstream calls at most120s. An injected upstream that ignores cancellation can leave a daemon worker until process exit. Runtime and policy compatibility, T4 allocation, ngrok flags/quotas, public health reachability and measured cleanup under Kaggle remain unverified.

Lifecycle tests default to `--idle-seconds 60 --max-seconds 180`; both supervisor and bundle builder expose these arguments. Authenticated `POST /shutdown` requires the current health `session_id` in `X-VulsDetector-Session`, accepts shutdown with202 and starts bounded cleanup. A changed session returns409. `/heartbeat` renews idle activity and optionally verifies the same session header. GPU cold startup shares one600s budget across dependency setup, pull, blob hashing and warmup; safe metrics preserve a failed startup without third-party exception text. CPU secret discovery relaxes only the prior `secrets_attached_in_saved_run` prerequisite, records that exception, and still requires actual nonempty attached secrets before opening its tunnel. GPU mode requires every prerequisite. Transient ngrok recovery uses delays1,2,4,8,10 within60s; authentication/quota/occupied-domain/unknown errors fail closed. Raw ngrok log lines stay in memory and only fixed error categories enter metrics. Live Kaggle/ngrok behavior remains unverified.

## Frozen runtime packages and benchmark collection

`runtime-download-lock.json` pins Ollama0.35.0 to the official GitHub release asset's published SHA256/size and ngrok3.39.11 to the official HTTPS apt repository metadata. The8.7MB ngrok Debian archive was independently downloaded, hashed and inspected without execution, then removed; the1.4GB Ollama runtime archive has not been downloaded here. Installation verifies every byte before extraction/version execution, restricts URLs and redirects to official hosts, rejects archive traversal, and never runs provider shell installers. Capturing a new lock is an explicit metadata-only maintenance action; review the changed versions and hashes before replacing a deployed bundle:

```powershell
python tools/kaggle-feasibility/runtime_setup.py capture-lock --out reviewed-runtime-lock.json
```

Sources: [Ollama official Linux instructions](https://github.com/ollama/ollama/blob/main/docs/linux.mdx), [Ollama release assets](https://github.com/ollama/ollama/releases/tag/v0.35.0), [ngrok official Linux repository](https://ngrok.com/download/linux), [ngrok agent changelog](https://ngrok.com/docs/gateway/agent/changelog), and [occupied-domain error334](https://ngrok.com/docs/errors/err_ngrok_334).

`build_notebook.py` embeds service/supervisor/installer/recovery source plus reviewed locks. Its generated `CONFIG = {} # VULSDETECTOR_CONFIGURATION` marker lets the extension supply a JSON object through a literal assignment, without executing Python configuration. `configure(cfg)` supports `gpu`, `domain`, `kernel_id`, watchdog values, `preflight`, `model_lock` and `runtime_lock`. Only allowlisted prerequisite fields enter the preflight file; secret values belong exclusively in attached Kaggle secrets. Rebuild the bundle after changing any embedded source or lock.

`benchmark.py` consumes the extension's exported version2 payloads with exactly the three frozen case IDs. It makes three warm calls per case against authenticated, real, manifest-bound health. Results retain per-call HTTP status, client timings, Ollama counters, prompt hashes and assessments; prompts/generated code are not saved. Context rejections and transport failures stay failed. It deliberately omits whole Explain-action duration, retry/certification measurements, and unobserved lifecycle results; collect those through the extension's full action runner and actual CLI lifecycle. The evaluator rejects missing measurements and binds evidence to the pinned manifest plus frozen-gates/evidence hashes.

```powershell
python tools/kaggle-feasibility/benchmark.py warm --base-url https://YOUR_ASSIGNED_DOMAIN --payloads exported-version2-payloads.json --out warm-results.json
python tools/kaggle-feasibility/benchmark.py probes --base-url https://YOUR_ASSIGNED_DOMAIN --payloads exported-version2-payloads.json --out admission-results.json
python tools/kaggle-feasibility/benchmark.py hygiene --directory downloaded-kaggle-output --markers unique-case-markers.json --out hygiene-results.json
```

The token is read from `KAGGLE_SERVICE_TOKEN`. Hygiene additionally requires `NGROK_AUTHTOKEN` and unique markers for every source case; it saves counts only. Admission probes preserve exact statuses and omit acceptance counts when rejection was not observed. Concurrent409 requires a genuinely overlapping generation; a too-fast response or rejected first payload cannot establish it. Output hygiene's blob detector uses path names and file sizes, so inspect any unexplained saved artifacts as well.

## Extension transport and shared deadline

The existing Ollama provider supports the proxy through `vulsdetector.ollamaUrl` (the HTTPS domain plus `/api/chat`) and the fixed model tag. It reads the inference token from VS Code SecretStorage key `vulsdetector.ollamaInferenceToken`, or the inherited `VULSDETECTOR_OLLAMA_TOKEN` environment variable. Keep the token out of workspace settings and source. Remote endpoints retain the existing privacy restrictions and source-sharing approval. The report identifies a non-loopback Ollama endpoint as remote compute. An ngrok development domain receives the warning-skip header; actual tunnel behavior still needs its live gate.

Each Explain action has a shared 300-second monotonic budget from context collection through retries and local verification. Each model HTTP request receives at most 120 seconds or the remaining budget, including body reads. Subprocesses inherit the deadline and cancellation; process groups on Unix and `taskkill /T` on Windows terminate descendants. Expiration clears repair state, prevents retry/fallback work, and rejects late certification. Explicit Verify actions execute outside this Explain scope and keep their existing configured timeout.

Extension validation: `npm run explain-deadline:test` from `vulsdetector-extension/vulsdetector`. This checks stalled HTTP bodies, independent concurrent actions, actual descendant-process termination, late verifier publication, and authenticated local provider transport. It is local validation, not a live VS Code or Kaggle acceptance result.
