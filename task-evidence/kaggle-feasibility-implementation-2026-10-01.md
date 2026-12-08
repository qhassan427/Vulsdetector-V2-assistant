# Kaggle feasibility implementation, 2026-10-01

Completed local implementation and packaging on2026-10-02. Installable artifact: `vulsdetector-kaggle-2026-10-02.vsix`. Current size/SHA are recorded in `kaggle-package-validation-2026-10-02.json`. Package validation confirms current embedded sources, disabled automatic startup and excluded development index.

Live setup follow-up: the installed PyPI Kaggle2.2.4 lacked `kernels push --no-run`. Replaced it with official pinned source revision `b139309f3d4599d81febbb7c594d60ec25a1f909` and saved notebook version1 successfully without running. VS Code now uses the full Kaggle executable path. The status parser also accepts the SDK's observed `KernelWorkerStatus.RUNNING`/`COMPLETE` forms; unknown enum prefixes fail closed. Focused Kaggle tests and the production build passed.

## Implemented and locally verified

- Frozen acceptance thresholds, three C++ inputs and fail-closed evidence evaluator. Warm generation, lifecycle, retry paths and two spaced GPU probes are distinct evidence categories.
- Model payload metadata matched 17,741,872,132 bytes; manifest SHA-256 is `25b843619e944cd0ae6069f94ff4e5e26a16e109ccbc0a66a0f05979ed70098e`. Model/config/layer digests are pinned. A bounded16MiB HTTP206 prefix was inspected for actual GGUF tokenizer/template metadata; tensor weights were not read. Full remote blob verification remains required.
- Authenticated single-generation service with fixed context/output limits, conservative overflow rejection, shutdown and watchdogs; owned-process notebook supervisor and CPU/T4 metadata templates; uploadable self-contained CPU bundle defaults to denied preflight.
- Shared 300s Explain deadline, HTTP-call cap120s including response body, inherited subprocess cancellation with descendant termination, late-certification prevention, authenticated Ollama transport and remote compute label. Explicit verification keeps its separate timeout.
- Existing dirty workspace changes preserved. No commit, push, GPU allocation or tunnel launch.
- Six extension commands cover setup, SecretStorage token entry, private save without running, CPU/GPU tests, acceptance-gated automation and stop. Authenticated session startup/reuse checks exact model/digest/compute identity and refuses duplicate pushes. Failed-session ownership is retained; shutdown requires CLI `complete`.
- Pending lifecycle I/O is bounded by shared startup600s, queue120s, recovery60s and shutdown120s deadlines. Runtime installer verifies pinned official artifacts in private scratch; supervisor owns process groups and bounded tunnel recovery.

## Verification

- `npm run explain-deadline:test`: passed, including actual Windows parent/descendant termination and late-verifier publication guard.
- `scripts/repair_certification_test.cjs`: passed; known overflowing repair blocked and format-string repair certified.
- Kaggle manager:20 tests passed, including hanging initial health, queue/recovery/shutdown calls, stale identity, cancellation and CLI completion. Runtime transport, raw evidence gates, packaging, privacy and workspace trust tests passed.
- Python service/supervisor/tokenizer tests:38 passed with the verified regex wheel and no skips. Feasibility evaluator/manifest tests:14 passed.
- Actual frozen first prompts counted1379,1378 and1609 tokens, each fitting context4096 with1000 output reserve. Metadata-only evidence is in `kaggle-tokenizer-validation-2026-10-02.json`; runtime equivalence still requires live warmup.
- `npm run compile`: passed (type checking, ESLint and all esbuild bundles). `git diff --check`: passed.

## Pending gates and execution boundary

Kaggle and ngrok CLIs were absent from PATH during inspection. Account authentication, quotas, saved-run secrets, anonymous output access, dummy tunnel compatibility, two spaced 2xT4 allocations, model fit, warm measurements and remote cleanup have no current acceptance evidence.

The supplied plan requires clarification if policy permission is ambiguous. The user confirmed personal testing/demo use but has no Kaggle confirmation. Direct [Terms](https://www.kaggle.com/terms) and [AUP](https://www.kaggle.com/aup) fetches returned no readable content, but targeted search retrieved the official AUP text. It prohibits resource abuse including server farming and activity unrelated to ML data science. It does not explicitly classify this private, bounded model-inference experiment or its authenticated tunnel. No blanket permission or prohibition is inferred. Policy preflight remains unapproved, so no notebook/tunnel was launched. This is a requirement of the supplied plan, not an approval-review rejection.

The [Kaggle metadata documentation](https://github.com/Kaggle/kaggle-cli/blob/main/docs/kernels_metadata.md) currently names `NvidiaTeslaT4` for T4x2. The [ngrok limits](https://ngrok.com/docs/pricing-limits/free-plan-limits) currently list three agents/endpoints, one dev domain, 1GB outbound/month and20,000 HTTP requests/month; actual account status remains unverified.

Automatic startup/reuse remains disabled until every feasibility gate passes. Code for bounded tunnel recovery and CLI terminal confirmation is implemented; live measurements remain absent. Local harness tests do not establish a real VS Code UI or live Kaggle acceptance result.

## Implementation rulings

- Byte-as-token admission rejected ordinary extension prompts. Admission instead counts a deterministic full text-only prompt using the tokenizer embedded in the pinned GGUF. Unsupported metadata/template fails closed. This requires the reviewed regex dependency and full model verification at runtime; the cost of an incompatible runtime is a blocked startup until compatibility is reviewed.
- Watchdog acceptance sessions use60s idle/180s maximum. Benchmark and automatic sessions use600s idle/7200s maximum so nine Explain actions can run; the short watchdog gate is measured separately. The longer profile can consume more account quota if left idle, within its watchdog bound.
- Failed state is not proof a kernel stopped. Connection/mode changes stay blocked until confirmed cleanup, preserving ownership for Stop. This can require reconnecting with the existing configuration before switching modes.

Follow [the one-time setup and testing sequence](../tools/kaggle-feasibility/EXTENSION_SETUP.md). Account configuration and live acceptance remain user-side prerequisites; no successful measurements were fabricated.
