# VulsDetector

VulsDetector is a C/C++ security assistant for VS Code. It combines Semgrep, Cppcheck, and optional CodeQL, then ranks every analyzer alert with deterministic, inspectable evidence. It does not use an ML classifier to suppress alerts.

## Pipeline

1. Scan with Semgrep, Cppcheck, and optional CodeQL.
2. Normalize alerts, assign stable fingerprints, and cluster equivalent findings without discarding underlying scanner evidence.
3. Build a source-linked vulnerability evidence contract and show every alert as `violation-supported`, `bounded-safety-evidenced`, `unresolved`, or `analysis-unavailable`.
4. Optionally run asynchronous, advisory AI triage using `supports`, `refutes`, or `needs_context`; deterministic findings remain visible if the provider fails.
5. Let the developer select an alert to explain and, optionally, request a fix.
6. Compile, replay the property, rerun scanners, and execute configured project tests/witnesses against a temporary patched source before offering application.
7. After explicit approval, validate the certificate again, apply the patch, compile and rescan the saved source, and roll back when post-apply verification fails.

See [the full pipeline](docs/FINAL_PIPELINE.md) for the design and current custom invariant checks.

For current release candidate status, actual defaults, 6 property families, capability skips, and reproduction commands, see [the current implementation status](docs/CURRENT_STATE.md). Historical FYP release evidence, limitations, and prior campaign metrics are in [the release-readiness report](docs/RELEASE_READINESS.md).

## Features

- Multi-analyzer C/C++ scans with CWE-aware normalization and lossless clustering.
- Separate impact severity, categorical evidence outcome, and review priority with an inspectable evidence ledger.
- All alerts remain visible; priority affects ordering, never suppression.
- Optional bounded explanation for selected critical alerts; user-triggered explanation for every finding.
- Optional default-off asynchronous AI triage that cannot suppress alerts or create an applicable patch.
- Blind-review calibration workbench with reviewer-specific decisions and agreement reporting.
- Verification certificates bound to source, patch, rules, alert identity, compiler, evidence contracts, tool versions, and configured replay commands.
- Compiler and originating-rule checks before application and against the saved source afterward, with concurrency-safe rollback.
- CodeQL SARIF source-to-sink paths preserved in the dashboard and exported reports.
- User-triggered CodeQL escalation for unresolved findings, with database-cache and extraction-coverage telemetry.
- Local-only privacy mode for Ollama and explicit confirmation before cloud source sharing.
- Live Semgrep and hardcoded-secret linting, a default-off persistent Semgrep worker with CLI fallback, PoC generation, and threat-model reports.

## Main Commands

- `VulsDetector: Scan File`
- `VulsDetector: Scan Repository`
- `VulsDetector: Rebuild CodeQL Database`
- `VulsDetector: Check Setup Health`
- `VulsDetector: Generate Project Threat Model`
- `VulsDetector: Review Blind Calibration Batch`
- `VulsDetector: Generate Calibration Agreement Report`

## Configuration notes

- Semgrep uses `rules/vulsdetector-semgrep-rules-v2.yaml` by default.
- Cppcheck is enabled for explicit scans; configure `vulsdetector.cppcheckCommand` if it is not on `PATH`.
- CodeQL defaults to `codeql` on `PATH`; set `vulsdetector.codeqlCommand` if needed.
- `vulsdetector.privacyMode` blocks cloud explanation providers and requires a loopback Ollama URL.
- Configure Groq/Gemini keys through the extension commands so VS Code stores them in SecretStorage.
- The new report UI has an **Explain & fix provider** dropdown for Gemini, Groq, and Ollama. It saves `vulsdetector.explainerProvider`, uses each provider's configured model, and applies to subsequent explanation and repair requests. Strict Privacy Mode disables the cloud choices.

## CLI and MCP

Build the bundles with `npm ci` and `npm run compile` from this directory. Run the following commands with Semgrep and Cppcheck on your PATH.

```sh
node dist/vulsdetector-ci.js --root /path/to/project --files src/main.c --json
node dist/vulsdetector-ci.js --root /path/to/project --diff main --sarif findings.sarif
node dist/vulsdetector-ci.js --root /path/to/project --import-sarif external.sarif --json
```

Use `--diff <patch-file>` or `--diff -` for a unified diff instead of a Git ref. A selected file is scanned in full. JSON includes source and coverage receipts. `--fail-on any` or `--fail-on violation` exits 1 for a matching finding and 3 for incomplete coverage. Exit 2 indicates a usage, input, or output error. Exit 0 indicates a successful report, including an empty changed-file scope. The default `--fail-on none` reports incomplete coverage in output and permits CI to upload that SARIF. Set `VULSDETECTOR_CONFIG` to an operator-owned JSON settings file to override analysis settings. The CLI and MCP disable CodeQL by default because they have no CodeQL adapter. JSON and SARIF record that engine state. Explicitly setting either `enableCodeQL` or `enableRepoCodeQL` to `true` records CodeQL as skipped and makes a scan with source files incomplete. Other engines can independently make coverage incomplete, even when Semgrep and Cppcheck succeed.

Start the local stdio MCP server with the following command.

```sh
node dist/mcpServer.js --root /path/to/project
```

The client can list and call `vulsdetector_scan_file`, `vulsdetector_resolve_fact`, `vulsdetector_verify_patch` and `vulsdetector_scan_diff`. Each server is scoped to a single canonical workspace folder. An operator can pass `--config /path/to/settings.json` at startup. In VS Code, enable `vulsdetector.enableMcpBridge` in user settings and trust the workspace to make one server available per local folder. The configured witness command, when present, runs only through the existing patch verification policy. Patch verification returns its evidence and never writes a replacement over the working source.

## Developer checks

```powershell
npm run compile
npm run accuracy:gate
npm run corpus:test
npm run adjudication:test
npm run ranking:test
npm run ai-triage:test
npm run live-scan:test
npm run persistent-scan:test
npm run persistent-scan:failure
npm run persistent-scan:multifile
npm run integration:fast
npm run evaluation
npm run codeql-query:test
npm run package:vsix
npm run package:vsix:smoke
```

The controlled evaluation harness is regression evidence, not production-accuracy proof. The separately reviewed real-world pilot currently fails its ranking gate on validation and is documented without threshold retuning in [the pilot status](docs/PILOT_BENCHMARK_STATUS.md).

# Kaggle inference testing

The extension includes private Kaggle session setup, authenticated inference, manual CPU/GPU test sessions, CLI-confirmed shutdown and automatic startup/reuse gated by measured acceptance evidence. Run **VulsDetector: Set Up Kaggle Inference** from the Command Palette to prepare a notebook without launching it. Kaggle authentication, attached notebook secrets, an assigned ngrok domain and resolved policy/account preflight are one-time prerequisites.

See [the complete setup and test sequence](resources/kaggle/SETUP.md). Automatic inference stays disabled until every frozen feasibility gate passes. Local tests do not establish live Kaggle compatibility, GPU fit or performance. Remote requests retain privacy and source-sharing controls. Each warm Explain action has a shared 300-second deadline, with 120-second model calls and bounded local verification.

## Build-aware analysis

Run **VulsDetector: Check Setup Health** with a local C/C++ file open to inspect compilation database profiles, selected configuration IDs and setup limitations. The check reads the active file's scoped database-path/configuration settings and offers **Open build guide**. It does not run a project build or establish scanner coverage. Wiring the new analysis/recovery settings into scanning remains pending. See [Build-Aware Analysis](docs/BUILD_AWARE_ANALYSIS.md) for current support and manual setup instructions.

