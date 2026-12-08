# Live Scanning Performance and Quick Fix Progress

Updated: 2026-07-27

## Scope and Safety Invariants

This pass improves C/C++ editor responsiveness without changing alert visibility or fix-safety policy. Semgrep findings remain visible and ranked. A suggested patch is auto-applicable only after the existing compilation check and originating-rule re-scan both succeed.

Cloud providers and Ollama are outside this pass. Instant editor checks are deterministic and local.

## Baseline

Before this pass, every C/C++ save immediately launched a complete Semgrep process. There was no debounce, unchanged-content cache, or generation check, and existing diagnostics were deleted before replacement. Unsaved editor changes received no feedback. A failed scan could therefore leave the editor with no prior live diagnostics.

## Implemented Improvements

| Area | Change | Verified evidence |
|---|---|---|
| Rapid saves | Per-document configurable debounce, default 250 ms | Deterministic test schedules 10 rapid versions and launches one scan: 90% fewer launches for that burst. |
| Unchanged saves | Content plus rules fingerprint cache | Repeated identical input publishes cached findings with zero additional scanner launches. |
| Racing scans | Per-document generations discard stale completion | Delayed old result cannot replace findings from a newer version. |
| Obsolete processes | A newer save aborts the previous active Semgrep process for that document | Cancellation regression proves the old task receives an abort signal; generation checks still prevent stale publication if a child ignores cancellation. |
| Memory use | Cache retains only the newest result per document | Historical edits cannot create an unbounded per-version result cache. |
| Diagnostic stability | Findings are replaced atomically only after success | A scanner failure retains the previous diagnostics and reports the failure in the status bar. |
| Unsaved feedback | Debounced in-memory secret scan, default 400 ms | Integration regression detects an editor-only hard-coded credential and keeps an environment-backed equivalent clean. No external process is launched while typing. |
| Save latency | Semgrep and deterministic secret scan start together | Independent work is no longer serialized on the save path. |
| Quick Fix context | Live diagnostics preserve their originating `Finding` metadata | Explain/fix receives the scanner rule and source context directly instead of relying only on diagnostic reconstruction. |
| User feedback | Queued, scanning, cached, completed, and failed states appear in the VS Code status bar | Activation/integration mock covers the status API; compile and integration checks verify the path remains valid. |

## Configuration

- `vulsdetector.liveLintDebounceMs`: save-time Semgrep debounce, default 250 ms.
- `vulsdetector.enableInstantSecretLinting`: enable deterministic unsaved-text secret diagnostics, default true.
- `vulsdetector.instantLintDebounceMs`: typing debounce, default 400 ms.
- `vulsdetector.liveLintMaxFileSizeKb`: shared live/instant file-size guard, default 512 KiB.

## Measured Fresh-Process Baseline

On the 2026-07-27 Windows development machine, five-sample benchmark results were:

| Fixed target | Bytes | Findings | p50 | p95 |
|---|---:|---:|---:|---:|
| `format_string.cpp` | 367 | 2 | 2551.4 ms | 2897.0 ms |
| `path_traversal.cpp` | 1342 | 5 | 2726.8 ms | 2827.1 ms |
| `unsafe_memory_copy.cpp` | 3469 | 33 | 2635.3 ms | 3081.6 ms |

The narrow 175 ms p50 spread despite a 9.5x file-size difference still indicates that fresh-process startup dominates these small-file scans. These results replace the older 8.5-8.8 second measurements and should not be combined with them; environment and Semgrep startup behavior changed between runs.

## Persistent Semgrep LSP Feasibility Gate

`npm run live-scan:lsp-prototype` exercises the installed local Semgrep 1.168.0 language server with all 51 project rules. It waits for both `semgrep/rulesRefreshed` and startup work completion before accepting diagnostics, preventing an initial empty workspace result from being mistaken for a safe scan.

Verified 2026-07-22 sequence:

| Stage | Result | Latency |
|---|---:|---:|
| Initialize and rules ready | 51 local rules loaded | 1887.7 ms |
| Open vulnerable buffer | 1 expected CWE-134 diagnostic | 207.4 ms |
| Save safe replacement | 0 diagnostics | 491.2 ms |
| Save vulnerable replacement | 1 expected CWE-134 diagnostic | 442.9 ms |
| Shutdown | Clean | Pass |

The LSP diagnostic preserved the production rule ID, source range, severity, and message.

The persistent worker is now available as a default-off experimental save scanner through `vulsdetector.enablePersistentLiveScanner`. The implementation serializes worker requests, establishes a rules/startup idle barrier, retains outer generation checks, restarts when the rules identity changes, recreates the worker after cancellation, recovers from crashes/timeouts, and falls back to the current CLI path without removing previous alerts. The existing in-memory secret check remains the unsaved-text path because Semgrep LSP scans on `didSave`, not `didChange`.

The 2026-07-27 direct production-worker check measured 389 ms to ready, 307 ms for a vulnerable scan, and 368 ms for a safe scan. The real serialized three-file test completed three vulnerable scans in 1259-1884 ms total across two runs and three safe scans in 818-844 ms total, with isolated diagnostics, no duplicates, and no CLI fallback. Timings remain machine-specific.

`npm test` also passes in a real VS Code 1.130.0 Extension Development Host. The host published one isolated alert for each of three rapid vulnerable saves, cleared all three after safe edits, and restored exactly one alert when the first vulnerability returned. The complete behavioral test took 6.1 seconds.

Experimental settings:

- `vulsdetector.enablePersistentLiveScanner`: default `false`; enables the guarded worker and CLI fallback.
- `vulsdetector.semgrepLspCommand`: default `semgrep`; must resolve to an executable supporting `semgrep lsp`.
- `vulsdetector.semgrepLspCommandArgs`: optional arguments inserted before the `lsp` subcommand.

Keep the feature default-off until the newly installed RC receives a final human visual inspection. Automated real-process, multi-file, and Extension Development Host gates are complete. Missing commands, startup failures, worker crashes, timeouts, malformed protocol output, three consecutive forced process terminations, CLI fallback, and fresh-worker recovery have deterministic coverage.

## Verification Commands

```powershell
npm run live-scan:test
npm run live-scan:benchmark
npm run live-scan:lsp-prototype
npm run persistent-scan:test
npm run persistent-scan:failure
npm run persistent-scan:integration
npm run persistent-scan:multifile
npm test
npm run compile
npm run adjudication:test
npm run corpus:test
npm run integration:fast
npm run evaluation
```

## Remaining Weaknesses

- The production default still uses a fresh external Semgrep process for each changed saved file. The guarded persistent worker removes repeated startup when explicitly enabled, but remains default-off pending an observed save/edit cycle in the newly installed VSIX.
- Instant unsaved analysis intentionally covers hard-coded secrets only. Running broad Semgrep rules against unsaved buffers would require temporary-file handling and would risk harming typing responsiveness.
- `npm run live-scan:benchmark` records machine-specific p50/p95 fresh-process latency for three fixed corpus files in `evaluation/results/live-scan-performance.{json,md}`. It intentionally measures scanner invocation through parsed JSON and does not claim machine-independent latency.
- Quick Fix explanation can still be dominated by provider latency when an optional model is selected. Compiler and originating-rule verification remain mandatory and are not bypassed for speed.
