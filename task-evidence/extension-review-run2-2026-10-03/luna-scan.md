# Luna run2: scan and lifecycle audit

Read-only source/adversarial pass of `D:\FYP\vulsdetector-extension\vulsdetector`. HEAD was `d00ff86c777376132f4a28f173aaa0d08a5b7345`; the working tree already contained broad uncommitted changes. I inspected the scan coordinator, Semgrep CLI/LSP paths, save diagnostics, repo discovery, and Semgrep/C++ batch handling. GitNexus' index was dated 29 September and predates this working tree, so findings below use current source and a fresh compiled probe rather than graph claims. Existing report findings F03/F04/F11/F12 were excluded as duplicates.

## Findings

### R2-06 — P2: Failed Semgrep LSP startup leaves its child process running

Evidence: `src/semgrepLspWorker.ts:56-63` spawns the LSP process, then awaits initialization without disposing the child if initialization rejects. `src/persistentScanManager.ts:68-70` assigns the worker only after the factory resolves, so the manager cannot dispose a worker whose factory failed. Its error path falls back to CLI at `src/persistentScanManager.ts:48-55`, while `dropWorker()` has no reference to the failed child.

Trigger: with `vulsdetector.enablePersistentLiveScanner` enabled, Semgrep LSP fails to answer `initialize`, rules loading times out, or startup otherwise rejects. Each later save retries startup and can leave another process behind.

Proof: [probe harness](D:/FYP/task-evidence/extension-review-run2-2026-10-03/lsp_startup_orphan_probe.cjs), [probe result](D:/FYP/task-evidence/extension-review-run2-2026-10-03/lsp_startup_orphan_probe.json). Against fresh output at `C:\Users\sfaiq\AppData\Local\Temp\vuls-review-20261003-3b29aS\out`, a fake LSP that stayed alive but never answered initialization caused `create()` to reject with `initialize timed out`; PID 14548 was still alive. Probe cleanup succeeded (`taskkill` exit 0) and confirmed no child remained afterward. This exercises the actual worker class with a synthetic protocol peer, not Semgrep's own failure behavior.

Plan: make `SemgrepLspWorker.create()` dispose or kill its spawned child on every initialization failure before rethrowing. Keep CLI fallback after cleanup.

Acceptance: fake LSP peers that time out, exit during initialization, or fail the readiness scan leave no child process; the manager still returns CLI fallback results and the next scan can create a healthy worker.

### R2-09 — P2: Repository discovery silently stops at 2,000 source files

Evidence: `src/extension.ts:3442-3449` calls `vscode.workspace.findFiles(..., 2000)`, whose API defines `maxResults` as an upper bound (`node_modules/@types/vscode/index.d.ts:14093-14098`). The repo scan later records only `sourceFiles.length` in `summary.scannedFiles` (`src/extension.ts:6544-6547`); it carries no discovery-truncated state. The empty-result message likewise describes only the returned subset as scanned (`src/extension.ts:6574-6579`). Filtering also happens after the API limit.

Trigger: a selected repository contains more than 2,000 matching C/C++ files. Discovery returns at most 2,000 paths without telling the caller that additional paths exist, so Semgrep, Cppcheck, and deterministic scans never receive the omitted files. The report can look complete for the discovered set while code outside it was never examined.

Evidence class: source-backed risk; no 2,001-file repository fixture was run.

Plan: either enumerate the full eligible file set or return explicit discovery coverage (including whether the search hit a cap) and carry it through scan summaries and clean-result messages. Apply exclusions before the admission limit where possible.

Acceptance: with over 2,000 eligible fixtures and a known finding after the current boundary, the scan either finds it or clearly marks discovery incomplete and never presents the subset as a complete repository scan. Repeat with filtered test/demo paths before eligible files to ensure post-limit filtering does not silently starve later sources.

## Coverage notes

The batch retry and parser-coverage paths were inspected; the new findings above are limited to worker startup cleanup and file discovery. This audit did not run a full extension-host or packaged VSIX test.
