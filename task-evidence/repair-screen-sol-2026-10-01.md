# Actual VS Code repair acceptance — Sol

Direct native Windows automation by the parent Sol agent, with the computer-use skill. Tested the existing Extension Development Host for D:/FYP/task-evidence/explainer-repair-workspace. No Luna agent used. Local deterministic Ollama-compatible provider; real extension compiler, Semgrep, certificates and Apply flow. This tests extension behavior, not live-model quality.

## Discrepancy reproduced and fixed

After reloading the rebuilt extension, Scan Repository found one CWE-134 at module.c:3. Explain proposed printf("%s", text), but the report said Fix did not pass verification and disabled Apply. Technical detail was opened successfully, unlike the earlier bounded Luna attempt, but showed original finding evidence rather than a failed verification check.

Clicking Verify fix with Semgrep passed and enabled Apply. This isolated the UI state issue. A new real host-action regression reproduced it: createReportActionHandlers.onExplain generated a passed verification and patchId, yet verificationState remained not-run, so the actual report model disabled Apply.

The Explain handler now publishes the passed/blocked/failed/not-run result and its reason, and marks both explanation provenance fields fresh. This preserves successful automatic certification and avoids stale cache provenance overriding a fresh result. The regression now asserts passed host state and report canApply=true.

## Positive screen observations

1. Before the state fix, explicit Verify passed, displayed a certificate digest, and enabled Apply verified fix.
2. Clicking Apply produced the notification Applied and reverified suggested fix for CWE-134. Disk source changed from printf(text) to printf("%s", text).
3. A subsequent actual Scan Repository showed 1 files scanned, 0 alerts, nothing hidden and Semgrep 0 findings.
4. After the state fix was compiled and the host reloaded, the original fixture was restored for a fresh scan. Explain alone displayed Fix verification passed. The certified patch is ready to apply, certificate digest d9f88f384665, and enabled Apply verified fix. No extra Verify click was used.
5. Apply succeeded again with the same applied-and-reverified notification; disk source was confirmed fixed. The fixture was then reset for the separate bounds test, so the zero-finding screen observation in step 3 belongs to the earlier explicit-verification cycle.

## Negative screen observations

Scan Repository found one CWE-120 at module.c:5. The controlled provider proposed the reproduced strncpy(dst, src, cap - 1) / dst[cap - 1] replacement. Automatic verification and its bounded repair retry rejected it.

The report displayed: Repair requires independent evidence of safe bounds or allocation size; removing the reported operation or scanner match does not prove those bounds.

The Apply control was disabled, labeled Fix not ready to apply, with that specific reason. No Apply click was attempted. Disk source remained the original strcpy function.

## Verification and cleanup

The new Explain-state test failed before the state fix (actual not-run versus expected passed), then passed in the fast release check. All 41 commands passed in 96965 ms, including compilation, lint/types, real repair certification, host-action/report-model regression and existing suites. Manifest: rc-runs/repair-screen-state-2026-10-01/run-manifest.json. git diff --check passed.

Native screenshots were displayed in the session, with positive certification, zero-finding rescan and negative rejection observed. One stale accessibility element error during Apply was recovered with a fresh observation and one retry. Offscreen disclosures were scrolled into view before input. No authentication, terminal UI or Codex UI was automated.

Both local fixture servers were stopped (the first expired automatically); the VS Code host was left open. Only the disposable fixture and its provider were used for screen operations. Product changes remain uncommitted and the installed extension was not replaced.
