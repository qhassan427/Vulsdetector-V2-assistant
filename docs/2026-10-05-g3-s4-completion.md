# G3 and S4 completion — 5 October 2026

Both stages are implemented by Sol on `codex/recall-coverage-sol`. Implementation commit: `b07be33ccf8f95fd15fc3d000fe2150ced4ddd9c`; starting commit: `6219ef09c4867fde75445b339f3bb472d6c61a9f`.

The implementation is in `C:/Users/sfaiq/.codex/worktrees/recall-coverage-sol/FYP/vulsdetector-extension/vulsdetector`. It has not been merged into the original checkout or installed over the user's normal extension. Earlier reviews and plans are preserved.

## What changed, in basic English

- **S4:** The extension retries files that Semgrep reads partly or cannot parse. It combines findings from the original scan, safe C identifier rewriting, and preprocessing with the selected compiler configuration. It keeps the original parse warning visible.
- Findings point back to the original file and retain the original variable names. Header matches, uncertain macro expansions, and missing or invalid source locations become coverage issues rather than invented editor findings.
- Two bugs on the same line, or results from different build configurations, remain distinct. Duplicate observations retain their separate evidence records.
- Recovery has time, concurrency, source/output, and lexical-work limits. It can be cancelled. It never changes the source file, creates project build outputs, installs tools, or generates missing headers.
- **G3:** JSON, Markdown and a separate coverage CSV explain which files and checks succeeded, failed, were skipped, or remain unknown. Older reports without coverage receipts show unknown scope. Existing finding CSV columns remain compatible.
- The threat-model command writes a coverage report even when it returns zero findings. It no longer says that no vulnerabilities exist or that a threat model is unnecessary. Full paths and diagnostics stay in local reports; model prompts receive aggregate counts and issue codes.

## Runtime integration

Repository and threat-model discovery consume include/exclude settings. Admission limits retain the full inventory and record deferred files as skipped for each enabled engine. Build-database paths and selected profile IDs feed recovery. Recovery mode, timeouts and concurrency are connected to the host.

Manual/project recovery uses the coordinator. `parseRecovery.mode: save` additionally enables saved-file recovery with CLI coverage receipts, using current document text/version guards before publication. No compiler recovery runs while typing. Persistent LSP scanning remains available outside that opt-in path.

Raw retries can update the terminal raw coverage state, but candidates from earlier raw attempts remain in the campaign. Successful preprocessing is supplemental evidence for its selected configuration; it does not remove gaps in raw or inactive-branch coverage.

## Validation

| Check | Observed result |
| --- | --- |
| TypeScript, lint, development/production bundles and package inventory | Passed |
| Focused regression suites | 29 suites passed; 15 affected build/test/package checks repeated successfully after the final fixes |
| Coordinator behavior | 20 scenarios passed, covering partial/total parsing, union, mapping, collisions, limits, cancellation and profile-lookup deadlines |
| Mapping behavior | 9 scenarios passed, including identical basenames, invalid markers, CRLF, line splices and C++ scope guards |
| Actual host export and threat-model functions | Passed; failed/incomplete zero-candidate reports persist, finding CSV columns stay unchanged, provider request omits paths and diagnostic messages |
| Real GCC 16.1.0 + Semgrep 1.168.0 | A partial raw development fixture produced two exactly mapped preprocessed candidates: CWE-416 and CWE-415; raw parse gap retained |
| Real Clang 22.1.8 + Semgrep 1.168.0 | Same positive-control result; raw parse gap retained |
| VS Code 1.140.0 extension host | Both existing tests passed: results panel opens with diagnostics, and three rapid saves isolate and clear/restore diagnostics |
| Preservation | Original 64 product input hashes unchanged; Gemini G2/G4 checkout remains clean at `2864d21fe63af179e198d23356038c9493cdbd57` |

The installed-engine fixtures are development positive controls. They do not measure general recall, precision, or project-wide coverage. No held-out final evaluation was opened.

## Review fixes and boundaries

One fresh Sol reviewer identified three defects. Each was corrected and regression-tested: line-spliced identifiers could hide rewrite-name collisions; synchronous work could publish complete results after its deadline; and full coverage Markdown could expand provider context. A further retry regression confirms that a successful empty raw retry cannot erase already observed raw candidates.

Rewriting declines physical C line splices outside literals/comments. Lexical work is capped at 200,000 tokens, with whitespace handled in runs. Default recovery limits remain 30 seconds per file, 120 seconds per campaign, concurrency 2, and 16 MiB per source/output attempt. CPU checks are cooperative; individual synchronous filesystem/regex operations are not forcibly preempted, and late work cannot certify a complete result.

The old S3 receipt is historical and unchanged. Five of its six normalized hashes and all 27 build issue codes are unchanged. `parseRecovery.ts` intentionally changes for S4; the new receipt records its replacement hash. Transitive dependency closure remains partial/unknown, so these receipts do not authorize cache reuse or repair certification. The legacy region-slicing compatibility function remains for older harnesses; the production coordinator uses the full translation unit and exact ownership mapping.

The shared Windows dependency junction exposed duplicate Mocha instances in the VS Code test runner. Test files now use the runner's TDD globals with type-only imports. The runner then passed both tests. Bundled VS Code/Copilot and tokenizer warnings are recorded separately from test results.

## Evidence and next work

[Completion receipt](D:/FYP/task-evidence/g3-s4-completion-2026-10-05/receipt.json), [real compiler/scanner receipts](D:/FYP/task-evidence/g3-s4-completion-2026-10-05/real-recovery-receipts.json), [final affected checks](D:/FYP/task-evidence/g3-s4-completion-2026-10-05/post-review-checks.json), and [VS Code host result](D:/FYP/task-evidence/g3-s4-completion-2026-10-05/vscode-host.json).

Samples produced by the real export function: [JSON](D:/FYP/task-evidence/g3-s4-completion-2026-10-05/sample-report.json), [Markdown](D:/FYP/task-evidence/g3-s4-completion-2026-10-05/sample-report.md), [finding CSV](D:/FYP/task-evidence/g3-s4-completion-2026-10-05/sample-report.csv), and [coverage CSV](D:/FYP/task-evidence/g3-s4-completion-2026-10-05/sample-report.coverage.csv).

G3 and S4 are complete. S1's fresh accuracy corpus, S5 snapshot/dependency/repair freshness, later structural/rule improvements and frozen evaluation remain separate. G5's Luna screen acceptance is also still pending; automated extension-host tests do not complete that screen checklist. The next implementation stage is S5.
