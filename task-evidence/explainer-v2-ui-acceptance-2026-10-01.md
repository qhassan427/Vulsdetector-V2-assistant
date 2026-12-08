# Explainer repair UI acceptance

Subsequent Sol acceptance supersedes the unresolved CWE-134 result below: repair-screen-sol-2026-10-01.md records the reproduced Explain-state bug, its fix, successful certification/Apply and a zero-finding rescan, plus unsafe bounds-repair rejection. Earlier observations are retained as historical evidence.

Observed 2026-10-01 around 10:22 UTC in the existing VS Code Extension Development Host window for `D:\FYP\task-evidence\explainer-repair-workspace`.

- Workspace settings loaded for this fixture select Ollama model `explainer-fixture` at `http://127.0.0.1:55851/api/chat`. AI triage, fallback, cache, CodeQL, and Cppcheck were disabled.
- Ran `VulsDetector: Scan Repository` from F1. The report showed `1 files scanned · 1 alerts · nothing hidden`; Semgrep had one finding, CWE-476. Cppcheck and CodeQL were disabled.
- Opened the alert and evidence. The report says the analyzer found a read/write through the pointer without a NULL check. The code at the finding is the allocation followed by `*value = 42` and a read through `*value`.
- Clicked `Explain & fix`. The result identifies `Ollama / explainer-fixture`, marks the model assessment as supporting the finding, and describes the missing NULL check.
- Suggested fix shown by the UI: `int process_value(void) { int *value = (int *)malloc(sizeof(int)); if (value == NULL) { return 0; } free(value); return 42; }`
- Verification completed with `Fix did not pass verification.` The Apply control is disabled and labeled `Fix not ready to apply`; `Verify fix with Semgrep` remains enabled.
- Did not click Apply. Read `module.c` afterward; it still contains the original vulnerable code. No product source files or real user files were edited, and no commit was made.
- The Computer Use screenshot was displayed in the session. The supported `@oai/sky` screenshot flow provided no screenshot-file export path.

## CWE-134 follow-up

Observed 2026-10-01 around 10:30 UTC in the same VS Code host and fixture workspace. The fixture was `int emit_record(const char *text) { return printf(text); }`, and workspace settings pointed to `http://127.0.0.1:54575/api/chat` with model `explainer-fixture`.

- Ran `VulsDetector: Scan Repository` from F1. The report showed `1 files scanned · 1 alerts · nothing hidden`, with one Semgrep finding: CWE-134 at `module.c:3`.
- Opened the finding and evidence, then clicked `Explain & fix`. The UI labels the alert `Code check unresolved`; its origin check found no usable fact to decide validity. The model assessment supports the finding and says the parameter is passed as the `printf` format string.
- Suggested fix: `int emit_record(const char *text) { return printf("%s", text); }`, explained by `Ollama / explainer-fixture`.
- Verification ended with `Fix did not pass verification.` The Apply control remained disabled and labeled `Fix not ready to apply`; `Verify fix with Semgrep` remained enabled. No Apply click was made and the fixture source remains `return printf(text);`.
- Tried to expand `Technical detail` once and retried once after reobservation. Both UI calls returned an unknown input/refresh outcome, and the disclosure remained collapsed. No more UI actions were taken under the two-failure bound, so no specific failed scanner check was exposed in the UI.
