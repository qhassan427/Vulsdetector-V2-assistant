# Failure Resilience

VulsDetector keeps deterministic scanner alerts visible and avoids claiming successful verification when a required component fails.

| Failure | User-visible behavior | Safety behavior | Regression gate |
|---|---|---|---|
| Semgrep command missing during file scan | Actionable installation/configuration error | Existing diagnostics remain visible; the failed scan does not publish an empty replacement | `npm run integration:fast` |
| Cppcheck command missing | Warning states that Cppcheck failed | Semgrep findings continue through ranking and publication | `npm run integration:fast` |
| Compiler missing after patch approval | Post-apply compilation failure | The edit is rolled back when the complete document still matches the expected patched state | `npm run integration:fast` |
| Persistent worker startup/crash/timeout | Worker failure is observable in statistics/logging | Manager disposes the failed worker and uses the established CLI fallback | `npm run persistent-scan:test` |
| Malformed LSP header/body | Protocol failure rejects pending scans instead of throwing from the stdout event callback | Bad process is terminated and the manager uses CLI fallback | `npm run persistent-scan:failure` |
| Repeated LSP process termination | Three consecutive forced exits use fallback independently | A fresh healthy worker is created successfully after the failures | `npm run persistent-scan:failure` |
| Persistent worker rule change | No stale worker result is reused | Worker restarts under the new rule identity | `npm run persistent-scan:test` |
| Rapid or racing saves | Only current diagnostics are published | Debounce, cancellation, generations, and cache fingerprints reject stale results | `npm run live-scan:test` |
| AI triage provider error | Advisory triage records a failure | Deterministic findings remain unchanged and visible | `npm run ai-triage:test` |
| Groq HTTP 429 | Bounded retry guidance and provider-fallback message | Retry delay is clamped to 1–30 seconds; no unbounded wait | `npm run integration:fast` |
| Gemini quota/HTTP 429 | Actionable quota/fallback message | Deterministic findings remain available | `npm run integration:fast`, `npm run ai-triage:test` |
| Patch save or post-apply verification failure | Explicit rolled-back or manual-inspection state | Whole-document comparison prevents overwriting concurrent edits | `npm run integration:fast` |

The tests do not make live cloud requests. Provider rate-limit and failure behavior is exercised using deterministic error inputs, preserving privacy and avoiding quota consumption.

The persistent Semgrep worker remains default-off. Crash, timeout, malformed protocol, repeated process termination, fallback, and recovery are covered deterministically, and the real Semgrep LSP integration passes against the production rules. Installing and exercising a newly generated VSIX in an Extension Development Host remains the final packaging-specific gate before enabling it by default.
