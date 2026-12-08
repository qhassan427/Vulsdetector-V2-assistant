# Qwen3.8-27B supervisor demo test

Model: official Ollama qwen3.8:27b, Q4_K_M, 4096 context, thinking off, temperature 0, output cap 1000 tokens, draft_num_predict 0. Kaggle 2 x T4, Ollama 0.35.0, 100% GPU.

Used vulsdetector-supervisor-demo-v2 because the original repository already contains fixes to three intended vulnerable examples. No source functions were changed.

## Direct model tests

Reviewed both functions in each of the five source files separately, with the other function available as context. Source was whitespace-normalized when pasted into Kaggle. Function names expose expected labels; this is a controlled smoke test, not a blind benchmark or general accuracy measurement.

| File | Vulnerable CWE | Vulnerable seconds | Safe CWE | Safe seconds | Generated fix syntax |
|---|---|---:|---|---:|---|
| 01_buffer_overflow.c | CWE-120 | 16.24 | NONE | 11.16 | gcc passed |
| 02_format_string.c | CWE-134 | 12.39 | NONE | 10.27 | gcc passed |
| 03_use_after_free.cpp | CWE-416 | 12.65 | NONE | 9.72 | g++ passed |
| 04_double_free.c | CWE-415 | 16.24 | NONE | 9.67 | gcc passed |
| 05_null_dereference.c | CWE-476 | 17.40 | NONE | 10.22 | gcc passed |

All requests completed normally, all responses parsed as JSON after stripping optional fences, and all safe fixes were empty. Total model request time 125.96 seconds. Syntax checks used original includes and each generated complete function with -fsyntax-only; no unsafe functions executed. Compilation does not prove behavioral equivalence or patch safety.

## Actual VS Code repository scan

Ran VulsDetector: Scan Repository on v2, choosing Semgrep only. UI confirmed five files scanned, seven alerts: six Semgrep and one Cppcheck; CodeQL skipped.

All five intended issue categories appeared. Three null-dereference alerts include one in the safe function, explicitly ranked Safety supported within stated bounds. The other statuses were one Violation supported and five Code check unresolved. Alerts remain visible.

Workspace settings select qwen3.8:27b, disable automatic explanations/triage/cache/template fallback, and use the existing ngrok demo URL, now offline. After user approval, the guarded tunnel opened for at most 12 requests over 20 minutes. Actual extension requests used temperature 0.1; other generation settings matched the direct tests. No model fixes were applied, and source functions remain unchanged.

## Actual extension explanations and fix verification

Clicked Explain & fix for all seven alerts in VS Code. Ten model requests completed with HTTP 200 and done_reason stop, including three automatic repair attempts.

| Alert | Explanation | Final extension verification | First response / repair seconds |
|---|---|---|---:|
| Double free, 04_double_free.c:8 | Correct CWE-415; remove second free | Passed; Apply enabled; certificate 0b9735fbeeeb | 29.02 |
| Buffer overflow, 01_buffer_overflow.c:7 | Correct CWE-120; bounded copy | Warning; Apply blocked by new Semgrep rule matches | 19.23 / 51.08 |
| Use after free, 03_use_after_free.cpp:3 | Correct CWE-416; read before delete | Passed | 20.48 |
| Null dereference, Semgrep, 05_null_dereference.c:4 | Correct CWE-476; early NULL guard | Passed | 22.01 |
| Null dereference, Cppcheck, 05_null_dereference.c:6 | Correct CWE-476; early NULL guard | Warning; property verification inconclusive | 22.39 / 83.95 |
| Format string, 02_format_string.c:4 | Correct CWE-134; literal format string | Passed | 18.69 |
| Safe function, 05_null_dereference.c:12 | Explicitly recognized false positive | Warning; unchanged function returned as a fix; original Semgrep finding remains | 26.44 / 59.10 |

Four fixes passed the extension's verification. Two vulnerable-alert fixes remained blocked. The safe-function alert was correctly described as a false positive, but the model still returned CWE-476 and an unchanged function as a fix, unlike its direct-test NONE/empty output. The extension kept Apply disabled.

The buffer repair triggered cwe-119-memcpy-no-bounds, cwe-125-memcpy-src-unbounded, and cwe-787-direct-indexed-write. These are scanner matches, not proof that the replacement introduced three real vulnerabilities. The Cppcheck patch passed compiler/Cppcheck checks, but the property gate reported insufficient decisive evidence. Neither warning establishes that the proposed patch is necessarily unsafe.

One buffer repair response echoed a fix_verification.status=passed object from the prompt. Model-generated verification metadata must not be trusted: the extension recomputed verification and correctly blocked that proposal.

Two initial requests were rejected with HTTP 403 before inference because the proxy expected filenames while extension prompts supplied function names. The allowlist was corrected to the ten exact demo function names within the approved five-file scope. Those rejections are excluded from the ten successful requests above.

This confirms the extension-to-ngrok-to-Kaggle-to-Ollama connection works for this session and small demo repository. It does not measure general accuracy, large-repository throughput, production reliability, or CodeQL repair quality. Warm first explanations took about 19–29 seconds; repairs took 51–84 seconds.

## Saved evidence and cleanup

Raw model outputs, direct compiler summaries, all ten extension responses, and seven final extension verification records are preserved locally in [qwen38-supervisor-demo-2026-09-30.json](./qwen38-supervisor-demo-2026-09-30.json). The private Kaggle notebook draft also retains cell outputs; no public version was published.

Cleanup output confirmed REPO_CLEANUP_OK requests 10 completed 10 active_tunnels=0. ngrok was stopped, and the Kaggle UI confirmed Session stopped / Draft Session off. The workspace's configured test endpoint is now offline.
