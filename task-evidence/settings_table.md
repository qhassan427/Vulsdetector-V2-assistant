| Configuration Key | Default Value | Type | Description |
|---|---|---|---|
| `vulsdetector.targetDataModel` | `"unknown"` | string | The data model of the target this code is built for. It is never inferred from the source. Declaring one lets the analysis decide sizeof(int), sizeof(long) and printf width mismatches; every verdict that uses it records 'assumes <model> data model' in its evidence contract, because such a verdict can differ on another target. |
| `vulsdetector.semgrepRulesPath` | `""` | string | Windows path to your Semgrep rules YAML file (e.g. D:\fyp\vulsdetector-semgrep-rules-v2.yaml) |
| `vulsdetector.semgrepCommand` | `"semgrep"` | string | Command or Windows path used to run Semgrep. |
| `vulsdetector.semgrepCommandArgs` | `[]` | array | Arguments inserted before Semgrep scan options. This supports policy-compatible launchers such as Python module entry points. |
| `vulsdetector.enableCppcheck` | `true` | boolean | Run Cppcheck alongside Semgrep during file and repository scans. Cppcheck failures do not discard Semgrep findings. |
| `vulsdetector.cppcheckCommand` | `"cppcheck"` | string | Command or absolute path used to run Cppcheck. |
| `vulsdetector.cppcheckSecurityOnly` | `true` | boolean | Keep only Cppcheck findings with CWE metadata in the VulsDetector security queue. |
| `vulsdetector.cppcheckIncludePaths` | `[]` | array | Additional include directories passed to Cppcheck. |
| `vulsdetector.codeqlCommand` | `"codeql"` | string | Command or absolute path used to run the CodeQL CLI. |
| `vulsdetector.cCompilerCommand` | `"gcc"` | string | Command or Windows path used for C syntax checks and CodeQL database builds. |
| `vulsdetector.cppCompilerCommand` | `"g++"` | string | Command or Windows path used for C++ syntax checks and CodeQL database builds. |
| `vulsdetector.repairTestCommand` | `""` | string | Optional command replayed during repair verification. It must contain {patchedFile}; {workspaceRoot} and {sourceFile} are also available. A non-zero exit blocks certification. |
| `vulsdetector.repairWitnessCommand` | `""` | string | Optional counterexample or regression-witness command replayed during repair verification. It must contain {patchedFile}; a non-zero exit blocks certification. |
| `vulsdetector.repairReplayTimeoutMs` | `120000` | number | Timeout in milliseconds for each configured repair test or witness replay. |
| `vulsdetector.codeqlDbPath` | `""` | string | Optional Windows path to a pre-built CodeQL database. Leave empty to auto-build per-file (recommended). |
| `vulsdetector.enableCodeQL` | `true` | boolean | Enable CodeQL engine (auto-builds database on first scan; ~30s overhead). Disable for Semgrep-only scans. |
| `vulsdetector.askBeforeCodeQL` | `true` | boolean | Ask before running CodeQL deep analysis during a scan. Recommended because CodeQL can be slow on single files. |
| `vulsdetector.enableRepoCodeQL` | `true` | boolean | Enable CodeQL during repository scans. VulsDetector can use a configured build command, build-codeql.ps1, CMake, Make, or an auto-generated loose-source compile script. |
| `vulsdetector.askBeforeRepoCodeQL` | `true` | boolean | Ask before building/analyzing a repository CodeQL database during repo scans. |
| `vulsdetector.repoCodeQLBuildCommand` | `""` | string | Build command used for repo-level CodeQL database creation. Leave empty to auto-detect common build systems or generate a simple source-file compile script. |
| `vulsdetector.repoCodeQLQuerySuite` | `""` | string | CodeQL query suite or query path used for repository CodeQL analysis. If set, this overrides the scan profile. |
| `vulsdetector.codeQLScanProfile` | `"standard"` | string | CodeQL query profile. Deep mode adds experimental and VulsDetector custom security queries. |
| `vulsdetector.enableCustomCodeQLQueries` | `true` | boolean | Run VulsDetector's custom C/C++ security queries. |
| `vulsdetector.allocatorModels` | `[]` | array | CodeQL custom allocator models. |
| `vulsdetector.deallocatorModels` | `[]` | array | CodeQL custom deallocator models. |
| `vulsdetector.ollamaUrl` | `"http://localhost:11434/api/chat"` | string | Ollama API endpoint |
| `vulsdetector.ollamaTimeoutMs` | `300000` | number | Timeout in milliseconds for each Ollama explanation or remediation request. Local CPU inference may need more than 45 seconds. |
| `vulsdetector.explainerProvider` | `"ollama"` | string | LLM backend for vulnerability explanations. |
| `vulsdetector.groqApiKey` | `""` | string | Groq API key. Cloud mode sends selected source-code snippets to Groq. |
| `vulsdetector.groqExplainerModel` | `"openai/gpt-oss-120b"` | string | Groq model used for explainer and repair-loop calls. |
| `vulsdetector.geminiApiKey` | `""` | string | Gemini API key. Prefer using VulsDetector: Set Gemini API Key so it is stored securely. |
| `vulsdetector.geminiExplainerModel` | `"gemini-3.1-flash-lite"` | string | Gemini model used when Gemini is selected or Auto fallback reaches Gemini. |
| `vulsdetector.ollamaExplainerModel` | `"vulsdetector-explainer"` | string | Ollama model used for explanation, custom-rule, and threat-model generation. |
| `vulsdetector.autoExplainCriticalAlerts` | `true` | boolean | Automatically generate an explanation and verified fix only for alerts ranked high or proven by deterministic evidence. Other alerts remain manual. |
| `vulsdetector.enableAiTriage` | `false` | boolean | Opt in to asynchronous AI alert triage after scanner findings are displayed. Triage returns supports, refutes, or needs context; it never hides alerts or creates an applicable fix. |
| `vulsdetector.maxAiTriageAlerts` | `10` | number | Maximum highest-priority alerts sent for optional AI triage per scan. Use 0 for no cap. |
| `vulsdetector.enableAiTriageContextEscalation` | `true` | boolean | Allow one bounded follow-up triage request when the first result identifies specific missing context. Only requested local evidence categories are retrieved. |
| `vulsdetector.enableFindingBaseline` | `true` | boolean | Compare stable finding fingerprints with the previous scan of this workspace and add new/changed/existing state as review-priority evidence. Baselines are stored in VS Code workspace state, not source files. |
| `vulsdetector.maxAutoCriticalExplanations` | `3` | number | Maximum critical alerts to explain automatically per scan. Use 0 for no cap. |
| `vulsdetector.useTemplateExplanationFallback` | `false` | boolean | Use a scanner-evidence fallback if the selected explainer fails or returns invalid JSON. |
| `vulsdetector.enableCache` | `true` | boolean | Cache LLM explanations in .vulsdetector-cache.json to save time and API costs. |
| `vulsdetector.rulesetSelection` | `"default"` | string | Select the ruleset to use. Default uses vulsdetector-semgrep-rules-v2.yaml, embedded uses IoT/Embedded specific rules. Custom uses semgrepRulesPath. |
| `vulsdetector.enableLiveLinting` | `true` | boolean | Enable live linting in the background when you save a C/C++ file using Semgrep. CodeQL and LLM verification are skipped during live linting for performance. |
| `vulsdetector.liveLintMaxFileSizeKb` | `512` | number | Maximum file size in KiB for live save-time linting. Use 0 to disable the size cap. |
| `vulsdetector.liveLintDebounceMs` | `250` | number | Delay in milliseconds before starting save-time live linting. Rapid saves are coalesced and stale results are discarded. |
| `vulsdetector.enablePersistentLiveScanner` | `false` | boolean | Experimental: reuse a local Semgrep LSP worker for faster saved-file scans, with automatic fallback to the standard CLI scanner. |
| `vulsdetector.semgrepLspCommand` | `"semgrep"` | string | Experimental Semgrep executable that supports the lsp subcommand. This is independent from semgrepCommand. |
| `vulsdetector.semgrepLspCommandArgs` | `[]` | array | Arguments inserted before the Semgrep lsp subcommand. |
| `vulsdetector.enableInstantSecretLinting` | `true` | boolean | Detect likely hard-coded secrets in unsaved C/C++ editor text without launching external scanners. |
| `vulsdetector.instantLintDebounceMs` | `400` | number | Typing pause before in-memory instant secret diagnostics are refreshed. |
| `vulsdetector.privacyMode` | `false` | boolean | Strict Local-Only Privacy Mode. Blocks Groq and Gemini at their request boundaries, forces local providers, and requires the Ollama endpoint to use localhost, 127.0.0.1, or ::1. |
| `vulsdetector.enableContextResolution` | `true` | boolean | Resolve facts the enclosing function does not contain — such as a buffer capacity declared in another file or sized by a macro — from the workspace. Resolution only adds cited evidence; it never suppresses or hides an alert. |
| `vulsdetector.contextResolutionMaxFiles` | `4000` | number | Maximum number of C/C++ files indexed for context resolution. Lower this if scanning a very large repository makes the first scan slow. |
| `vulsdetector.diagnostics.scope` | `"all"` | string | Which findings reach the Problems panel. Industrial studies measure the same analyser at roughly a 70% fix rate when a warning lands on the code under review, against near zero on a batch dashboard ([Infer, CACM 2019](https://doi.org/10.1145/3338112); [Tricorder, CACM 2018](https://doi.org/10.1145/3188720)). `changed` narrows the panel to your own edits — but a finding with a *violation-supported* verdict is never hidden, because the setting exists to cut noise, not to hide proven bugs. Requires a git repository; with no diff available this behaves as `all`. |
| `vulsdetector.useNewReportPanel` | `false` | boolean | Use the rebuilt report panel. The previous panel remains available until parity is confirmed. |
| `vulsdetector.liveLint.evidence` | `"annotate"` | string | Controls how live diagnostics on save are adjudicated by the evidence-contract pipeline. When set to `annotate` (default), all findings remain visible and bounded-safety findings appear as informational diagnostics. When set to `filter`, findings with bounded-safety evidence are hidden in the editor (this narrows live diagnostics and does not prove the code safe). When set to `off`, raw scanner diagnostics are published without adjudication. |
