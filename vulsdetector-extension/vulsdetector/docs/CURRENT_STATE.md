# VulsDetector Implementation Status & Release Candidate State

**Document Revision**: 2026-09-07  
**Git Branch**: `gemini/release-coherence`  
**Active Release Candidate**: `task-evidence/rc-runs/rc-codex-risk-review-20260907/vulsdetector-0.1.0-rc-013d9b28.vsix` (provenance and verification manifest in `task-evidence/rc-runs/rc-codex-risk-review-20260907/run-manifest.json`)  
**Preserved Previous Candidates**:  
- `rc-release-04`: `task-evidence/rc-runs/rc-release-04/vulsdetector-0.1.0-rc-013d9b28.vsix` (SHA-256: `5e9e9a87c2b7eef01fa9cd6058d666c6461f4224196a8fd77eda56e2ddda5a53`, Size: 334,083 bytes)  
- `rc-release-03`: `task-evidence/rc-runs/rc-release-03/vulsdetector-0.1.0-rc-013d9b28.vsix` (SHA-256: `cebbfd3133774a0df71ca845ccbc5b506d951736e6f2edf9d2d4764411dd6da8`, Size: 333,921 bytes)  
- `rc-release-02`: `task-evidence/rc-runs/rc-release-02/vulsdetector-0.1.0-rc-013d9b28.vsix` (SHA-256: `b229851829d7810c965e48b85b4ff659c351c2bb3a1435aa90890686ec032619`, Size: 333,742 bytes)  

---

## 1. Executive Summary & Verification State

VulsDetector is a neuro-symbolic security assistant for C/C++ in VS Code. It combines multi-analyzer scanning (Semgrep, Cppcheck, optional CodeQL) with deterministic, source-grounded evidence contracts, an inspectable evidence ledger, and property-preserving repair verification.

### Core Architecture Commitments
- **Zero Silent Suppression**: No ML classifier pre-filters or hides alerts. All analyzer findings remain visible.
- **Categorical Evidence Contracts**: Structural facts (capacities, write lengths, guards, allocations) are resolved deterministically from source code with explicit `file:line` provenance.
- **Explicit Abstention**: When evidence cannot prove violation or safety, the system outputs `unresolved` and documents why across four explicit reviewable facets (Question, Not Read, Nothing Established, Collapsed).
- **Property-Preserving Repair**: LLM suggestions must pass multi-gate verification (syntax, originating-rule replay, full-rules no-new-findings, property invariant replay, optional tests/witnesses) resulting in a Version-2 Verification Certificate before application. Concurrency-safe rollback triggers on failure.
- **Declined Advisory Safety-Opinion Layer**: As documented in `FINDINGS.md` §10, adding an advisory LLM safety-opinion layer was evaluated and formally declined due to negative utility and chance-rate discriminative power.
- **Default-Off Experimental Features**: Rebuilt virtualized report panel is default-off (`vulsdetector.useNewReportPanel: false`) to safeguard desktop user experience until interactive GUI verification is completed.

---

## 2. Actual Configuration Defaults (Audited against package.json)

The following table reflects all 56 configuration settings declared in `package.json` and enforced at runtime:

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

---

## 3. End-to-End Workflow

The verifiable developer workflow consists of seven distinct, non-overlapping phases:

```
[1. Multi-Analyzer Scan] 
       │ Semgrep + Cppcheck (+ optional CodeQL)
       ▼
[2. Lossless Clustering & Deterministic Ranking]
       │ Stable fingerprinting, duplicate coalescing, feature ladder calculation
       ▼
[3. Evidence Contract Evaluation]
       │ 6 property packs evaluate AST & bounded context -> categorical outcome
       ▼
[4. Review Queue & Worklist Presentation]
       │ Proved unsafe alerts surfaced first; undecided alerts sorted by reviewable facets
       ▼
[5. Bounded LLM Explanation & Patch Synthesis] (Optional / On-Demand)
       │ Bounded prompt: enclosing function + alert facts + missing evidence statement
       ▼
[6. Property-Preserving Verification]
       │ Syntax compile -> originating rule -> full rules -> property replay -> V2 certificate
       ▼
[7. Explicit Approval, Apply & Rollback Guard]
       │ User explicit confirmation -> apply to file -> save-source compile & rescan -> rollback on failure
```

---

## 4. Property Families & Bounded Scope

### Supported Property Families (6 Core Packs)
1. **Extent & Range (`extent-range`)**: Static buffer capacities, array bounds, string copy bounds, write length resolution, integer constant folding.
2. **Allocation Arithmetic (`allocation-arithmetic`)**: Multiplicative integer overflow in `malloc`/`calloc`/`new[]` sizes, allocation capacity limits, arithmetic overflow lemmas.
3. **Pointer Lifetime (`pointer-lifetime`)**: Use-after-free, double-free, pointer invalidation across reassignments and release scopes.
4. **Null Dereference (`null-dereference`)**: Null pointer checks, missing guard detection, dominance of null checks before dereferences.
5. **Format String Provenance (`format-provenance`)**: Verification that format strings originate from static string literals rather than tainted inputs.
6. **Format Argument Types (`format-argument-type`)**: Specifier-to-argument type agreement for `printf`/`sprintf` families.

### Explicitly Unsupported Categories
VulsDetector does not currently provide sound evidence-contract packs for:
- Command injection (`system`, `exec`)
- Path traversal (`open`, `fopen` with unsanitized paths)
- Concurrency flaws, data races, and deadlock
- Cryptographic misuse, weak PRNGs, and broken cipher suites
- Complex inter-procedural heap shape invariants beyond single-hop bounded context resolution

### Exact Model Context Boundary
- **Enclosing Function**: The explainer and contract analyzers examine only the enclosing function definition AST and lexical slice.
- **Scanner Metadata**: Rule ID, message, sink location, engine origin, and reported taint flow nodes.
- **Bounded Context Resolution**: Up to 1-hop symbol resolution (struct definition, macro definition, array declaration) via `src/workspaceContext.ts` (supported by `src/declarationIndex.ts` and `src/macroResolver.ts`).
- **Non-Claim**: The system makes **no claim of whole-repository semantic synthesis** or full inter-procedural whole-program proof.

---

## 5. Separated Evaluation & Results Matrix

To ensure total transparency, results are segregated into **Current Verified**, **Historical Frozen**, and **Unverified/Declined**:

| Measure | Metric / Scope | Current Tested Result (2026-09-07) | Historical Frozen Benchmark (July 2026) | Unverified / Declined Status |
|---|---|---|---|---|
| **Controlled Corpus** | 114 expectations total | **114/114 passed** (Real scanner: 59 TP, 36 TN, 11 FP, 2 FN; Synthetic ranking: 4/4 passed; Unsupported scanner probes: 2) | 114/114 passed | Historical baseline frozen in git HEAD |
| **Deterministic Adjudication** | Unit checks | **78/78 passed** | 78/78 passed (baseline) | N/A |
| **Evidence Contract Regression** | Unit checks | **70/70 passed** | 18/18 passed (initial v1 pack) | N/A |
| **Dataset Audit Accounting** | Integrity & failure accounting | **22/22 passed** (`dataset_audit_integrity_test.cjs`, covering malformed schema, malformed/null findings, missing required keys, non-integer/inverted/negative line bounds, whitespace keys, process signal termination, and non-zero exits with parseable JSON) | Historical schema v1 | N/A |
| **Ranking Parity** | Fixtures & sorting parity | **12/12 passed** (`ranking_parity_test.cjs`) | Untested parity | N/A |
| **Report Panel Suites** | Rebuilt UI & Host | **13 suites, 132 assertions passed** plus installed desktop checks | Legacy panel only | Alerts open as one risk-ranked worklist with an explicit numeric risk score; Default Light Modern theme, narrow layout, expansion, and keyboard traversal verified; dark themes remain unverified |
| **Report Action Bridge** | Host action dispatch & guards | **20/20 passed** (`report_action_bridge_test.cjs`) | Legacy handler | N/A |
| **Project-Disjoint Evaluation** | Synthetic test split | Stale freeze lock (reflects frozen July 2026 baseline record, not active lock verification) | 12.5% decisive coverage; 100% selective accuracy | N/A |
| **Reviewed Real Alerts** | 100 double-reviewed records | Stale freeze lock (reflects frozen July 2026 baseline record, not active lock verification) | 1% decisive coverage; 100% supported precision | Human review closed by decision |
| **Generalization Warning** | Untouched libsndfile | Stale freeze lock (reflects frozen July 2026 baseline record, not active lock verification) | 0/9 strict origin-region detections | N/A |
| **Bounded Unresolved Ranking** | 50-pair PrimeVul (154 alerts) | **P@20=50.0%, P@50=44.0% (Ladder) vs P@50=24.0% (Counterfactual)** | Untested on PrimeVul pairs | Function-level proxy caveat |
| **Dynamic Sanitizers** | ASan/UBSan runtime gate | **Skipped** (no sanitizer runtime on host) | Skipped | Toolchain lack of libasan/libubsan recorded |
| **Installed-Extension Verification** | Packaged VSIX smoke test and isolated desktop profile | **Smoke test passed** (10 artifact checks, source snapshot bound); VSIX installed, activated, scanned, and rendered a real finding in VS Code desktop | N/A | Verified in an isolated trusted sample workspace |
| **Advisory Safety Opinion** | LLM classification layer | **Declined / Absent** | Sizing experiment showed negative utility | Formally rejected (FINDINGS.md §10) |

---

## 6. Capability Skips & Environment Requirements

Every capability that cannot be fully exercised on this system is documented below:

| Capability | Current State | Reason for Skip | What Would Be Needed to Exercise |
|---|---|---|---|
| **Dynamic Sanitizer Gates** | Skipped | Host environment (Windows MSYS2 UCRT64 GCC 16.1.0 / Clang 22.1.8) lacks ASan/UBSan runtime libraries. Invoked compiler command: `g++ -std=c++17 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined <source> -o <executable>`. Linker error: `ld: cannot find -lasan: No such file or directory` and `cannot find -lubsan: No such file or directory`. | Linux or Windows environment with Clang/GCC and `compiler-rt` sanitizers installed and on `PATH`. |
| **Interactive Report Panel DOM** | Partially verified | In an isolated VS Code desktop profile, the Default Light Modern theme, narrow overview, risk-ranked worklist, expanded evidence, and keyboard activation were exercised successfully. The responsive regression suite also checks the document, overview, detail, and source-code width constraints. | Repeat the same checks in representative dark/high-contrast themes before enabling the rebuilt panel by default. |
| **Installed-Extension Desktop Execution** | Verified | The packaged extension was installed with a separate user-data and extension directory, activated in a trusted disposable sample workspace, scanned a real vulnerable C++ file, and rendered the expected violation-supported finding. | No additional action required for basic desktop installation and activation. |
| **Repository CodeQL Escalation** | Optional / Skipped in Fast Profile | Requires user authorization, CodeQL CLI on `PATH`, and a built CodeQL database. | CodeQL CLI (`codeql`) installed on `PATH` and an initialized C/C++ database for the target workspace. |
| **Cloud LLM Providers** | Skipped in automated tests | Requires external network access and secret API keys (Groq, Gemini). | Valid API keys stored in VS Code SecretStorage and network connectivity. |

---

## 7. Packaging & Reproduction Commands

### Local Release Candidate Artifacts
- **Current Candidate Run**: `task-evidence/rc-runs/rc-codex-risk-review-20260907/`
  - VSIX: `task-evidence/rc-runs/rc-codex-risk-review-20260907/vulsdetector-0.1.0-rc-013d9b28.vsix`
  - Manifest: `task-evidence/rc-runs/rc-codex-risk-review-20260907/run-manifest.json`
  - Verified: Packaged with `dist/extension.js`, `dist/reportClient.js`, `dist/reportClient.css`, `dist/build-info.json` (embedding reconciled `sourceSnapshotSha256`), Semgrep rules v2, and CodeQL queries.
- **Preserved Previous Candidates**:
  - `rc-release-04`: `task-evidence/rc-runs/rc-release-04/vulsdetector-0.1.0-rc-013d9b28.vsix` (SHA-256: `5e9e9a87c2b7eef01fa9cd6058d666c6461f4224196a8fd77eda56e2ddda5a53`, Size: 334,083 bytes)
  - `rc-release-03`: `task-evidence/rc-runs/rc-release-03/vulsdetector-0.1.0-rc-013d9b28.vsix` (SHA-256: `cebbfd3133774a0df71ca845ccbc5b506d951736e6f2edf9d2d4764411dd6da8`, Size: 333,921 bytes)
  - `rc-release-02`: `task-evidence/rc-runs/rc-release-02/vulsdetector-0.1.0-rc-013d9b28.vsix` (SHA-256: `b229851829d7810c965e48b85b4ff659c351c2bb3a1435aa90890686ec032619`, Size: 333,742 bytes)

### Reproduction Commands

All reproduction commands must be executed from the extension root directory (`vulsdetector-extension/vulsdetector`):

```powershell
# 0. Navigate to extension root
cd vulsdetector-extension/vulsdetector

# 1. Compile and type-check
npm run compile
npm run compile-tests

# 2. Run Fast Verification Profile (binds source snapshot, verifies all unit suites)
# Note: omit --run-id to auto-generate a unique timestamped run ID, or provide a fresh unused ID
node scripts/verify_release_candidate.cjs --profile=fast

# 3. Run Full Verification Profile (runs full gate, generates a fresh release candidate run)
# Note: provide a new unique run-id (e.g. rc-release-06) to avoid colliding with preserved runs
node scripts/verify_release_candidate.cjs --profile=full --run-id=<fresh-unique-run-id>

# 4. Run Bounded Ranking Measurement
node scripts/evaluate_unresolved_ranking.cjs task-evidence/bounded-ranking-20260906/primevul-audit.json

# 5. Smoke-Test Shipped Release Candidate Artifact
node scripts/vsix_smoke_test.cjs task-evidence/rc-runs/rc-codex-risk-review-20260907/vulsdetector-0.1.0-rc-013d9b28.vsix
```
