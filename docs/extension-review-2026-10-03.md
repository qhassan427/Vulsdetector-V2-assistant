# VulsDetector review and improvement plan

Date: 3 October 2026, Asia/Karachi. Scope: review and brainstorming only; no extension implementation changes, fix application, or remote GPU session.

## Assessment

The extension has useful separation between scanner alerts, deterministic evidence, model assessment, and repair certification. Its main weakness is inconsistent enforcement across entry points: the report Apply path is guarded, but the Problems quick fix can bypass that path; some scanner failures survive as empty arrays; and live scans do not consistently bind results and evidence to one source snapshot.

Prioritize those correctness and privacy gaps before adding another model, scanner, or major UI feature. Passing the current tests is insufficient: a fresh build and all 26 selected suites passed, while 12 additional adversarial probes reproduced missing cases.

This is a substantial targeted review, not a claim that every defect has been found or that detection accuracy has been established.

## Evidence and provenance

- Reviewed current working tree at `D:\FYP\vulsdetector-extension\vulsdetector`, manifest version `0.1.0`, Git HEAD `d00ff86c777376132f4a28f173aaa0d08a5b7345`. Substantial tracked and untracked changes already existed. HEAD alone does not identify this implementation.
- Fresh TypeScript compilation went into a disposable temporary directory. The 26 selected suites ran against that output; extension source, rules, and real workspace settings were not changed by this review. The isolated UI fixture has its own settings and synthetic source.
- Tests covered live scheduling, persistent manager/failure handling, diagnostics, parser error mapping, explanation contract/context/host/deadlines, repair behavior, cache state, patch helpers, report actions/state/windowing/cards/model, finding identity/assessment/export, secrets, and Kaggle lifecycle/manual connection. These are bounded regression checks, not a full release or accuracy gate.
- GitNexus `Vulsdetector-V2` was used for navigation. Its index is dated 29 September, with no commit identity, and predates current changes. It was not rebuilt. Every reported code finding was checked in current source; old graph line numbers are not evidence for current behavior.
- Luna was explicitly selected for actual Windows/VS Code screen control. The root reviewer handled source analysis, probes, and the plan. UI results are recorded separately below.
- [Validation results](D:/FYP/task-evidence/extension-review-2026-10-03/validation.json), [adversarial probe results](D:/FYP/task-evidence/extension-review-2026-10-03/adversarial-probes.json), [probe harness](D:/FYP/task-evidence/extension-review-2026-10-03/adversarial-probes.cjs), [validation runner](D:/FYP/task-evidence/extension-review-2026-10-03/validation-runner.cjs).
- Probe harnesses execute actual current functions or callbacks extracted through the TypeScript AST, with explicit stubs for VS Code, scanner JSON, or tool versions where stated. They do not apply edits. The redirect probe uses a real local HTTP server and a synthetic prompt between addresses of this same machine.

Evidence labels: **reproduced** means a controlled probe observed the behavior; **source-backed risk** means the relevant flow exists but the full failing scenario was not executed; **idea** means a proposed enhancement. P1 is high priority, P2 is the next correctness/reliability tier, P3 is usability or maintenance work.

## Findings

| ID | Priority | Finding | Evidence | Scope |
|---|---|---|---|---|
| F01 | P1 | Problems quick fix bypasses guarded Apply | Reproduced provider behavior | Default editor integration |
| F02 | P2 | CRLF quick fix uses incorrect offsets | Reproduced | Default editor integration |
| F03 | P1 | Live result, fingerprint, and evidence can describe different source versions | Reproduced callback behavior | Default live scans; persistent variant optional |
| F04 | P1 | Incomplete scanner runs can be treated as zero findings | Reproduced runner behavior; downstream consequence source-backed | Live Semgrep, Semgrep repair, single-file CodeQL |
| F05 | P1 | Strict privacy checks only initial Ollama destination; redirects carry prompt elsewhere | Reproduced transport; privacy composition source-backed | Ollama request wrapper |
| F06 | P2 | Recorded compiler/Semgrep tool versions are not enforced on certificate reuse | Reproduced with version stubs | Repair certificate validation |
| F07 | P2 | CodeQL database freshness relies on directory/source timestamps | Source-backed risk | File and repository database reuse |
| F08 | P2 | Single-file CodeQL identifies artifacts by basename | Reproduced synthetic SARIF | Shared/configured databases |
| F09 | P2 | Virtual window splits finding clusters and changes displayed cluster count | Reproduced renderer behavior | Experimental new panel, default off |
| F10 | P2 | Fixed row height and full DOM replacement conflict with expanded cards | Source-backed risk; screen validation required | Experimental new panel, default off |
| F11 | P2 | Disposed persistent manager still invokes CLI fallback | Reproduced | Optional persistent scanner |
| F12 | P2 | Manual scans allocate generation after work, leaving overlapping-scan ordering ambiguous | Source-backed risk | File/repository report lifecycle |
| F13 | P2 | Single-file summary omits scanned count and parser coverage | Screen-reproduced count; coverage omission source-backed | Single-file reports; visible in new overview |

### F01 — Problems quick fix bypasses guarded Apply

Evidence: [extension.ts:434](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:434) constructs `CodeAction.edit` directly from `patchCandidates`; [extension.ts:3951](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:3951) implements the guarded `applyPatchCandidate` path.

The code-action provider checks that a candidate exists and its original snippet is present. It does not rerun certificate validation, reject dirty project source, save and independently verify the applied patch, or perform guarded rollback. The action has no command connecting it to the guarded path.

Probe: an in-memory candidate with no certificate and a dirty document still produced an Apply edit; the validator was called zero times. Normal production candidates are initially certified, so the practical trigger is a candidate becoming stale after subsequent source/settings/tool changes. The probe demonstrates the missing guard, not production creation of an uncertified candidate.

Plan: make every Apply entry point call one host-owned command carrying the candidate ID. Validate again at execution time. Preserve fresh post-apply verification, rollback, and candidate invalidation. Offer Preview separately.

Acceptance: Problems, report Apply, and Apply All reject the same dirty/stale/modified-certificate cases. A failed post-apply check rolls back through the shared implementation. Merely opening the quick-fix menu never changes code.

### F02 — CRLF replacement range is wrong

Evidence: [extension.ts:442](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:442). The provider finds an offset in normalized LF text, then passes that offset and the unadjusted snippet length to the original document.

Probe: after a `//head\r\n` prefix, the function begins at offset 8, but the generated edit begins at 7. CRLF within the replacement region also changes its actual length. This can overwrite adjacent text or leave part of the function behind.

Plan: remove this duplicate edit path through F01. Any retained preview/range logic must use `normalizeNewlinesWithOffsetMap`, including both start and end offsets. Reject ambiguous duplicate snippets rather than blindly selecting the first occurrence.

Acceptance: LF, CRLF, mixed-newline, repeated-snippet, and Unicode-prefix fixtures preserve every byte outside the intended replacement.

### F03 — Live scans lack one immutable source identity

Evidence: [extension.ts:7220](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:7220), [extension.ts:7243](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:7243), [extension.ts:7268](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:7268).

The save handler fingerprints `document.getText()` immediately. Its delayed persistent scan reads `document.getText()` again; publication reads it a third time for evidence. Ordinary CLI scanning reads the saved file. Unsaved edits do not invalidate the saved-file coordinator generation.

Probes: a saved V1 result was published while evidence consumed UNSAVED V2; with a debounce and persistent scanning enabled, the worker received UNSAVED V2 under V1's fingerprint. These probes check host wiring with stubbed scanner/evidence outputs, not a real scanner race.

Plan: capture URI, document version, text, content hash, and scanner/rules/configuration identity when scheduling. Use that captured text for scanning and adjudication. Recheck version/hash before publishing. On edit, close, external change, or relevant settings change, mark results stale or invalidate them. Do not let the save scan clear a newer instant-secret result.

The current fingerprint also omits Semgrep command/arguments and dependent configuration; root rule-file size/mtime is weaker than a content/dependency digest. Treat configuration invalidation as part of this fix.

Acceptance: save→edit-without-save, rapid saves, save→close, external disk edit, rules change, and command change cannot publish or cache evidence for the wrong version. Previously visible alerts remain visible with a stale marker until a complete current scan replaces them.

### F04 — Incomplete analysis can become a clean-looking result

Evidence: [extension.ts:948](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:948), [extension.ts:1008](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:1008), [extension.ts:2376](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:2376), [extension.ts:1356](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:1356).

`runSemgrep` only records parser errors when supplied an optional collector; live and repair callers omit it. The originating-rule repair runner maps `results` without checking scanner error coverage. A valid JSON report containing `results: []` and a parse error therefore returns an empty result. Live publication can clear old diagnostics. Repair code can interpret absence as scanner/regression success. Independent property and syntax gates still exist; a complete unsafe certificate was not reproduced.

Separately, single-file `runCodeQL` catches analysis errors and returns `[]`; its caller reports `0 raw findings`. A mocked CodeQL analysis failure reproduced that return behavior. The repository/deep-analysis paths have additional diagnostics; this finding concerns the single-file path.

Plan: return a structured scanner outcome containing findings, completeness, errors, skipped files/rules, and provenance. Validate per-rule timeout/error notifications as well as process termination. Keep usable alerts from partial runs but show Analysis incomplete. Require complete baseline and patched scans for repair certification. Make CodeQL failure distinguishable from successful zero findings.

Acceptance: parser error, rule timeout, output overflow, missing SARIF, failed CodeQL process, and partially analyzed project never produce a clean state or a passing scanner certificate. Include a compiler-valid but scanner-unparseable fixture.

### F05 — Privacy destination checks do not survive redirects

Evidence: [extension.ts:1716](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:1716), [extension.ts:1834](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:1834), [llmProviders.ts:111](D:/FYP/vulsdetector-extension/vulsdetector/src/llmProviders.ts:111).

Strict privacy validates the initially configured hostname. The shared fetch wrapper allows redirects. A real local test returned HTTP 307 from `localhost` to this machine's non-loopback IPv4 address: the synthetic prompt body arrived there, although that redirected hostname fails `isLoopbackHostname`.

No user source was transmitted and no external recipient was involved. The test establishes transport behavior; composing it with the source's initial-only privacy guard establishes the missing destination enforcement. A compromised/misconfigured local endpoint is the prerequisite.

Plan: reject redirects for inference requests, or explicitly validate each hop before transmitting another request body. Enforce approved origin and protocol, not just the first URL's label. Keep tokens scoped to the approved service.

Acceptance: 301/302/303/307/308 to a disallowed origin never transmit the prompt there in strict mode. Cancellation and body-read timeouts continue to work.

### F06 — Tool identity is recorded but incompletely enforced

Evidence: [extension.ts:2820](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:2820), [extension.ts:2860](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:2860).

Certificates record compiler, Semgrep, and extension versions. Validation checks command/configuration/rule hashes and scanner-specific CodeQL/Cppcheck versions, but does not compare the recorded compiler/Semgrep versions. A probe using actual certificate creation/validation and a version stub accepted a certificate issued under version A after the stub changed to B.

Plan: bind certificate reuse to resolved tool identities and the repair implementation/policy version. Cache version probes to avoid synchronous subprocess work on every UI interaction. Unknown/unavailable identity must not count as a matching identity.

Acceptance: same executable path with changed compiler/Semgrep version invalidates Apply; unchanged identity reuses the certificate. Post-apply verification remains mandatory.

### F07 — CodeQL extraction reuse is timestamp-based

Evidence: [extension.ts:1061](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:1061), [extension.ts:1440](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:1440).

The file database compares its directory mtime with one source file. The repository database compares it with discovered source mtimes. Headers/dependency changes, build-command changes, source deletion, altered flags, tool upgrades, or restored timestamps may leave the same reuse decision. Directory mtime is not an extraction receipt.

Plan: store an extraction receipt containing source/dependency inventory hashes, relevant build configuration, compiler and CodeQL identities, and successful extraction coverage. Match that receipt before reuse. Keep database freshness separate from analysis/query-result cache identity.

Acceptance: editing a dependent header, deleting a translation unit, changing build flags/command, changing tool version, or restoring an old mtime forces appropriate invalidation. An identical project reuses the database.

### F08 — Same-basename CodeQL artifacts are misattributed

Evidence: [extension.ts:1323](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:1323).

The single-file SARIF parser matches the artifact basename and sets `file` to the selected file. With a shared configured database, findings for another folder's `review.cpp` can become findings for the selected `review.cpp`. A synthetic SARIF probe reproduced that remapping. No real CodeQL CLI was run in this test.

Plan: use the existing canonical SARIF mapping approach: resolve URI bases and file URIs against the database source root, then compare full canonical paths. Preserve original artifact provenance and reject ambiguity.

Acceptance: `src/a/common.cpp` and `src/b/common.cpp` remain distinct; percent-encoded/file/relative URIs resolve correctly; unresolved paths are reported instead of silently remapped.

### F09/F10 — New report virtualization needs a coherent display unit

Evidence: [worklist.ts:128](D:/FYP/vulsdetector-extension/vulsdetector/src/report/client/worklist.ts:128), [main.ts:42](D:/FYP/vulsdetector-extension/vulsdetector/src/report/client/main.ts:42), [main.ts:261](D:/FYP/vulsdetector-extension/vulsdetector/src/report/client/main.ts:261).

F09: rows are sliced before cluster grouping. One 30-finding cluster rendered through a 10-row window displayed `10×`, splitting the logical cluster despite the source comment claiming windowing cannot split it.

F10: window calculations assume every row is 40px, while expanded evidence and cluster disclosures have variable heights. Every scroll replaces `root.innerHTML`, recreating controls. Existing disclosure persistence is valuable but does not establish stable geometry, selection, or keyboard focus. A screen pass expanded one alert and scrolled down and back: content remained readable and recoverable, with no stuck jump or clipping reproduced. More demanding multiple-expansion/large-cluster cases remain untested. Jumping/skipped content/focus loss therefore remain source-backed risks, not confirmed UI defects.

Both findings concern `useNewReportPanel`, which defaults to false. Do not characterize them as observed failures of the default legacy panel.

Plan: virtualize whole cluster/display groups, preserve total cluster counts, and use measured heights with a stable scroll anchor. For small result sets, ordinary rendering may be simpler. Consider one evidence detail pane so expanding a finding does not alter list geometry. Update only changed DOM nodes, preserving focus and selection.

Acceptance: one large cluster, several expanded 100-line evidence sections, 2,000 findings, narrow panels, zoom, keyboard navigation, and scan updates preserve content order/count, reading position, disclosure state, and focused control.

### F11 — Persistent teardown can restart work through fallback

Evidence: [persistentScanManager.ts:39](D:/FYP/vulsdetector-extension/vulsdetector/src/persistentScanManager.ts:39), [persistentScanManager.ts:65](D:/FYP/vulsdetector-extension/vulsdetector/src/persistentScanManager.ts:65), [persistentScanManager.ts:101](D:/FYP/vulsdetector-extension/vulsdetector/src/persistentScanManager.ts:101).

`ensureWorker` throws when disposed; its caller handles that as a scanner failure and invokes fallback. A scan called after `dispose()` reproduced one fallback invocation. Queued operations reaching `ensureWorker` during disposal share this path.

Plan: reject disposed work before queue admission and execution, distinguish lifecycle cancellation from scanner failures, abort active work, and drain/discard queued work without starting replacements. Release per-document cache/generation/diagnostic state on close; currently close handling only addresses preview documents, while live maps retain entries until broader disposal.

Acceptance: dispose with one active and several queued scans starts no fallback or worker afterward, resolves/rejects every caller, and produces no later diagnostic publication. Closing many distinct files does not retain unbounded source findings.

### F12 — Manual scan ordering needs a session boundary

Evidence: [extension.ts:6074](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:6074), [extension.ts:6250](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:6250), [extension.ts:6423](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:6423), [extension.ts:6639](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:6639).

File/repository commands are asynchronous and noncancellable; they clear global patch candidates before work, but assign the active scan generation near report creation. A slower earlier scan can consequently finish later and become globally current. The expensive paths also read source at several different times. This race was identified in source, not reproduced with real simultaneous scans.

Plan: allocate a session ID at request admission, explicitly choose newest-wins or queued execution, capture the input inventory, and check session/source identity before committing diagnostics/report/global state. Scope patch candidates and cache writes to that session. Propagate cancellation to subprocesses and model calls.

Acceptance: deliberately interleave two scans and an edit; older completion cannot replace the newer session, revoke its candidates, or cache mixed-source results. Cancel leaves prior complete findings available and labels partial coverage.

### F13 — Missing single-file summary fields produce incorrect coverage reporting

Evidence: [extension.ts:6200](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:6200), [overview.ts:219](D:/FYP/vulsdetector-extension/vulsdetector/src/report/client/overview.ts:219), [experimental overview screenshot](D:/FYP/task-evidence/extension-review-2026-10-03/07-experimental-panel-overview.jpg).

The experimental overview visibly says `0 files scanned · 200 alerts · nothing hidden` after Scan File analyzed one synthetic file. The file-scan summary does not set `scannedFiles`; the renderer substitutes zero. The title also repeats VulsDetector because both the host title and renderer add it.

More materially, the file path collects `stillUnanalyzed` and warns about it, but does not attach it to the summary, whereas the repository path sets `summary.unanalyzed`. The coverage model interprets an absent list as no recorded unread files. The incorrect zero count is screen-reproduced; persistent parser-coverage loss is source-backed and was not reproduced in the UI with malformed source.

Plan: make file and repository scans construct the same required summary contract, including attempted/complete/partial/skipped counts and scanner outcomes. Preserve unknown separately from zero. Propagate single-file parser coverage into every report/export. Normalize the title once.

Acceptance: a successful one-file scan displays one file; an incompletely parsed file keeps a visible coverage warning after transient notifications disappear and in exported reports. Empty/unknown metadata cannot imply complete analysis.

## Improvement opportunities beyond bug fixes

These are proposals, not defects demonstrated in this run.

| Area | Proposed improvement | Success criterion |
|---|---|---|
| Setup/adoption | Offer a working Semgrep-only mode first; make Cppcheck/CodeQL/model readiness and exact missing tools visible; show supported project/build limits before verification | A clean-machine user reaches the first report without research-workspace paths or unnecessary CodeQL/model setup |
| Long operations | Show stage, elapsed time, cancellation, and actionable failure reason for scanning, Explain, verification, and remote startup | Every long action has an observable state and bounded cancellation behavior |
| Repair performance | Reuse CodeQL baseline proof only for identical source/project/tool/query inputs; remove redundant builds after profiling | Faster unchanged-project verification without weakening proof or regression checks |
| Model efficiency | Opt-in content/provider/model/context/schema-aware explanation reuse; fresh independent repair verification every time | Repeated identical explanation avoids a model call; changed context invalidates reuse; no cache entry directly enables Apply |
| Cache storage | Bound explanation cache size; debounce asynchronous atomic writes; avoid repeated `set`→`save` writes; add clear-cache/retention controls and an opt-out | Stable memory/latency at thousands of findings; interrupted write cannot destroy the cache; retained source-derived material is visible to the user |
| Privacy UX | Before cloud/remote use, state the actual destination, supplied files/context, and retention scope; distinguish local Ollama from remote Ollama | Users can tell what code leaves the device; strict mode consistently prevents it |
| Report clarity | Keep all scanner alerts accessible; separate alert count, review priority, supported violation, bounded safety, unresolved, and unavailable analysis | No safety/unresolved label implies whole-project safety; incomplete coverage is visible at overview and finding levels |
| Evaluation | Add frozen unseen-project and public-fix cases, semantic unsafe-patch counterexamples, source-generation races, parser failures, and every Apply entry point | Report precision/recall, decisive coverage, abstentions, scanner failures, and repair-regression results separately |
| Portability | Audit unconditional path lowercasing and Windows-oriented tool/build assumptions before broad Linux/macOS support | Case-distinct source files stay distinct; supported platforms have reproducible setup and integration checks |
| Maintenance | Extract scan sessions, provider orchestration, repair lifecycle, and host actions from the large `extension.ts`; converge legacy/new panel actions | One implementation of each safety rule and action; no duplicate Apply logic; behavior-preserving focused tests |
| Release provenance | Tie test receipts and UI runs to source/bundle/rules hashes and settings; test a packaged VSIX separately | A report identifies the exact shipped implementation rather than only a manifest version or Git HEAD |

Automatic caching currently remains disabled in scan paths (`shouldLoadFromCache = false`), while explanations are written through synchronous whole-file cache saves. Do not assume the cache is absent or that enabling it wholesale is safe.

## Implementation sequence

### Stage 1 — Close safety and privacy gaps

1. Unify Problems/report/batch Apply under `applyPatchCandidate`; eliminate duplicate CRLF replacement logic. Covers F01/F02.
2. Introduce explicit complete/incomplete scanner outcomes across live, file, repair, and CodeQL paths. Covers F04.
3. Reject or validate inference redirects before forwarding prompts. Covers F05.
4. Enforce compiler/Semgrep/repair implementation identity on certificates. Covers F06.

Exit gate: stale/dirty source, parser/rule errors, changed tool identity, and disallowed redirects cannot enable a successful Apply or a clean scan status. Run adversarial cases as well as existing repair/action tests. Verify all Apply entry points in a disposable real extension host.

### Stage 2 — Make scan sessions consistent

1. Capture immutable text/version and configuration identities for live work; invalidate on edits/close/settings. Covers F03.
2. Allocate request-time scan sessions and implement cancellation/newest-wins or explicit queue semantics. Covers F12.
3. Fix persistent manager shutdown and close-file retention. Covers F11.
4. Replace timestamp-only CodeQL database reuse with extraction receipts; correct full-path SARIF mapping. Covers F07/F08.
5. Unify required scan-summary fields and coverage propagation for file/repository reports. Covers F13 and the reporting aspect of F04.

Exit gate: controlled overlapping operations cannot publish stale/mixed-source evidence; tool/config/source changes invalidate the appropriate cache; shutdown leaves no queued replacement processes; same-basename files cannot be confused.

### Stage 3 — Establish UI parity before promoting the new panel

1. Decide the display unit: whole cluster plus separate evidence pane is the simplest candidate; measured-height inline expansion is an alternative with more complexity.
2. Correct cluster counts/windowing and preserve focus/scroll anchors. Covers F09/F10.
3. Give pending/detail/error states a retry path; validate keyboard-only, narrow-panel, zoom, and accessibility behavior.
4. Test both panels against identical fixtures. Keep the new panel opt-in until parity is demonstrated.

Exit gate: actual screen tests with large clustered reports and expanded evidence pass; static HTML assertions alone do not count as UI completion.

### Stage 4 — Improve adoption, efficiency, and evaluation

1. Build progressive setup and clear operation status around the supported toolchain.
2. Profile scanner/model/cache costs; implement only identity-safe reuse and bounded storage.
3. Expand unseen-project and unsafe-repair evaluation; publish separate detection, coverage, model-assessment, and repair measurements.
4. Consolidate orchestration only after safety fixes provide useful regression tests.

Exit gate: a packaged clean-profile run matches the reviewed source/bundle, first-use setup is documented, and accuracy claims carry measured scope and failures.

## Screen review

Luna inspected actual VS Code rather than substituting shell checks. The original repository window did not expose VulsDetector in its installed-extension view. An isolated Extension Development Host was therefore built and launched from the shell using current source, a clean profile, and a synthetic C++ fixture. Cloud inference, automatic explanations, CodeQL, Cppcheck, and Kaggle automatic startup were disabled in that disposable fixture.

Default legacy panel: Scan File completed with 200 Semgrep alerts from the synthetic fixture, 100 each for CWE-120 and CWE-134. All remained accessible; none had a decisive bounded-evidence verdict. The dashboard split them into 100 conditional and 100 needs-review alerts, with zero explained findings. Violations showed zero, and the Conditional/Unresolved filters each showed 100. Evidence disclosures distinguished scanner invariants, inconclusive guard evidence, and signals affecting review priority. Luna operated disclosures using Space and advanced focus using Tab. No semantic overclaim or alert loss was observed in this fixture.

The root reviewer inspected the saved overview and expanded-evidence screenshots. The narrow split panel makes long evidence passages hard to read. Cards simultaneously show several status/priority badges, including a percentage-style priority, which deserves a simpler hierarchy: evidence status first, an explicitly labeled review order second, technical signals behind a disclosure. This is a usability recommendation, not evidence that a user actually misinterpreted the score. Prefer relative paths with full paths available on demand, and offer a wider report layout.

Evidence: [default overview](D:/FYP/task-evidence/extension-review-2026-10-03/02-default-report-overview.jpg), [expanded evidence](D:/FYP/task-evidence/extension-review-2026-10-03/03-default-expanded-evidence.jpg), [empty violations filter](D:/FYP/task-evidence/extension-review-2026-10-03/01-default-report-violations-filter-empty.jpg).

After reloading the isolated host and explicitly rescanning the selected source editor, Luna reached the true experimental overview. The root reviewer inspected its [screenshot](D:/FYP/task-evidence/extension-review-2026-10-03/07-experimental-panel-overview.jpg): it retains the 200-alert count and displays the Ollama provider/strict privacy state, but incorrectly shows zero files scanned (F13). Earlier screenshots named `04-new-panel-initial`, `05-new-panel-expanded-scroll`, and `06-new-panel-keyboard-detail` still depict the legacy panel and must not be treated as experimental-panel evidence.

A second Luna pass independently confirmed the experimental worklist and expanded one CWE-120 alert. The card showed supporting evidence, checks that were inconclusive, a pending question, source code, remediation controls, and technical detail. Scrolling down through subsequent rows and back recovered the content; the Back to Overview control stayed available. No stuck scrolling, text clipping, or alert loss was reproduced in this bounded interaction. At the narrow panel width, some source-location/CWE metadata was ellipsized. Keyboard focus in this panel remained unverified: the accessibility surface exposed the outer VS Code document and did not establish a focused internal control.

The root reviewer inspected the [confirmed expanded-card screenshot](D:/FYP/task-evidence/extension-review-2026-10-03/08-confirmed-new-panel-expanded-card.jpg). F09's cluster-splitting probe remains valid independently of this successful small-cluster screen interaction; F10 requires broader measured-height/focus testing before being treated as a reproduced runtime bug. No Apply, Explain, deep CodeQL, or ASan action was invoked during either completed screen review.

## Limits and next decision

No implementation or fix application is authorized by this document. It supplies a reviewable backlog and acceptance criteria for a later implementation request.

This review did not run the full release candidate/packaged VSIX gate, real CodeQL extraction/repair, actual remote model inference, GPU lifecycle acceptance, broad detection-accuracy measurement, or behavioral equivalence evaluation of generated fixes. Passing suites and mocked scanner cases do not establish those outcomes. Do not spend GPU quota to address scanner-state, Apply-path, or UI defects that can be reproduced locally.

Recommended first batch: F01/F02, F04, F05, and F03. Their benefits are concrete: fewer misleading clean states, consistent repair enforcement, reliable live evidence, and privacy that survives the request transport.
