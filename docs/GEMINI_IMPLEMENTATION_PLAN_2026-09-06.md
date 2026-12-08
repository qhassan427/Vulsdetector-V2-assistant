# VulsDetector: implementation plan for Gemini

Prepared: 2026-09-06  
Planning baseline: 013d9b287307d17b896d89f0b7ac07818ef56ebf  
Repository: D:\FYP  
Extension / npm project: D:\FYP\vulsdetector-extension\vulsdetector

## 1. Mission and intended result

Deliver a coherent, verifiable local release candidate of the existing C/C++ extension. Concentrate on trustworthy presentation, evaluation that measures the actual runtime, completion of the report workflow, and reproducible packaging.

The implementation should leave a developer able to:

1. Scan a file or repository and distinguish supported violations, bounded safety evidence, unresolved alerts, and unavailable analysis.
2. See unresolved and unavailable diagnostics rather than having them disappear.
3. Understand exactly what property a safety verdict covers and what assumptions it uses.
4. Browse the review queue without losing findings or changing evidence outcomes.
5. Explain a selected finding, inspect a proposed repair, and use the existing verification and explicit-application workflow.
6. Recognize incomplete scans and skipped checks.
7. Install a package demonstrably built from the source being described.

This is a release-coherence and evaluation-reliability project. A successful implementation need not raise detection coverage or produce a positive ranking result.

This plan was prepared from current source, saved artifacts, fresh validation, the accepted council refactor plan, and its completion ledger. It is **not** a forensic audit of every Claude conversation. Do not represent it as one.

## 2. What is already complete: do not rebuild it

Read these before implementation:

- D:\FYP\README.md
- D:\FYP\FINDINGS.md, especially sections 6, 8, and 10
- D:\FYP\llm-council\runs\20260830-produce-an-incremental-verifiable-implem-2\final-plan-accepted.md
- D:\FYP\vulsdetector-extension\vulsdetector\docs\REFACTOR_POLICY.md
- D:\FYP\vulsdetector-extension\vulsdetector\docs\FREEZE_STATUS.md
- D:\FYP\vulsdetector-extension\vulsdetector\docs\UNRESOLVED_RANKING_DESIGN.md
- D:\FYP\vulsdetector-extension\vulsdetector\docs\superpowers\specs\2026-08-24-report-ui-redesign-design.md
- D:\FYP\vulsdetector-extension\vulsdetector\docs\superpowers\specs\2026-08-26-abstention-banding-design.md

The council plan's extraction, module-test, and deduplication phases have corresponding implementation commits and completion notes. Relevant commits include 848ab71, c82734f, 3171d89, 3a64341, and 4a6672c. Later commits fix fence parsing and enable type-aware linting. Do not start the old refactor from Phase 0 again, impose its old line-count targets, or recreate existing modules.

Already present:

- Semgrep, Cppcheck, optional CodeQL, lossless finding identity/clustering, exports.
- Six supported evidence-property families: extent/range, allocation arithmetic, pointer lifetime, null dereference, format provenance, and format argument types.
- Workspace context resolution and source-linked evidence contracts.
- Typed abstention bands and conditional findings.
- Deterministic unresolved ranking and an evaluation script.
- A rebuilt report client, model, host bridge, and associated tests.
- Certificate-bound repair verification, freshness checks, application, and rollback.
- Persistent Semgrep support behind a default-off option with CLI fallback.
- External-scan batch splitting and a gate against publishing lost batches.

The new advisory safety-opinion layer proposed by the abstention design was **declined** by its sizing experiment. FINDINGS.md section 10 records this. Existing optional AI triage and the research Phase 2 agent are different things; do not conflate them or resurrect the declined layer.

## 3. Baseline facts and their limits

These are observations from the 2026-09-06 review, not hard-coded targets for future code.

| Item | Observed state |
|---|---|
| Build | TypeScript, lint, and bundle passed |
| Full accuracy gate | Passed |
| Controlled corpus | 114/114 expectations; scanner TP 59, TN 36, FP 11, FN 2 |
| Adjudication / evidence-contract checks | 78 / 70 passed |
| Reviewed corpus | 36/100 decisive: 17 violation-supported, 19 safety-evidenced, 64 unresolved; both decisive precisions 1.00 against stored labels |
| Mutation audit | 137 held, 86 counter-fixtures, zero unsafe refutations, zero recall/base regressions in the tested matrix |
| Fast integration | Passed with real Semgrep and Cppcheck processes; CodeQL excluded |
| Batch-recovery tests | 14 checks passed |
| Existing VSIX smoke | Passed; the artifact was dated 2026-08-24 and predates later source changes |
| Sanitizer execution | Skipped by the test on this compiler; not a runtime success |
| New report / persistent scanner / AI triage | All default-off |
| Live evidence display | Default is currently filter, which hides refuted diagnostics |

Relevant artifacts under the extension:

- evaluation/results/reviewed-alert-ranking.context-on.json
- evaluation/results/external-repository-scan-unseen-c-v53-post12.json
- evaluation/results/external-repository-scan-unseen-c-v53-post12.md
- evaluation/results/human-validation-batch-v2.json
- evaluation/results/soundness-audit.json
- evaluation/results/real-findings-audit.json

The latest saved three-repository scan is from 2026-08-26: 1,862 findings, 44 supported violations, 213 bounded-safety findings, 1,605 unresolved, 275 conditional findings, and 195 reported scanner errors. Its 13.8% decisive coverage is not vulnerability accuracy and is not a fresh scan of today's build.

The blind review contradicted two historical verdicts, including one unsafe refutation. The defects were fixed. The approximately 16.1% upper error-rate bound describes that historical sample, not all later proof paths or this future release.

The older freeze locks are already stale. Passing today's regression gate does not repair them or make their historical measurements current.

## 4. Scope, invariants, and operating rules

### Mandatory scope

- Accurate, consistent outcome vocabulary and safer default live visibility.
- Explicit evaluation failures and complete accounting.
- Separate fresh verification outputs from historical results.
- Runtime-faithful ranking evaluation without tuning the ranking.
- Finish and verify the essential rebuilt report workflow.
- Current status documentation and a provenance-bound local VSIX.

### Outside this implementation

- Training or reinstating the discarded classifier.
- Adding languages, generic vulnerability rules, or new property packs.
- Improving proof coverage by weakening abstention or safety requirements.
- A new solver, whole-program analyzer, persistent-worker redesign, or broad extension refactor.
- Reopening sealed labels, retuning held-out thresholds, or re-freezing old campaigns.
- Paid/cloud model experiments, local-model benchmarking, model downloads, or new provider integrations.
- Automatically applying generated patches during ordinary scans.
- Marketplace publication, choosing a legal license, or inventing a publisher identity.
- Treating an LLM reviewer as a substitute for independent human validation.

### Invariants

1. Preserve technical EvidenceContractOutcome values, property claims, source ranges, facts, assumptions, and certificate checks unless a separately isolated correctness defect requires a dedicated fix.
2. A presentation/ranking change must preserve the complete finding multiset and its identities, evidence outcomes, and evidence hashes.
3. A conditional finding remains unresolved. A cluster is a presentation group, not proof that all its members share one root cause.
4. Missing tools, invalid JSON, timeouts, unmapped files, and thrown analysis must never become a successful empty result.
5. Explicitly distinguish unsupported analysis, operational failure, and genuinely clean scanner output.
6. Repair application remains user-triggered and revalidates freshness. CodeQL-origin repair restrictions remain.
7. Preserve user edits, source archives, existing measurements, and sealed data. Do not use blanket reset, clean, stash, or checkout commands.
8. Use PowerShell and native Windows tools. Do not assume WSL.
9. Only one process may rebuild dist/ or out/ or run artifact-writing evaluation in a given checkout at a time.
10. Do not declare success because a gate skipped a capability, matched an old output hash, or returned exit code zero without actually exercising its target.

Routine implementation decisions within this plan should proceed without repeatedly asking the owner. Record decisions and evidence. A missing external reviewer or publishing identity does not block the local implementation.

## 5. Execution organization

Gemini may execute sequentially or use the following subagent arrangement. Start with an integrator and at most three workers. Do not create concurrent writers to the same file or run builds concurrently in a shared checkout.

| Role | Owns | Must not independently edit |
|---|---|---|
| Integrator | Baseline, task ledger, package.json, extension.ts integration points, test runs, final status and release | User's unrelated changes |
| Worker A: presentation | liveDiagnostics.ts, report vocabulary and display text, focused presentation tests | Core proof logic, shared runtime ranking, release metadata |
| Worker B: evaluation | Dataset/evaluation helpers, artifact output routing, ranking measurement, tests for those changes | Extension UI, proof thresholds, historical labels |
| Worker C: report workflow | Report model/client/host, action protocol, parity tests | package.json and extension.ts without integrator coordination |

Worker C starts after Worker A finalizes shared vocabulary. Worker B's runtime ranking extraction requires a short, serialized ownership transfer for findingRanking.ts. The integrator applies shared-file changes after reviewing the worker's patch.

Each worker handoff must contain:

~~~text
Task ID and scope:
Files changed:
Behavior before and after:
Tests actually run:
Results and explicit skips:
Evidence outcomes/identities affected:
Remaining defects or limitations:
Required integration edits:
~~~

Suggested execution order:

~~~text
P0 baseline
  -> P1 presentation and visibility
  -> P2 evaluation accounting and artifact isolation
  -> P3 runtime ranking parity and bounded measurement
  -> P4 report workflow parity
  -> P5 coherent documentation, gates, and package

P1 and the initial P2 implementation can run in parallel after P0.
P3 depends on P2.
P4 can proceed alongside P3 after P1.
P5 integrates all mandatory work.
P6 is optional research preparation; it is not a release prerequisite.
~~~

## 6. P0: establish a reviewable starting point

### P0.1 — Inventory the current checkout

Owner: integrator.

Run from D:\FYP:

~~~powershell
git status --short
git rev-parse HEAD
git log -15 --format="%h %s"
git worktree list
~~~

Read applicable AGENTS.md files if present. Compare HEAD with the planning baseline. When HEAD differs, inspect intervening diffs relevant to this plan and mark tasks already satisfied. Do not force the checkout back to the planning revision.

The review observed pre-existing edits to FINDINGS.md and README.md and untracked session notes, HTML briefing files, llm-council/, scratch_rvm_check.ts, and a copied sample file. Their presence is not permission to overwrite or commit them wholesale.

Create docs/IMPLEMENTATION_PROGRESS_2026-09-06.md. Use task rows with pending, in-progress, passed, failed, or externally-unverified. Include the starting revision and user-change inventory. Mark this plan as the implementation contract and historical plans as references.

A branch such as codex/release-coherence is appropriate if no task branch is already established. Create it from the actual current revision; never switch away from user work destructively. If using separate worktrees, keep their builds and reports local to each worktree and copy only the necessary untracked plan documents.

Acceptance:

- Every existing change is accounted for.
- The old refactor is classified as completed based on source and commits.
- No historical experiment is scheduled merely because an old checklist remains unchecked.

### P0.2 — Capture validation without replacing historical evidence

Reuse the review's same-day successful checks when inputs and environment are unchanged; otherwise refresh the affected baseline once.

Before P2 introduces output isolation, snapshot the exact bytes of these generated reports to a task-specific temporary directory:

- controlled-corpus-results.json and .md
- adjudication-results.json and .md
- reviewed-alert-ranking.context-on.json
- reviewed-alert-ranking.json
- soundness-audit.json
- repair-verification-results.json

Run necessary baseline commands from the extension directory:

~~~powershell
npm run compile
npm run accuracy:gate
node scripts/integration_test.cjs --skip-codeql
node scripts/semgrep_batch_test.cjs
node scripts/vsix_smoke_test.cjs
node scripts/dynamic_test.cjs
~~~

Capture command, cwd, timestamps, exit code, full log, and skip reason. Copy fresh outputs into the task's evidence directory, then restore only the files that this invocation generated from the exact original snapshot. If another process edits a report during the run, retain both versions and resolve that conflict; do not overwrite it blindly.

The historical verify:refactor suite checks stdout identity and a previously observed green/red set. Intentional wording changes and new tests will invalidate parts of that old snapshot. Do not repeatedly regenerate its baseline to silence regressions. Review each changed test's assertions and output, then deliberately update the refactor baseline once if appropriate, with an explanation. This is distinct from the research freeze locks, which must remain untouched.

Acceptance:

- The starting test state is documented, including skipped sanitizer execution.
- Benchmark files have their original hashes after baseline capture.
- The initial gate is not reported as a real GUI, live cloud-provider, or full CodeQL test.

## 7. P1: make presentation match the evidence

### P1.1 — Use annotation as the default live evidence mode

Files:

- package.json: vulsdetector.liveLint.evidence
- src/extension.ts: live evidence configuration fallback near the save handler
- src/liveDiagnostics.ts
- scripts/live_diagnostics_test.cjs
- scripts/integration_test.cjs and src/test/persistentLiveSave.test.ts where relevant

Steps:

1. Change the configuration default and the runtime fallback from filter to annotate.
2. Preserve filter and off as supported explicit choices.
3. Do not migrate or overwrite an existing user's explicit filter setting.
4. Preserve the behavior of off: raw scanner diagnostics.
5. In annotate mode, publish bounded-safety diagnostics as informational, unresolved as warnings, and unavailable analysis visibly. Secrets remain unaffected by evidence adjudication.
6. Explain filter narrowly: it hides live diagnostics with bounded-safety evidence; it does not prove an entire function or repository safe.
7. Keep the status summary honest: refuted diagnostics may be counted even when an explicit filter choice hides them.
8. Preserve generation checks, cancellation, cache validity, and the distinction between single-file live context and repository-scan context.

Tests:

- No stored setting: safe, unresolved, supported, and unavailable findings are all represented appropriately.
- Explicit filter: only bounded-safety diagnostics are hidden.
- Explicit off: raw findings are published.
- An unchanged scanner finding can change its evidence presentation after a source edit without leaving a stale diagnostic.
- Vulnerable -> bounded-safe -> vulnerable clears or updates the correct diagnostic, with no duplicates.

The existing persistent live-save test expects zero diagnostics on the safe version. Reconcile it deliberately: either set and restore explicit filter for that test's existing purpose, or assert informational safety diagnostics under annotate. Add separate coverage for the new default; do not weaken the test to accept any diagnostic count.

Acceptance:

- A fresh configuration no longer silently hides refuted live diagnostics.
- Explicit user preferences still work.
- The finding multiset and evidence outcomes before display are unchanged.

### P1.2 — Correct the vocabulary without changing verdicts

Files:

- src/report/evidenceVocabulary.ts
- src/report/client/findingCard.ts, overview.ts, worklist.ts, and relevant display helpers
- src/liveDiagnostics.ts
- src/reportRender.ts and legacy report text in src/extension.ts
- Display/export text where a human-facing assertion is made

Use consistent terminology:

| Technical value or situation | Preferred display |
|---|---|
| violation-supported | Violation supported |
| bounded-safety-evidenced | Safety supported within stated bounds |
| unresolved | Needs review |
| analysis-unavailable | Analysis unavailable |
| no-static-bound | No usable static bound established |
| collapsed residual section | Unresolved: no bound established or outside supported checks |

The existing wording "We found input that breaks this, and the values that do it" must not appear for every supported violation: some packs establish a type mismatch without a concrete executable witness. Likewise, "cannot overflow" is not a generic explanation for nullness, lifetime, or format properties.

Steps:

1. Centralize reusable display labels in the existing vocabulary module. Avoid another unrelated helper module.
2. Keep internal RowStatus identifiers and contract enum values stable; this is not a schema migration.
3. Make the gloss describe the checked property and expose its assumptions and scope.
4. Distinguish symbolic support from an actually executed witness. Only render witness-success language when recorded witness evidence supports it.
5. Replace universal claims such as "proven undecidable statically" with descriptions of this analyzer's limits.
6. Preserve raw technical evidence in the technical/detail view.
7. Preserve HTML escaping and CSP restrictions. Do not interpolate source text as trusted markup.

Tests should assert meaning and displayed scope for at least a buffer, a nullness, and a format-type finding. Check assumptions are visible where supplied. Do not write a large suite that merely mirrors every string literal.

Acceptance:

- The UI cannot describe all supported findings as witnessed exploits or all safety findings as overflow proofs.
- Technical IDs, contract hashes, and export outcome values are unchanged.
- Old and rebuilt panels use the same meaning for a given evidence outcome.

## 8. P2: make evaluation failures visible and outputs reproducible

This work comes before any new ranking claim.

### P2.1 — Remove silent loss in the dataset audit

Primary files:

- scripts/lib/datasetAudit.cjs
- scripts/lib/semgrepBatch.cjs
- scripts/evaluate_primevul.cjs
- scripts/evaluate_diversevul.cjs
- scripts/evaluate_secvuleval.cjs
- New focused script: scripts/dataset_audit_integrity_test.cjs

Observed problems to verify with failing tests:

- runJob1 initializes errors but does not collect parsed Semgrep errors.
- A contract exception is handled with continue, dropping the alert.
- Some source/unit mapping failures are skipped.
- Adjudication exceptions become a default uncertain result without explicit failure telemetry.

Required implementation:

1. Introduce structured accounting at the harness boundary. Each scanner-produced finding must have a terminal state: analyzed, analysis-failed, or mapping-failed. Do not silently discard it.
2. Preserve available scanner identity and location on a failed record; never invent a contract or a safety verdict for it.
3. Capture scanner exit status, startup/timeout failures, JSON/schema failures, parse errors, unreadable units, and analysis exceptions separately.
4. Use conservation assertions. For example: emitted findings = analyzed records + explicit failed records + explicitly documented exclusions. Verify any exclusion is known and counted.
5. Collect Semgrep's parsed.errors even when parsed.results is nonempty.
6. Distinguish whole-file parse failure from a partial parse warning. Record affected files and whether recovery succeeded.
7. Publish normal benchmark metrics only when the declared completeness policy passes. A lost required unit or failed adjudication makes the primary comparison invalid and exits nonzero. Write a clearly named diagnostic artifact so the failure is inspectable.
8. A fully parsed, successfully scanned unit with zero findings is legitimate. Test it. Do not use a universal "zero findings means broken scanner" rule.
9. Keep findings from partial scans available in diagnostic artifacts. Do not present a partial run as a normal zero-error accuracy result.
10. Report paired-input selection accounting for PrimeVul: source records, valid pairs, selected pairs, unmatched/rejected records, and reasons. Do not silently redefine the historical 433-pair cohort. Freeze a new selection manifest before a new comparison.

Keep the changes confined to the evaluation layer. Reuse the external harness's batch utility when compatible, but do not redesign both scanner implementations at once.

Use an additive report schema such as the following; reconcile names with existing consumers before committing it:

~~~json
{
  "schemaVersion": 2,
  "runStatus": "complete",
  "primaryMetricsValid": true,
  "accounting": {
    "selectedUnits": 2,
    "scannedUnits": 2,
    "failedUnits": 0,
    "emittedFindings": 3,
    "analyzedFindings": 3,
    "failedFindings": 0,
    "excludedFindings": 0
  },
  "failures": [],
  "limitations": [],
  "alerts": []
}
~~~

The numbers above illustrate the fields, not a fixture or an expected result. In a real report, alerts must contain the corresponding records. A failed record carries its scanner identity, failure stage, and reason but no fabricated EvidenceContract. Label metadata belongs outside the feature object passed to the ranker. Use an explicit schema version and reject unsupported versions in new comparison tools; keep historical files readable through a deliberate legacy path.

Treat required scanner failure, missing selected units, and per-finding analysis failure as invalid primary comparisons. If permitting partial-parse warnings in a descriptive diagnostic run, flag that limitation and report its affected population; do not quietly reuse the complete-run label. Test that changing the completeness policy is recorded in the run manifest.

Required cases:

- Valid JSON, results present, parse errors present.
- Process missing; process timeout; invalid JSON; valid JSON with invalid schema.
- One finding with a missing unit mapping.
- One contract computation throws.
- One ranking/adjudication computation throws.
- A clean unit with no findings.
- One half of a pair is unavailable.
- All units valid, counts reconcile, primary report permitted.

Acceptance:

- No known error path silently reduces the evaluated population.
- Incomplete runs cannot appear as successful benchmark comparisons.
- Successful runs retain all original identities and verdicts, except that previously dropped failures now appear explicitly.

### P2.2 — Route fresh results to separate run directories

Files: a small scripts/lib result-path helper plus the scripts that write the eight reports listed in P0.2 and the three dataset evaluation drivers.

Add an optional VULSDETECTOR_RESULTS_DIR output override. Resolve it to an absolute directory and propagate it to child Node processes. Preserve legacy default paths for existing commands when the override is absent.

Do not make the output override change dataset paths, labels, input scans, benchmark partitions, or archived reports read by an evaluator.

Add a lightweight verification runner, proposed scripts/verify_release_candidate.cjs, with:

~~~text
--profile=fast|full
--output-dir=<absolute path>
--run-id=<unique identifier>
~~~

The runner must:

1. Refuse to overwrite an existing run directory.
2. Execute commands sequentially in the extension cwd.
3. Record source revision, dirty-source fingerprint if applicable, command list, cwd, effective non-secret configuration, dataset/input hashes, tool versions, elapsed times, exit codes, and capability skips.
4. Retain per-command logs and generated artifacts.
5. Mark a partial/failed execution as failed rather than leaving an ordinary success manifest.
6. Keep historical evaluation/results files unchanged.
7. Distinguish command success from exercised capability. Parse or provide structured status for the existing sanitizer skip; exit zero alone is insufficient.

Use a command result status of passed, failed, or skipped, with exitCode, durationMs, logPath, and skipReason where applicable. A run may pass its mandatory gates while recording an optional capability as skipped. Its manifest must separately state whether installed-extension and visual verification were performed; those statuses determine which completion level in section 14 is allowed.

Use a small explicit input manifest instead of hashing all of D:\FYP or copying the 14 GB repository substrate. Hash source/configuration/rules involved and the particular inputs actually used.

Test output isolation with temporary fixtures, including refusal to overwrite and failure midway through a run. An invalid run directory must not cause recursive deletion or overwrite outside its intended output root.

Acceptance:

- A full gate can produce current evidence without replacing historical reports.
- Logs, reports, and the manifest identify the same source and run.
- An old artifact cannot be reused silently as the output of a failed new command.

## 9. P3: evaluate the ranking that actually ships

### P3.1 — Share runtime ranking feature construction

Primary files:

- src/findingRanking.ts
- src/unresolvedRanking.ts
- scripts/lib/datasetAudit.cjs
- scripts/evaluate_unresolved_ranking.cjs
- Existing ranking, dataset-ladder, and integration tests

Current discrepancy: datasetAudit assigns raw adjudication.score to priorityScore, while runtime blends that score with severity and other policies. The dataset records also omit engineAgreement. A missing value must not be presented as measured agreement.

Steps:

1. Extract the smallest necessary reusable ranking-feature function into findingRanking.ts, its existing domain owner. Use type-only imports where appropriate. Do not import extension.ts.
2. Make runtime and evaluation call the same implementation for priority policy and the unresolved-ranking key.
3. Where possible, adapt the dataset finding to the existing rankFindingsPure path; avoid implementing a second adjudicator. Compare the resulting evidence contracts to the pre-change baseline to catch context differences.
4. Preserve existing runtime order, bucket priority, tie handling, and all policy adjustments. Do not add a new sort tiebreaker under the guise of evaluation parity.
5. Supply real corroboration where the input has it. For a Semgrep-only dataset, record that only one engine was run; do not invent corroboration or copy an aggregate from a different finding.
6. Record effective settings, available ranking fields, baseline/new state, and source context mode. Fresh datasets generally have no meaningful Git change state; report that explicitly.
7. Mark schema/version differences. Old artifacts missing required parity fields remain readable as historical data but cannot be scored as runtime-faithful without an explicit legacy label.

Required parity fixtures:

- Different severity classes with the same adjudication score.
- A new versus existing finding where that signal is available.
- A broad syntax lead receiving the runtime policy penalty.
- Corroborating versus single-engine evidence.
- Conditional unresolved findings in both directions.
- Exact ties and original input ordering.
- Mixed evidence-outcome buckets.

Acceptance:

- Given equivalent normalized inputs, runtime and evaluator generate identical ranking fields and ordered identities.
- The feature extraction does not change evidence outcomes or source/evidence hashes.
- Bare-node imports of ranking modules do not load vscode.

### P3.2 — Make the comparison honest and inspectable

Keep two clearly labeled ranking arms:

- Current unresolved ladder.
- A counterfactual unresolved ordering by the same runtime priority score alone.

This counterfactual is not necessarily the historical extension build. Preserve the old recorded experiment as historical rather than replacing its description.

Extend evaluate_unresolved_ranking.cjs to:

1. Validate its input schema and label granularity.
2. Report population size, usable labels, exclusions, failed records, and positive count.
3. Score k = 5, 10, 20, 50 using the same finding population in both arms.
4. Record actual inspected count when k exceeds the population.
5. Report precision@k, recall@k, and the expected random-order reference. When there are no positives or no usable records, report n/a rather than fabricating zero accuracy.
6. Save ordered alert IDs and per-alert feature values so the order can be audited.
7. Preserve ties deterministically using the same input order for both arms; report substantial tie groups rather than interpreting one incidental arrangement as a robust gain.
8. Report by repository and analyzer where metadata supports it. Do not claim a repository-specific result from a globally pooled ranking.
9. Clearly distinguish function-label proxy metrics from alert-location correctness.
10. Keep vulnerable and patched twins grouped in any cohort split. Use stable dataset IDs and content hashes; never put labels or patch metadata in ranking inputs.

No statistical significance claim is required. If uncertainty estimates are added, resample independent repository/pair groups rather than pretending thousands of correlated alerts are independent.

Test metric arithmetic, empty inputs, no positives, k larger than n, malformed records, missing runtime fields, ties, and non-unresolved exclusions. The current three-alert "ladder wins" test alone is inadequate.

### P3.3 — Run one bounded measurement, without tuning

1. First validate parity on deterministic fixtures.
2. Select one previously opened dataset/cohort. Prefer the existing reviewed corpus where usable alert-level labels and source mapping exist. Otherwise use a small declared PrimeVul subset and label the result function-level proxy evidence.
3. Before scanning, record the cohort IDs, selection rule, hashes, context mode, analyzer settings, and k values. Start with at most 50 pairs or 100 reviewed records.
4. Measure once. Do not run cloud judges or repeatedly change signals to improve the result.
5. Check that identity and verdict differences are explained by P2 accounting or by explicitly declared input differences, not by accidental core changes.
6. Write a new dated report under the isolated run directory. Link it from docs/UNRESOLVED_RANKING_DESIGN.md without overwriting the earlier result.

Decision:

- Positive, flat, or negative results all satisfy this implementation task if valid and candidly reported.
- A proxy result cannot establish CVE-location ranking quality.
- Do not change the shipped ranking based on this small run. A policy change requires a separate proposal, suitable labels, and an untouched evaluation cohort.

Acceptance:

- There is one reproducible measurement of the actual ranking path.
- Its limitations are explicit.
- No performance claim exceeds the label quality or available inputs.

## 10. P4: finish the rebuilt report's essential workflow

The rebuilt panel is already implemented and default-off. Its inspected host protocol currently serves report/model and report/detail; the inspected finding card renders evidence but does not itself expose the full explain/repair action workflow. Existing command handlers live in extension.ts. Verify the current state before adding missing pieces.

### P4.1 — Inventory parity against the working legacy panel

Create docs/REPORT_PARITY.md with these rows:

| Capability | Required before making the new panel default |
|---|---|
| File and repository scan results, totals and engine/error status | Yes |
| All outcome classes reachable, including refuted and unavailable | Yes |
| Facets, whole-cluster membership, explicit collapsed counts | Yes |
| Search/filter/My changes state and accessible reset | Yes |
| Source navigation and evidence/detail expansion | Yes |
| Export of all findings with technical outcomes | Yes |
| Explain selected finding; provider failure displayed honestly | Yes |
| Inspect repair, verification status, apply, success/rollback status | Yes |
| Stale/missing certificate blocks application | Yes |
| CodeQL escalation/path presentation where configured | Yes |
| Model updates after async work and hide/reshow | Yes |
| Keyboard navigation, focus visibility, readable narrow layout | Yes |
| Existing chat, PoC, sanitizer-confirmation, or other legacy actions | Implement parity or retain an obvious supported legacy-panel route |

For each row record old behavior, new behavior, missing behavior, test, and evidence. Do not build a capability again if it already works.

If full optional-action parity would enlarge the change significantly, keep useNewReportPanel default false and document the new panel's supported scope. Completing a reliable experimental panel is a valid outcome; switching the default is conditional, not mandatory.

### P4.2 — Add a minimal typed action bridge

Likely files:

- src/report/model.ts
- src/report/host/reportPanel.ts
- src/report/client/main.ts and findingCard.ts
- src/extension.ts, integrated by the owner of shared files
- Focused report host/client tests

Implementation:

1. Extend the existing protocol with a discriminated action message, a finding ID, and a request ID. Include a current report/session identity where needed to reject messages from an obsolete scan.
2. Resolve finding IDs against the current host-side findings. Do not trust a client-supplied array index, source path, outcome, replacement text, or verification result.
3. Call the existing explain, export, deep-analysis, preview, and apply pathways through narrowly injected callbacks. Do not duplicate provider logic, repair gates, or scanner invocations in the webview.
4. The host chooses the actual current patch candidate. Apply reuses existing explicit confirmation and certificate validation; never create a generic "apply this source string" message.
5. Reject unknown IDs, duplicate/ambiguous identities, stale scan IDs, and malformed messages. Report a recoverable error rather than acting on a neighboring finding.
6. Prevent duplicate requests while an action is active. Clear progress state on success, failure, cancellation, and panel disposal.
7. Use postUpdatedModel for authoritative updates. Ensure a second report/ready gets current findings after hide/reshow.
8. Preserve filter, expanded-row, and selection state across updates when the identities remain valid.
9. Do not enable auto-explanation merely by opening a detail card.
10. Keep source and messages escaped and keep the CSP strict.

Tests:

- Reordering/filtering does not change which finding an action targets.
- A stale action after a new scan is rejected.
- A repeated click cannot apply twice.
- An unknown or ambiguous ID invokes no callback.
- An unsuccessful explanation leaves the deterministic finding visible.
- A stale certificate cannot reach successful application.
- Hide/reshow restores the updated model rather than the original model.
- All original findings remain reachable and exports remain complete.

### P4.3 — Verify actual workflow and visual behavior

Use fixtures and mocked providers for repeatability. No live cloud request is needed to test the bridge.

Run relevant existing report suites after one compile:

~~~powershell
npm run compile
npm run compile-tests
node scripts/report_model_test.cjs
node scripts/report_view_model_test.cjs
node scripts/evidence_vocabulary_test.cjs
node scripts/report_state_test.cjs
node scripts/report_virtual_list_test.cjs
node scripts/report_filter_test.cjs
node scripts/report_overview_test.cjs
node scripts/report_finding_card_test.cjs
node scripts/report_worklist_test.cjs
node scripts/report_panel_host_test.cjs
node scripts/report_bundle_test.cjs
node scripts/report_client_wiring_test.cjs
~~~

Add an integrated action-flow test at the host boundary rather than relying only on HTML substring assertions.

Then use an isolated VS Code development or installed-extension profile:

1. Open a small fixture workspace and scan a file.
2. Confirm supported, bounded-safe, unresolved, and unavailable display paths using appropriate fixtures/test doubles.
3. Open source, expand evidence, change filters, collapse/expand a mixed cluster, and export.
4. Exercise explain -> preview -> verified apply -> saved-source rescan using the established deterministic test provider/fixture mechanism where available.
5. Exercise one stale-patch rejection and one controlled post-apply failure/rollback.
6. Switch away and back to the report; confirm updates and selection remain correct.
7. Inspect at a narrow panel width and in a second VS Code theme.
8. Capture screenshots and the action results in REPORT_PARITY.md.

If Gemini has no desktop UI access, finish automated checks and record visual verification as externally-unverified. Do not fabricate screenshots or call a mocked webview test a visual pass.

Switch useNewReportPanel to true only after all required parity rows and visual checks pass. Preserve a fallback setting for the legacy panel in this release.

## 11. P5: consolidate status, validate the release, and package it

### P5.1 — Create one current implementation-status document

Create docs/CURRENT_STATE.md under the extension and link it prominently from both READMEs.

Include:

- Revision/run identity and date.
- Actual default settings and which features are experimental.
- Scan -> evidence -> review -> explain -> verify -> apply workflow.
- The six current property families and unsupported categories.
- Exact model context boundary: enclosing function, scanner/evidence material, and bounded additional context; no implication of whole-repository model understanding.
- Current tested results, historical results, and unverified claims in separate columns.
- Scanner coverage, decisive coverage, correctness evidence, ranking utility, and repair checks as separate measures.
- Every required capability skip and what would be needed to exercise it.
- The installed/released package identity and exact reproduction commands.

Update RELEASE_READINESS.md and EVIDENCE_PIPELINE_IMPLEMENTATION_STATUS.md so they point to current status and label their older measurements as historical. Do not leave claims that nullness/lifetime packs are absent when their current implementations exist.

FINDINGS.md is a research history with existing user edits. Preserve its historical figures and chronology. Add only a narrow current-state pointer or carefully integrated correction; do not rewrite it into a marketing report.

Remove dead quickstart references or replace them with verified existing fixtures. State that the new advisory safety-opinion layer remains declined. Avoid categorical claims such as universal soundness, all fixes verified at runtime, or accuracy equal to a regression-test pass rate.

Acceptance:

- Every current numerical claim points to an exact report and population.
- An unknown capability is marked unknown, not inferred from an old green gate.
- A reader can tell which UI they get on a default installation.

### P5.2 — Assemble explicit fast and full verification profiles

Use the P2 runner. Suggested profiles:

**Fast, for relevant incremental changes**

- Compile/type-aware lint and compile-tests once.
- Presentation, live-diagnostic, artifact-isolation, audit-integrity, ranking-parity, and report action suites introduced/affected by this plan.
- Existing batch-recovery tests.

**Full, once after integration**

- Existing accuracy:gate, preserving its substantive checks.
- Real Semgrep/Cppcheck integration including repair apply/rollback.
- All report suites affected by this plan.
- Dataset audit integrity and runtime-ranking parity.
- The bounded P3 evaluation, or its same-input completed artifact with verified hashes.
- Fresh package build, extraction/integrity check, and isolated installation smoke.

Optional capability checks are reported separately: full CodeQL, real persistent-worker behavior, and dynamic sanitizer execution. Do not hide skipped coverage inside a single green total.

Wire critical new tests into a documented command. semgrep_batch_test.cjs exists but was not in the inspected accuracy:gate chain; include it in the release profile without pretending it was previously part of that gate.

Avoid running the full corpus/reviewed-index gate after every wording edit. Once a phase's relevant tests pass, repeat broader checks only after integration or a change that can affect them.

Acceptance:

- A failing new critical test makes the release profile fail.
- The runner does not count zero matched tests, skipped capabilities, or missing artifacts as exercised success.
- Frozen campaign locks remain unmodified.

### P5.3 — Build and verify a current VSIX

Files:

- package.json / esbuild.js / .vscodeignore only as required
- scripts/vsix_smoke_test.cjs
- Proposed scripts/write_build_info.cjs
- Release manifest and evidence under the isolated run directory

Steps:

1. Use the package's current name/version and an output suffix containing rc and the source revision. Do not overwrite the older VSIX.
2. Record build provenance from actual release inputs. A small generated dist/build-info.json may contain revision, source/config/rules digest, and build mode. Do not include secrets or machine-local credentials.
3. If the checkout is dirty, either package only the reviewed task snapshot or record its exact source manifest. Do not label a dirty artifact as an unmodified commit.
4. Build production assets and package into the run directory.
5. Extend the VSIX smoke check beyond the host JS. Require reportClient.js, reportClient.css, build-info, the configured default rules, and the shipped CodeQL pack/query assets.
6. Compare the extracted JS/CSS/rules to the just-built inputs by hash. Checking for a couple of strings in an old bundle is insufficient.
7. Audit runtime dependencies from the extracted package, not from the developer node_modules. In particular, bmc.ts dynamically loads z3-solver while .vscodeignore excludes node_modules. Determine whether the optional runtime and its WASM/worker assets are actually shipped and loadable. Either package the required assets correctly and exercise them, or report the solver as unavailable and verify graceful fallback. Do not claim Z3 packaging works just because the development checkout does.
8. Use an isolated VS Code profile and temporary workspace for installation smoke, preserving the user's existing extension installation and settings.
9. Activate, scan a known fixture, render the report with its CSS, and check the declared defaults.
10. Write a release manifest with input hashes, source identity, tool versions, gate results, capability skips, VSIX SHA-256, and installation evidence.

Example command flow; the runner must supply a unique output path:

~~~powershell
npm run package
npx vsce package --out "<run-directory>\vulsdetector-0.1.0-rc-<revision>.vsix"
node scripts/vsix_smoke_test.cjs "<run-directory>\vulsdetector-0.1.0-rc-<revision>.vsix"
~~~

If packaging requires a tooling version or metadata decision, use the existing project toolchain where possible and document the dependency. Do not invent a license or publisher, add permissive metadata silently, or publish externally. A local release candidate can record publication prerequisites separately.

Acceptance:

- The delivered package contains the intended host and browser assets.
- It is traceable to reviewed source and passing logs.
- Optional runtime support is tested from the package or explicitly unavailable.
- The old VSIX and historical evaluation artifacts remain intact.

## 12. P6: optional research preparation, not required implementation

The repository says further human validation was closed by decision. Do not start a new labeling campaign or claim fresh independent validation under this mandatory plan.

If the owner later requests a new study, propose it separately:

- Sample current decisive verdicts by property family, including newly introduced proof paths.
- Separate a verdict-correctness study from a developer-workflow/time-saving study.
- Blind reviewers to engine outcomes and experimental arm.
- Keep author/tool roles, human roles, uncertain labels, and disagreement explicit.
- For ranking, seek alert-location labels rather than treating every alert in a vulnerable function as the CVE.
- For usability, compare the same task set under the old and rebuilt workflow with order counterbalancing.
- Freeze cohort and success criteria before implementation tuning.
- Report no improvement if that is what the study finds.

The mandatory deliverable should honestly state that fresh human correctness and usability evidence has not been collected.

## 13. Handling failures and unexpected findings

| Situation | Required response |
|---|---|
| Core verdict changes during presentation work | Stop that change, isolate the cause, restore behavior; do not adjust labels |
| A new unsafe refutation is discovered | Preserve a minimal reproducer and evidence; isolate a correctness fix with adversarial regression coverage |
| Unrelated user edits appear | Exclude them from your patch/commit; preserve them |
| Historical freeze mismatch | Report as historical/stale; do not run freeze/lock commands |
| A ranking experiment is flat or negative | Record it and finish the task; do not broaden scope to force a win |
| Scanner loses a file/batch or analysis throws | Fail the primary comparison, retain diagnostic artifacts, correct operational cause |
| Optional CodeQL, Z3, or sanitizers unavailable | Verify fallback and report the exact unexercised capability |
| GUI checks cannot be performed | Leave the panel default unchanged and mark visual/install evidence unverified |
| Refactor stdout hashes change intentionally | Review assertion coverage and diffs; adopt only the explained new baseline |
| A proposed task is already complete | Record the evidence and skip duplicate implementation |

Use small, reviewable commits when committing is part of the implementation workflow. Suggested boundaries: live visibility/vocabulary; audit accounting; isolated outputs; ranking parity; ranking report; report action bridge; parity fixes; current docs; release tooling/package evidence. Do not create artificial commits for unchanged phases.

## 14. Definition of done

Mandatory implementation is complete when:

- [ ] P0 records current source, user changes, and a credible baseline.
- [ ] P1 defaults to annotation without overriding explicit settings and uses accurate scoped wording.
- [ ] P2 accounts for all findings/failures and writes fresh evidence separately.
- [ ] P3 shares runtime ranking inputs and records one valid bounded comparison without tuning.
- [ ] P4's essential action path is verified; any remaining parity/visual gaps are explicit and the default is chosen accordingly.
- [ ] P5 provides one current status document, passing relevant gates, and a traceable fresh package.
- [ ] Every skipped capability remains visible in the final status.
- [ ] Historical measurements, sealed labels, and user files remain intact.
- [ ] The implementation handoff lists changes, evidence, limitations, and exact reproduction commands.

Distinguish these final states:

1. **Implementation verified:** automated source checks and required behavior pass.
2. **Local release candidate verified:** a newly built VSIX also passes isolated installation and required visual/workflow checks.
3. **External effectiveness validated:** requires a separate independent study and must not be inferred from states 1 or 2.

Do not say state 2 is complete when installation/visual checks were unavailable. Do not say state 3 is complete under this plan.

## 15. Final handoff format for Gemini

~~~text
Implemented revision / source snapshot:
Task statuses:
Behavioral changes:
New default settings:
Preserved behaviors:
Tests run, results, and skips:
Ranking comparison and label limitations:
Report parity and visual evidence:
Package path and SHA-256:
Historical/user files preserved:
Known limitations:
Exact commands to reproduce:
Next separately scoped work, if any:
~~~

Be candid about limits. The result should be an extension whose behavior, evidence, documentation, and package agree.
