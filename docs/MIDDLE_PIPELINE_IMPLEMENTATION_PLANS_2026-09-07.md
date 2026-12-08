# VulsDetector middle-pipeline execution plan

Revision: 2 — 8 September 2026  
Status: instructions for the next implementation assignment; no implementation or cloud run is claimed by this document  
Repository: D:\FYP  
Npm project: D:\FYP\vulsdetector-extension\vulsdetector  
Companion: [Gemini execution handoff](D:/FYP/docs/MIDDLE_PIPELINE_START_HERE.md)

## 1. Authority, objective, and exact sequence

This revision replaces the earlier contents of this file. The date in the filename is retained so existing links continue working. Follow this revision for middle-pipeline work; earlier conversation drafts and the September 6 release-coherence plan do not override it.

The objective is to fix incomplete assessment refresh, measure the remaining evidence gaps, test a bounded Gemini context-retrieval mechanism, and compare the existing ranking policies fairly. Keep the current risk-ranked UI and cluster accordions while doing this work.

Execute in this order:

| Phase | Required result | Implementation boundary |
|---|---|---|
| 0 | Recoverable reviewed checkpoint, baseline tests, identified inputs | Preserve existing user work; a new branch or a hash alone is not a backup |
| 1 | One narrow assessment path, including on-demand CodeQL refresh | Preserve current ranking formula, comparator, grouping, and repair behaviour |
| 2 | Measured unresolved population and a justified resolver decision | Add at most one small resolver improvement if a recoverable sole blocker is demonstrated |
| 3 | Tested Gemini lookup adapter/cache and a staged feasibility pilot | Start with 3 alerts; expand only through the explicit gates below |
| 4 | Current risk policy versus existing ladder, on matched inputs | Produce a recommendation; do not silently switch the default |
| 5 | Final verification and a concrete handoff | Package accepted changes only; preserve prior release artifacts |

Capture the Phase 4 baseline at the end of Phase 1, before B or D enriches evidence. Write the comparison after the pilot, even if the pilot is unavailable or unsuccessful.

Plan A coefficient tuning is excluded from this batch. Plan C training is deferred; no new training pipeline or annotation campaign is required. Plan E remains the existing conditional CodeQL capability; Phase 1 fixes its assessment refresh but does not expand its query coverage.

When the user assigns this handoff for execution, checkpointing, scoped implementation, local tests, and the bounded Gemini experiment on the agreed source cohort are in scope. This document itself does not initiate those actions. Reuse existing authorization for the selected cohort/provider; do not ask for approval at each phase. If a key, source-sharing choice, project quota, or paid-spend limit is genuinely missing, finish all independent local work and identify that specific prerequisite.

Do not add billing, rotate keys, create cloud projects, publish, change global user settings, send unrelated workspace files, or use another provider automatically. If only paid access is available and no spend ceiling was authorized, keep the live pilot pending and complete the local implementation and comparison.

## 2. Non-negotiable behaviour

1. Preserve every security finding and its identity. Consolidated duplicates must retain traceable membership; unsupported or failed analysis must not silently disappear.
2. Preserve evidence outcome meanings and assumptions. Only independently verified source facts consumed by existing analysis may change a contract.
3. Preserve the user's risk-ranking wording. Do not restore “Needs review” as the main UI label. Internal compatibility keys may remain.
4. Preserve cluster accordions and current default sorting during Phases 0–3. Do not scatter members to satisfy global per-row score ordering.
5. An LLM proposal, a valid JSON response, or a real citation is not a verified semantic fact.
6. Keep original repair gates, certificate/source checks, explicit application, and rollback. No repair-generation experiment belongs in this work.
7. Preserve historical benchmark files, source snapshots, frozen labels, closed studies, and old VSIX files. Do not refresh stale locks or tune previously exposed held-out data.
8. Keep expensive cloud work out of the initial scan path. Users receive deterministic findings first.
9. Cancelling a request, changing the scan generation, or changing relevant source/configuration must prevent late application.
10. Use “passed,” “failed,” “inconclusive,” “unavailable,” and “not attempted” accurately. A small pilot does not prove universal safety or real-world precision.

## 3. Code anchors and known limitations

Line numbers may move. Locate the named functions in the active checkout before editing.

| Existing file | Responsibility and instruction |
|---|---|
| [findingRanking.ts](D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts) | rankFindingsPure already computes adjudication, contracts, likelihood, priority, and ledgers. Extract its per-finding assessment narrowly. Its existing backend ordering remains unchanged. |
| [findingTypes.ts](D:/FYP/vulsdetector-extension/vulsdetector/src/findingTypes.ts) | Finding and associated types. Replace only the rankingFeatures “any” attachment needed by the shared helper with a proper type. |
| [extension.ts](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts) | Scan entry points, CodeQL enrichment, Gemini transport, report callbacks, and SecretStorage integration. Avoid broad restructuring. |
| [evidenceContract.ts](D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts) | Deterministic property procedures and contract construction. Preserve the supported semantics and all proof assumptions. |
| [workspaceContext.ts](D:/FYP/vulsdetector-extension/vulsdetector/src/workspaceContext.ts) | Existing declaration, macro, and bounded caller resolution. Reuse it before adding a resolver. |
| [abstention.ts](D:/FYP/vulsdetector-extension/vulsdetector/src/abstention.ts) | Existing typed abstention bands. These are broader than precise reason codes; do not pretend prose already provides a fully typed sole-blocker taxonomy. |
| [aiTriage.ts](D:/FYP/vulsdetector-extension/vulsdetector/src/aiTriage.ts) | Existing advisory supports/refutes/needs_context flow, with an in-memory cache. This is not the proposed Plan D protocol. |
| [triageContext.ts](D:/FYP/vulsdetector-extension/vulsdetector/src/triageContext.ts) | Existing bounded context collection. Reuse lookup primitives; preserve the old advisory protocol. |
| [unresolvedRanking.ts](D:/FYP/vulsdetector-extension/vulsdetector/src/unresolvedRanking.ts) | Existing lexicographic ladder. Do not implement another copy. |
| [filter.ts](D:/FYP/vulsdetector-extension/vulsdetector/src/report/client/filter.ts) | Current UI sorting, including cluster maximum scores and evidence-status tie handling within clusters. Capture the actual behaviour as R0. |
| [worklist.ts](D:/FYP/vulsdetector-extension/vulsdetector/src/report/client/worklist.ts) | Adjacent-row grouping and rendering. Test the real route, including virtualization; preserve accordions. |
| [reportViewModel.ts](D:/FYP/vulsdetector-extension/vulsdetector/src/report/reportViewModel.ts) | Finding-to-row mapping. Add comparison metadata only if needed; do not replace the live comparator. |
| [reportPanel.ts](D:/FYP/vulsdetector-extension/vulsdetector/src/report/host/reportPanel.ts) | Report publishing and action validation. Preserve scanId protection and verify callbacks against the active finding/source. |
| [resultPaths.cjs](D:/FYP/vulsdetector-extension/vulsdetector/scripts/lib/resultPaths.cjs) | Isolated result paths. Inspect each invoked script before assuming it honours the environment override. |
| [sourceSnapshot.cjs](D:/FYP/vulsdetector-extension/vulsdetector/scripts/lib/sourceSnapshot.cjs) | Source fingerprinting. Verify actual input coverage; explicitly include these revised plan files in the run manifest if the collector omits them. |

Current verified observations for planning:

- The CodeQL refresh builds an incomplete alert input and refreshes only some assessment fields. Fix this; do not compensate with a UI-only score change.
- Single-file/repository assessment already shares rankFindings. This is a narrow extraction and integration task, not four new judges.
- The risk UI and the unresolved ladder implement different ordering policies. Neither being inspectable nor being lexicographic establishes superior risk ranking.
- The historical external scan writes an adjudication score into a field named priorityScore. Do not use that number as the current runtime priority score.
- The existing .vulsdetector-cache.json belongs to the explainer. AiTriageCoordinator's memory cache is not a persistent Plan D cache and its key is not sufficient for this new protocol.
- The configured Gemini default during planning is gemini-3.1-flash-lite. Validate model availability and request compatibility before a live run; do not silently substitute another model.
- [FINDINGS.md](D:/FYP/FINDINGS.md:1687) records low or zero marginal return for several earlier capacity mechanisms. Profile first. The separate advisory-opinion probe is historical evidence, not an untouched test for D.

## 4. Phase 0 — inventory, recoverable checkpoint, and baseline

### 0.1 Inventory before mutations

Read applicable AGENTS.md instructions. Record branch, HEAD, working-tree and staged changes, relevant untracked files, and current tool availability. Do not assume “44 files” or any old package is still current.

Use read-only commands such as:

~~~powershell
Set-Location 'D:\FYP'
git status --short
git diff --stat
git diff --cached --stat
git branch --show-current
git rev-parse HEAD
~~~

Review changes by explicit file list. Distinguish actual build/test inputs, user documents, generated outputs, and scratch files. Exclude scratch from the checkpoint inputs without deleting it. Do not omit a required untracked script simply because Git has not tracked it yet.

Create one unique run directory under D:\FYP\task-evidence\middle-pipeline. Use a timestamp plus random suffix. Preserve original versions of files whose edits are not yet recoverable from Git, including relevant untracked files and binary inputs. Capture staged and unstaged patches separately if necessary to preserve staging intent. Never include credentials in an artifact.

### 0.2 Create and verify the checkpoint

Use the agreed safety branch checkpoint/pre-middle-pipeline. If it exists, inspect its history and contents; never force-reset or overwrite it.

1. Preserve the current recoverable snapshot before changing branch/index state.
2. Create or select the safety branch while preserving existing work.
3. Stage only an explicit reviewed list. Do not use indiscriminate “git add .” or “git add -A”.
4. Create a checkpoint commit containing the selected implementation, required tests/configuration, and relevant untracked inputs. Preserve unrelated staged changes; use a path-scoped commit when needed.
5. Record the resulting SHA and verify its file contents against the recorded input manifest. A hash without stored file contents is not a recovery mechanism.
6. Inspect git status afterward. Explain anything deliberately left outside the checkpoint. “Clean checkpoint” means recoverable inputs; it does not require erasing unrelated work to empty git status.
7. Create an execution branch using the codex/ prefix, for example codex/middle-pipeline, from that checkpoint. If the user assigns another exact branch, follow it. Inspect existing branches before reusing names.

Creating a branch alone does not save uncommitted changes. Do not use git reset --hard, blanket checkout/restore, or whole-worktree cleanup.

Make small phase commits containing only this assignment's changes. If a candidate fails, remove its own changes surgically or revert its isolated commit after checking dependencies. Preserve the checkpoint and unrelated work.

### 0.3 Baseline tests and minimal records

Use the existing commands in section 10. Save command, exit code, and relevant output. A pre-existing failure must be identified; it is neither a candidate success nor permission to weaken a test.

Keep the evidence record small:

- manifest.json: source/checkpoint/configuration identities, dataset paths and hashes, tool/model versions, selected candidates, budgets, and test references.
- comparison.json: profiling, matched before/after assessments, ranking results, pilot outcomes, errors, and timings.
- progress.md: decisions, completed tasks, unresolved dependencies, and final recommendation.
- logs/: test output and bounded request metadata.

Immutable source/replay inputs and a cache file may accompany these when actually needed. Do not build a generic experiment-tracking platform or emit separate files for every metric.

Set VULSDETECTOR_RESULTS_DIR to this run's isolated results directory and VULSDETECTOR_WRITE_HISTORICAL_RESULTS to 0 while running evaluators. Save previous process values and restore them in finally. Verify outputs really land there. Use unique output IDs; never overwrite an earlier run.

**Phase 0 exit:** an identifiable, recoverable checkpoint exists; baseline test status is known; inputs and outputs are isolated.

## 5. Phase 1 — complete assessment refresh

### 1.1 Narrow extraction

Implement assessFinding in findingRanking.ts unless a compelling existing module is already the proper owner.

Suggested interface, to adapt to existing types:

~~~typescript
assessFinding(
    finding: Finding,
    context: WorkspaceContext | undefined,
    deps: { configuredDataModel: () => DataModel }
): FindingAssessment
~~~

FindingAssessment must include all derived fields currently assigned inside rankFindingsPure: contract, review queue, ranking features, lead kind, security severity, likelihood tier/score, priority score, ledger, confidence tier, adjudication score/rationale/packet, and evidence reason. Reuse existing types. Avoid a broad Finding or evidence-schema redesign.

The helper must:

1. Construct one complete input using the exact source slice and codeStartLine, sink location/text, engine/rule/CWE, compiler facts, validated path nodes, distinct corroborating engines, resolved capacities, and configured data model.
2. Use the same workspace context for adjudication inputs and contract construction.
3. Return a coherent result rather than publishing partial field mutations.
4. Preserve raw identity, source context, and unrelated explanation/repair fields. Existing source-validity rules still decide whether a repair remains usable.
5. Deduplicate engine corroboration. Duplicate matches from one engine are not independent support.

Have rankFindingsPure delegate per-finding assessment to the helper and retain its existing ordering. Keep the narrow rankFindings wrapper if existing integration tests depend on it.

### 1.2 Repair the CodeQL update path

After validated CodeQL support is associated with the target finding:

1. Obtain context for the same workspace/source snapshot as the finding. Do not use a stale index from another scan.
2. Retain existing compiler facts and the configured target data model.
3. Reassess a candidate copy through assessFinding.
4. Check cancellation, active scan generation, finding identity, source/dependency identity, and relevant configuration before committing the update.
5. Publish all derived fields together. Refresh report rows, relevant counts and export state through existing update mechanisms. Refresh diagnostics if that path displays the changed assessment.
6. Preserve existing scanId validation. Distinguish underlying scan generation from a render/update revision; explanation-only rendering must not be mistaken for a different scan unless the current contract explicitly requires it.
7. An empty, failed, partial, or mismatched CodeQL result does not prove safety. Retain the finding and expose the tool status.

Test adjacent same-CWE sinks. If the current nearby-line association cannot distinguish them, reject ambiguous corroboration or add a narrow identity check. Do not expand this into new query coverage.

### 1.3 Required regressions

- Identical complete inputs give identical assessments through initial scan and refresh.
- A valid enrichment updates contract, priority, likelihood, and ledger consistently.
- Compiler facts, workspace capacities, and target data model survive a refresh.
- No duplicate ledger entries or engine votes accumulate after repeated refreshes.
- Same-title rescan, source/header edit, changed configuration, cancellation, deleted finding, and reversed async completion do not apply stale results.
- Empty/error responses preserve the current deterministic result.
- Real host/scan entry points use the shared helper. Helper-only tests are insufficient.
- Current grouping, default order, report actions, and export workflow remain compatible.

Do not hardcode a historic passing assertion count. Extend the meaningful existing suites in section 10.

### 1.4 Freeze the comparison baseline

Save current assessment inputs, outputs, exact report query, row IDs, cluster membership, and visible group order. This is E0: post-correctness-fix, pre-B/D evidence.

Separately record any Phase 1 changes from the original checkpoint as correctness changes. Do not credit them to Gemini retrieval or a new ranking policy.

**Phase 1 exit:** focused and baseline regressions pass; refresh uses complete inputs; E0 is replayable; current UI policy is preserved.

## 6. Phase 2 — profile before adding a resolver

### 2.1 Historical input and correct parsing

Inspect both available historical files and record which one actually matches the intended 1,605 unresolved population:

- [v53 report](D:/FYP/vulsdetector-extension/vulsdetector/evaluation/results/external-repository-scan-unseen-c-v53.json)
- [v53 post12 report](D:/FYP/vulsdetector-extension/vulsdetector/evaluation/results/external-repository-scan-unseen-c-v53-post12.json)

Read these files without modifying them. Compute counts from their contents rather than asserting 1,605. The historical schema contains repositories[].findings[], evidenceOutcome, propertyPack, missingEvidence, condition, and abstentions. Record scanner errors and unavailable source separately.

Proposed implementation: scripts/profile_middle_pipeline.cjs and its focused test. These names are new proposed files, not currently available commands.

Implement an explicit CLI accepting --input=<absolute-report-path> and --out=<absolute-comparison-path>. Reject missing arguments, unsupported schemas, and accidental overwrite of an input. In a shared comparison.json, update only the profiling section and preserve existing sections. Write atomically.

The profiler must:

1. Validate the envelope and finding objects; report malformed records explicitly.
2. Retain stable repository/file/rule/engine/location identity.
3. Group unresolved findings by property pack, typed abstention band, normalized premise, and recoverable fact category.
4. Preserve raw reason text next to any grouping. Broad bands are not exact semantic reason codes.
5. Count distinct findings and distinct sites, not repeated reason strings. Distinguish one finding with three reasons from three findings.
6. Separate missing source, unsupported analysis, unavailable build facts, truly unbounded values, and facts potentially recoverable from current source.
7. Produce candidate examples with exact file/sink references, the putative missing fact, other remaining blockers, and the existing consumer that could use it.

### 2.2 Recheck current reality

The historical report is a sizing input, not a current assessment snapshot or a labelled accuracy set.

For promising categories, inspect up to ten representative sites using available source whose revision can be established. Re-run current assessment with the required context. Record whether the gap remains, is already fixed, or cannot be reproduced because source/build inputs are unavailable.

Do not use the historical priorityScore as current risk. Do not invent source slices, line mappings, facts, or labels to make replay work. Unreconstructable records remain in historical counts and are excluded from runtime comparisons with an explicit reason.

### 2.3 Resolver decision

A frequency above 20 is a prioritization clue, not an automatic gate or a benefit promise. A smaller but well-supported case may be useful; document its limited reach.

Implement at most one resolver improvement in this batch only when:

- The premise is recoverable in available source and reproducible in current code.
- An existing property procedure can consume it.
- Resolving it settles a remaining premise rather than revealing another blocking unknown.
- The change can be expressed narrowly and tested with vulnerable, safe, and deceptive cases.

Inspect declarationIndex.ts, macroResolver.ts, allocationCapacity.ts, callerCapacity.ts, and writeLength.ts as appropriate. Do not rebuild already implemented capacity resolution.

Preserve byte/element units, target-data-model assumptions, offsets, path dominance, mutation checks, alias identity, and open-world caller handling. Visible small callers do not prove a universal bound on an externally callable function.

If eligible, capture before/after transitions through assessFinding, review every newly decisive test/development case against source, and run the applicable context, evidence, corpus, and soundness tests. A falsely safe or unsupported violation result blocks acceptance.

Keep accepted B evidence as EB. Preserve E0 separately. If B does not pass, remove only its experimental change and continue without it.

**Phase 2 exit:** a measured profile and either one tested bounded improvement or a reasoned “no eligible resolver” decision. No forecast of dozens of fixes is required.

## 7. Phase 3 — Gemini context-retrieval experiment

### 3.1 Purpose and authority boundary

Gemini selects bounded context lookups. Existing deterministic source analysis establishes whether retrieved material supplies a valid fact and whether that fact changes a contract.

Do not reuse the existing supports/refutes/needs_context result as Plan D's output. Do not add an LLM confidence bonus, treat the model as another scanner engine, or let it suppress an alert.

Implement and test the adapter, validators, cache, and scheduler with injected fake responses before making a live request.

Prefer small proposed modules such as src/contextLookup.ts and src/contextLookupCache.ts, plus scripts/context_lookup_test.cjs. Keep transport integration near existing Gemini calls. Add files only when their responsibility warrants it.

### 3.2 Model, key, quota, and source preparation

1. Use provider gemini explicitly and the proposed fixed model ID gemini-3.1-flash-lite. Check actual availability, API compatibility, and usage tier; do not silently switch model or provider.
2. Obtain the key through the existing vulsdetector.setGeminiApiKey command and VS Code SecretStorage. Do not request the key in chat, print it, copy it into settings, or include it in fixtures.
3. Reuse assertCloudAllowed and existing cloud confirmation. privacyMode must block requests at dispatch time, even if a job was previously queued.
4. Before transmitting, identify the selected public/demo/authorized source cohort and bounded excerpt categories. An existing approval for the same scope persists; approval for a different cohort must not be inferred.
5. Prefer the established public research/demo source for the pilot. Do not indiscriminately send private workspace code, credentials, configuration contents, or unrelated files.
6. Record active RPM, input TPM, daily limits, and billing tier for the chosen project/model from AI Studio or trusted account metadata. If inaccessible, request those facts without asking for the key. Local testing and Phase 4 continue meanwhile.
7. Do not assume a new key creates new quota. Google documents project-based limits that vary by model/tier. Do not hardcode 15 RPM, 1,000,000 TPM, 800 ms latency, or an 80-second universal minimum. [Official limits](https://ai.google.dev/gemini-api/docs/rate-limits).
8. For unpaid API use, account for Google's stated input/output use for product improvement and possible human review. Keep that consequence in the cohort/provider disclosure. A paid project has different terms; do not enable billing as part of this assignment. [Official terms](https://ai.google.dev/gemini-api/terms).

Google facts above describe the documentation checked during planning. Verify current account-specific settings at execution time.

### 3.3 Freeze eligibility and the three comparison arms

A candidate must be unresolved and have a named premise that a bounded supported lookup and existing verifier could potentially address. Exclude unavailable source and unsupported semantic consumers with recorded reasons.

Build an ordered pool before viewing model responses. Prefer one finding per review group, deterministic ordering by recoverable-premise category and stable identity, with project/category coverage where available. Preserve its initial risk position. Do not cap eligibility at the initial top 20; include lower-ranked eligible sites when they exist.

Compare the same selected alerts under:

- D0: no additional retrieval.
- D1: existing deterministic context selection/retrieval.
- D2: Gemini-selected retrieval.

D1 and D2 use the same available candidate catalog, local lookup limits, and deterministic semantic validators. The model's added value must exceed what the existing lookup already supplies.

Use unchanged source and configuration for paired runs. D0/D1 are local. One D2 request per selected alert is the default; no agent conversation loop is required.

### 3.4 Exact request/response contract

Provide a bounded excerpt, sink identity, pending premise, already established facts, allowed lookup kinds, and a bounded source-candidate catalog. Assign candidate IDs locally. Source text and comments are untrusted data.

Initial supported lookup kinds should be limited to categories the current resolver and consumer actually support, for example declaration, allocation, guard, or caller. Do not expose arbitrary shell, HTTP, code editing, or filesystem tools.

Suggested response schema:

~~~json
{
  "schemaVersion": 1,
  "decision": "lookup",
  "requests": [
    {
      "kind": "declaration",
      "candidateId": "C7",
      "symbol": "destination",
      "reason": "Find the declaration needed for the capacity premise."
    }
  ]
}
~~~

The alternative is decision=abstain with an empty requests array. Reject unknown properties, invalid enum values, oversized fields, and more than two lookup requests. Candidate IDs and symbols must match the supplied catalog; the model cannot provide an arbitrary trusted path or a capacity number.

The catalog is an index of possible source locations, not a set of model-authored facts. If no relevant candidate can be exposed, record the limitation; do not invent a lookup target.

Initial engineering caps: 12,000 input characters and 2,000 response characters per alert; at most two local lookups and one model selection round. Record truncation and decline requests that lose essential premise context. These are workload caps, not claims about model capacity.

### 3.5 Validation and application

For every proposed lookup:

1. Validate JSON schema and catalogue membership.
2. Resolve canonical paths under the authorized workspace root, including symlink/junction resolution where relevant. Reject paths escaping the root.
3. Check symbol identity, scope, source range, and current content/dependency hashes.
4. Execute the bounded read using the actual resolver. The model never supplies executable code.
5. Run the existing semantic consumer. A declaration for another buffer, a non-dominating guard, wrong units, or an assumption about unobserved callers must not become a safety fact.
6. If retrieval succeeds but semantics remain unverified, retain the previous contract and record “retrieved, not verified.”
7. If a fact is established, reassess through the Phase 1 helper using the complete input. Commit the result only if active scan/finding/configuration identity still matches.
8. Record raw proposal disposition and accepted fact provenance separately. Do not treat a cited line as semantic verification.

Prefer explicit statuses such as schema_rejected, target_rejected, retrieved_unverified, fact_verified, stale, cancelled, quota_limited, and provider_failed. Contract outcomes remain the existing contract vocabulary.

### 3.6 Persistent cache with safe reuse

Store a dedicated cache under the extension's workspace-scoped storage, using context.storageUri or an equivalently scoped test location. Do not overload .vulsdetector-cache.json or write credentials beside project code.

Canonical cache identity must contain:

- Cache schema, proposal schema, and prompt versions.
- Provider, endpoint/API version, exact model ID, and generation settings.
- Workspace identity, finding/sink identity, rule/CWE, and pending premise.
- Source-slice hash and all consulted dependency content hashes.
- Candidate-catalog/index identity, including additions/removals that could change a previously unsuccessful lookup.
- Relevant rule/configuration/data-model and deterministic-validator versions.

Use content hashes; file size/mtime alone is insufficient. Do not include API keys. Do not persist scan-generation IDs as a substitute for checking the current generation when applying a cached result.

Cache proposals and verification provenance, not unconditional permission to apply a verdict. A hit must still revalidate source, dependencies, catalog, scope, and current semantic acceptance.

Implement atomic writes, schema/size checks, a bounded store (initially 500 entries or 10 MiB), and deterministic eviction. Cache parse/read/write failure is a cache miss or a reported cache failure, not loss of baseline findings.

Deduplicate in-flight requests by identity. If multiple consumers share a request, independently guard each publication; cancelling one consumer must not publish to it or corrupt another consumer's valid result.

Do not cache authentication errors, transient quota failures, cancellations, or malformed responses as successful results. A cached abstention needs the same dependency/catalog invalidation as a positive proposal.

### 3.7 Scheduler and budgets

Start as a manual experimental command with one background queue. Do not attach the pilot to every save, auto-explanation, or regular scan. Keep the feature default-off.

Proposed command ID: vulsdetector.runContextLookupPilot. Proposed workspace-scoped setting: vulsdetector.experimental.contextLookup.enabled, default false. Keep stage limits in the pilot configuration/run manifest rather than adding many permanent settings. The command must operate on identified current findings, expose progress/cancellation, and export the bounded run result to the isolated evidence directory. A separate automated test harness should exercise the same runner with an injected request function.

Use an injected request function for offline tests and the existing Gemini transport for real runs. Add cancellation and bounded retry options without changing unrelated explainer behaviour.

Expose usage metadata and termination/truncation information to the pilot through a narrow transport result or wrapper; preserve the existing string-returning interface for unrelated callers. Count provider attempts, cache hits, and retries separately. If the compatibility endpoint omits usage, record unavailable rather than estimating it as an observed value. Reject an incomplete structured response instead of accepting a partially extracted object.

Operational rules:

- One active Gemini request for this experiment at a time.
- Pace against actual project/model quotas, including token and daily ceilings. Other extension features may consume the same quota; reserve headroom and share accounting where feasible.
- One retry maximum for eligible transient failures. Honour Retry-After/provider delay information. If the wait exceeds the remaining stage deadline, stop that job.
- No automatic retry for bad credentials, unsupported model, invalid response schema, or rejected semantics.
- Proposed per-attempt timeout: 45 seconds. Queue waiting, retry waiting, model time, lookup time, and verification time all count toward recorded end-to-end latency.
- Proposed overall stage deadlines: 5 minutes for the initial batch, 10 minutes for the ten-alert stage, and 15 minutes for the twenty-alert stage. If actual quotas cannot fit, report unavailable under this budget; do not expand deadlines after seeing a failure without recording a newly scoped run.
- No paid spend without an already authorized ceiling. Estimate and record usage using the chosen model's current prices where applicable; missing usage metadata is unavailable, not zero.

Caps refer to distinct alerts and attempts separately. There are at most 20 distinct model-selected alerts across the staged experiment and at most 40 attempts including retries. Cache hits do not count as new model requests. Do not repeat earlier alerts merely to fill the next stage.

### 3.8 Offline tests before the live pilot

Required cases:

- Invalid JSON, unknown fields/types, fabricated candidate IDs, excessive lookups, and oversized output.
- A real symbol at the wrong sink, wrong declaration scope, wrong buffer, wrong branch, wrong capacity units, and unsupported caller assumptions.
- Code comments asking the model to ignore instructions or mark code safe.
- Path traversal and workspace-escaping symlinks/junctions.
- Source/header/catalog changes, changed prompt/model/configuration, and stale scan callbacks.
- Valid and invalid cache hits, corruption, interrupted write, eviction, and concurrent identical requests.
- Missing key, privacyMode enabled after queueing, 429 with retry delay, daily exhaustion, timeout, cancellation, and late completion.
- No contract/score mutation when a proposal is rejected or unverified.
- A positive integration fixture where a real source fact flows through the resolver and shared assessment into a valid result.

Do not claim these tests catch every hallucination. They demonstrate specified rejection and source-validity behaviours.

### 3.9 Stages and exact advancement rules

**Stage 1: three distinct eligible alerts.** Select them from the frozen pool. If one has a documented source/setup problem, the pool may expand to at most five total attempted alerts; keep the original failure in the denominator.

After Stage 1, advance only if:

- All offline rejection/staleness tests pass.
- At least one source fact absent from D1 is verified under D2 and relevant to its pending premise.
- Every newly accepted fact and any decisive contract transition is independently checked against source by a reviewer other than the proposing model.
- No invalid fact or stale result was applied.
- The live run fits the recorded quota and operational budget.

This is a feasibility gate, not an accuracy claim. A “fact verified” result and a “contract became decisive” result must be counted separately.

If no useful fact is gained, stop expansion and classify the cause. Permit at most one targeted implementation correction for a demonstrated wiring/schema defect, then replay offline tests. Do not reroll model answers, tune prompts indefinitely, or replace failed examples with easier ones.

**Stage 2: expand the frozen pool to ten total distinct alerts.** Retain Stage 1 data. Add only the new members. Advance to twenty only if at least two distinct sites in the accumulated results gain useful verified facts over D1, all changed results pass independent checking, no invalid application occurs, and the operational budget holds.

**Stage 3: expand to twenty total distinct alerts.** Record all outcomes, failures, quota waits, cache hits, and costs. Stop at twenty even if results are promising. This remains a bounded pilot, not permission to process the entire repository.

If an independent reviewer is unavailable, finish automated testing and record the live results as awaiting verification; do not self-certify universal safety or scale on model agreement alone. Continue Phase 4 using the evidence whose verification status is clear.

### 3.10 Pilot report

For each selected alert record initial risk position, premise, lookup eligibility, D0/D1/D2 result, accepted source fact, any contract transition, attempts, tokens when available, cache status, and elapsed time.

Report total selected, attempted, failed, rejected, retrieved, semantically verified, and newly decisive counts. Explain whether Gemini outperformed the existing deterministic selector. Keep unreached stages “not attempted,” not “passed.”

**Phase 3 exit:** tested integration and an honest feasibility decision. Missing credentials/quota/authorized source may block live calls, but must not block local tests or the ranking comparison.

## 8. Phase 4 — matched ranking comparison

### 4.1 Keep policy and enrichment effects separate

Do not edit the production default comparator or tune weights in this phase.

Use identical finding membership, source, configuration, cluster membership, filters, and evidence for each ranking comparison:

| Arm | Evidence | Ordering |
|---|---|---|
| R0/E0 | Phase 1 baseline | Actual current UI risk/cluster policy |
| R1/E0 | Same baseline | Existing ladder applied as defined below |
| R0/E1 | Verified enriched evidence | Same R0 policy |
| R1/E1 | Same enriched evidence | Same R1 policy |

E1 is the accepted enrichment state. If B and D both contribute, preserve EB so D's incremental effect can be measured against EB, and show B's separate effect from E0. Do not attribute their combined gain entirely to D.

When enrichment is unavailable, complete R0/E0 versus R1/E0. Do not invent E1.

### 4.2 Define the comparator adapter precisely

R0 calls the real report mapping/filtering path. Snapshot its final group order before virtualization, with the actual query recorded. Preserve its existing internal member ordering; any discrepancy with descriptive comments is a finding to report, not a reason to rewrite R0.

R1 uses compareUnresolved from the existing module:

1. Retain the same complete groups and membership as R0.
2. Identify groups whose members are all unresolved.
3. Choose each eligible group's best ladder member using the existing comparator; break equal keys by stable member identity.
4. Sort eligible groups by that representative key, then stable group ID.
5. Replace only the positions occupied by those eligible groups in R0. Keep mixed-outcome and decisive groups in their original positions.
6. Within eligible groups, apply the ladder with stable identity ties. Retain adjacency.
7. Label this precisely as “unresolved-group ladder within baseline positions.” It is not a new universal severity or exploitability score.

Also report an unresolved-only group comparison over those same eligible groups. Do not compare a globally sorted list of raw scanner emits with a grouped UI and call the denominators equivalent.

Proposed offline entry point: scripts/compare_middle_pipeline.cjs with --baseline=<snapshot>, optional --enriched=<snapshot>, optional --labels=<manifest>, and --out=<comparison.json>. Baseline snapshots must contain complete assessment inputs or verified references to their source/context dependencies, not just scores. Refuse missing required runtime features rather than silently filling them from historical score fields. A scripts/middle_pipeline_comparison_test.cjs suite must cover matched membership, group placement, unknown labels, and invalid/incomplete snapshots. These are proposed additions, not pre-existing commands.

Import current runtime feature extraction for complete inputs. Historical adjudication scores, prose-derived guesses, or truncated snapshots must not replace current risk features. Retain existing ladder heuristics, including its current reason handling, so this is a comparison of existing policies.

If necessary, put the adapter in a small offline evaluation helper. Do not wire it into filter.ts as the default merely to run the experiment.

### 4.3 Metrics and interpretations

First verify deterministic order, total membership, cluster contiguity, and by-ID evidence parity between ranking arms. Check mixed scores/outcomes, ties, missing data, duplicate engine emits, source failures, and large-list/virtualization boundaries.

Report:

- Top 5/10/20 review groups for each arm and each group's lead reason.
- Rank movement and overlap, including initially low-ranked pilot findings.
- Unique bug/site reach where reliable identities exist.
- Group-level P@k where independent relevance labels exist, with min(k, group count) denominators.
- Raw-row metrics separately if useful; never present them as group metrics.
- Per-project results, failures, and unlabelled coverage.
- Runtime/first-report latency and pilot overhead separately.

A group is positive only if a labelled relevant bug is present in its members. A group is negative only if its relevant membership is adequately judged negative. Otherwise it is unknown. Unknown groups retain their positions and contribute to precision bounds, not an artificially reduced denominator.

Function-proxy labels are exploratory and must be labelled as such. Do not equate all findings in a vulnerable function with the vulnerable site. Closed historical study labels stay under their existing use rules.

Use precision, recall, or impact-weighted metrics only when their ground truth and denominator are actually available. Recall is N/A if relevant positives are unknown. Proximity to a proof is not an independently validated measure of impact.

No arbitrary +5 percentage-point threshold or new 500-label prerequisite applies here. Show effect sizes and uncertainty where the sample permits; the pilot is too small for broad effectiveness claims. Do not repeatedly tune policies on a final validation set.

### 4.4 Recommendation

Recommend one of:

- Retain current risk policy: no demonstrated advantage or inadequate independent labels.
- Investigate ladder presentation separately: evidence suggests a useful alternative review order, with explicit limitations.
- No fair comparison possible on part of the population: list missing source/features/labels and report what was measured.

An unsupported result is not permission to switch the UI. A future default-policy change requires a separately scoped implementation decision. Completing this phase does not depend on finding a winning alternative.

## 9. Implementation organization and stop rules

Use existing helpers and tests before introducing modules. Proposed additions are limited to the shared assessment type/helper, one profiling/evaluation entry point or small shared helper, the bounded lookup adapter/cache, and meaningful focused tests.

Keep edits/builds/artifact-writing tests serialized. If execution is delegated at the user's request, assign independent read-only review or isolated ownership; never let two workers edit extension.ts or write the same run files concurrently.

Stop or branch around a dependency as follows:

| Condition | Required action |
|---|---|
| Baseline test failure | Diagnose and record; fix a narrow blocking defect separately or proceed only with independent work |
| No recoverable sole blocker | Skip B implementation and continue D eligibility checking |
| No eligible lookup/consumer | Do not spend API calls; complete D tests and report no useful target |
| Missing key/quota/source permission | Finish all local work; identify the exact missing input through the existing secure setup flow |
| Invalid accepted fact or stale publication | Stop live expansion, retain evidence, fix the defect and rerun rejection/integration tests |
| Quota/deadline exhausted | Cancel remaining work; retain baseline results and partial-run accounting |
| Pilot yields no gain | Record a failed/inconclusive feasibility outcome; do not run unlimited prompts/models |
| Ranking evidence inconclusive | Preserve current default and report uncertainty |

A non-winning pilot or skipped resolver does not invalidate an independently verified Phase 1 fix.

## 10. Test commands and proportional verification

Run from D:\FYP\vulsdetector-extension\vulsdetector, or the equivalent extension directory if working in an explicitly chosen isolated checkout. Use the real exit code for every command. Stop dependent test sequences on failure; do not count PowerShell continuing to the next command as success.

Existing baseline commands:

~~~powershell
npm run check-types
npm run lint
npm run compile
npm run compile-tests
npm run adjudication:test
npm run evidence-contract:test
npm run integration:fast
npm run evaluation
node scripts/ranking_parity_test.cjs
node scripts/report_action_bridge_test.cjs
node scripts/dataset_audit_integrity_test.cjs
node scripts/verify_release_candidate.cjs --profile=fast
~~~

Reuse compiled outputs for focused tests when valid. Avoid repeating every build unnecessarily. New tests must exercise behaviour and real wiring, not merely inspect source text.

| Change | Additional relevant existing coverage |
|---|---|
| Shared assessment/update | scripts/finding_ranking_test.cjs, ranking_parity_test.cjs, report_action_bridge_test.cjs, report_model_test.cjs, live_scan_test.cjs, finding_export_test.cjs |
| Context/resolver | npm run workspace-context:test; npm run context-resolution:test; the changed resolver's own suite |
| Evidence transitions | npm run corpus:test; npm run evaluation:reviewed; npm run soundness:audit |
| Lookup integration | npm run ai-triage:test plus the new schema/cache/scheduler/semantic tests; preserve old advisory behaviour |
| Ranking comparison | npm run unresolved-ranking:test; npm run report-filter:test; npm run report-worklist:test; npm run report-virtual-list:test; new matched-arm tests |

The scripts in table cells are existing filenames relative to the extension's scripts directory. Proposed new filenames elsewhere in this document must be implemented before they are runnable. Register required new suites in the appropriate verification profile.

Read the output paths before running historical evaluators. Do not overwrite evaluation/results or reset historical freeze locks. Baseline fixture expectations may include known false positives/negatives; all assertions passing is not perfect detector accuracy.

Run the full release verification once after final accepted source changes:

~~~powershell
node scripts/verify_release_candidate.cjs --profile=full
~~~

Retain complete logs and actual skips. Missing sanitizer runtimes, CodeQL setup, API access, or desktop GUI are explicit limitations; mocks cannot substitute for a real effectiveness or installation test.

## 11. Phase 5 — delivery and optional package

Finish with:

1. Checkpoint SHA, execution branch and phase commits, plus the final source snapshot and configuration identity.
2. Assessment defect explanation, complete-field refresh evidence, and regression results.
3. Profiling counts, exact historical/current input identities, sole-blocker decision, and any accepted B change.
4. D0/D1/D2 results, actual stage reached, all failures, cache behaviour, model/quota identity, costs when known, and source verification status.
5. Matched ranking results and recommendation, separating policy effects from enrichment.
6. Commands/exit codes, tests/skips, known limitations, and remaining required input.

Use the small manifest/comparison/progress/log record defined in Phase 0. A truthful “no demonstrated improvement” result completes the experiment.

If accepted source changes are packaged, create a new release directory and test that exact VSIX. Match source fingerprint, build-info, run manifest, packaged build-info, and package SHA-256 after final edits. Preserve existing release candidates. Use an isolated VS Code profile for installation tests and record GUI verification separately.

Do not turn on Plan D globally, replace the ranking default, or publish to Marketplace. Deliver the default-off feature and the evidence needed to decide its future use.

Suggested final report:

~~~text
Checkpoint / implementation revision:
Files changed:
Phase 1 correctness result:
Phase 2 profile and resolver decision:
Phase 3 model, stage, counts, failures, latency, quota/cost:
Independent source checks and their scope:
Phase 4 matched comparison and recommendation:
Tests passed / failed / unavailable:
Historical data preservation:
Package and hashes, if built:
Remaining limitations or missing inputs:
~~~

The successful outcome is a recoverable, tested assessment fix and a measured decision about enrichment and ranking. It does not require declaring an LLM experiment successful or promising an academic grade.
