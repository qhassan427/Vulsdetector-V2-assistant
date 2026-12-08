# VulsDetector review and improvement plan - run 2

Assessment date: 2026-10-03. Scope: current working source, isolated extension-host UI, disposable adversarial probes. This is an assessment, not an implementation. Run 1 remains unchanged at [original review](D:/FYP/docs/extension-review-2026-10-03.md).

## Evidence and boundaries

Two Luna agents were dispatched with `gpt-6-luna` and `max` reasoning effort: one owned screen control; one independently examined scanning/state. One `gpt-6.1-sol` agent reviewed repair/provider boundaries with high effort. Root reviewed and integrated their evidence.

Fresh TypeScript compilation and 33 existing test suites passed (34 records including compilation). Seven suites were added to the run 1 selection. All 12 run 1 adversarial probes reproduced against the fresh output. Passing tests therefore do not establish that the identified gaps are covered. See [validation](D:/FYP/task-evidence/extension-review-run2-2026-10-03/validation.json), [rechecked probes](D:/FYP/task-evidence/extension-review-run2-2026-10-03/adversarial-probes.json), and [root probes](D:/FYP/task-evidence/extension-review-run2-2026-10-03/root-probes.json).

At run 2 admission, the source/rules/package inputs represented in run 1's hash manifest matched. This is a second investigation of the same implementation, not evidence of improvements having been implemented between runs. The separate esbuild input was also captured for before/after checks. Pre-existing uncommitted user changes were preserved.

Probes exercised actual functions or extracted actual command callbacks with controlled dependencies. No production repair was applied, no user hook was installed, and no cloud/model request was made. Hook execution occurred in a disposable Git repository using Git Bash. Synthetic scanner outcomes establish the extension's handling of those outcomes; they do not establish scanner accuracy or successful real CodeQL extraction.

## Additional findings

### R2-01 [P1] Installing the secret hook defeats an existing hook's rejection

Evidence: [extension.ts:7483](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:7483), [extension.ts:7523](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:7523), [probe](D:/FYP/task-evidence/extension-review-run2-2026-10-03/root-probes.json).

The installer backs up an existing hook and invokes it through `sh`, then unconditionally executes `exit 0`. A backup hook printing `OLD_HOOK_REJECTED` and returning 42 was invoked, yet the installed hook returned 0. This allows a commit the existing policy intended to reject. Invoking arbitrary existing hooks through `sh` also overrides their interpreter; a Python/Node hook or Bash-specific hook may fail, and that failure is likewise swallowed.

Plan: preserve the existing executable and its interpreter, propagate a nonzero result, and make failure visible. Resolve the effective hook location through Git rather than assuming `.git/hooks`: worktrees and `core.hooksPath` need explicit handling. Keep recoverable backups and expose uninstall/restore behavior.

Acceptance: an existing hook returning 42 keeps rejecting; a non-shell hook executes with its declared interpreter; existing and VulsDetector checks must both succeed. Verify the effective hook path in normal repositories, nested workspace roots, Git worktrees, and configured hooks directories.

### R2-02 [P2] Reinstalling the hook drops the existing policy chain

Evidence: [extension.ts:7498](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:7498), [extension.ts:7523](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:7523), same hook probe.

On a second installation, the current hook contains the VulsDetector marker, so `backupHookName` stays empty. The new script is written without the previous backup invocation. The original policy hook still exists as a backup file but is no longer called. The probe's first run printed the old hook marker; the second did not.

Plan: make installation idempotent with durable chain metadata or a stable wrapper; preserve the previously recorded original hook instead of reconstructing the chain from a new local variable. Handle partial installation and duplicate timestamps safely.

Acceptance: install twice and update the extension; the same original hook runs exactly once on every commit and retains its failure behavior. Restore returns the original hook intact.

### R2-03 [P2] AI-generated custom rules can corrupt the selected rules file

Evidence: [semgrepRuleFiles.ts:92](D:/FYP/vulsdetector-extension/vulsdetector/src/semgrepRuleFiles.ts:92), [semgrepRuleFiles.ts:117](D:/FYP/vulsdetector-extension/vulsdetector/src/semgrepRuleFiles.ts:117), [extension.ts:7570](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:7570), root probe.

Validation checks for textual fields with regular expressions; it does not parse YAML or check Semgrep's schema. Actual normalization accepted `languages: [cpp` with an unclosed bracket, then actual append persisted it. The output also lacks required severity. In custom mode the append destination can be the active rules file, so bad model output can break subsequent scanning.

Plan: parse the proposed document, validate required schema/unique rule IDs and Semgrep compatibility in a temporary file, and only atomically replace an active file after the full combined ruleset validates. Preserve a recoverable previous file. Restrict generation to supported C/C++ rule capabilities and show a diff before adoption.

Acceptance: malformed YAML, absent severity, duplicate IDs, unsupported languages and invalid patterns are rejected without touching active rules; interrupted writes preserve the previous file. Validate good new rules using positive/negative examples. A success message must explain whether the new file is active: currently default-mode output is saved separately while default scanning still selects bundled rules ([extension.ts:915](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:915), [extension.ts:937](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:937)).

### R2-04 [P2] Git-quoted filenames disappear from changed-line scope

Evidence: [diffScope.ts:40](D:/FYP/vulsdetector-extension/vulsdetector/src/diffScope.ts:40), [diffScope.ts:54](D:/FYP/vulsdetector-extension/vulsdetector/src/diffScope.ts:54), [diffScope.ts:113](D:/FYP/vulsdetector-extension/vulsdetector/src/diffScope.ts:113), root probe.

A real Git repository containing `café.cpp` emitted an octal-escaped quoted diff path. The parser treated quotes and escaped bytes as literal path text and replaced backslashes with slashes. Its resulting name was `"b/caf/303/251.cpp"`; matching `café.cpp` returned false. The “My changes” filter misses this changed file. Under changed-only diagnostics, non-proven findings can also be omitted; proven violations retain their explicit bypass. This is presentation/diagnostic scope loss, not disappearance from all report modes.

Plan: use Git's machine-readable NUL-delimited filenames and correctly decode quoted diff headers; retain original filesystem names without trimming meaningful whitespace. Treat an undecodable/partial diff as unavailable rather than an authoritative empty scope. Include staged, unstaged, renamed and untracked names.

Acceptance: UTF-8, tabs, quotes, backslashes where legal, spaces and meaningful leading/trailing spaces map to the actual file. Failure to read the untracked list must not silently imply those new files are outside the developer's changes.

### R2-05 [P2] Threat-model generation declares no vulnerabilities after scan failure

Evidence: [extension.ts:7615](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:7615), [extension.ts:7627](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:7627), [probe](D:/FYP/task-evidence/extension-review-run2-2026-10-03/threat-model-probe.json).

The actual command callback, given one file, one Semgrep failure, one unanalyzed file and zero findings, displayed `No vulnerabilities found. Threat model not needed.` Its early return precedes the scan-notes block. The notes already contain failure counts for nonempty findings, but they never reach the user in this empty-failure case. This extends run 1 F04 with another concrete affected feature.

Plan: gate empty success on complete analysis and distinguish failure/partial results. Offer a scanner coverage report and retry path. Separately, a threat model should be available even when vulnerability scanners find nothing: assets, trust boundaries and attack surfaces are independent of scanner hits. The current LLM prompt only provides aggregated CWE/rule counts; do not present component-level or architectural claims as observed facts without supporting project context.

Acceptance: failed and partial empty scans show coverage warnings, never the quoted clean message. Complete zero findings means only that enabled checks found nothing. Architectural statements must link to supplied project evidence or be labeled assumptions.

### R2-06 [P2] Failed persistent-worker initialization can leave a child alive

Evidence: [semgrepLspWorker.ts:56](D:/FYP/vulsdetector-extension/vulsdetector/src/semgrepLspWorker.ts:56), [persistentScanManager.ts:68](D:/FYP/vulsdetector-extension/vulsdetector/src/persistentScanManager.ts:68), [probe result](D:/FYP/task-evidence/extension-review-run2-2026-10-03/lsp_startup_orphan_probe.json). The worker is spawned before awaiting initialization, but rejection has no local disposal path. The manager does not own it until factory resolution, so its failure cleanup cannot reach this child. A Luna probe using a harmless fake LSP that never answers initialization reported a timeout while the child remained alive. Root independently reran it against run 2's fresh compilation; the child remained alive after rejection and explicit cleanup succeeded, leaving no child behind. Persistent mode is currently optional/default off. This is distinct from F11's fallback-after-dispose behavior.

Plan: factory ownership must cover startup. Dispose/terminate on initialization failure, including the post-initialize startup-idle timeout; clear listeners/waiters and await termination where feasible. Keep the fallback error context.

Acceptance: missing executable, protocol error, initialization timeout, startup-idle timeout and cancellation leave no orphan process; repeated failures do not accumulate children; fallback completes without restarting after disposal.

### R2-07 [P2] The Semgrep regression comparison detects new rule IDs, not new occurrences

Evidence: [extension.ts:2375](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:2375). Baseline findings in the replacement region become a set of comparable rule IDs. Patched findings whose rule already exists in that set are excluded before the regression decision. Additional locations for an existing rule therefore cannot make this check fail. The success message claims no new findings, a stronger statement than the comparison establishes.

Status: verified in source; a complete unsafe repair/certificate was not reproduced. Independent property, syntax, Apply and post-Apply checks remain separate defenses. This is not proof that every such repair is accepted.

Plan: compare occurrence identities/multisets with source-aware location mapping, retain already-existing findings explicitly, and distinguish a moved alert from an introduced alert. Consider effects outside the replacement region. Use semantic replay to adjudicate remaining findings rather than silently ignoring a repeated rule ID.

Acceptance: a second occurrence of an already-present rule is classified as new; moved unchanged findings are classified consistently; multiple rules and multiple same-rule occurrences retain separate identities. The UI message must describe the actual verified scope.

### R2-08 [P1] Semgrep certificate issuance lacks a receipt for the verified source/config snapshot

Evidence: [extension.ts:2753](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:2753), [extension.ts:2800](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:2800), [extension.ts:2954](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:2954). Verification is awaited, then issuance rereads live source, current rules and current configuration. CodeQL/Cppcheck branches explicitly compare a verifier-provided source hash; the Semgrep branch has no corresponding full-source snapshot comparison. Dirty-buffer checks do not catch a change saved to disk during the verification interval. Issuance can describe current inputs while its successful checks were run against earlier temporary inputs.

Status: source-backed time-of-check/time-of-use risk. No end-to-end wrong-source certificate/application was reproduced in this run. Prior F06 concerns tool-version drift after issuance; this concerns identity of inputs at issuance and belongs with F03/F12's snapshot design.

Plan: return immutable full-source, rules, configuration, tool and dependency receipts from verification; issue exclusively from those receipts after checking they still match current inputs. Do not recompute a new identity to legitimize an older result. Invalidate and reverify on saved edits or settings changes during execution.

Acceptance: save a disk change outside the replacement function while verification awaits a controlled scanner; certification must refuse the stale result. Repeat for rule edits, command arguments and relevant compiler flags. Normal unchanged verification must still issue a certificate.

### R2-09 [P2] Repository discovery silently limits coverage to 2,000 matches

Evidence: [extension.ts:3442](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:3442). `findFiles` is called with `maxResults = 2000`, then filters and sorts that returned subset. There is no truncation indicator or second discovery pass. Scanned-file counts therefore describe the selected subset without establishing all eligible project sources were considered. Filtering after the cap can make coverage even smaller. Repository scans and threat-model generation share this discovery function.

Status: source-backed; no 2,001-file real VS Code workspace was exercised. Current exclusion defaults also omit tests/examples/contrib and dependency directories; exclusions can be useful but should be explicit scope choices, not unexplained whole-project coverage.

Plan: expose configurable source scope and include/exclude policy. Discover an extra match to detect a configured limit, enumerate or page deterministically, and represent undiscovered/unscanned files in coverage. Separate analysis budgets from discovery so the user can see what was deferred.

Acceptance: a 2,001-file eligible workspace either includes every file or visibly reports the limit and deferred coverage; the same applies after path filtering. Small workspaces retain normal performance. Counts and exports distinguish discovered, selected, completed and skipped files.

## Reassessment of run 1

| Run 1 finding | Run 2 result | Priority / interpretation |
|---|---|---|
| F01 direct Problems quick fix | Actual provider again produced edit without validation | P1; unified guarded Apply remains necessary |
| F02 CRLF ranges | Wrong replacement start reproduced again | P2; solve through same Apply route |
| F03 mutable live source | Both saved-result and delayed persistent-text probes reproduced | P1; capture immutable scan input |
| F04 incomplete analysis | Semgrep/origin-rule and single-file CodeQL cases reproduced; R2-05 adds threat-model branch | P1 shared outcome contract; do not infer full certificate bypass |
| F05 redirects | Synthetic body crossed loopback guard through redirect on same machine | P1; destination validation must cover each hop |
| F06 certificate tool drift | Compiler/Semgrep drift accepted by actual validator | P2; post-apply verification remains a separate defense |
| F07 timestamp-based DB reuse | Source risk retained; real stale database not constructed | P2; content/build receipts |
| F08 basename remapping | Other-folder artifact remapped to selected file again | P2; canonical artifact identity |
| F09 cluster slicing | 30-member cluster displayed as a 10-member window again | P2; window complete display groups |
| F10 geometry/focus | Source architecture risk; assess separately against run 2 UI evidence | Do not call a scroll failure reproduced without observation |
| F11 teardown fallback | Disposed manager launched fallback again | P2; stop lifecycle must gate fallback |
| F12 manual ordering | Source risk retained; no real concurrent-scan reproduction claimed | P2; generation assigned at admission |
| F13 coverage fields | Recheck via actual UI evidence below | P2; required shared summary schema |

## Improvement plan

1. **Close mutation and privacy gates.** Route Problems/report Apply through one host transaction; correct CRLF mapping; reject incomplete repair evidence; validate redirect destinations; bind certificates to all tool identities and verified input receipts (R2-08). Include R2-01/R2-02 in this first batch because installation must preserve existing repository policy. Replace rule-ID-only regression comparison (R2-07) before claiming no-new-findings coverage.
2. **Unify scan identities and outcomes.** Use immutable URI/version/text/config receipts, admission-time request IDs, cancellation and shutdown states. Represent complete/partial/failed/skipped scans explicitly across live diagnostics, repository results, exports and threat models. Fix F13 and R2-05 through this shared schema rather than isolated labels. Bind CodeQL reuse and SARIF mapping to canonical project/artifact identities. Include factory-owned startup cleanup (R2-06) in lifecycle acceptance.
3. **Validate configuration changes before activation.** Treat generated rules as proposals: parse, validate combined rules, atomic adoption, rollback and explicit active-rules status. Repair quoted Git paths and completeness of changed scope. Keep ranking advisory and every alert recoverable.
4. **Establish experimental UI parity.** Window whole groups and measure actual expanded heights; preserve stable focus/scroll anchors across updates. Test several expanded cards at window boundaries, hide/show reconstruction, asynchronous details, keyboard-only access and narrow panels before promoting the experimental panel.
5. **Measure deployment value.** Semgrep-first onboarding with optional deep scanners; stage timing and cancellation; configuration-aware bounded caches; packaged build receipts; clean-profile VSIX acceptance. Evaluate unseen safe/unsafe cases and public fixes independently of build/test counts. Include correctness, incomplete-analysis visibility, action safety and p50/p95 latency in release gates.

Each stage requires regressions for its concrete triggers and observed UI acceptance. No implementation has been authorized by this report itself; the existing request remains review only.

## Actual screen review

Luna controlled the isolated Extension Development Host and the experimental panel, with the 100-function disposable `review.cpp` fixture. Root independently viewed the screenshots to confirm the actual panel identity.

- [Overview screenshot](D:/FYP/task-evidence/extension-review-run2-2026-10-03/screenshots/01-overview-top.png): 200 alerts, CWE-120 100/CWE-134 100, CodeQL/Cppcheck disabled, strict privacy Ollama only. `0 files scanned` and the duplicated report title confirm F13 again. Editor status also showed 200 warnings.
- Opening the alert metric reached the worklist; Back to Overview returned correctly. The accessible snapshot showed a window of 28 cards from the 200 alerts. Long-list scrolling reached additional rows.
- [Expanded evidence](D:/FYP/task-evidence/extension-review-run2-2026-10-03/screenshots/04-second-card-expanded.png) and [windowed evidence](D:/FYP/task-evidence/extension-review-run2-2026-10-03/screenshots/05-windowed-card-expanded.png) show readable disclosure content, separate supporting evidence and inconclusive checks, and explicit unresolved status. Narrow collapsed rows ellipsize metadata.
- Tab exposed a visible focus ring on Back to Overview. The computer-use accessibility surface still reported the outer VS Code RootWebArea rather than individual internal focus; full keyboard traversal was not established. Do not classify this instrumentation limit as a demonstrated accessibility defect.
- Two distinct CWE-120 evidence cards were expanded simultaneously. Scrolling approximately 480 wheel units removed both from the rendered window; scrolling back restored both evidence blocks (accessible count two). No lost disclosure state or clipping was reproduced in this sequence. See [two cards](D:/FYP/task-evidence/extension-review-run2-2026-10-03/screenshots/06-two-expanded-cards.png) and [restored state](D:/FYP/task-evidence/extension-review-run2-2026-10-03/screenshots/07-scroll-return-restored.png).
- The CWE-134 category chip returned only CWE-134 rows in the accessible 28-row rendered window, with no CWE-120 rows; scrolling changed the window. [Filtered worklist](D:/FYP/task-evidence/extension-review-run2-2026-10-03/screenshots/08-cwe134-category-filter.png). An empty-results state was not exercised; the fixture contained both categories and other scanners were disabled.

These observations strengthen F13 and establish more exercised UI behavior. They do not prove absence of variable-height, asynchronous-focus or group-windowing defects. F09 remains a renderer reproduction; F10 remains an architectural risk unless a concrete screen failure is documented in the detailed agent notes. Search/sort state APIs exist, but the experimental worklist renders no dedicated search/sort toolbar; consider restoring useful legacy triage controls with clear count/scope indicators as a parity improvement.

Detailed independent notes: [Luna scan review](D:/FYP/task-evidence/extension-review-run2-2026-10-03/luna-scan.md), [Luna screen review](D:/FYP/task-evidence/extension-review-run2-2026-10-03/luna-ui.md).

## Validation limits

No broad scanner/model accuracy study, real full CodeQL extraction/repair, production GPU launch, or clean-profile packaged VSIX release gate was performed. The Sol boundary experiment was stopped by a tool content-safety rejection before final results; its proposed complete repair-bypass claims were not adopted. Root independently inspected the source behind R2-07/R2-08. [boundary-probes.cjs](D:/FYP/task-evidence/extension-review-run2-2026-10-03/boundary-probes.cjs) has no accepted execution result and must not be cited as proof.

## Additional API maintenance observation

The exported clustering type admits six confidence tiers, but `TIER_RANK` handles only three. A pure-function probe collapses `proven` plus `likely` to `likely` and sorts a likely cluster before a proven cluster. The current legacy adapter deliberately supplies only the three handled tiers ([extension.ts:4138](D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts:4138)), so this is a latent API/type inconsistency, not a reproduced production downgrade. Make the ranking exhaustive or narrow the interface, and require an exhaustive mapping test. See [probe](D:/FYP/task-evidence/extension-review-run2-2026-10-03/cluster-tier-probe.json).
