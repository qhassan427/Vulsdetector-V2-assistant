# VulsDetector integration inventory

The only new branch is `codex/vulsdetector-integration`, based on GitHub
`master` at `1443af0d`. It is local for Windows testing. The original
checkouts, their staging, and existing branches are preserved.

| Source | Evidence reviewed | Integration status |
|---|---|---|
| This Codex session | Windows verification and master-based worktrees | Ported Semgrep regressions, Cppcheck project mode and filtering, and the resolver evidence fixes. The Windows E2E compatibility edits remain in their original worktree. |
| Codex Cloud | Draft PR #1 at `9b37a85b`; `codex/cloud-ready`; cloud verification of `4f80e6de` | `cloud-ready` is already in master. Ported the PR's product changes for discovery, source residency, cancellation, build configuration, coverage receipts, and SARIF mapping. Cloud verification of `4f80e6de` predates the `f87c43ad` tip. |
| Antigravity local | `origin/feat/high-impact-improvements` at `f87c43ad`; local Gemini settings and coverage branches | Ported the native Findings and Engine & Tooling Health views and the editor proof-trail stepper. Exact attribution of every commit on the feature branch to the local Antigravity checkout is unconfirmed. Gemini G2 and G4 product patches are patch-equivalent to changes on master. The feature branch's bounds-annotation quick fix, SARIF toolbar, and incremental scan cache remain to be reconciled. |
| Antigravity Cloud | Published `origin/codex/last-iteration-implementation` at `9b37a85b`; local progress and stop-gate review evidence | This ref is shared with the Codex Cloud audit because its product commits also appear in `codex/local-latest`. Ported them once. The separate cloud checkout and any unpublished changes could not be inspected. |
| Later local and remote work | `codex/local-latest` at `244cb1e8`, the large-repo and scan report branches, and panel study branches | Ported the runtime parse-recovery fixes from `a1a3272a` and `429fdbf4`. The evaluator edits in `a1a3272a` require separate campaign changes and were left on their source branch. The later research results, report receipt changes, advisory work, and panel materials still need reconciliation. The Task 10 shared-sink branch carries a STOP gate. |
| Original local checkout | `D:/FYP` on `gemini/middle-pipeline` | Preserved. Dirty files include explainer/Kaggle experiments, docs and report changes, and generated evidence. These need individual review before any transfer. |

The integration is limited to defensive analysis and reporting. Witness
generation and adversarial execution are outside this pass. Existing test
and research receipts describe their original commits.

Windows acceptance still needs a native Extension Development Host repository
scan, a coverage review for Semgrep and Cppcheck, and a CodeQL scan with a
finalized database. Push remains pending local acceptance.

## Consolidation into master (2026-12-05)

This branch became `master`. Old branches remain as `archive/<old-name>` tags
on GitHub. Uncommitted worktree changes were backed up as `archive/wip/*`.

Added in this pass: `codex/local-latest`, which contains the panel, scan-report,
advisory, large-repo, Task 10/12/23 and campaign branches; the audit-scale and
G2/G4 receipts; a Semgrep-only scan-result cache (from 72cd1286); the
bounds-annotation review quick fix (from 63bd3918); published-label benchmark
work; and external-scan comparison tooling. Checks: compile, the fast
release-candidate profile, the Extension Development Host suite (`npm test`)
and `integration:fast` with real Semgrep and Cppcheck pass. CodeQL integration
was not run.

### Still to reconcile

- `archive/feat/high-impact-improvements`: the VS-Code-free core (`src/core`),
  the CI command line, the stdio MCP server and VS Code MCP bridge, the GCC
  `-fanalyzer` engine, multi-tool SARIF import with `taxa`, team triage, the
  audit certificate card, the San2Patch repair plan (9181b6a4, which depends
  on `src/core/patchVerifyCore.ts`), witness synthesis and the adversarial
  patch challenger. Its author reports no re-verification after d96f0e0e.
  The branch's Cppcheck cache entries are not invalidated by header edits
  when `dependencySha256` is absent. A challenger certificate can be minted
  without Z3 or witness replay; only the coverage field records this.
  Compiler annotations used as proof assumptions have soundness fixtures but
  no measured corpus delta.
- `archive/wip/windows-verification`: Windows fixes made on top of the
  high-impact tip. Port them together with that branch.
- `archive/wip/d-fyp-middle-pipeline`: September explainer and Kaggle edits
  from `D:/FYP`. Most of this has been superseded by `codex/local-latest`.
- The source-anchor hardening from `wip/vhx-phase-one` was dropped. It
  requested `--sarif-add-file-contents` from CodeQL and blocked repair
  verification when the scanner span was uncertain.
- The merge dropped the legacy `sources[0].receipt` fallback for older scan
  snapshots, along with the per-batch Cppcheck progress messages.
- Byte-hashed fixtures (panel evaluation, repair verification) are pinned
  to LF in `.gitattributes`. After a rebase or checkout under
  `core.autocrlf=true`, re-check them out if a hash test fails.

## High-impact port, phase 1 (2026-12-05)

Ported from `archive/feat/high-impact-improvements` onto master:

- AI triage rejects fabricated evidence ids in non-decisive answers.
- SARIF import itemises skipped results, records source tools, and has
  multi-tool tests.
- A team triage file (`.vulsdetector-triage.json`, advisory only) and a
  Security Issue draft command.
- An advisory San2Patch `repair_plan` in the explainer contract. Patch
  property replay is stricter: every patched write sink must be bounded, and
  any patched sink with a violation blocks an `origin-rule-discharged` pass.
- An opt-in GCC `-fanalyzer` engine (`vulsdetector.enableGccAnalyzer`,
  default false). It never reports complete coverage and is excluded from
  the scan cache.

Checks: compile, the fast release-candidate profile, the Extension
Development Host suite and `integration:fast` pass. The GCC engine was
smoke-tested with gcc 16.1, which found a CWE-476 finding with a path.

Next: phase 2 re-extracts a VS-Code-free core from the current
`extension.ts` and adds a parity test. Phase 3 adds the CLI, the MCP server
and the bridge. Witness synthesis and the adversarial challenger remain
archived.

## High-impact port, phase 2 (2026-12-05)

A VS-Code-free core was re-extracted from the current `extension.ts` into
`src/core/`, following `docs/CORE_EXTRACTION_PLAN.md`. The core sits behind
a `CoreHost` interface. `scripts/core_import_guard.cjs` checks that nothing
under `src/core` imports `vscode`, directly or transitively. Moved code is
byte-identical apart from host substitutions. Moved functions carry a `Core`
suffix, so bundle names do not collide with the extension wrappers.

- Deduplication, the data model, configuration, Semgrep/Cppcheck/GCC engines,
  fact resolution, workspace file listing and the host session.
- `runHeadlessScan` (`src/core/scanPipeline.ts`), now shared by `scanFile`
  and `scanRepository`. CodeQL is injected as an extra engine.
- Patch verification and certificate minting and validation
  (`src/core/patchVerifyCore.ts`).

Parity goldens are in `scripts/golden/` (`node scripts/golden/check.cjs`).
They cover single-file and repository scans, the recall corpus (123 findings,
91 campaign outcomes), 12 repair-verification scenarios with certificates,
and headless-versus-extension parity. Run the golden check on its own.
Under concurrent load, Semgrep or Cppcheck can drop a result and cause a
spurious recall mismatch; a rerun passes. The verification fixtures are
pinned to LF in `.gitattributes`, because their hashes are recorded.

Checks: compile, the goldens, the panel tests, the vsix unit test, the fast
release-candidate profile, the Extension Development Host suite and
`integration:fast` (7 Semgrep, 5 Cppcheck) pass. These five Extension
Development Host-side scripts are not in the release profile, and they also
fail on master before phase 2: `local_analysis_budget`,
`persistent_snapshot_host`, `repo_scan_cancel_host`,
`report_panel_selection` and `source_discovery`.

Next: phase 3 (local) adds the CLI and GitHub workflow, the stdio MCP server
and the trust-gated VS Code bridge. It must label certificates minted
without Z3 or witness replay visibly. It must also require a dependency
closure before a Cppcheck cache entry is reused.

## High-impact port, phase 3

The Node host and the scan-only CLI use the Phase 2 core. The CLI selects
workspace files before running scanners and preserves findings, abstentions,
analyzer provenance, and per-engine coverage in JSON and SARIF. JSON associates
each finding with its coverage receipt IDs. The CLI merges third-party SARIF
with source tool names and skipped-result reasons. The
pull-request workflow builds with pinned tools, scans changed files in a
read-only job, and uploads SARIF in a separate job with code-scanning
permissions.

| Exit | Meaning |
| --- | --- |
| 0 | Report written without a gating failure. Includes an explicit empty changed-file scope. With `--fail-on none`, inspect report status for incomplete coverage. |
| 1 | A finding matched `--fail-on any` or `--fail-on violation` in a complete scan. |
| 2 | Invalid arguments, unreadable inputs, or a report-writing failure. |
| 3 | Incomplete coverage with a gating mode. Available findings and coverage still appear in the report. |

The stdio server supports the MCP discovery lifecycle from the 2026-07-28
specification and the earlier `initialize` lifecycle. It exposes four tools
for file and diff scans, fact resolution, and independent patch verification.
Each server is rooted in one canonical directory. File inputs and symlink
targets must stay within that root. Tool calls do not supply configuration or
commands. A standalone operator can provide a settings file at startup. The
VS Code provider is off by default, offers a server for each trusted local
workspace folder, and checks trust and folder membership before launch.
[MCP versioning and compatibility](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning).

The shared certificate label records whether a configured witness replay
passed and whether a Z3 proof was recorded. It is derived from the existing
certificate so the digest and verification policy stay intact. Phase 3 CLI
scans emit no certificates. The shared exporter retains the label when a
finding carries an existing verified record. The live certificate
test uses the existing format-arg fixture and exercises both replay states
through the MCP tool, JSON, and SARIF. The Cppcheck cache closure fix is not
applicable because the scan pipeline only uses the result cache for Semgrep.

Witness synthesis, the adversarial patch challenger, and the CLI
patch-verification command are deferred. The four-tier E2E suite adapts the
archived CLI, SARIF, and MCP scenarios to this core, with explicit skips for
witness synthesis and challenger workflows. Archive cases tied to the old
core API, advisory UI redesign, and unrelated research features are outside
the Phase 3 suite. Existing release tests continue to cover the product
features those scenarios exercised. The CLI and MCP disable CodeQL by default
and record that state. An explicit opt-in records CodeQL as skipped because
neither headless entry point has an adapter. Native VS Code retains its own
CodeQL settings and extra-engine hook.

### Phase 3 verification

| Check | Result |
| --- | --- |
| `npm run compile`, `npm run compile-tests` | Passed on the final source. Initial lint failures were corrected. |
| `node scripts/core_import_guard.cjs` | Passed. The guard traverses imports from core, host, CLI, and MCP. |
| `node scripts/golden/check.cjs` | Passed after fixing the harness's embedded checkout path and backspace characters in version normalization. Passed again in the fast profile. The golden files are unchanged. |
| `node scripts/panel_evaluation_test.cjs`, `node scripts/panel_rehearsal_test.cjs`, `node scripts/vsix_smoke_test_unit.cjs` | Passed. |
| `node scripts/verify_release_candidate.cjs --profile=fast --skip-package` | Passed all 61 commands after the rebuild. |
| `npm run integration:fast` | Passed with 7 Semgrep, 5 Cppcheck, and 0 CodeQL findings. CodeQL was explicitly skipped. |
| `node scripts/node_host_test.cjs`, `node scripts/cli_parity_test.cjs` | Passed. CLI parity matched all 123 golden findings. |
| `node scripts/mcp_protocol_test.cjs`, `node scripts/mcp_server_test.cjs`, `node scripts/vscode_mcp_bridge_test.cjs` | Passed. The real stdio process accepted both protocol lifecycles across the server and E2E tests. |
| `node scripts/certificate_evidence_test.cjs` | Passed with and without configured witness replay. |
| `node scripts/e2e/run_e2e.cjs` | Passed all six active cases across four tiers on the rebuilt bundles. Three cases were skipped for the deferred subsystems. |
| Workflow parsed locally with PyYAML | Passed event, permission, and pin checks. |
| VSCE file inventory | Passed. The only addition to the 64 baseline files was `dist/mcpServer.js`. |
| `npm test` on Windows VS Code 1.149.0 | Initial run passed two tests and failed the split-editor proof-trail test. The isolated rerun passed, and a full rerun passed all three tests. |

The five legacy scripts excluded from the release profile still failed
locally. They cover local analysis budgets, persistent snapshots, repository
scan cancellation, report panel selection, and source discovery. Their raw
outputs and the initial verification failures are preserved in the local
`.vulsdetector-tmp/phase3/verification-report.md` under the extension project.

Abridged stdio transcript from the rebuilt bundle:

```text
initialize                  -> protocolVersion 2025-11-25
notifications/initialized   -> no response
tools/list                  -> vulsdetector_scan_file, vulsdetector_resolve_fact,
                               vulsdetector_verify_patch, vulsdetector_scan_diff
tools/call scan_file        -> overflow.c, 1 finding, scan complete,
                               coverage incomplete
```

The transcript's local settings already disabled CodeQL. Semgrep and Cppcheck
both completed. Structural analysis reported partial coverage because the
selected GCC fallback profile cannot produce the required Clang JSON AST.
The receipt also records a missing compilation database and unknown
transitive compiler dependency closure.

GitHub execution, real CodeQL analysis, and interactive MCP use in the Windows
VS Code UI remain unverified. The automated Windows run covered the C++ scan,
proof-trail navigation, and live scanning. The bridge's trust, opt-in, and
folder behavior were exercised with a VS Code API mock.

### Phase 3 review and merge (2026-12-06)

Phase 3 was implemented by Codex CLI on `feat/phase3-cli-mcp`. Claude
reviewed it and reran the checks independently, then it was merged into
`master` at `591af191`. Corrections to the notes above:

- The early `npm test` failure was not a flake. Registering the MCP server
  definition provider at activation moved editor focus in VS Code 1.149, and
  that broke the proof-trail test. On `master`, the full suite passed 3 of 3
  runs. On the branch it failed 3 of 4. With only the registration removed,
  it passed 2 of 2. Commit `027630a1` now registers the provider only while
  the bridge is enabled and the workspace is trusted. After that, Codex's
  full suite passed 3 runs in a row and Claude's passed 2 runs, each 3 of 3.
- The Cppcheck cache closure fix is not needed because `src/scanCache.ts`
  already rejects reuse of Cppcheck and GCC results unless a hashed,
  complete dependency closure is recorded. Only raw Semgrep results are
  treated as independent of headers.
- `vulsdetector-ci --fail-on` usually exits 3 on real projects without a
  compilation database, because structural analysis is partial. This is
  intended. The pull-request workflow does not use `--fail-on`.
- Codex's verification reports are kept in
  `_archive/phase3-codex-verification/` (untracked).

Claude's recheck of the final branch passed:

- compile and the core import guard;
- the goldens, unchanged and with no rerun;
- the six phase-3 tests and the E2E suite;
- the fast release profile;
- `npm test` twice;
- `integration:fast` (7 Semgrep, 5 Cppcheck).

After the merge, the goldens, CLI parity and the import guard passed again
in `D:/FYP`. Phase 4, witness synthesis and the patch challenger, remains
archived.
