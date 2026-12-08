# Panel scoring handoff

The held-out study remains pending human review. All scoring and version comparisons in this receipt used synthetic alerts. The calibration packet check used the committed blank forms and produced 25 pending records and zero completed labels. The held-out materials and the scan-report branch were kept separate.

## Desktop final run

Start from the approved, clean Git checkout in `vulsdetector-extension/vulsdetector`. Use the same Node version on the freeze and scoring machines. Install from the checked-in lockfile with `npm ci`. Freeze the approved integration commit after Desktop completes any merge. The verification command rebuilds the scoring modules in a fresh directory.

Keep the following inputs in a private study folder.

| File | Required contents |
|---|---|
| `alerts.json` | Canonical blind alerts with the exact held-out IDs, `split: "held_out_final"`, repository slug, pinned Git `revision`, portable file path, line span and `sourceSha256`. Preserve the engine, CWE, rule, language and property pack used in the forms. |
| `splits.json` | `{"schemaVersion":1,"splits":{"held_out_final":{"repositories":[...],"alertIds":[...]}}}`. Use the approved cohort’s exact IDs and repositories. Other version-1 split entries may be included to check disjointness. |
| `workspace.json` | `{"schemaVersion":1,"repositories":{"owner/repo":{"revision":"40-hex commit","availability":"partial","files":{"src/file.c":{"source":"exact source text","sha256":"64-hex digest"}}}}}`. Include the source for every alert and any indexed supporting files. Use `available` for the captured complete workspace and `partial` for a bounded snapshot. |
| `scanner-settings.json` | `{"schemaVersion":1,"rulesSha256":"64-hex digest","engines":{"semgrep":{"version":"…","args":[…]}},"targetDataModel":"LP64","kCutoffs":[5,10,15,25,50]}`. Record every scanner used with its actual version and arguments, the hash of the LF-normalized pinned rules and the approved data model. The scorer consumes fixed alerts and does not invoke the scanners. |
| `reviewer_a.csv`, `reviewer_b.csv`, `adjudication.csv` | The two independent reviewers must complete their verdict, confidence, evidence lines and rationale for every ID. For agreement, enter the matching final verdict with both disagreement and third-reviewer flags false. For disagreement, enter both original verdicts, both flags true, the third reviewer’s final verdict and rationale. An explicit `insufficient_evidence` completes that review. Missing judgments and incomplete disagreements stay pending. |

Keep the CSV and frozen JSON files byte-for-byte across Windows and Linux. CSV accepts a UTF-8 BOM, LF or CRLF, quoted commas and quoted newlines. The freeze hashes its input JSON files as raw bytes, so newline conversion or reserialization requires a new approved freeze. Use UTF-8 forward-slash paths relative to each repository in JSON and lowercase workspace repository keys. Each workspace source hash covers its UTF-8 source string, including its recorded line endings. The code lock hashes tracked implementation text with LF normalization and relative slash-separated names. The build emits JavaScript without source maps and normalizes the executable files to LF before hashing and loading them. The approved Git SHA, compiled JavaScript hash, Node and TypeScript versions must match. Use the same declared data model across the cohort.

From the extension directory in PowerShell, set the private paths and run these commands only after the human inputs are approved. Use a fresh attempt directory. Stop on a nonzero exit.

```powershell
npm ci
if ($LASTEXITCODE) { throw "Dependency installation failed" }
$inputs = (Resolve-Path "C:/path/to/approved-panel-inputs").Path
$run = Join-Path $inputs ("run-" + [DateTime]::UtcNow.ToString("yyyyMMdd-HHmmss"))
New-Item -ItemType Directory $run | Out-Null
$common = @("--split=held_out_final", "--alerts=$inputs/alerts.json", "--splits=$inputs/splits.json")
node scripts/score_panel_evaluation.cjs @common --ingest-reviews "--reviewer-a=$inputs/reviewer_a.csv" "--reviewer-b=$inputs/reviewer_b.csv" "--adjudication=$inputs/adjudication.csv" --attest-independent-human-review "--out=$run/labels.json"
if ($LASTEXITCODE) { throw "Review ingestion failed" }
$locked = $common + @("--labels=$run/labels.json", "--workspace=$inputs/workspace.json", "--scanner-settings=$inputs/scanner-settings.json")
node scripts/score_panel_evaluation.cjs @locked --create-freeze "--out=$run/freeze.json"
if ($LASTEXITCODE) { throw "Freeze creation failed" }
node scripts/score_panel_evaluation.cjs @locked "--freeze-manifest=$run/freeze.json" --verify-freeze "--out=$run/freeze-verification.json"
if ($LASTEXITCODE) { throw "Freeze verification failed" }
node scripts/score_panel_evaluation.cjs @locked "--freeze-manifest=$run/freeze.json" "--out=$run/report.json"
if ($LASTEXITCODE) { throw "Final score failed" }
```

Confirm `freeze_verified`, `simulated: false`, `humanReviewCompleted: true`, and zero pending reviews after the final command. Reuse the approved label and freeze files when verifying on a second checkout. Reviewer identity and independence are established by the study’s human attestation. The CLI checks record consistency and hashes. Failed retries exit nonzero and preserve earlier reports.

## How to interpret the comparisons

| Comparison | Question | Synthetic result |
|---|---|---|
| Raw scanner priority vs current | How does the current queue change review yield over the same alerts and budget? | At k=1, raw finds 0 true alerts and current finds 1. At k=2, both find 1. Raw ties use lexical ID order. |
| Current with context off vs current with context on | What does the captured workspace add with the same product ranker? | Context resolves SIM-C to correct safety evidence. Decisive coverage moves from 2/5 to 3/5 and judged decisive precision from 1/2 to 2/3. |
| Native historical vs native current | What changed between actual Git implementations on matched observations? | Both builds returned the same rank order and 2/3 judged decisive precision on four alerts. One Cppcheck alert was excluded from this Semgrep-only comparison. |

The original `earlier_vulsdetector` arm ran current modules with context disabled and a different ranking policy. The `context_off_ablation` now toggles only workspace context. The historical executable is the September 8 pre-middle-pipeline checkpoint `51ab3ff2eee740420eb5e36d25c4cba4703e7329`. Each Git version uses its own freshly compiled native ranker and workspace implementation. Both received the same two-file partial snapshot, LP64 model, scanner observation fields and label set. The comparator matches repository, revision, file, line and column span, engine, rule and CWE. Missing or changed rule definitions and cross-engine corroboration are outside this matched scope. The comparator reads the fixed observations without running either scanner. This establishes executable comparability on the fixture. Held-out version-performance and detection-recall claims remain pending.

Run the full synthetic rehearsal with the historical build from the repository root on Linux.

```bash
git worktree add --detach /tmp/vuls-panel-historical 51ab3ff2eee740420eb5e36d25c4cba4703e7329
npm --prefix /tmp/vuls-panel-historical/vulsdetector-extension/vulsdetector ci
cd vulsdetector-extension/vulsdetector
npm ci
VULS_PANEL_HISTORICAL_WORKTREE=/tmp/vuls-panel-historical npm run panel:test
```

## Regression and execution receipt

| Desktop reproduction | At `7711e26` | Fixed CLI |
|---|---|---|
| One calibration alert, zero labels, human provenance claimed, current lock | Exit 0, report claimed human review completed | Exit 1, wrong split, no new report |
| Valid-looking manifest with a label digest for different bytes | Exit 0, scored the changed label and claimed human review completed | Exit 1, label digest mismatch, prior report preserved byte-for-byte |

The complete synthetic rehearsal has five alerts and four families. One disagreement is initially pending and rejected by final freeze creation. After adjudication, reviewers agree on 4/5 cases. Three-class kappa is `(4/5 − 9/25) / (1 − 9/25) = 0.6875`. Determinate kappa is `(3/4 − 1/2) / (1 − 1/2) = 0.5`. The current arm has three decisive alerts, two judged correct, one deliberately counterfactual unsafe refutation among two safety judgments, two unresolved tool outcomes, one explicit human indeterminate and zero pending reviews. Top-5 yield is two true alerts or one true family. Empty precision and unsafe-refutation denominators produce `null`.

The tested current SHA is `1ab0b6ef8de76885c79f95e07efc7c9b429cb3f7`, based on `7711e26d1cf53a1ec1ce731002cf1335abab60e0`. Both product builds used Node `v24.22.1`, npm `11.9.0`, and TypeScript `5.9.3`. The fixture declares Semgrep `1.168.0` with `--json`, Cppcheck `2.20.0` with `--inconclusive`, and cutoffs 1, 2 and 5. Separate clean LF and CRLF checkouts verified the same synthetic freeze and produced byte-identical verification receipts. Those checks ran on Linux.

| Build | Compiled JavaScript SHA-256 | Pinned rules file SHA-256 |
|---|---|---|
| Historical | `936c107588251b74eceb8ec667f979d0a6bcfb0a76fad39d39d9f8676ef6ab15` | `eed352dbebc24439378b71837935d1dfd8b7c493561e0a555e57910906adeeeb` |
| Current | `aa5637324748ba9ea6c3ba680141955aa4913874afca076e1cf52b212485836b` | `b35d32b75c851dfa12946aeac7fb00824c1fe0eafc9f20813d920d2f08d6b2be` |

| Matched development input | SHA-256 |
|---|---|
| Alerts | `66149a37637bc0be373f73a18207420f26e78b698360fb310a2dab54385096dc` |
| Adjudicated labels | `bd81fa83f6a746e4c0300c8a201fd84952e51371995fe05432eae977eb778a2d` |
| Split manifest | `f5cd6b33bf79ad2a30f887f707c28d4ffa12550ba5be2cee8c8b1da1efae49b9` |
| Workspace | `156264553423f84446d72298f6d29f95288596c8bc1dbf16bc017dd5e32ff205` |
| Scanner settings | `2794d164218835164cdac3c7e9b05f7ec8804bd92f1e70f78ec344a2797814be` |

Cloud evidence is under `.codex-cloud-evidence/panel-scoring-validation/`. The recorded attempt is `verified-rehearsals/vuls-panel-rehearsal-aQtuMZ/`. Its synthetic freeze SHA-256 is `414740f5c49cc7c477fb83165f827553d9dd2717170b749012bf662f875c238a`, score is `c0980ef9d73a7c92fe0662f567dfd4172d9010e8101fbc0a596b61badbf7f41f`, and native comparison is `8747be1fd12bfcc6b6aed9d6f36dc0e8e08622f08da39ac0bae1dd97c20cafba`. Both clean verification receipts have SHA-256 `04568d5fd94a6c86ddbcded7b184fc5c122f08e7e7f3bbb120bc7a64f8cf40b3`.

| Check | Exit |
|---|---:|
| `npm run compile` | 0 |
| `VULS_PANEL_HISTORICAL_WORKTREE=/tmp/vuls-panel-historical npm run panel:test` | 0 |
| `npm run ranking:test` | 0 |
| `npm run unresolved-ranking:test` | 0 |
| `node scripts/recall_evaluation_test.cjs` | 0 |
| `node scripts/recall_region_scope_test.cjs` | 0 |
| `npm run rule-recall:test` | 0 |
| `git diff --check 7711e26..HEAD` | 0 |
| Isolated clean LF and CRLF `--verify-freeze` runs | 0 / 0 |
