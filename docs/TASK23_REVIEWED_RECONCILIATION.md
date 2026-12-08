# Task 23 reviewed decisive coverage reconciliation

The 24% Task 23 result came from running with context resolution enabled and zero indexed checkouts. With the same 100 stable finding IDs and labels, restoring just three pinned repositories recovered four bounded-safety outcomes on both revisions. All four depend on a workspace capacity fact. The eight earlier Task 10 withdrawals remain in effect.

## Artifact provenance

| Report | Implementation and artifact SHA-256 | Results | Context at evaluation |
| --- | --- | --- | --- |
| Frozen baseline, `evaluation/results/last-iteration/baseline.json` and its `evaluation/results/reviewed-alert-ranking.json` input | Snapshot records `c74d167728aea0d9f375efd2e6e0e54018874688` and seven dirty paths. Raw input hash `fd14e822cfbfac775be010e9f4e4a3ecfcbb1d035c99baa7b482a1913fe585eb`. Frozen snapshot hash `408cb8b304d24450424dfa132c589405a7f0e24f9afb39e3b5f210c95ace8ad4`. | 36/100, 17 supported and 19 safety | Enabled. 62 indexes, 90 indexed rows, seven capacity facts |
| Task 10 post-review pinned-Juliet replay, `.codex-cloud-evidence/phase2/post-review-pinned-juliet/reviewed-alert-ranking.json` | Historical working tree based on `9b37a85`; the review patch is available at `a194669866b15e19b3248a9aa4d9111aad9c7a64`. Historical raw hash `05806104b95b91416ff9e34d170513992175e71a8d9d872ece662d0bb2f8d00e`. The raw artifact was unavailable from the local workspace and fetched heads. | 28/100, 16 supported and 12 safety, per the ledger | Enabled. The later Antigravity replay ledger also reports 28/100 after restoring 63 indexes for 91 reviewed rows. Exact original row metadata is unavailable here. |
| Task 23 real campaign, run `2026-11-27T12-23-00-267Z-ec835b6e-99b2-45b7-9bb2-ba6ce90f6193` | `40e3ccbbdd5ec8b823518a0f7e329cf4d800b94f`. Exact report hash `62f9d0bb428a7aa4b6627636948979796551842f41e5840271235afb19689753`. | 24/100, 16 supported and 8 safety | Enabled. Campaign input receipt recorded zero present reviewed checkouts. Zero indexed rows or capacity facts. |

The baseline, reconstructed 28% run, and exact 24% run use the same 100 unique IDs, labels, engines, rules, and CWEs from five reviewed gold files. Their contents match at both tested revisions. The data model was `unknown` in all three. Both reconstructed code revisions use the same checkout manifest hash, `7aa032e168ddb99569574ff9eea2cd521fd14af00449d3b2c4882c4903613dc2`. Context availability differs, so the coverage figures cannot by themselves measure a code regression. The ledger accounts for the eight earlier changes from 36% to 28% as seven safety withdrawals and one supported-violation withdrawal on ambiguous, columnless, multi-statement CWE-476 anchors. [Task 10 ledger](superpowers/implementation/2026-11-16-antigravity-progress.md#individual-accounting-of-the-8-withdrawn-reviewed-findings-36---28)

## Finding-level changes

| Stable ID | Rule | Transition | Pinned workspace capacity evidence restored |
| --- | --- | --- | --- |
| `alert-8056e0e0ac6f` | `cwe-787-memset-overflow` | Bounded safety → unresolved | sgminer `b65574bef233474e915fdf18614aa211e31cc6c2`, `util.c:1722` |
| `alert-3ce7520d6e90` | `cwe-119-sprintf-unsafe` | Bounded safety → unresolved | das_watchdog `2e76a01e6d7599637aa43334de87add4275b3131`, `das_watchdog.c:309` |
| `alert-8d73a2466b82` | `cwe-119-sprintf-unsafe` | Bounded safety → unresolved | MapServer `1c059c35f750b3c6644719d27fa0bd95ae6e5762`, `mapogcfiltercommon.c:44` |
| `alert-de3af0078a86` | `cwe-119-sprintf-unsafe` | Bounded safety → unresolved | MapServer at the same pin, `mapogcfilter.c:2954` |

The 55-checkout Task 10 reconstruction compared with the exact Task 23 artifact had four outcome changes, all shown above. No row became decisive and no row was added or removed. Of the other 96 rows, 76 had metadata-only changes and 20 were identical. All 76 differed in `contextIndexed`; 16 had an evidence hash change, 15 had different missing-evidence entries, seven had condition changes, three lost capacity citations and counts, and one had a score and tier change. Eight pinned checkouts could not be fetched, leaving the original context metadata unverified for 11 IDs. These counts describe the named reconstruction. The JSON enumerates every checked transition and metadata-only row, identifies the 11 IDs, and records the checkout commits, input hashes, and each arm's output hash. [Finding-level transition data](task23-reviewed-transitions.json)

## Controlled replays

Both disposable implementations were compiled with `npm run compile-tests` and evaluated with `VULSDETECTOR_CONTEXT_RESOLUTION=1 node scripts/evaluate_reviewed_alerts.cjs` from the extension directory, using distinct `VULSDETECTOR_RESULTS_DIR` values. The reviewed evaluation commands exited 0.

| Change to the same cohort | Task 10 | Task 23 | Observation |
| --- | --- | --- | --- |
| Zero checkouts, context enabled | 24/100 | 24/100 | Full rows identical across revisions and identical to the original 24% campaign rows |
| Zero checkouts, context disabled | 24/100 | 24/100 | Full rows identical to the corresponding enabled arm |
| Only three listed checkouts available | 28/100 | 28/100 | Identical rows across revisions; all four capacity facts restored |
| 55 of 63 pinned checkouts available | 28/100 | 28/100 | Identical rows across revisions; 80 indexed reviewed rows and seven capacity facts |

On Task 23, enabling only MapServer recovered its two outcomes, yielding 26. Enabling only das_watchdog or only sgminer recovered one each, yielding 25 in each case. In the three-checkout arm, replacing just the loaded Task 23 `analyzeNullDereference` export with the Task 10 implementation produced identical rows. The four changed findings are extent-range cases, and their corresponding no-context rows lack capacity evidence. The Task 11 null-dereference fix does not explain the change. The source anchor logic and reviewed evaluator source are identical between the two tested revisions. No campaign or replay wiring defect was demonstrated.

To reproduce the checkout controls on Linux, create disposable worktrees at `a194669` and `40e3ccb`. Use the verified checkout paths from `phase0/checkout_manifest.jsonl`. For each controlled repo, fetch the pinned commit, verify `git rev-parse HEAD`, and place a `.phase0_ok` marker under `phase0/repos/<repo_dir>/<commit first 12 characters>/` in the disposable checkout. Run the evaluator once with an empty `phase0/repos`, then with only the three pinned repositories above. Use separate results directories for each run.

```sh
npm run compile-tests
VULSDETECTOR_CONTEXT_RESOLUTION=1 VULSDETECTOR_RESULTS_DIR=/tmp/task23-reviewed-arm node scripts/evaluate_reviewed_alerts.cjs
```

Compare `rows` by `id` and `evidenceOutcome`, then check `contextResolution` and the capacity citations before comparing coverage. A like-for-like historical report requires the original artifact or the recorded checkout and source inputs. The frozen baseline and replay STOP threshold remain in force.
