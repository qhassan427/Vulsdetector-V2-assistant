# Task 23 campaign integration review

## Task 11 matrix handoff

The campaign invokes `scripts/soundness_coverage_matrix.cjs` with `--scan`, `--reviewed`, `--unseen`, `--soundness`, `--audit`, and `--out`. The scan argument supplies the current unseen tag. The four input paths refer to validated artifacts in the current attempt directory.

The Task 11 producer was absent from the published implementation branch at the first review. The runner and its subprocess tests use this provisional output contract.

- `schemaVersion` is `1` and `scanTag` matches the `--scan` argument.
- `inputs.reviewed`, `inputs.unseen`, `inputs.soundness`, and `inputs.audit` hold the SHA-256 digests of the four exact input files.
- Each `rows` entry identifies one unique `pack` and decisive `outcome`, with a Boolean `required` and a `status`. A required row has status `complete`, Boolean `fixture`, `counter`, and `realCode` set to true, and `human` set to `closed — 95% upper bound on decisive error rate 16.1% (FINDINGS.md §6.2)`. The runner checks the corresponding real audit activity and zero survivors.
- The runner independently requires every decisive pair observed in the reviewed rows or unseen findings. The producer marks additional shipped proof pairs required, including when the two measured populations have no instance. Optional gaps remain in the matrix artifact.

The combined-branch review still needs to verify the matrix command and schema against the published producer, including how it finds required pairs from shipped proofs.

## Native cancellation review

The portable test creates a cancellation marker while a fixture producer and its child are running. The runner waits for producer termination before it writes the terminal receipts. On Windows it waits for `taskkill.exe /T /F` to stop the active tree. On Linux it also tests SIGTERM against the CLI and exercises escalation when a descendant ignores SIGTERM.

Run the same suite from the repository root on Windows.

```powershell
npm --prefix vulsdetector-extension/vulsdetector run last-iteration:campaign:test
```

The Windows marker case requires CLI exit 130, matching `interrupted` states in both receipts, an interrupted producer, and every dependent step unstarted. It checks that both producer processes exit and the child's heartbeat stops changing. The native Windows result is pending.

## Producer handoffs

| Step | Artifact and runner check |
| --- | --- |
| Reviewed evaluation | `reviewed-alert-ranking.json` in the attempt directory. The runner checks the current timestamp, context and data model settings, reviewed source files, nonempty rows, and zero unsafe refutations. Replay reconciles the metrics against the reviewed population. |
| Fixture soundness | `soundness-audit.json` in the attempt directory. It needs nonempty cells, checked counter-fixtures, held results, and zero soundness failures. |
| Unseen scan | `external-repository-scan-<attempt-tag>.json`. The runner checks the frozen repositories and commits, the 250 cap, tools, scanner completion, timestamps, and the finding inventory against repository and summary totals. The existing evaluator writes to `evaluation/results`. The runner collects only the unique filenames for this attempt. |
| Real audit | `real-findings-audit.json` in the attempt directory. The command receives the unseen tag and Task 11 supplemental inputs. The result must point to the accepted scan, report positive activity and zero survivors or lost verdicts, and reconcile its pack/outcome counts. |
| Matrix | `soundness-coverage-matrix.json` in the attempt directory. The runner validates the tag, input hashes, and rows using the contract above. |
| Large scan | The frozen target manifest supplies `status: selected`, `path`, `commit`, `eligible`, and `admissionLimit` or supplies `status: unavailable` with a reason. For a selected target, the evaluator receives a directory containing only that checkout, the distinct large tag, and `--max-files`. The report must show matching inventory, more than 2,000 admitted sources, and wall-clock and memory metrics. A failure remains a failed large step. An explicitly unavailable target stays pending in both campaign and replay. |
| Snapshot | `snapshot-last-iteration.json` from the existing replay CLI. The runner checks the implementation SHA, exact accepted metrics, artifact paths and hashes, and replay manifest run ID and hash. |
| Comparison | `compare-last-iteration.json` and the original Markdown from replay. The runner checks the JSON against the existing comparison of the frozen baseline and the accepted snapshot. Replay thresholds are unchanged. |

On the reviewed branch the audit CLI rejects `--require-repos` with exit 2 before writing a report. Task 11 needs to supply that flag, `--supplemental=<manifest>`, nonempty per-pack/per-outcome audit totals, and the matrix CLI and artifact. The existing evaluator uses a fixed cap of 250 and lacks `--max-files`. Task 15 needs to supply explicit cap support and the selected-target admission, timing, and memory receipt. The existing replay CLI and its report schema were exercised with production-shaped fixture artifacts.

After integration and restoring the pinned checkouts, run from the repository root with Semgrep and Cppcheck on PATH.

```sh
npm --prefix vulsdetector-extension/vulsdetector run last-iteration:campaign -- --large-target=evaluation/results/last-iteration/large-repo-target.json
```

## Cloud integration review receipt

The real Linux attempt ran implementation `cb667360db7f83e958eaf3405d63c2ac9b692dab` with the command above after sourcing `scripts/codex/environment.sh` from the checkout root. The remote integration branch was `9b37a85b71b065f15a6a4bf2e2774ad17d7f1750` and still lacked both producers. The real command exited `1`. The run ID is `2026-11-21T13-40-06-120Z-1daeb842-9215-4cc3-815f-e9f178c58afa` and the input SHA-256 is `e89ec22bb5154ac65b64cb49d48699afae9b1a71f2651144e957526c105e0f91`.

| Step | Status | Process exit | Output SHA-256 or reason |
| --- | --- | --- | --- |
| Reviewed | Passed | 0 | `08f04a834ccbaddc5464b7ea8494dc4f7bd0ddaf48bfe8e5bc92f6c156f97a91` for both reviewed JSON outputs |
| Fixture soundness | Passed | 0 | `c31b383c8c66de996e6a12109b7ecfc5fe8af8c5e892773458033b8735540f37` for `soundness-audit.json` |
| Unseen | Failed | Unstarted | Pinned jansson, libpng, and toybox checkouts missing under `unseen_evaluation/repos_c` |
| Real audit | Unrun | Unstarted | Blocked by unseen. Task 11 supplemental manifest and audit CLI support also pending |
| Matrix | Unrun | Unstarted | Blocked by unseen. Task 11 matrix producer also missing |
| Large | Unrun | Unstarted | Blocked by unseen. Task 15 target manifest and evaluator support also pending |
| Snapshot | Unrun | Unstarted | Blocked by unseen |
| Comparison | Unrun | Unstarted | Blocked by unseen |

Node 24.22.1, npm 11.9.0, Git 2.52.0, Semgrep 1.168.0, Cppcheck 2.20.0, and CodeQL 2.25.6 were available.

On Linux, `npm run compile`, `npm run last-iteration:campaign:test`, `npm run last-iteration:replay:test`, and `git diff --check 70a00e4..HEAD` exited `0`. The CLI suite reproduced the earlier stale-matrix false pass before the fix and now rejects it. The production-shaped fixture cases invoked actual replay snapshot and comparison commands with synthetic producer outputs. The Linux marker and SIGTERM cases verified process cleanup and both interrupted receipts, with CLI exits `130` and `143` respectively. The native Windows marker case and the real combined-branch campaign remain pending.
