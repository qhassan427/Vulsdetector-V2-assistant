# Task 23 campaign evidence review receipt

The review branch starts at integration head `59729a1e6618fcfc6697cca7598bc3d921fdd1a8`. The scanner receipt change is `fd11374b8d55559efba03395cd69d1485484cac9`. The finding-level review is `a0b7b44bea2085431ce70f6366dce28652422cb7`. [Coverage reconciliation and reproducer](TASK23_REVIEWED_RECONCILIATION.md) · [Full reconstructed transition list](task23-reviewed-transitions.json)

## Real campaign

Run `2026-11-27T13-07-24-382Z-0eb68991-c168-47bb-941d-172564a71aee` tested `fd11374b8d55559efba03395cd69d1485484cac9` and exited `1`. Campaign input SHA-256 was `09de34de2a5be651402fe7c35400cf63dce7e273009bc8949f8aaf3d01e19acd`. It used the same pinned jansson, libpng, and toybox revisions as the integration attempt and the MicroPython selector manifest whose hash was `1b5c7ec945533d04efbeba2fd9611858c18d4444c0e68831af4a6a8dc59f29c1`. [Previous integration receipt](TASK23_INTEGRATION_RECEIPT.md#combined-real-campaign)

The command from the extension directory, after loading the Cloud environment, was:

```sh
npm run last-iteration:campaign -- --large-target=/tmp/vuls-task23-review/large-target.json --output-root=/tmp/vuls-campaign-evidence-review/real
```

| Step | Producer exit | Campaign status | Raw JSON SHA-256 or reason |
| --- | --- | --- | --- |
| Reviewed evaluation | 0 | Passed | `a93cc877788161d5f984220d42e92c345d56a90767fcc3310560341df727b0c3` |
| Fixture soundness | 0 | Passed | `2714a174d00a0e06c69b2a295a4c689dbcc385fb0acd9688af67b046a843772c` |
| Unseen | 0 | Failed validation | `326bc2456908e479c009f10e517c8e094eb3682f19acb77de3d06cbc519f4bd5` |
| Real audit | Unstarted | Unrun | Blocked by unseen |
| Coverage matrix | Unstarted | Unrun | Blocked by unseen |
| Large scan | Unstarted | Unrun | Blocked by unseen |
| Replay snapshot | Unstarted | Unrun | Blocked by unseen |
| Replay comparison | Unstarted | Unrun | Blocked by unseen |

The rejected report is `external-repository-scan-unseen-c-last-iteration-2026-11-27t13-07-24-382z-0eb68991-c168-47bb-941d-172564a71aee.json` relative to the attempt directory. The previous receipt exposed the evaluator exit code, failed step, raw path and hash, and downstream state. Its combined reason left the reviewer to read the scanner report to identify the failed check and affected repositories.

The new receipt records `scan-diagnostics`, specifies the existing requirement of zero diagnostics, and links the raw artifact. The per-engine fields show all 194 diagnostics came from Semgrep. Each count below matches the fresh scan receipt.

| Repository | Admitted | Semgrep notices | Affected paths | Partial parses | Initially rejected | Recovered | Unrecovered |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| jansson | 21 | 8 | 8 | 6 | 2 | 0 | 2 |
| libpng | 48 | 23 | 23 | 13 | 10 | 0 | 10 |
| toybox | 250 | 163 | 163 | 158 | 5 | 4 | 1 |

The evaluator reported zero unscanned files and zero Cppcheck diagnostics. Its final report lacks a per-engine never-attempted count, which the receipt represents as unavailable. It counts unique reported paths separately from diagnostic messages. An initially rejected parse and a successful recovery can refer to the same file. A failed producer is recorded separately, with its diagnostic sidecar when present. All raw diagnostics and findings are retained.

The supplemental virglrenderer and libXtst checkouts are still unavailable here because the cloud proxy returned HTTP 403. This is a separate audit input blocker. The latest real attempt never started audit or the matrix.

## Verification and integration status

The following Linux commands exited `0` from the extension directory after loading `scripts/codex/environment.sh`.

```sh
npm run last-iteration:campaign:test
npm run last-iteration:replay:test
node scripts/campaign_report_test.cjs
node scripts/campaign_host_test.cjs
git diff --check 59729a1..HEAD
```

The campaign tests exercised the real validation path for exit-zero parser diagnostics, multiple messages on one file, recovery, a failed scanner process with an emitted diagnostic sidecar, an old report with unavailable detail, an incomplete file inventory, and a clean report. They checked campaign and producer exits, artifact hashes, and downstream states. The portable cancellation regression remains active. The reviewed control worktrees each passed `npm run compile-tests` and the reviewed evaluator.

The late fetch resolved `origin/codex/antigravity-audit-scale` to `7b059f2a15dee9790aa9f023541b5dabbee2bf4c`. Since the integrated Antigravity head `ebc818d`, that ref adds only the standalone scale receipt. A tested parser-recovery checkpoint was unavailable. The standalone MicroPython v1.24.1 probe exited `0` and recorded 2,052 scanned files, zero unscanned files, and 1,061 findings. Its published receipt hash is `59a8584adcae20626f0e155d86b612c2639589e90f81172fbed8aca5b52e6fbb`.

Task 11's published coverage matrix still reports 2 of 11 cells complete, 28 gaps, and 14 lost base verdicts. The Task 10 replay STOP gate and the frozen baseline are unchanged. Compare reviewed coverage with matched pinned context inputs. Campaign acceptance remains blocked by the unseen diagnostics under the current gate.

When Antigravity publishes a tested parser-recovery SHA, run this Linux check from a checkout of the evidence review branch. Set `PARSER_SHA` to that commit and `TARGET_MANIFEST` to the absolute selector manifest on the test machine. The original repo's pinned checkout folders are reused read-only during evaluation.

```sh
git fetch origin refs/heads/codex/campaign-evidence-review:refs/remotes/origin/codex/campaign-evidence-review
git fetch origin "$PARSER_SHA"
source scripts/codex/environment.sh
git worktree add --detach ../vuls-campaign-combined origin/codex/campaign-evidence-review
git -C ../vuls-campaign-combined merge --no-ff --no-edit "$PARSER_SHA"
ln -s "$PWD/unseen_evaluation/repos_c" ../vuls-campaign-combined/unseen_evaluation/repos_c
ln -s "$PWD/phase0/repos" ../vuls-campaign-combined/phase0/repos
cd ../vuls-campaign-combined
npm --prefix vulsdetector-extension/vulsdetector ci
npm --prefix vulsdetector-extension/vulsdetector run last-iteration:campaign -- --large-target="$TARGET_MANIFEST"
```

The disposable worktree needs the Cloud scanner tools on `PATH` and npm dependencies installed before the run. For the reviewed comparison, restore the original reviewed pinned checkout inventory or use matched controlled arms.
