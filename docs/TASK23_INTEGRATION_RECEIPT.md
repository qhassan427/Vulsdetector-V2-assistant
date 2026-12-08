# Task 23 producer integration receipt

## Review branch

`codex/task23-integration-review` combines the advisory head `06a993b352d44a491f74a05f04a6829afb440f51` and the Antigravity head `ebc818dd86f2707bedc047132cacf4c11d006cad` at merge `56ece3af75ae4ac97bd975c43fcf55ecdeaada7f`.

- `d682582932e960306428be30641e748841f8d59d` consumes the Task 15 selector manifest. The evaluator receives the pinned checkout, a byte-for-byte copy of the selector manifest, and its file cap, batch size, Cppcheck jobs, and context setting. Failed scans retain their evaluator diagnostic and block replay.
- `40e3ccbbdd5ec8b823518a0f7e329cf4d800b94f` invokes the Task 11 matrix with `--real-audit` and the exact accepted inputs. The matrix carries the audit scan tag and SHA-256 hashes of the bytes it parsed. The runner verifies these against the accepted and pinned inputs, requires every shipped and observed decisive cell, and retains the producer's gap report.
- `359121866a176079493a8883e17b431e93491dec` isolates test fixture state and trims trailing blank lines inherited in the merge.

## Real producers exercised in a fixture campaign

Run `2026-11-27T12-26-27-585Z-24e685e8-57c6-4f39-bd23-c97e7a86731b` at `3591218` used the real selector CLI, real matrix CLI, real external evaluator with Semgrep and Cppcheck, and the standard replay commands. The target checkout had three committed files and the matrix received complete synthetic test evidence. The campaign and both producer steps exited 0.

| Artifact | SHA-256 |
| --- | --- |
| Frozen selector manifest | `b5e41aad63f30066bc63ec60e840e4a2468d5f95f382b727a348cd6ee92504ae` |
| Matrix JSON | `515b6948ffb876ce0d6055b1b41a393b818e346aa35928b740149675cd0931f6` |
| Large evaluator JSON | `fde8c15dd3459c012f655a540d68e541b6a87331a6368bf65fe209d431800987` |
| Forced timeout diagnostic from the separate failed selector fixture | `eb5b9fef6f10324de7ee0c6a91dc193c9940240e111cbc47d646bb4793d5c907` |

The fixture suite also rejected a stale scan tag, wrong input digest, changed unseen bytes, omitted required cell, and incomplete required coverage. The timeout evaluator exited 1 with `SCAN_TIMEOUT` and the campaign exited 1. An invalid selector manifest failed before evaluator launch. An explicitly unavailable selector left scale acceptance pending while fixture replay completed.

## Combined real campaign

Run `2026-11-27T12-23-00-267Z-ec835b6e-99b2-45b7-9bb2-ba6ce90f6193` at `40e3ccbbdd5ec8b823518a0f7e329cf4d800b94f` exited 1. The actual selector exited 0 and froze MicroPython `ecfdd5d6f9be971852003c2049600dc7b3e2a838` with 2,052 eligible files. The manifest SHA-256 was `1b5c7ec945533d04efbeba2fd9611858c18d4444c0e68831af4a6a8dc59f29c1`.

| Step | Producer exit | Campaign step | Artifact SHA-256 or blocker |
| --- | --- | --- | --- |
| Reviewed evaluation | 0 | Passed | `62f9d0bb428a7aa4b6627636948979796551842f41e5840271235afb19689753` |
| Fixture soundness | 0 | Passed | `a3014b0d21c796afdce5369e8230ba5b5da07d955120d8408693b74be1875779` |
| Frozen unseen scan | 0 | Failed validation | `44966fb1be9d817d024bf120d37b69445a515b0eb2693626282bc2a5487d468d` |
| Real audit, matrix, large scan, snapshot, comparison | Unstarted | Unrun | Blocked by unseen scan validation |

The frozen jansson, libpng, and toybox checkouts were restored at their pinned commits. The evaluator admitted 319 files at the existing 250-per-repository cap. Its report recorded 194 Semgrep diagnostics and 13 files with unrecovered parses. The campaign kept its scanner validation gate. The cloud proxy returned HTTP 403 for the pinned supplemental virglrenderer and libXtst GitLab checkouts.

The Task 10 replay STOP gate remains in force. The published comparison fell from 0.36 to 0.28 and the replay implementation and frozen baseline are unchanged. This real attempt reported reviewed coverage of 0.24 with zero unsafe refutations, then stopped before comparison.

The published Task 11 matrix remains failed with 2 of 11 cells complete, 5 of 11 with real-code coverage, 6 real-code gaps, 28 gap entries, 14 lost base verdicts, and zero surviving refutations. The passing fixture does not change those results. The latest published Task 15 scale measurement timed out. [Published matrix](../vulsdetector-extension/vulsdetector/evaluation/results/last-iteration/soundness-coverage-matrix.json) · [Published scale receipt](../vulsdetector-extension/vulsdetector/evaluation/results/last-iteration/probes/large-repo-scan.results.json)

## Verification and desktop command

The Linux commands below exited 0 from the extension directory after loading `scripts/codex/environment.sh`. The portable campaign suite kept the cancellation marker and the Linux SIGTERM checks. Desktop Windows had already verified cancellation on the prior runner head.

```sh
npm run last-iteration:campaign:test
VULS_CAMPAIGN_PRODUCER_EVIDENCE=/tmp/vuls-task23-integrated-final npm run last-iteration:campaign:test
npm run last-iteration:replay:test
npm run soundness-coverage-matrix:test
npm run large-repo-scale:test
npm run compile
git diff --check 06a993b..HEAD
```

From the repository root, run the integrated campaign against the selector or probe output below. The manifest must refer to a checkout on the machine running the command.

```sh
npm --prefix vulsdetector-extension/vulsdetector run last-iteration:campaign -- --large-target=../../.codex-cloud-evidence/results/large-repo-scan.target-manifest.json
```

To produce that manifest from the default pinned local checkout after compiling tests, run from the repository root.

```sh
node vulsdetector-extension/vulsdetector/scripts/select_large_repo_target.cjs --no-clone --out=.codex-cloud-evidence/results/large-repo-scan.target-manifest.json
```
