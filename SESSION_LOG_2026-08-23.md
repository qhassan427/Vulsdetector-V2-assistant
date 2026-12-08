# Session log — 2026-08-23

Repo scan, an unseen-repo evaluation run, and a harness fix. Written at the end
of the session; the last item was still running when this was written and is
marked as such.

---

## 1. Repo orientation

Read the project via the existing `graphify-out/` graph (3056 nodes, 243
communities — note it covers **only** `vulsdetector-extension/`, not the
`phase0`–`phase3` research pipeline, which was read directly).

Summary of what VulsDetector is: a VS Code extension for C/C++ vulnerability
detection plus the research pipeline behind it. Job 1 = Semgrep (54 rules) +
Cppcheck (+ optional CodeQL) produce candidate alerts; Job 2 = the
evidence-contract adjudicator decides them symbolically or abstains. The LLM
never supplies a fact — it chooses which questions to ask, and deterministic
resolvers answer with `file:line` citations. Abstention is a first-class
outcome.

No changes made during orientation.

---

## 2. Environment verification

Confirmed the toolchain is complete and the extension runs headlessly:

| Component | State |
|---|---|
| Node / npm | 24.18.0 / 11.16.0 |
| Semgrep | 1.168.0 (same version as v45–v49 — not a version regression) |
| Cppcheck | 2.21.0 |
| gcc | 16.1.0 |
| Python | 3.14.6 |
| CodeQL CLI, HF classifier venv + weights | present |

Two runs proving the pipeline works without the VS Code UI:

```
npm run evidence-contract:test  -> 57 checks passed
npm run integration:fast        -> passed (7 Semgrep, 5 Cppcheck findings)
```

`integration_test.cjs` shims the `vscode` API and drives the real `scanFile()`
from `dist/extension.js`. The `ENOENT` lines in its output are its deliberate
failure-resilience case, not a breakage.

**Side effect to be aware of:** that `integration:fast` run overwrote the
tracked `evaluation/results/repair-verification-results.json`, downgrading its
recorded `gate` from `"integration"` to `"integration-fast"` (CodeQL skipped).
**This was restored via `git checkout`** later in the session.

---

## 3. Unseen-repo scans

Target: the three pinned checkouts in `unseen_evaluation/repos_c`. All three
verified at their exact pinned commits before scanning:

| Repo | Commit | Files | Build config |
|---|---|---:|---|
| jansson | `851a2145e325` | 21 | present |
| libpng | `d1d0abeffede` | 48 | present |
| toybox | `b7ec52ac35e0` | 250 | absent (deliberate — needs POSIX libc, needs no preprocessing) |

Baseline for comparison: **v49** (2026-08-14) — 1866 findings, 252 decisive
(13.50%), 275 conditional, 197 scanner errors.

### v50 — INVALID, deleted

Findings collapsed 1866 → 423. toybox Semgrep returned **0**; only Cppcheck's 66
survived. Error: `Semgrep batch JSON failure (exit null)` — `null` = killed by
the harness timeout.

jansson (84) and libpng (265) were byte-identical to v49, which is what isolated
the failure to toybox.

### v51 — INVALID, deleted

Re-ran with the `run()` timeout raised 180s → 900s. **Failed identically**:
toybox ran **918s** and was killed again. Same 423 findings.

### v52 — VALID

Re-ran with `batches(values, size = 25)` and the timeout restored to the
committed 180000.

A validation gate was **declared before the run**: libpng (48 files) goes from 1
batch to 2 under size 25, so it had to reproduce exactly 265; jansson (21 files)
stays 1 batch and had to reproduce 84.

**Gate held** — and both repos showed **zero drift by finding location** across
all 357 findings. Batch grouping is measured inert on cleanly-parsed files.

| Metric | v49 | v52 | Δ |
|---|---:|---:|---:|
| Findings | 1866 | 1862 | −4 |
| violation-supported | 44 | 44 | 0 |
| bounded-safety-evidenced | 208 | 213 | **+5** |
| **Decisive** | 252 | **257** | **+5** |
| Coverage | 13.50% | **13.80%** | +0.30pp |
| Conditional | 275 | 275 | 0 |
| Scanner errors | 197 | 195 | −2 |

**Soundness audit run afterwards** (because the delta was entirely new
*refutations*, the class that can be unsafe):

```
137 held, 86 counter-fixture(s), 0 unsafe refutation(s),
0 recall regression(s), 1117 not applicable, 0 base regression(s)
```

The matrix was byte-identical to the committed `soundness-audit.json` apart from
its timestamp. That file was restored afterwards to keep the tree clean.

---

## 4. What the delta means

Six alerts flipped `unresolved → bounded-safety-evidenced`, all `extent-range`,
all toybox, all of the form *"the write and the allocation are both X, so the
write fits by construction."* Two were hand-checked and are sound:

- `lib/xwrap.c:81` — `xzalloc`: `xmalloc(size)` then `memset(ret, 0, size)`
- `lib/xwrap.c:118` — `xmemdup`: `xmalloc(len)` then `memcpy(ret, s, len)`

**The UAF commit (79e3488) shows nothing on this corpus.** `pointer-lifetime` is
unchanged at 34 (jansson 0, libpng 10, toybox 24). The flips trace to
`e58641f Prove source self-sizeof reads`.

**The +5 is not attributable to any single commit.** v49 is **16 commits** behind
HEAD, so this is the aggregate of all of them.

### The −4 findings

All 4 are at two `PartialParsing` locations: `kconfig/util.c:60` and
`scripts/mkflags.c:167` (CWE-190 multiplication rules). Running Semgrep on those
two files **alone** reproduces the small-batch result, so **v49 was the outlier,
not v52**. Conclusion: batching is inert on cleanly-parsed files, but
partially-parsed files can differ by grouping.

---

## 5. Two corrections made during the session

1. **"The 180s timeout is the cause."** Wrong. A 900s rerun still failed at 918s.
   The dominant cost is that one 250-file Semgrep invocation costs ~3× more *per
   file* than ten 25-file invocations (measured: 25 toybox files = 29.6s =
   1.18s/file; the 250-file batch = >3.67s/file). No timeout value fixes it.
2. **"The UAF commit is the one change since v49."** Wrong — v49 predates 16
   commits.

Separately, this machine is running ~2× slower than during v49 (0.57 → 1.18
s/file), independent of batch size and not explained by Semgrep version, network
version-checks, or the `vscode-automation-mcp` process burning ~95% of one core
(the box was otherwise ~14% loaded across 14 cores).

---

## 6. Harness fix (branch `harden-scan-batching`)

**Problem:** a lost Semgrep batch was swallowed by a bare `continue`. The harness
then wrote an ordinary-looking report and exited 0 — which is why v50/v51 showed
a plausible "423 findings, 10.4% coverage" instead of failing.

**Design (approved before implementation):**
- Split a killed batch in half and retry, recursing to single files
- Retry **only** transient failures; a config error or spawn failure is reported,
  not subdivided
- Files that still cannot be scanned go into `unscanned` — named, never dropped
- Any unscanned file makes the run unpublishable: non-zero exit, **no report
  written**
- `--batch-size=N` (default **250**, unchanged, so v53+ stays comparable to
  v1–v49); the size is recorded in the report
- Both engines behind the gate; split-retry for Semgrep only

**Built test-first.** 14 checks, lint clean:

```
scanInBatches       10 checks
unscannedReport      4 checks
```

**The tests caught a real bug in my own implementation.** The first version
retried on `status === null`, but a *missing binary* also reports `status ===
null` — it would have subdivided into one doomed spawn per file. The failing test
showed **7 invocations instead of 1**. Fixed by distinguishing `result.error`
from a genuine kill.

**Testing approach changed mid-way.** I first tried proving the gate end-to-end
with stub scanners on `PATH`; that fought the environment across several attempts
(git-bash's `:` separator doesn't translate for Windows node, and the stub lost
to the real binary even under PowerShell). Rather than keep forcing it, the gate
was extracted into a pure `unscannedReport()` and unit-tested. Better outcome —
permanently covered rather than dependent on a fragile PATH trick. The aborted
probe did confirm the gate wrote **no** report files.

**Known cost of split-retry:** at `--batch-size=250` on a slow machine, a dying
batch burns 180s, then two halves burn 180s each, and so on before progress.
Correct but slow — which is what `--batch-size` exists for.

### Files

| File | State |
|---|---|
| `scripts/lib/semgrepBatch.cjs` | new |
| `scripts/semgrep_batch_test.cjs` | new |
| `scripts/evaluate_external_repositories.cjs` | modified |
| `package.json` | `semgrep-batch:test` added, wired into `accuracy:gate` |

---

## 7. Current state

**Branch `harden-scan-batching`, nothing committed.** All work is in the working
tree.

Pre-existing changes **not** from this session: `.gitignore`,
`scripts/evaluate_llm_judge.cjs`, `scripts/lib/llmJudge.cjs`, the `scratch/*`
files, and the tinyproxy / three-repos result files.

### Verified
- 14/14 new unit tests pass, lint clean
- v52 is a valid measurement; declared validation gate held
- Soundness audit: 0 unsafe refutations
- `evaluate_external_repositories.cjs` syntax-checked after every edit

### Not yet verified — outstanding
- **v53 was still running when this was written.** It must reproduce v52 exactly
  (1862 findings; jansson 84 / libpng 265) to prove the rewritten harness is
  behaviour-preserving. **Until that passes, the fix is not done.**
- `npm run accuracy:gate` has not been run with the new test wired in.

---

## 8. Hygiene

- Confounded **v50 and v51 artifacts deleted** (both `.json` and `.md`)
- Harness reverted to byte-identical-to-HEAD after the two throwaway experiments
  (timeout 900000, then batch size 25), verified by `git diff`
- `repair-verification-results.json` and `soundness-audit.json` restored to HEAD
- Stub scanner binaries removed from the scratchpad
- Memory `vulsdetector-toybox-scan-timeout` updated: it previously advised
  "lower the batch size **or** raise the timeout"; the timeout route is now
  recorded as measured-and-failed

---

## 9. Suggested next steps

1. Confirm v53 reproduces v52, then run `npm run accuracy:gate`
2. Commit the branch and open a PR
3. Decide whether v52 should be kept as the recorded scan superseding v49 — it is
   16 commits newer and the first valid scan since
4. Consider whether the `--batch-size` default should eventually move off 250,
   given toybox has exactly 250 files and lands in a single all-or-nothing batch
