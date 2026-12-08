# Last Iteration Plan — Large Repos + Full Accuracy Stack

**Date:** 2026-11-13
**Status:** Plan (awaiting approval to implement)
**Scope rule:** This is the final iteration. Nothing previously deferred is skipped. Large-repo scalability is the delivery frame; Job 2 coverage, LLM triage/explainer, runtime witnesses, and accuracy numbers are in-scope deliverables.

## Thesis claim for this iteration

> VulsDetector can run on large C/C++ repositories with honest coverage accounting, and on that substrate it still improves decisive accuracy through sound Job 2 mechanisms, hardened LLM assistance, and asymmetric runtime witnesses — without silent suppression and without unsafe refutations.

## Constraint inheritance (must not break)

- Job 1 finds; Job 2 judges; LLM never decides `violation-supported` / `bounded-safety-evidenced`.
- Zero silent suppression of scanner findings.
- Abstention remains first-class.
- Size blocked populations before building packs; decline only after a recorded probe (do not skip the attempt).
- Human validation programme stays closed (16.1% upper bound stands); do not reopen batch v3 unless supervisor requires it.
- `npm run accuracy:gate` and `npm run soundness:audit` remain the green bar.

## Declined-as-full-packs vs required-as-work

FINDINGS declined some *full* mechanisms. This iteration still **runs the sized work** and records either a gain or a measured decline — skipping the measurement is what is forbidden.

| Topic | How it enters this iteration |
|---|---|
| Aggregate layout | Sound-interval probe only; refuse bitfields/packed/FAM; never exact-number sizeof. Expected outcome may still be decline — must be measured and written. |
| CWE-22 path pack | Do not claim decisive safety. Ship **classification + ranking support** (user-controlled vs confined) so large-repo path alerts are reviewable; decisive pack remains abstain-by-default. |
| Inter-proc write length | Re-probe on large-repo corpus after discovery fixes; if ceiling still ~0, document and stop. |
| LLM safety-opinion layer | Do **not** revive §10 opinion layer. Instead harden existing triage/explainer (evidence IDs, grounding, deadlines). |
| Runtime witnesses | Continue Cycle 12 decisive-surface path: only when caller capacity is known; witness may support violation only. |

---

## Architecture for the iteration

```mermaid
flowchart TD
  subgraph trackA [Track A Large Repo]
    discovery[Honest discovery admission]
    cancel[Cancellable batched scan]
    memory[Memory-budgeted local analyses]
    codeqlCC[compile_commands CodeQL]
    receipt[Coverage receipt]
    reportUI[Virtualized report default]
  end

  subgraph trackB [Track B Job2 Accuracy]
    sinkAnchor[Sink anchor + revision bind]
    packs[Sized property-pack probes]
    soundness[Real-code audit all packs]
    ranking[Unresolved ranking on large trees]
  end

  subgraph trackC [Track C LLM]
    triageIDs[AI triage evidence-ID gate]
    explainer[Explainer grounding + deadlines]
    contextPilot[One-fact context lookup]
  end

  subgraph trackD [Track D Witnesses]
    surface[Decisive witness surface sizing]
    harness[compile_commands harness refine]
    asym[Violation-only certificates]
  end

  trackA --> trackB
  trackA --> trackD
  trackB --> trackC
  trackB --> evalNode[Accuracy + large-repo evaluation writeup]
  trackC --> evalNode
  trackD --> evalNode
```

**Dependency rule:** Track A lands first enough that Tracks B–D are measured on admitted large inventories, not the silent 2000-file subset.

---

## Track A — Large-repo scalability (delivery frame)

**Primary files:** [`vulsdetector-extension/vulsdetector/src/extension.ts`](../vulsdetector-extension/vulsdetector/src/extension.ts), [`workspaceContext.ts`](../vulsdetector-extension/vulsdetector/src/workspaceContext.ts), [`report/`](../vulsdetector-extension/vulsdetector/src/report/), [`package.json`](../vulsdetector-extension/vulsdetector/package.json)

### A1. Honest discovery
- Replace hard `findFiles(..., 2000)` with configurable `repoSourceAdmissionLimit` (raise default; `0` = uncapped with soft warn).
- Surface discovered / admitted / truncated / exclude patterns in UI and receipt.
- Keep vendor/test excludes; add configurable include/exclude.

### A2. Cancellable Semgrep / Cppcheck
- Repo scan `cancellable: true`; thread `AbortSignal` through batch runners.
- Partial findings on cancel; coverage status `cancelled` / `partial`, never pretend complete.

### A3. Memory budgets
- Stop unbounded `localSources` whole-tree load.
- Budget secrets/interval/lifetime/buffer passes (MiB and/or file caps; prefer files with findings).
- Make `contextResolutionMaxFiles` actually able to exceed hardcoded 4000.

### A4. CodeQL build preference
- Prefer `compile_commands.json` / CMake / configured build before auto-PS1 compile-all.
- Fail fast with actionable message instead of 10–15 min timeout trap.

### A5. Report + receipt
- Default virtualized report for large finding sets.
- Scan coverage receipt JSON: admitted files, truncated, per-engine timings, unanalyzed, cancel/partial.

### A6. Large-repo eval substrate
- One primary large C/C++ target (e.g. WABT / c-ares-scale or bigger) with frozen admission settings.
- Before/after: wall-clock, peak memory if measurable, coverage honesty, finding counts.

---

## Track B — Job 2 coverage + accuracy numbers (primary goal)

**Primary files:** [`evidenceContract.ts`](../vulsdetector-extension/vulsdetector/src/evidenceContract.ts), [`sarifMapping.ts`](../vulsdetector-extension/vulsdetector/src/sarifMapping.ts), new `sinkAnchor.ts` / pack modules, [`scripts/audit_real_findings.cjs`](../vulsdetector-extension/vulsdetector/scripts/audit_real_findings.cjs), evaluation results under `evaluation/results/`

### B1. Sink identity before adjudication (accuracy + soundness)
- Preserve snippet/columns/revision; resolve sink anchor; abstain on ambiguous/stale.
- Acceptance: two statements on one line, repeated call, macro expansion cannot borrow another proof.

### B2. Sized pack probes (must run, may decline after probe)
1. **CWE-467 pointer-sizeof** — consequence-gated proof (VulnHunterX #119 style), deterministic slots only.
2. **Lifetime index** — `free_sites` / `field_writes` lexical or CodeQL-backed attach; expose evidence even when unresolved.
3. **Aggregate layout** — sound interval only; refuse unsafe cases; count population on large + reviewed corpora first.
4. **CWE-22** — ranking/classification facets only; no decisive safety pack unless probe shows ≥ threshold decidable non-user-controlled cases (historical: ~3/90 — expect abstain-dominant outcome, still ship reviewability).
5. **Inter-proc write length** — re-size on large-repo scan; build only if ceiling clears declared threshold.

### B3. Real-code soundness audit across all decisive packs
- Extend operators beyond extent-range to null, format, allocation (and any new pack that ships decisive verdicts).
- Coverage matrix artifact: pack × outcome × fixture/counter/real-code/human.
- Target: every shipped decisive class has ≥1 real-code operator; 0 survivors after fixes; coverage delta reported.

### B4. Accuracy campaign
- Re-run reviewed corpus + unseen (+ large-repo slice).
- Primary reported numbers: decisive coverage, violation/safety precision vs labels, unsafe refutations (must stay 0), large-repo admitted coverage rate.
- Update [`FINDINGS.md`](../FINDINGS.md) with a new section for this iteration (gains and measured declines both).

---

## Track C — LLM triage / explainer changes

**Primary files:** [`aiTriage.ts`](../vulsdetector-extension/vulsdetector/src/aiTriage.ts), [`explainerContract.ts`](../vulsdetector-extension/vulsdetector/src/explainerContext.ts), [`contextLookup.ts`](../vulsdetector-extension/vulsdetector/src/contextLookup.ts), [`llmProviders.ts`](../vulsdetector-extension/vulsdetector/src/llmProviders.ts)

### C1. Triage evidence-ID gate (required)
- Empty evidence → ungrounded; fabricated IDs → ungrounded; mixed real+fake → ungrounded.
- Tests in `ai_triage_test.cjs`. Advisory only; never hides findings.

### C2. Explainer hardening
- Stricter citation/range grounding; deadline behaviour under large-repo latency; privacy-mode unchanged.
- Auto-explain still capped; scale by ranking, not by dumping thousands of LLM calls.

### C3. One-fact context-lookup pilot completion
- Retrieve one missing fact at a time (start: remaining caller capacity); stop on resolve / unavailable / repeat / budget.
- On large repos: budget lookups; never use model-supplied numeric facts in Job 2.

### C4. Explicit non-goal inside this track
- No new LLM “likely-safe / likely-unsafe” decisive or ranking layer (§10 decline stands). Triage remains supports/refutes/needs_context with grounding checks.

---

## Track D — Runtime witnesses

**Primary files:** [`witnessHarness.ts`](../vulsdetector-extension/vulsdetector/src/witnessHarness.ts), [`witnessEligibility.ts`](../vulsdetector-extension/vulsdetector/src/witnessEligibility.ts), Cycle 12 notes in [`CYCLE12_PLAN.md`](../CYCLE12_PLAN.md)

### D1. Decisive-surface sizing (before synthesis spend)
- Eligible only when sink is harnessable **and** caller capacity is real (Cycle 12 second probe logic).
- Declare decline threshold before running (reuse ~20 unless large-repo re-sizing justifies a new declared bar).

### D2. Workspace / compile_commands path
- Prefer building against project compile commands rather than extracted-function-only (FINDINGS §9 remaining path).
- Iterative compile-and-refine for harnesses (SAILOR lesson); LLM may draft harness text; **fault/no-fault decision is runtime only**.

### D3. Certificate asymmetry
- Witness may only add **violation-supporting** evidence.
- Clean run never becomes `bounded-safety-evidenced`.
- Wire into evidence contract with explicit provenance (`witness-runtime`).

### D4. Multi-repo honesty
- If gains concentrate on one repo (e.g. toybox), write that concentration into FINDINGS; do not overclaim external validity.

---

## Suggested calendar (last iteration, ~8 weeks)

| Week | Focus | Exit criterion |
|---|---|---|
| 1 | A1–A2 discovery + cancel; C1 triage ID gate; freeze baseline + replay report | Large tree admits >2000 with truncation flag; cancel works; triage tests green |
| 2 | A3–A5 memory, CodeQL cc, virtual report, receipt | No whole-tree RAM dump; receipt artifact exists |
| 3 | B1 sink anchor; B3 null/format audit operators start | Anchor abstentions tested; audit matrix v0 |
| 4 | B2 sized probes (467, lifetime index, layout probe, CWE-22 ranking, write-length re-size) | Each probe has population table + ship-or-decline note |
| 5 | D1–D3 witness decisive surface + compile_commands harnesses | Declared threshold met or measured decline written |
| 6 | C2–C3 explainer + context lookup budgets on large repo | Grounding tests; lookup budget respected |
| 7 | A6 + B4 accuracy/large-repo campaign; finish B3 survivors | Gates green; numbers table drafted |
| 8 | FINDINGS writeup, supervisor deck, viva story | Single coherent claim with tables for all four tracks |

Compress to 6 weeks by parallelizing B3 operators with A3–A5 and merging C2 into week 6–7.

---

## Success criteria (all required)

1. **Large repo:** >2000 eligible sources scanned or explicitly truncated with visible counts; cancel yields partial + incomplete coverage; report usable at thousands of findings.
2. **Accuracy:** Updated decisive coverage / precision / 0 unsafe refutations on reviewed + unseen; large-repo slice reported separately.
3. **Job 2:** Sink-anchor shipping; every attempted pack has a sizing table; shipped packs covered by real-code audit operators.
4. **LLM:** Ungrounded triage impossible under empty/mixed/fake evidence IDs; explainer/context budgets hold on large trees.
5. **Witnesses:** Decisive-surface probe completed; either ≥threshold program-level violation supports or a written measured decline with concentration caveats.
6. **Gates:** `accuracy:gate` and `soundness:audit` pass after the iteration.

---

## Anti-shortcuts (still forbidden)

- Shipping a decisive CWE-22 “safe” pack without a cleared decidable population.
- Letting witnesses refute (mark safe).
- Letting LLM numeric guesses enter Job 2 facts.
- Quoting precision 1.00 without the human 16.1% bound.
- Claiming large-repo support while discovery silently caps at 2000.

---

## Implementation entry point (when approved)

Start Week 1 in this order:
1. Discovery admission + truncation reporting in `extension.ts` / `package.json`
2. Cancellable repo-scan progress + AbortSignal in batch runners
3. `aiTriage.ts` evidence-ID validation + tests
4. Baseline tag + minimal before/after replay helper for later accuracy tables
