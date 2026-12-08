# Cycle 11 — What the literature teaches us, filtered through our own measurements

**Status: 2026-08-15 — items 1, 2, 3 and 5 done; item D (feasibility hints) is the
only one still open, and it is optional and quota-gated.** Outcomes for every idea
are recorded in `RELATED_WORK_LLM_STATIC.md` §"What the ideas actually returned".
Input: the research scan in
`RELATED_WORK_LLM_STATIC.md`. Method: every idea from the papers is tested against
two filters before anything is built:

1. **Soundness filter.** The LLM never decides a verdict. Anything probabilistic
   goes to Job 1 (FIND — allowed to be noisy) or to advisory surfaces (ranking,
   hints), never to Job 2's decisive path. PrimeVul (ICSE'25) is the evidence this
   is right: SOTA LLMs score <12% accuracy on real vulnerable-vs-patched C.
2. **Measurement filter.** This project has killed three planned subsystems on
   their own sizing probes, and its real gains came from repairs, not new
   reasoning. So every adopted idea gets a sizing spike with a decline threshold
   *before* implementation.

## Per-paper verdicts

### ADOPT — sized and built if the spike clears

**A. Allocation-function detection (arXiv 2509.22530, "Boosting Pointer Analysis
with LLM-Enhanced Allocation Function Detection") + IRIS's spec-inference idea.**
The single most transferable finding, because *our own cycle 10 already proved the
mechanism*: the alloc-proof's enabler was allocator **vocabulary** (hardcoded
`xmalloc`/`xzalloc` gave +7; libpng/jansson got 0 because their wrappers —
`png_malloc`, `jsonp_malloc` — are not in the list). The papers' lesson: infer
allocation functions per project instead of hardcoding them. Our twist keeps it
sound without any LLM: a **symbolic wrapper detector** — a function whose body
provably returns `malloc(param)` (or assigns it and returns that variable) is an
allocator wrapper sized by that parameter. Propose-verify where the verifier is
a structural check on the wrapper body; no trust in any model.
→ **Spike W first:** count abstaining unseen findings whose sink destination is
allocated by a local wrapper with a size structurally comparable to the write.
Decline below ~10.

**B. PrimeVul as a real-C benchmark (ICSE'25).** PrimeVul is function-level
**C/C++** from real CVEs, leakage-controlled, with vulnerable/patched *pairs*.
Two uses, both pure measurement (no code risk):
- **Unsafe-refutation check on real CVEs:** run Job 2 over the vulnerable
  functions of pairs; every `bounded-safety-evidenced` on a truly vulnerable
  function is a potential unsafe refutation — the strongest external audit of the
  0-unsafe-refutations claim we can get.
- **Honest coverage on real-world C:** decisive coverage on PrimeVul's population,
  reported next to the unseen-repo 13–14%.
→ **Spike P first:** is the dataset locally available / downloadable, and does the
function-level format carry enough context for our function-scoped proofs?
Caveat to record up front: PrimeVul is single-function, so the workspace index has
nothing to resolve — coverage will be lower than repo scans, and that is itself a
finding about context, matching PrimeVul's own "richer context" conclusion.

### ADAPT — advisory only, cheap, uses infrastructure we already have

**C. ZeroFalse's two prompt lessons for our existing advisory AI triage.** We
already ship a non-decisive `aiTriage` pass. ZeroFalse measured that (i)
**CWE-specialized prompts** beat generic ones and (ii) the LLM judges better when
given the **enriched contract** (traces, facts, missing evidence) rather than raw
code. We already *build* evidence contracts — but the triage prompt predates them.
Change: feed the contract (facts, missing evidence, condition) into the advisory
prompt, per-CWE template. Advisory badge only; verdicts untouched.
→ Gate: prompt-only change, no new subsystem; verify on the reviewed corpus that
advisory agreement does not degrade. Quota-limited, so this lands behind a flag.

**D. Path-feasibility hints (arXiv 2506.10322) on our conditional contracts.** We
emit ~275 conditions ("safe if `strlen(name)+1 ≤ 128`"). The paper answers such
questions with an LLM. We adapt it as **ranking, not verdict**: an advisory pass
may mark a condition "likely holds / likely violated" to reorder the worklist.
The verdict stays `unresolved`; the badge says advisory.
→ Same flag and quota gate as C. Build only after C proves the plumbing.

### DECLINE — with the measurement that justifies it

- **LLM+BMC invariant synthesis (ASE'24, Quokka).** Already tried from our side:
  cycle 3 built propose-verify, a solver, and witnesses — **~0 decisive coverage**
  on both corpora, and cycle 8's lattice spike died on its own probe. The papers
  target verification tasks where invariants pay; our residue's write lengths are
  unbounded in the source (§4.8), so a verified invariant has nothing to bound.
  Cite as precedent for the propose-verify discipline; do not rebuild.
- **Mock-court multi-agent debate (2505.10961).** Multiplies LLM cost for a
  verdict that is still probabilistic. Our human-validation memory says the bound
  on judged precision was 16.1% error at batch 2 — debate does not close that to
  the 0-unsafe-refutation standard. Advisory value duplicated by C/D at lower cost.
- **IRIS-style LLM taint-spec inference for Job 1 recall.** The audit measured
  this exact tradeoff: removing Job 1's exclusions lifts raw recall (+11 TP on
  Juliet dev) and Job 2's decisive output does not move, because the unlocked
  class is unbounded. More sources = more alerts Job 2 must abstain on. Declined
  for coverage; noted in the thesis as the recall/soundness fork where IRIS goes
  the other way.
- **Semgrep-Assistant-style "Memories" (rules learned from human triage).** Needs
  a human triage stream we do not have in an FYP; the calibration-review command
  exists but produced 37-alert batches, far below what rule-learning needs.
- **Snyk-style fix re-checking.** Already shipped (property replay, scanner
  replay, no-new-findings replay, certificates). Parity to cite, nothing to build.

## Order of work

1. **Spike W** (wrapper surface — local, fast, no network). Build only if ≥ ~10.
2. **Spike P** (PrimeVul availability + format fit). If it fits, run the
   unsafe-refutation check first — it is the highest-value number in the plan.
3. **C** (contract-grounded, CWE-specialized advisory prompts) behind a flag.
4. **D** (feasibility hints on conditionals) only after C works.
5. Update `RELATED_WORK_LLM_STATIC.md` §"What this means" with what the spikes
   actually returned, adopt-or-decline recorded either way.

## Spike results (2026-08-14, same day)

**Spike W — DECLINED, ceiling = 1.** Two probes:
- A symbolic wrapper detector over the unseen repos found jansson's and toybox's
  candidate wrappers but decided **0** additional findings. jansson's
  `jsonp_malloc` allocates through a *function pointer* (`(*do_malloc)(size)`),
  which structure cannot soundly size; libpng's `png_malloc_base` hides behind a
  `PNG_FUNCTION` macro header and a cast.
- Rather than perfecting the detector, the **generous ceiling** was measured:
  abstaining findings whose destination is assigned from *any* call carrying the
  write extent among its arguments. Result: **3 matches, of which 2 are
  `s = memcpy(s, …)` pointer-returns (not allocations) — real surface: 1**
  (`pngmem.c:57`, inside libpng's own allocator implementation).
  Cycle 10's hardcoded x-wrappers already captured the wrapper population these
  repos actually have. The paper's mechanism pays on kernel-scale code with
  hundreds of wrappers; our corpus is not that. **Fourth subsystem to die on its
  own probe; probe cost ~20 minutes.**

**Spike P — DONE, and it is the strongest result this project has produced.**
Downloaded with approval (the official Google Drive is quota-blocked; the
HuggingFace mirror `colin/PrimeVul` works with plain curl). 870 records = **433
vulnerable/patched pairs across 143 real projects**. Harness:
`scripts/evaluate_primevul.cjs` → `evaluation/results/primevul-audit.json`.

| | vulnerable half | patched half |
|---|---:|---:|
| alerts adjudicated | 631 | 610 |
| violation-supported | **0** | **0** |
| bounded-safety-evidenced | 57 | 58 |
| unresolved | 574 | 552 |
| decisive coverage | **9.0%** | 9.5% |

**The headline: 57 candidate unsafe refutations → 0 confirmed.** Read down by
proof shape and by CWE:

- **36** self-sizeof (`memset(&x, 0, sizeof(x))`) — safe by construction, no
  layout assumed; **11** null-check-dominates; **7** capacity-vs-write-length;
  **1** literal source extent; **2** flagged for a human read.
- The 2 flagged were hand-verified in the source: `memset(value, 0, 50)` against a
  declared `char value[50]` — writes exactly 50 into 50. Sound.
- **48 of 57** carry an alert CWE *different* from the CVE's labelled CWE, so they
  are alerts unrelated to the vulnerability. All **9** same-CWE cases are
  `memset(&x, 0, sizeof(x))`, sound whatever the surrounding function does.
- **The control that settles it:** the same refutations appear on the *patched*
  half (57 vs 58). A refutation that targeted the vulnerability itself would fire
  on the vulnerable code and vanish once fixed. Near-identical counts prove these
  verdicts are about properties the fix never touched.

**The honest negatives, reported because they matter:**
- **0 violation-supported on either half.** On single functions the violation
  packs never fire — every violation this project reports depends on workspace
  context that a function-level corpus does not have.
- **9.0% decisive vs ~13% on repository scans**, for the same reason. This is the
  measured cost of missing context, and it matches PrimeVul's own conclusion that
  richer program context is the open problem.

**What it buys the thesis:** the 0-unsafe-refutation claim was previously defended
by our *own* mutation operators — our audit judging our own tool. It is now also
defended against **433 real CVEs from 143 projects that we did not choose**, with
a paired control that distinguishes "sound" from "lucky". That is external
validation of the central claim.

## Exit condition

Same as every cycle: land what the spikes justify, decline the rest with numbers,
and keep the soundness gate at 137+ held / 0 unsafe refutations. A cycle that
declines everything but ships the PrimeVul audit is a *good* outcome — it converts
the literature scan into thesis-grade evidence instead of speculative subsystems.
