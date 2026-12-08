# Static analysis + LLMs — the landscape, and where VulsDetector sits

Research scan, 2026-08-14. Purpose: map what has been done on combining static
analysis tools with LLMs, and position VulsDetector (Job 1 FIND = static scanners;
Job 2 JUDGE = evidence-contract adjudication) against it.

## The one strategic finding

**Almost the entire field puts the LLM in the judge's seat** — the LLM decides
whether an alert is a true positive, infers the missing spec, or reasons about
feasibility. VulsDetector is unusual in the opposite direction: its judge is
**symbolic and sound** (mutation audit: 0 unsafe refutations, since also audited
against 433 real CVE pairs), and the LLM is kept
out of the decisive path (presentation/threat-model only). The closest academic
relatives to VulsDetector are therefore *not* the popular FP-triage papers but the
**sound neuro-symbolic** line (LLM proposes, a checker verifies).

Two independent teams have arrived at VulsDetector's exact vocabulary:
- **ZeroFalse** treats static-analyzer outputs as *"structured contracts"* enriched
  with traces + CWE knowledge before adjudication — i.e. the evidence-contract
  idea, but adjudicated by an LLM rather than a sound checker.
- The **mock-court** framework runs prosecutor/defense/**judge** LLM agents over a
  candidate — the JUDGE metaphor, made multi-agent and probabilistic.

That convergence is good news for the thesis framing and also names the
competitors to differentiate from.

## Landscape (who does what)

| System | What the LLM does | What static does | Sound? | Result / benchmark |
|---|---|---|---|---|
| **IRIS** (Cornell, ICLR'25) | infers taint specs; filters CodeQL paths | CodeQL whole-repo dataflow | no | 27→55 of 120 real Java vulns; −5pt false-discovery vs CodeQL; CWE-Bench-Java |
| **ZeroFalse** ('25) | adjudicates enriched alert "contracts" | analyzer emits alerts+traces | no | F1 0.91 OWASP-Java, 0.955 OpenVuln (LLM-graded) |
| **Path-feasibility FP filter** (2506.10322) | judges whether a reported path can execute | CodeQL/Infer/Cppcheck alerts | conservative-by-prompt | large FP cuts on Linux/OpenSSL/Libav |
| **LLMDFA** | source/sink ID, function summaries, path-feasibility | none (LLM does the DFA) | no | compilation-free dataflow |
| **LLift** | reasons about complex UBI constraints | UBITect/SUTURE under-constrained bug reports | no | fewer FPs on Linux use-before-init |
| **LLM4SA / LLM4FPM** | FP mitigation; code-slice context | analyzer alerts | no | first LLM FP-mitigation; slicing for context |
| **Mock-court / AEGIS** | multi-agent prosecutor/defense/judge debate | candidate alerts | no | debate reduces spurious alerts |
| **LLM + BMC invariants** (ASE'24), **Quokka** | proposes loop invariants / predicates | **SMT/BMC checks each candidate** | **YES** | only inductive, checker-verified invariants returned |
| **LeanGuard** (`2607.03963`, Jul'26) | filters AST-extracted candidate facts; participates in evidence-aware adjudication | compiles surviving facts into Lean 4 scope-guard obligations | partial (obligations modelled in Lean 4, open without a sufficient guard; adjudicator weighs neural + symbolic verdicts) | instantiated across 5 CWE classes; argues LLMs discharge safety obligations prematurely |
| **NeuroLog** (`2606.00669`, May/Oct'26) | extracts per-function dataflow facts; writes Python crash script from Z3 SAT model | Soufflé Datalog + Z3 SAT models + ASan crash confirmation | **YES for confirmed crashes** (ASan-validated; LLM facts unsound statically) | 8 CVE-class bugs across `stb`/`cJSON`/`libxml2`/FFmpeg/`curl` (incl. CVE-2023-38545) + 5 `libarchive` bugs (4 new) |
| **P2Patch** (`2610.20245`, Oct'26) | adversarial exploitation agent + patching agent loop | PoV execution + independent held-out evaluation oracles | dynamic oracle (per accumulated PoV) | 101 C/C++ & Java CVEs: distinct confirmed exploit in 41% of runs after the original PoV was blocked; held-out closure 78.1%→84.7%, beyond-upstream 42.1%→62.5% |
| **Fixed Detectors, Moving Code** (`2611.03742`, Nov'26) | n/a (empirical SAST study) | 3 CodeQL releases, 3 Infer releases, 1 Semgrep config | empirical audit | 20,000 C/C++ cases (1,116 projects, 2016–2025): F1 0.066–0.478, AUROC 0.495–0.526; **78.96%** of Semgrep runs had parser/timeout diagnostics while reporting success |
| **Mizzle** (`2607.11611`, Jul/Oct'26) | agent produces machine-checked incorrectness proofs for bug reports | Rocq/Iris mechanized concurrent incorrectness separation logic (OCaml) | **YES (logic proved sound and complete; instantiated for stuckness, memory races, non-linearizability)** | certifies seeded OCaml races/linearizability bugs (<$1/bug) + 2 previously unknown linearizability bugs |
| **VulsDetector (this project)** | presentation / threat model only | scanners FIND; **symbolic evidence contract JUDGES** | **YES (0 unsafe refutations, audited internally and on PrimeVul)** | ~13% decisive at 100% audited precision; 9.0% on PrimeVul with 0 confirmed unsafe refutations over 433 CVE pairs |

## Closest relatives, and how VulsDetector differs

**Sound neuro-symbolic (the true sibling).** "LLM Meets Bounded Model Checking"
(ASE 2024) and Quokka use a *query–filter–reassemble* loop: the LLM emits candidate
predicates, a symbolic verifier (SMT/BMC) checks each for inductiveness, and only
checked artifacts survive — "every symbolic transition is checked for soundness,
even when suggested by neural components." This is exactly VulsDetector's
propose-verify / lemma-verifier / witness discipline, and its guarantee. **The
difference:** those target invariant *synthesis for verification*; VulsDetector
targets *triage of scanner alerts* with the same soundness contract. That is a
defensible, less-crowded niche.

**IRIS (neuro-symbolic triage).** Uses the LLM to *supply the missing spec*
(taint sources/sinks) so CodeQL can run, then filters paths. VulsDetector refuses
to let the LLM supply facts that would decide a verdict — because an invented spec
can refute a real bug. IRIS trades soundness for recall (27→55). This is the exact
tradeoff VulsDetector's §4.8 ceiling is about: IRIS *takes* the recall by trusting
the LLM; VulsDetector *declines* it to keep 0 unsafe refutations. Both are valid;
they optimize different axes, and the thesis should say so.

**ZeroFalse (evidence contracts, LLM-judged).** Nearest in *vocabulary*. Enriches
alerts into contracts, then an LLM grades them; reports F1 ~0.91–0.955. **Caveat
for the thesis:** those numbers are LLM-adjudicated on OWASP/OpenVuln, not audited
for soundness, and OWASP-Java Benchmark is synthetic (like Juliet). VulsDetector's
contribution over ZeroFalse is the *sound* adjudicator + the mutation audit that
proves it never refutes a real bug.

**Path-feasibility FP reduction (2506.10322).** LLM decides if a static path is
feasible — a probabilistic version of VulsDetector's conditional contracts
("safe if `n ≤ cap`"). VulsDetector states the *condition* soundly and abstains;
this paper *answers* it with an LLM. A hybrid worth noting: VulsDetector could
surface its conditional premises to an LLM for a **non-authoritative** feasibility
hint, clearly separated from the sound verdict.

## The reality-check literature (this validates the design)

- **PrimeVul** / "Vulnerability Detection with Code LMs: How Far Are We?" (ICSE'25):
  SOTA LLMs score **<12% accuracy** telling vulnerable from patched code; a 7B model
  that scored **68% F1 on BigVul managed 3.09% F1 on PrimeVul** once leakage and
  realistic splits were controlled. Old benchmarks massively overstate LLM ability.
- **Calibration Without Comprehension** ('26): fine-tuned LLMs for systems-software
  vuln detection are calibrated to dataset artifacts, not understanding.

Takeaway: an LLM *as detector or as sound judge* is not trustworthy on real C.
VulsDetector's choice to keep the LLM out of the decisive path is empirically the
right call, and these papers are the citations that justify it.

## Industry (shipped products)

- **Semgrep Assistant**: GPT-4 triage over Semgrep dataflow; reports ~95% FP-ID
  accuracy, auto-handles ~60% of triage, ~96% agreement with researchers, and
  learns rules from human triage ("Memories"). The bar for a *product* triage layer.
- **Snyk DeepCode AI**: "symbolic + generative"; crucially **re-checks LLM-generated
  fixes against its own rules to filter hallucinations** — the same
  propose-then-verify guardrail VulsDetector applies to verdicts.
- **GitHub**: CodeQL for detection, Copilot Autofix (LLM) only for *remediation* —
  deliberately no LLM at the detection layer, echoing the soundness concern.

## What this means for VulsDetector

1. **Positioning / novelty.** The defensible claim is not "we combine static + LLM"
   (crowded) but "we combine static + a **sound symbolic** judge with an auditable
   0-unsafe-refutation guarantee, and we measure the honest ceiling." Cite ZeroFalse
   and IRIS as the LLM-judged contrast; cite ASE'24/Quokka as the sound-neurosymbolic
   precedent VulsDetector extends from verification to triage.
2. **Benchmarks to adopt** (beyond Juliet/MegaVul, which overstate): **PrimeVul**
   (realistic, leakage-controlled), **CWE-Bench-Java** (IRIS's real-repo set — but
   Java), **OWASP Java Benchmark** / **OpenVuln** (to compare on ZeroFalse's turf).
   For C specifically the field is thin — a realistic C benchmark is itself a gap.
   **PrimeVul is now adopted and run** — see the outcome table below.
3. **Opportunities that keep soundness intact** — every one of these was sized
   before it was built, and the outcomes are recorded in the next section.
   - IRIS-style **LLM spec inference** could feed VulsDetector's *index* (candidate
     taint sources), then the symbolic judge verifies — recall without trusting the LLM.
   - Per-project **allocator-wrapper inference** (arXiv 2509.22530), done
     symbolically so no model is trusted.
   - Path-feasibility as a **non-authoritative hint** attached to conditional
     contracts (labeled advisory, never a verdict).
   - "Memories"-style learning of *rules/packs* from human triage (Job 1 side),
     which does not touch verdict soundness.
4. **Threat to acknowledge.** LLM-judged systems report much higher raw coverage/F1.
   The thesis must pre-empt "why is your decisive coverage only ~13%?" with the
   soundness/precision tradeoff and the reality-check citations — the low number is
   the *point*, not a weakness.

## What the ideas actually returned (cycle 11, 2026-08-15)

The scan above was turned into `CYCLE11_PLAN.md` and every idea was sized before
anything was built. Recorded here adopt-or-decline either way, because a declined
idea with a number behind it is evidence too.

| Idea (source) | Verdict | The measurement behind it |
|---|---|---|
| **PrimeVul as an external soundness audit** (ICSE'25) | **Adopted, and it is the strongest result the project has** | 433 vulnerable/patched pairs, 143 projects. 57 candidate unsafe refutations → **0 confirmed**. The paired control settles it: 57 on the vulnerable half vs 58 on the patched half, so the verdicts concern properties the CVE fix never touched. Honest negatives: 0 violations on either half, and 9.0% decisive vs ~13% on repositories — both caused by single-function scope having no workspace context. `scripts/evaluate_primevul.cjs` |
| **CWE-specialised, contract-grounded advisory prompts** (ZeroFalse) | **Adopted** | Prompt-only change, no new subsystem. Per-CWE guidance for 13 families, plus the contract's one open condition fed to the model. Advisory badge only; verdicts untouched. `src/aiTriage.ts` |
| **Per-project allocator-wrapper inference** (arXiv 2509.22530, IRIS spec inference) | **Declined, ceiling = 1** | A symbolic wrapper detector found jansson's and toybox's candidates but decided **0** extra findings — `jsonp_malloc` allocates through a function pointer, which structure cannot soundly size. The generous ceiling (any call carrying the write extent among its arguments) returned **3 matches, 2 of them `s = memcpy(s, …)` pointer-returns: real surface 1.** Cycle 10's hardcoded `xmalloc`/`xzalloc` already captured the wrapper population these repos have. The mechanism pays at kernel scale; our corpus is not that. |
| **LLM+BMC invariant synthesis** (ASE'24, Quokka) | **Declined** | Already tried from our side in cycle 3: propose-verify, a solver and witnesses all measured ~0 decisive coverage on both corpora, and cycle 8's lattice spike died on its own probe. A verified invariant needs something to bound, and §4.8's write lengths are unbounded in the source. Cited as precedent for the discipline, not rebuilt. |
| **IRIS-style taint-spec inference for recall** | **Declined** | The static-tool audit measured this exact trade: dropping Job 1's exclusions lifts raw recall (+11 TP on Juliet dev) and Job 2's decisive output does not move, because the unlocked class is unbounded. More sources means more alerts to abstain on. Noted in the thesis as the recall/soundness fork where IRIS goes the other way. |
| **Mock-court multi-agent debate** (2505.10961) | **Declined** | Multiplies LLM cost for a verdict that stays probabilistic. Human validation bounded judged precision at 16.1% error; debate does not close that to a 0-unsafe-refutation standard. |
| **"Memories"-style rule learning from human triage** (Semgrep Assistant) | **Declined** | Needs a human triage stream an FYP does not have. Our calibration review produced 37-alert batches, far below what rule learning needs. |
| **Path-feasibility hints on conditional contracts** (2506.10322) | **Open** | Advisory ranking only; the verdict stays `unresolved`. Unblocked now that the advisory plumbing shipped, and quota-gated. |
| **Snyk-style fix re-checking** | **Already shipped** | Property replay, scanner replay, no-new-findings replay and certificates already exist. Parity to cite, nothing to build. |

Two things this table is evidence for. First, the **measurement filter works**: three
of the four ideas that looked most promising on paper returned 0–1 before any of them
cost more than an afternoon. Second, the **soundness filter cost us nothing we could
have kept** — every declined idea was declined on its own numbers, not on principle.

## Second scan (2026-08-15), and what it changed

A deeper external scan was commissioned and delivered in `research/gemini/`. Its
citations were then checked **mechanically** against the arXiv API and CrossRef —
`research/gemini/CITATION_VERIFICATION.md`, reproducible with
`bash research/gemini/verify_ids.sh`. Of 48 identifiers, **39 resolve correctly and
9 do not**, despite the dossier reporting "0 hallucinated citations" over three
passes. Everything below is from the 39, re-checked here.

**Corrections to the table above.** Four of the original rows were wrong:

- The path-feasibility system is named **LLM4PFA** (Du et al., `arXiv:2506.10322`).
  It filters 72–96% of false positives and misses 3 of 45 true positives — a number
  worth quoting, because it is the honest cost of an LLM answering a feasibility
  question that our conditional contracts only *state*.
- The mock-court paper is **"Let the Trial Begin" / VulTrial** (Widyasari et al.,
  ICSE 2026, `arXiv:2505.10961`). **AEGIS is a different system**; the two were
  conflated.
- **LLift** is OOPSLA 2024 (`10.1145/3649828`), not USENIX Security.
- **LLMDFA** is `arXiv:2402.10754` (Wang et al.), not 2405.11711.

IRIS's affiliation is left as-is: the dossier "corrected" it to UPenn/Purdue, but
Saikat Dutta is at Cornell, and the arXiv page lists no affiliations. Unverified
either way, so not worth stating.

**Two siblings we had missed, both of which keep the LLM out of the decisive path:**

- **SAILOR** (Shafiuzzaman, Desai, Guo, Bultan, `arXiv:2604.06506`, 2026) — CodeQL
  targets the search, an LLM synthesises KLEE harnesses, and **KLEE plus
  AddressSanitizer decide**; 379 previously unknown bugs, and removing the CodeQL
  targeting drops that to 31. The closest thing in the literature to our discipline,
  but it *discovers* bugs dynamically rather than *adjudicating* static alerts.
- **MemHint** (`arXiv:2603.27224`, 2026) — LLM-inferred memory-leak summaries with
  Z3 checking reachability. Neuro-symbolic, but the LLM still participates in the
  final validation, which is exactly the line we do not cross.

Neither displaces the novelty claim, and both make it sharper: the gap is not
"sound neuro-symbolic" in general, it is **sound adjudication of existing scanner
alerts for C**.

**The theory our write-up was missing (the most useful thing in the scan).**
Abstention has a formal literature and a vocabulary we were not using:
**selective classification** — Chow's reject option (`10.1109/TIT.1970.1054406`),
then El-Yaniv & Wiener and Geifman & El-Yaniv. It gives exactly the frame this
project needs: *coverage* φ (our ~13%) reported against *selective risk* R (our
0.00 audited), rather than coverage alone, which always reads as a weakness.
Adjacent and equally citable: **conditional model checking** (Beyer et al.,
`10.1145/2393596.2393664`), which outputs the condition under which a claim holds
— our `VulnerabilityCondition` in someone else's notation — and **three-valued
abstraction** (TVLA, `10.1145/514188.514190`), whose {true, false, unknown} domain
is our three outcomes. Adopt the vocabulary in the thesis; there is nothing to
build.

**Developer-tolerance numbers, replacing folklore.** Google's Tricorder
(`10.1145/3188720`) targets an effective false-positive rate **under 10%**, and
Meta's Infer (`10.1145/3338112`) reports roughly **70% fix rates at diff time
against near-zero on batch dashboards** — the finding is about *when* a warning
arrives, not only how often it is wrong.

**Dataset critique, with measured rates.** Croft et al.
(`10.1109/ICSE48619.2023.00022`) measure **20–71% label noise and 17–99%
duplication** across the popular vulnerability datasets, and Chakraborty et al.
(`10.1109/TSE.2021.3087402`) show the models learn dataset artifacts. This is the
citation chain behind our choice of PrimeVul over BigVul/Devign.

**Two things not to reuse as stated.** **CyberForge** (`arXiv:2608.06471`) is
*injected* vulnerabilities for agent training — it belongs beside LAVA, not beside
PrimeVul. **CodeCureAgent** is Java, so it is related work, not a C/C++ comparison.

## Third scan (late 2026: May–November 2026)

Five late-2026 papers were re-verified on 2026-12-05 against their primary
arXiv abstract pages (titles, authors, dates, and abstract claims). Together they sharpen five axes of VulsDetector's
design: sound obligation discharge, SAT-model witnessing, adversarial repair
verification, honest SAST degradation accounting, and incorrectness-logic duality.

- **Closest sound-obligation sibling — LeanGuard** (Zhao, Chen, Lu, Yang, Cheng,
  Wang, *"Neuro-Symbolic Reasoning for Vulnerability Detection"*, `arXiv:2607.03963`,
  Jul 2026). Argues LLM vulnerability detection fails because models discharge safety
  obligations too early, and enforces role separation: an LLM acts as a semantic
  filter over AST-extracted candidate facts, surviving facts compile into a **Lean 4**
  verification model where dangerous operations must be matched by scope-covering
  guards (otherwise the obligation stays open), and an evidence-aware adjudicator
  weighs the symbolic and neural verdicts by the quality of each across 5 CWE
  classes. **How VulsDetector differs:** VulsDetector extracts facts deterministically
  from source/compiler ASTs (never letting an LLM prune AST facts) and keeps the
  LLM completely out of the decisive safety/violation path so an open obligation is
  never discharged to safe by a neural signal — preserving 0 unsafe refutations and
  zero silent suppression.
- **Neuro-symbolic SAT-model-to-witness discovery — NeuroLog** (Rawat, *"NeuroLog:
  Reasoning You Can Audit -- Neuro-Symbolic Vulnerability Discovery via LLM Facts,
  Datalog, and SMT"*, `arXiv:2606.00669`, May 2026, updated Oct 2026). Combines
  per-function LLM dataflow-fact extraction, Soufflé Datalog composition, a Z3
  feasibility pass that emits a **SAT model as a first-class artifact**, and an LLM
  agent that turns each SAT model into a Python crash-input generator validated
  under AddressSanitizer — re-discovering 8 ASan-confirmed CVE-class bugs across
  `stb`, `cJSON`, `libxml2`, an FFmpeg demuxer slice, and `curl 8.3.0` (including
  CVE-2023-38545) plus 5 memory-safety bugs (4 previously unreported) on
  `libarchive` HEAD. **Positioning:** NeuroLog targets build-free bug *discovery*
  from LLM-extracted facts (statically unsound until ASan confirms a crash), whereas
  VulsDetector performs sound *adjudication* of scanner alerts from deterministic
  facts. NeuroLog directly informs VulsDetector's asymmetric violation-only witness
  track (`src/bmc.ts` Z3 SAT models feeding runtime witnesses, never safety proofs).
- **Adversarial repair oracle critique — P2Patch** (Iranmanesh, Moradi Sabet,
  Marefat, Javidi Ghasr, Newman Nereyabagabo, Amouzesh, Malhi, Velasco, Chung,
  Tayebi, *"P2Patch: Exploit-Guided Vulnerability
  Repair"*, `arXiv:2610.20245`, Oct 2026). Treats every candidate patch as a new
  attack target in an adversarial exploitation/patching loop whose accumulated PoVs
  become permanent repair requirements separate from held-out oracles. Across **101
  C/C++ and Java CVE subjects**, P2Patch finds a distinct confirmed exploit in
  **41%** of runs after a candidate patch already blocked its original PoV, and
  raises held-out fix-closed coverage from **78.1% to 84.7%** (beyond-upstream
  coverage **42.1% to 62.5%**) over single-pass Claude Code repair. This empirically
  validates VulsDetector's critique of single-oracle "analyzer silence" and directly
  motivates adding an independent adversarial patch challenger before issuing V2
  `VerificationCertificate` artifacts.
- **Temporal SAST coverage & silent-degradation audit — Fixed Detectors, Moving
  Code** (Tang, Zhang, Cai, *"Fixed Detectors, Moving Code: How Well Do Static
  Security Analyzers Hold Up over a Decade of C/C++ Evolution?"*, `arXiv:2611.03742`,
  Nov 2026, revised Nov 29). Audits three CodeQL releases, three Infer releases, and one Semgrep
  configuration across **20,000 vulnerable and fixed C/C++ cases from 1,116
  open-source projects (2016–2025)**. Changed-file F1 spans **0.066 to 0.478** with
  count-based AUROC near chance (**0.495–0.526**); critically, **78.96%** of Semgrep
  cases exhibit parser or timeout diagnostics even though every run reports success.
  This is direct large-scale C/C++ validation of VulsDetector's explicit scan
  coverage receipts (`canReportNoFindings`), zero silent suppression, and
  compiler-backed complementary checks.
- **Mechanized incorrectness logic / asymmetric bug certification — Mizzle**
  (Moine, Westrick, Tassarotti, *"Mizzle: A Complete Concurrent Incorrectness Logic
  with Applications to Agentic Bug Certification"*, `arXiv:2607.11611`, Jul 2026,
  updated Oct 2026). Requires an LLM bug-finding agent to attach a **machine-checked
  proof** in an incorrectness separation logic mechanized in **Rocq** on **Iris**
  for a concurrent subset of **OCaml** (proved sound and complete; instantiated for stuckness,
  memory races under sequential consistency, and non-linearizability), certifying seeded bugs for under $1 each
  and reporting two previously unknown linearizability bugs. Mizzle formalizes the
  asymmetric duality VulsDetector applies in C/C++: over-approximate reasoning for
  0-unsafe-refutation safety verdicts (`bounded-safety-evidenced`) paired with
  under-approximate / witness-certified reasoning for 0-FP bug confirmation
  (`violation-supported`).

**Pending verification:** none. All five entries above resolved to arXiv records
(arXiv preprints, not peer-reviewed venues as of 2026-12-05). Statements about
VulsDetector's own design or roadmap (e.g. `patchChallenger.ts`, V2 certificates)
are project positioning, not claims made by the cited papers.

## Sources

- IRIS — https://arxiv.org/abs/2405.17238
- ZeroFalse — https://arxiv.org/abs/2510.02534
- Path-feasibility FP reduction — https://arxiv.org/pdf/2506.10322
- LLMDFA / LLift / LLM4SA — via https://arxiv.org/abs/2405.17238 refs and https://arxiv.org/pdf/2504.11711
- Mock-court agents — https://arxiv.org/pdf/2505.10961
- LLM + Bounded Model Checking (ASE'24) — https://dl.acm.org/doi/10.1145/3691620.3695014
- Quokka (invariant synthesis) — https://arxiv.org/pdf/2509.21629
- LLM-enhanced allocation function detection — https://arxiv.org/abs/2509.22530
- SAILOR (symbolic execution decides, LLM proposes) — https://arxiv.org/abs/2604.06506
- MemHint (LLM leak summaries + Z3) — https://arxiv.org/abs/2603.27224
- LLift (OOPSLA 2024) — https://doi.org/10.1145/3649828
- LLM4SA — https://doi.org/10.1145/3653718
- Chow, reject option (1970) — https://doi.org/10.1109/TIT.1970.1054406
- Conditional model checking (Beyer et al., FSE 2012) — https://doi.org/10.1145/2393596.2393664
- TVLA, parametric shape analysis via 3-valued logic — https://doi.org/10.1145/514188.514190
- Proof-carrying code (Necula, POPL 1997) — https://doi.org/10.1145/263699.263712
- Verasco, a formally-verified C static analyzer — https://doi.org/10.1145/2676726.2676966
- CSSV (string/buffer analysis, PLDI 2003) — https://doi.org/10.1145/781131.781149
- Correctness witnesses (FSE 2016) — https://doi.org/10.1145/2950290.2950351
- In defense of soundiness — https://doi.org/10.1145/2644805
- Abductive error diagnosis (Dillig et al., PLDI 2012) — https://doi.org/10.1145/2254064.2254087
- Tricorder (Google, CACM 2018) — https://doi.org/10.1145/3188720
- Scaling static analyses at Facebook (CACM 2019) — https://doi.org/10.1145/3338112
- Why developers don't use static analysis tools (ICSE 2013) — https://doi.org/10.1109/ICSE.2013.6606613
- Data quality for vulnerability datasets (Croft et al., ICSE 2023) — https://doi.org/10.1109/ICSE48619.2023.00022
- Deep learning vulnerability detection: are we there yet? — https://doi.org/10.1109/TSE.2021.3087402
- Full verification record for the second scan — `research/gemini/CITATION_VERIFICATION.md`
- PrimeVul / "How Far Are We?" (ICSE'25) — https://dl.acm.org/doi/10.1109/ICSE55347.2025.00038
- PrimeVul paired test split (HuggingFace mirror; the official Drive is quota-blocked) —
  https://huggingface.co/datasets/colin/PrimeVul
- Calibration Without Comprehension — https://arxiv.org/pdf/2606.20502
- LLMs vs static tools benchmark — https://arxiv.org/pdf/2508.04448
- Sifting the Noise (agentic FP filtering) — https://arxiv.org/html/2601.22952v1
- Semgrep Assistant — https://semgrep.dev/docs/semgrep-assistant/overview
- Snyk DeepCode AI / GitHub — https://cycode.com/blog/ai-cybersecurity-tools/
- LeanGuard (Neuro-Symbolic Reasoning for Vulnerability Detection) — https://arxiv.org/abs/2607.03963
- NeuroLog (Neuro-Symbolic Vulnerability Discovery via LLM Facts, Datalog, and SMT) — https://arxiv.org/abs/2606.00669
- P2Patch (Exploit-Guided Vulnerability Repair) — https://arxiv.org/abs/2610.20245
- Fixed Detectors, Moving Code (Decade of C/C++ SAST Evolution) — https://arxiv.org/abs/2611.03742
- Mizzle (Complete Concurrent Incorrectness Logic & Agentic Bug Certification) — https://arxiv.org/abs/2607.11611
