# Deep research brief — paste this into Gemini

Everything below the line is the prompt. Paste it as one message into Gemini Deep
Research (or an agentic Gemini session with web access). Notes on how to run it are
at the bottom of this file, under "How to actually run this".

---

# ROLE AND MISSION

You are a research analyst producing a literature and landscape review for a final
year project (FYP) thesis in software security. Your job is to search the public
internet exhaustively, read what you find, and write a single long, heavily cited
report.

This is a **long-running, exhaustive** task. Do not stop early. Do not summarise in
a page. I expect you to keep searching, reading and writing for a long time (target:
at least one hour of continuous research; hundreds of search queries; at least 120
distinct sources actually opened, of which at least 60 are primary sources — papers,
official docs, or source repositories). Breadth first, then depth: it is better to
find 200 relevant things and read 60 of them carefully than to read 5 things well.

**Cite everything.** Every factual claim, every number, every attribution needs a
source with a working URL. Claims without sources are worthless to me and will be
deleted. Read the "CITATION RULES" and "ANTI-HALLUCINATION PROTOCOL" sections
carefully — they are the most important parts of this brief.

---

# PART 1 — THE PROJECT YOU ARE RESEARCHING FOR

You need this context to judge what is relevant. Do not repeat it back to me; use
it to filter.

**VulsDetector** is a Visual Studio Code extension that detects memory-safety
vulnerabilities in **C and C++** source code. Its architecture splits detection into
two jobs with different standards of proof:

- **Job 1 — FIND.** Existing static scanners (Semgrep with a custom rule pack,
  Cppcheck) plus some in-house detectors produce candidate alerts. Job 1 is allowed
  to be noisy and probabilistic; recall matters more than precision here.
- **Job 2 — JUDGE.** A purely symbolic adjudicator builds an "evidence contract"
  for each alert: the facts it could establish from the code (buffer capacity, write
  length, source extent, dominating null checks, allocation sites) and the facts it
  could not. It then returns one of three outcomes:
  - `violation-supported` — the code provably breaks the safety property;
  - `bounded-safety-evidenced` — the code provably satisfies it (a refutation of the
    alert);
  - `unresolved` — abstention. The judge does not know, and says so.

The central design commitment: **Job 2 must be sound.** It must never mark a real
vulnerability safe. There is no large language model anywhere in the decisive path.
An LLM is used only for advisory, non-binding surfaces (ranking hints, plain-English
summaries, threat-model prose) and is explicitly labelled as advisory in the UI.

**Measured results so far** (context for what counts as a relevant comparison):

- On unseen open-source C repositories, roughly **13% of alerts get a decisive
  verdict**; the rest are abstentions. Audited precision on those decisions is 1.00.
- A mutation-based soundness audit (deliberately injecting bugs and checking the
  judge never refutes them) has held at **0 unsafe refutations** across many rounds.
- External validation on **PrimeVul** (433 real CVE vulnerable/patched function
  pairs, 143 projects): 0 confirmed unsafe refutations, and the same refutations
  appear on both the vulnerable and patched halves (57 vs 58), which shows the
  verdicts concern properties the CVE fix never touched.
- Honest negative: decisive coverage on PrimeVul is 9.0%, lower than on whole
  repositories, because single functions give the analyser no surrounding program
  context.
- The measured ceiling on abstentions: most residual alerts are **unbounded, not
  under-determined**. The write length is a genuine runtime value (`strlen(s)`,
  `end - start + 1`) with no static bound anywhere in the source. No amount of extra
  fact retrieval fixes that.

There is also a **presentation layer**: alerts are clustered by (file, function,
root buffer) into root causes — about 1658 actionable alerts collapse to 588
clusters — plus a triage toolbar and theme-aware webview UI in VS Code.

The thesis argument is: *the interesting contribution is not "static analysis plus
an LLM" (crowded) but "static analysis plus a sound symbolic judge that abstains
honestly, with an auditable guarantee that it never refutes a real bug, and an
honest measurement of the ceiling."*

---

# PART 2 — WHAT WE ALREADY HAVE (DO NOT JUST RE-FIND THESE)

We have already done one shallow research pass. The following are already known.
**Finding these again adds no value.** Your job is to (a) go far beyond this list,
(b) verify or correct the claims below, and (c) find what this list is missing.

Already known:

| System / paper | Known claim (verify it) |
|---|---|
| IRIS (Cornell, ICLR'25), arXiv 2405.17238 | LLM infers taint specs so CodeQL can run; 27→55 of 120 real Java vulns; CWE-Bench-Java |
| ZeroFalse, arXiv 2510.02534 | Enriches alerts into "structured contracts", LLM adjudicates; F1 ~0.91 OWASP-Java, ~0.955 OpenVuln |
| Path-feasibility FP filter, arXiv 2506.10322 | LLM judges whether a reported static path can execute |
| LLMDFA | Compilation-free dataflow analysis performed by the LLM |
| LLift | LLM reasons about under-constrained bug reports from UBITect on Linux |
| LLM4SA / LLM4FPM | LLM-based false-positive mitigation using code slices |
| Mock-court / AEGIS, arXiv 2505.10961 | Prosecutor / defence / judge multi-agent debate over alerts |
| LLM + Bounded Model Checking, ASE'24 (10.1145/3691620.3695014); Quokka, arXiv 2509.21629 | LLM proposes invariants, SMT/BMC verifies — sound neuro-symbolic |
| PrimeVul / "How Far Are We?", ICSE'25 | SOTA LLMs <12% accuracy on vulnerable-vs-patched; a model at 68% F1 on BigVul drops to ~3% F1 on PrimeVul |
| Calibration Without Comprehension | Fine-tuned vuln-detection LLMs calibrate to dataset artifacts |
| Semgrep Assistant | GPT-4 triage; claims ~95% FP-identification accuracy, ~60% of triage auto-handled, "Memories" learned from human triage |
| Snyk DeepCode AI | "Symbolic + generative"; re-checks LLM-generated fixes against its own rules |
| GitHub | CodeQL detects; Copilot Autofix (LLM) only remediates — no LLM at the detection layer |

Treat every row above as a **hypothesis to be checked**, not a fact. If a number is
wrong, misattributed, or comes from a weaker evaluation than implied, say so
explicitly and give the correct figure with a citation.

---

# PART 3 — RESEARCH WORKSTREAMS

Work through **all twelve** workstreams below. Each one gets its own section in the
final report. Do not skip a workstream because it looks unpromising — if a
workstream turns up little, report that emptiness explicitly as a finding ("the
literature here is thin; here are the N closest things and why they do not fit"),
because a genuine gap in the literature is itself a thesis contribution.

For each workstream I give the questions and some starting search terms. Go well
beyond the terms I suggest; follow citations forward (who cites this?) and backward
(what does it cite?).

### W1 — LLM + static analysis: the complete map

Build the **exhaustive** catalogue this project is missing. For every system you
find, record: what the static tool does, what the LLM does, whether the LLM's output
can decide a verdict, what was evaluated on, what the numbers were, what language,
and whether soundness is claimed or measured.

Questions:
- Who else uses an LLM for false-positive triage of static analyser alerts? There
  are many more than the six we know. Find them all, including 2024–2026 work.
- Which of these keep the LLM **out** of the decisive path (like this project)? This
  is the key question for novelty. Be adversarial: try hard to find a system that
  already does exactly what VulsDetector does, and if you find one, say so plainly.
- Which target **C/C++** specifically rather than Java/Python?
- What is the state of agentic / tool-using LLM security analysis (an LLM that calls
  a static analyser as a tool, in a loop)?

Search terms: "LLM false positive static analysis", "LLM triage static analyzer
alerts", "neuro-symbolic program analysis", "LLM-assisted abstract interpretation",
"LLM alarm classification", "warning prioritisation LLM", "agentic vulnerability
detection", "LLM CodeQL", "LLM Infer static analyzer", "LLM sanitizer", "hybrid
symbolic LLM bug finding".

### W2 — Sound triage, abstention, and selective prediction

This is the closest theoretical framing for "13% decisive at precision 1.00" and it
is currently missing from our write-up. This workstream may be the most valuable one
in the whole brief.

Questions:
- What is the formal literature on **selective classification / prediction with a
  reject option / learning to abstain**? Key names, canonical papers, and the
  standard way results are reported (risk–coverage curves, selective risk, coverage
  at target risk, AURC).
- How should a tool that answers only 13% of questions but is never wrong on those
  be evaluated and presented? What are the accepted metrics and plots? Is there a
  standard name for this in the program-analysis community as opposed to the ML
  community?
- Has anyone applied selective prediction explicitly to static analysis alarms?
- What is the literature on **sound but incomplete** analysers, and on analysers that
  produce an explicit "don't know" (three-valued / partial verification)? Look at
  abstract interpretation, gradual verification, "conditional model checking", and
  verification-result reuse.

Search terms: "selective classification", "classification with reject option",
"risk coverage curve", "learning to defer", "abstention static analysis",
"sound incomplete analysis", "conditional model checking", "three-valued abstraction",
"partial verification results", "verification witnesses".

### W3 — Evidence, certificates, and proof-carrying results

VulsDetector emits "evidence contracts" and "certificates". Find the real academic
lineage for this idea so the thesis can cite it properly.

Questions:
- **Proof-carrying code** (Necula), **certifying algorithms**, **certified /
  verified static analysers** (Verasco, CompCert, Astrée's guarantees), **verification
  witnesses** (SV-COMP witness format, witness validation) — how do these define and
  check a machine-readable justification for an analysis result?
- Is there prior work on static analysers that emit a *checkable justification per
  alert* rather than just a verdict?
- What does SV-COMP's witness validation infrastructure actually require, and could a
  triage tool's evidence contract be expressed in a similar way?
- What is the state of **explainable static analysis** — tools that explain why an
  alarm is or is not real, in a machine-checkable way?

Search terms: "proof-carrying code", "certifying algorithm", "verification witness
SV-COMP", "witness validation", "Verasco verified static analyzer", "Astrée sound",
"explainable static analysis", "justification for analysis result".

### W4 — Buffer-overflow decision procedures for C (the actual technical problem)

The concrete technical job is deciding whether a write exceeds a buffer's capacity.

Questions:
- What are the classical and modern techniques: value-range / interval analysis,
  symbolic bounds, string-length abstract domains, separation-logic shape analysis
  (Infer/Pulse), abstract interpretation with polyhedra/octagons, taint plus range?
- What do **Infer Pulse**, **Astrée**, **Polyspace**, **Frama-C EVA / WP**,
  **CBMC/ESBMC**, **KLEE**, **IKOS**, **Clang Static Analyzer**, **CodeChecker**,
  **Coverity**, **GrammaTech CodeSonar**, **Klocwork**, **PVS-Studio** actually do
  for buffer bounds, and what do they claim about soundness?
- Specifically: what is the state of the art in **string-length abstract domains**
  for C (the `strlen(s)` problem that is this project's stated ceiling)? Can any tool
  bound `strlen` of a runtime string statically, and under what assumptions?
- How do these tools handle the same abstention problem — do they warn, stay silent,
  or assume?
- What is known about **allocation-wrapper / custom-allocator detection** in real C
  codebases?

Search terms: "string length abstract domain C", "buffer overflow static analysis
sound", "Infer Pulse memory safety", "Frama-C EVA", "IKOS abstract interpreter",
"interval analysis buffer overflow", "custom allocator detection static analysis",
"Astrée absence of runtime errors".

### W5 — Benchmarks and datasets for C/C++ vulnerability detection

We currently use Juliet, some unseen repositories, and PrimeVul. We believe a
realistic C benchmark is a gap. Test that belief hard.

Questions:
- Catalogue every relevant benchmark: **Juliet / NIST SARD**, **PrimeVul**,
  **BigVul**, **Devign**, **DiverseVul**, **CVEFixes**, **MegaVul**, **SVEN**,
  **ARVO**, **OSS-Fuzz-Gen datasets**, **CWE-Bench-Java**, **OWASP Benchmark**,
  **SV-COMP / Test-Comp** suites, **Magma**, **Juliet-derived C++ sets**,
  **VulnLoc**, **SecBench**, **CleanVul**, and anything newer.
- For each: language, size, real vs synthetic, function-level vs repo-level, whether
  it has patched pairs, known **label noise** rates, known **data leakage** issues,
  and licence.
- What is the published critique of each? There is a real literature on label noise
  and duplication in BigVul/Devign — find it and quote the measured error rates.
- Is there any **repository-level, real, C-specific** benchmark with ground-truth
  locations suitable for evaluating a whole-program triage tool? If not, say so
  clearly — that supports our gap claim.
- How do people evaluate tools that produce abstentions on these benchmarks?

Search terms: "vulnerability dataset label noise", "BigVul quality", "Devign
duplicates", "DiverseVul", "CVEFixes", "ARVO dataset", "OSS-Fuzz reproducible
vulnerabilities", "repository level vulnerability benchmark C".

### W6 — Mutation-based auditing of analysers

Our soundness claim rests on mutation testing of the judge (inject a bug, check it is
never refuted). Find the field this belongs to.

Questions:
- What is the literature on **mutation testing applied to static analysers** and on
  **testing/fuzzing static analysis tools** for soundness bugs (e.g. differential
  testing of analysers, metamorphic testing, "finding bugs in compilers/analysers")?
- Is there a standard methodology or benchmark for "does this analyser ever say safe
  when it is not"?
- What are the known **soundness holes in production analysers** — the "soundiness"
  literature (Livshits et al., "In defense of soundiness")? Get the exact claims.
- How do people measure **false negatives** of static tools in practice?

Search terms: "soundiness", "mutation testing static analysis tool", "metamorphic
testing static analyzer", "differential testing analyzers", "injected vulnerabilities
evaluate static analysis", "LAVA-M bug injection", "EvilCoder", "Apocalypse bug
injection".

### W7 — Alarm clustering, deduplication and root-cause grouping

Our presentation layer collapses 1658 alerts into 588 root causes.

Questions:
- What is the prior work on **clustering / deduplicating static analysis alarms**,
  correlating alarms with a common root cause, and "dominant alarm" or "alarm
  dependency" analysis?
- What compression ratios do published systems report, and how do they validate that
  clustering does not hide a distinct bug?
- Anything on **crash deduplication** from the fuzzing side that transfers?

Search terms: "static analysis alarm clustering", "dominant alarms", "alarm
dependence", "warning deduplication", "root cause grouping static analysis", "crash
deduplication fuzzing".

### W8 — Developer experience: why static analysis gets ignored

This justifies the UI/triage layer and is very citable in an FYP.

Questions:
- The classic industrial studies: Google's Tricorder ("Lessons from building static
  analysis tools at Google"), Microsoft's work, Facebook/Meta's Infer deployment
  papers ("Scaling static analyses at Facebook", "Moving fast with software
  verification"), and the studies on **why developers don't use static analysis
  tools** (Johnson et al. 2013 and successors).
- What false-positive rate do developers actually tolerate before abandoning a tool?
  Find the measured numbers, not folklore.
- What is known about **trust and over-reliance on AI suggestions** in security
  tooling, and about presenting uncertainty/abstention to developers?
- Is there evidence on whether showing an explicit "I don't know" builds or destroys
  trust versus staying silent?
- Any HCI work on IDE warning presentation, severity ranking, and actionability?

Search terms: "Tricorder static analysis Google", "why developers don't use static
analysis tools", "developer trust static analysis false positives", "Infer deployment
Facebook", "usability of static analysis warnings", "over-reliance AI code
suggestions", "presenting uncertainty developers".

### W9 — Industrial and open-source state of the art (non-academic)

Questions:
- Current documented behaviour of **Semgrep (Assistant, Pro engine, cross-file
  analysis)**, **Snyk Code / DeepCode AI**, **GitHub CodeQL + Copilot Autofix**,
  **SonarQube / SonarSource AI CodeFix**, **Coverity**, **Checkmarx**, **Veracode
  Fix**, **Amazon CodeGuru / Q**, **DeepSource**, **Qodana**, **PVS-Studio**.
- What do they claim about false positives, LLM involvement, and whether the LLM can
  change a verdict? Quote the vendor's own wording where possible and note the date,
  since these pages change.
- Any published, independent evaluation of these claims?
- What do **Google's OSS-Fuzz + LLM** experiments and **Big Sleep / Project Zero AI**
  report about LLMs finding real memory-safety bugs? Get exact, dated claims.
- What do the **AI Cyber Challenge (AIxCC)** results show about automated
  vulnerability finding and patching in C? This is directly relevant and probably
  missing from our review.

Search terms: "AIxCC final results", "OSS-Fuzz LLM fuzz target generation", "Big
Sleep vulnerability", "Semgrep Pro cross-file", "SonarQube AI CodeFix", "Veracode
Fix", "independent evaluation SAST tools".

### W10 — Comparative evaluations of SAST tools on C/C++

Questions:
- Find published head-to-head evaluations of C/C++ static analysers (recall,
  precision, on which benchmark). What recall do the best tools achieve on real CVEs?
- What is the reported precision/recall of **Cppcheck** and **Semgrep** specifically
  on C memory-safety? We use both in Job 1, so their measured ceiling bounds our
  recall and we should cite it.
- Are there NIST/SATE (Static Analysis Tool Exposition) reports with numbers we can
  cite?

Search terms: "SATE static analysis tool exposition", "comparison static analysis
tools C benchmark", "Cppcheck evaluation precision recall", "empirical study SAST
tools open source C".

### W11 — VS Code extension and tooling engineering

Lower priority, but useful. Questions:
- Best practice and known pitfalls for VS Code extensions that run heavy analysis:
  diagnostics API, webview security (CSP, `asWebviewUri`), long-running tasks,
  incremental analysis on save, LSP-based analysis servers.
- Prior art: existing VS Code security extensions (Snyk, SonarLint, Semgrep, CodeQL,
  Trunk, clangd) — what does each do in-editor and what are the documented UX
  patterns for warnings and suppression?
- Anything published on **incremental** static analysis so results appear fast enough
  to be used while typing.

### W12 — Adjacent things we may not know we need

Deliberately open-ended. Search for anything that would materially change how this
project is built, evaluated or written up, that the eleven workstreams above miss.
Consider at least: memory-safety mitigation research (why C keeps failing:
CHERI, Rust rewrites, hardened allocators — as motivation), the CWE/CVE ecosystem
and how CWE labels are assigned (relevant because 48/57 of our audited alerts had a
CWE different from the CVE label — is that a known measurement problem?), sanitizers
vs static analysis as ground truth, formal definitions of memory safety, and any
FYP/thesis-level guidance on evaluating a security tool.

If you find an important area not listed anywhere in this brief, add it as W13, W14
etc. and say why it matters.

---

# PART 4 — CITATION RULES

These are strict.

1. **Every claim gets a source.** If you cannot source it, either delete it or move
   it to a clearly labelled section called "Unsourced impressions — treat as
   unreliable".
2. **Every source entry must have:** exact title, authors (at least first author +
   et al.), venue or publisher, year, a working URL, and a persistent identifier
   (DOI or arXiv ID) where one exists.
3. **Mark how deeply you read it.** Tag every source with one of:
   `[FULL]` (read the full text), `[ABSTRACT]` (read only abstract/summary),
   `[SECONDARY]` (learned about it from another source, did not open the original).
   A `[SECONDARY]` source may never be the sole support for a number.
4. **Quote sparingly and exactly.** Direct quotes must be under 25 words, in
   quotation marks, with the source attached. Never reproduce long passages, tables,
   or whole abstracts. Paraphrase in your own words.
5. **Numbers get their context.** Never write "F1 0.91" alone. Write what dataset,
   what split, what baseline, what the metric was computed over, and who computed it
   (authors' own evaluation, or independent).
6. **Date-stamp volatile sources.** Vendor pages and blogs change. Record the date
   you accessed each one.
7. **Flag paywalls.** If you could only see the abstract, say so — do not present
   inferred content as if read.

---

# PART 5 — ANTI-HALLUCINATION PROTOCOL

Fabricated citations are the single worst possible failure of this task. A confident
report with three invented papers is worse than an honest report with thirty real
ones and admitted gaps. Follow this protocol.

**While researching:**

- **Never write an arXiv ID, DOI, or paper title from memory.** Every identifier must
  come from a page you actually opened during this session. If you recall a paper but
  cannot find it, write: "Believed to exist: <description>. Could not locate a source.
  UNVERIFIED."
- **Verify identifier ↔ title match.** After writing any arXiv ID or DOI, open it and
  confirm the title on the landing page matches what you wrote. Note the check.
- Beware plausible-but-wrong composites: correct authors with the wrong venue, a real
  system with an invented acronym, a real paper with a number from a different paper.
- If two sources disagree, report **both** and say they disagree. Do not average them
  or silently pick one.
- Distinguish **claimed** from **independently verified**. Vendor accuracy figures
  and authors' own evaluations are claims.
- If a search returns nothing, that is data. Record the exact queries you tried and
  their emptiness. Do not fill the hole with something that sounds right.

**Confidence label on every finding.** Tag each finding `HIGH` (primary source read
in full, identifier verified), `MEDIUM` (abstract or reliable secondary), or `LOW`
(single weak source, or inference). Any number tagged `LOW` must not appear in the
executive summary.

---

# PART 6 — VERIFICATION PASS (SUB-AGENTS)

After the main report is drafted, run a **separate verification stage**. If you can
spawn sub-agents or parallel tasks, run these four as independent checkers that do
**not** see your reasoning — only the finished draft. If you cannot spawn sub-agents,
perform each pass yourself explicitly and in sequence, in a fresh pass over the
draft, and label each one in the output.

- **Checker A — Citation existence.** For every reference in the bibliography, open
  the URL/DOI/arXiv ID. Confirm it resolves, and that title, authors and year match
  what the draft says. Output a table: reference → `RESOLVES` / `WRONG METADATA` /
  `DEAD LINK` / `DOES NOT EXIST`. Any `DOES NOT EXIST` must be deleted from the
  report, not silently fixed.
- **Checker B — Number verification.** Extract every quantitative claim in the draft
  (percentages, F1, counts, dataset sizes, dates). For each, go back to the cited
  source and confirm the number appears there and means what the draft says it means.
  Output: claim → `CONFIRMED` / `MISSTATED (correct value: X)` / `NOT FOUND IN
  SOURCE`. Pay special attention to numbers copied out of Part 2 of this brief, which
  are unverified by construction.
- **Checker C — Attribution and overreach.** Look for: claims attributed to the wrong
  paper; a single paper's finding stated as a general truth; causal language where the
  source showed correlation; "state of the art" or "first" claims not supported by
  the source; and merged findings from two papers into one sentence. Output a list of
  overreaching sentences with suggested corrected wording.
- **Checker D — Coverage / adversarial gap hunt.** Do not trust the draft's claim of
  completeness. Independently search for work the draft missed, especially: (i) any
  system that already keeps the LLM out of the decisive path for alert triage, (ii)
  any realistic repository-level C benchmark, (iii) any 2025–2026 work that
  supersedes what the draft cites. Report anything found as `MISSED WORK`, with a
  note on whether it weakens the project's novelty claim.

Then produce a **corrected final report**, and keep the verification tables as an
appendix. If a checker overturned something, say so in the text rather than quietly
editing it — I want to see what was corrected.

---

# PART 7 — DELIVERABLE AND FORMAT

Produce one long report with this structure:

1. **Executive summary** (about 1 page). The 10 findings that would most change how
   this project is built, evaluated, or written up. `HIGH` confidence only.
2. **Novelty assessment.** Direct answer, with evidence: *does anything already
   published do what VulsDetector does — a sound, non-LLM judge that abstains, over
   scanner alerts, for C?* If yes, name it and describe the overlap honestly. If no,
   describe the nearest neighbours and the precise gap. This section decides the
   thesis framing, so do not soften it either way.
3. **One section per workstream (W1–W12)**, each with: what the literature says, a
   comparison table where useful, what is *missing* from the literature, and what it
   implies for this project.
4. **The landscape table.** One row per system found in W1, with columns: system,
   year, venue, language(s), what static does, what the LLM does, can the LLM decide
   a verdict (Y/N), soundness claimed/measured/none, evaluated on, headline numbers,
   independent verification (Y/N), URL.
5. **Benchmark table** from W5, with the columns listed there.
6. **Contradictions and disputed claims.** Anywhere sources disagree, or a widely
   repeated number turns out to trace back to a weak or self-reported origin.
7. **Corrections to Part 2 of this brief.** Which of our existing 13 rows were wrong,
   imprecise, or out of date, and what the correct statement is.
8. **Threats to the project's claims.** Be adversarial and specific. What would a
   hostile thesis examiner ask after reading this literature? List the questions and
   the strongest available answer, and mark the ones where there is no good answer.
9. **Ranked opportunities.** Concrete things this project could adopt, each with the
   source, the expected benefit, the risk to soundness, and a rough cost. Rank by
   value-for-effort. Explicitly mark any that would require putting an LLM into the
   decisive path, since those are non-starters.
10. **Verification appendix** — the four checker tables from Part 6.
11. **Full bibliography**, grouped by workstream, with the `[FULL]`/`[ABSTRACT]`/
    `[SECONDARY]` tags and access dates.
12. **Search log.** The queries you ran and roughly what each returned. This lets me
    see where you looked and where you did not.

Write in plain, direct English. Short sentences. No marketing language, no "delve",
no filler. Tables over prose wherever a table fits. It is fine — expected, even — for
the report to be very long.

---

# PART 8 — WHAT WOULD MAKE THIS REPORT USELESS

Read this list before you start and again before you finish.

- Any invented citation, arXiv ID, DOI, or number.
- A summary of things I already listed in Part 2, with nothing new.
- Generic advice about static analysis or LLMs that is not tied to a source.
- Saying "many studies show..." without naming them.
- Hiding an inconvenient finding. If the literature undermines this project's novelty
  claim, that is the single most valuable thing you can tell me. Lead with it.
- Stopping after 15 minutes with 20 sources.

Begin. Work through all twelve workstreams before writing the final report, then run
the verification stage.

---

## How to actually run this

A few practical notes (these are for you, not part of the prompt):

- **Duration.** No consumer chat product exposes a "run for one hour" knob. The way
  to force depth is what this brief does: twelve mandatory workstreams, a per-source
  reading tag, a required search log, and a verification stage. If Gemini returns
  something short anyway, reply with: *"You covered W1–W4 only, at `[ABSTRACT]` depth,
  with 31 sources. Continue with W5 onward at the required depth, then run Part 6."*
  Asking it to continue per-workstream is more effective than asking it to "try
  harder".
- **Sub-agents.** Gemini Deep Research plans and fans out on its own but does not let
  you address sub-agents directly. Part 6 is written to work either way. For a
  genuinely independent check, run Checkers A–D as a **second, fresh conversation**:
  paste only the finished report plus Part 6, with no access to the first chat's
  reasoning. A checker that can see the reasoning that produced an error tends to
  reproduce the error.
- **Worth doing:** run the same brief through a second model as well, then diff the
  two bibliographies. Anything only one of them found is either a real discovery or a
  hallucination — and either way it is the first thing to check.
- **Feeding it back.** When the report lands, the parts that matter most for the
  thesis are §2 (novelty), §7 (corrections to our existing table), and §8 (examiner
  questions). Those should update `RELATED_WORK_LLM_STATIC.md`.
