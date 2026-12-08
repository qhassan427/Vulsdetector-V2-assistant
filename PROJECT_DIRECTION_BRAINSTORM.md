# VulsDetector: Project Direction Brainstorm and Decision Guide

**Date:** 14 July 2026  
**Purpose:** Decide what VulsDetector should become before we spend more time collecting data, training models, or running long scans.

---

## How to use this document

This document separates three things that are easy to mix together:

1. **Core project directions** — alternative FYP/research questions. We should choose one.
2. **Supporting features** — useful additions that can support the chosen direction.
3. **Long-term ideas** — reasonable future work, but too large for the current project.

Do not attempt to implement every idea below. A strong FYP answers one clear question with convincing evidence. A weak FYP often contains many features but cannot prove that any one of them works.

If you do not want to read the whole file immediately, read these sections in order:

1. **Short answer**
2. **Decision matrix**
3. **Four coherent packages**
4. **Final recommendation**
5. **Immediate next five actions**

---

## Short answer: my current recommendation

Continue with the existing extension, but change its central claim and replace the current classifier task.

Build a **C/C++ security-alert prioritization and verified-remediation assistant**:

```text
Fast scan: Semgrep + Cppcheck
Deep scan: CodeQL only when requested
              ↓
Normalize, deduplicate, and correlate findings
              ↓
Deterministic evidence baseline
              ↓
Alert-level model ranks findings and may abstain
              ↓
Evidence-grounded explanation and patch proposal
              ↓
Compile + tests + analyzer re-scan
              ↓
Verified / partially verified / unresolved / regressed
```

The model should answer:

> How likely is this particular analyzer finding to deserve immediate developer attention?

It should **not** answer:

> Is this complete function vulnerable or clean?

It should rank findings, not silently erase them. The extension must also state clearly that candidate recall is limited by the analyzers. This is a focused, useful, and measurable project.

However, basic alert classification is not new by itself. IBM's [D2A work](https://arxiv.org/abs/2102.07995), earlier [CMU/SEI multi-tool alert prioritization](https://www.sei.cmu.edu/library/prioritizing-alerts-from-multiple-static-analysis-tools-using-classification-models/), and Google's [actionable-warning prediction research](https://research.google/pubs/predicting-accurate-and-actionable-static-analysis-warnings-an-experimental-approach/) already establish that area. Our contribution therefore needs to be the combination of:

- cross-analyzer evidence;
- alert and source context;
- calibrated uncertainty/abstention;
- changed-code awareness;
- IDE integration;
- evidence-grounded explanation; and
- independent patch verification.

---

## 1. What we currently have

The project is not empty and should not be restarted blindly. Existing reusable work includes:

- a functioning VS Code extension;
- file and repository scanning;
- Semgrep integration and custom rules;
- CodeQL integration and SARIF parsing;
- data-flow display for CodeQL paths;
- a normalized internal finding structure;
- evidence-based adjudication code with specialist validators;
- local/cloud model providers;
- explanations and suggested fixes;
- compilation and Semgrep-based fix checks;
- Git/pre-commit and secret-scanning features;
- Juliet extraction and evaluation tooling;
- MegaVul/DiverseVul preprocessing;
- a test and integration harness.

Relevant local evidence:

- [Juliet Semgrep evaluation](juliet_evaluation/analyzer_metrics.md)
- [Current adjudication evaluation](vulsdetector-extension/vulsdetector/evaluation/results/adjudication-results.md)
- [Extension README](vulsdetector-extension/vulsdetector/README.md)
- [Shared evaluation notes](shared_codex_output.md)

### What the evidence says

On the selected NIST Juliet C/C++ cases, the current Semgrep rules produced:

- 46,540 alerts;
- 6.37% exact-location recall;
- 6.44% testcase recall; and
- 22.51% precision on the **automatically adjudicable target-match subset**.

That last number is not total real-world precision. An alert that does not match Juliet's seeded CWE/location may be a different valid issue, and a Juliet `good` path is only designed to be good for the intended weakness. Such cases must remain `other issue` or `uncertain` until reviewed.

The current adjudication benchmark contains only eight frozen synthetic cases, and its ablation scores 100% even without ML. Therefore it proves that the deterministic code behaves as designed on those fixtures, but it does not prove that the classifier improves real projects.

The current function classifier was trained for `vulnerable` versus `clean`, while deployment asks it to judge a specific analyzer alert. This is a task mismatch. More vulnerable/clean functions from MegaVul will not automatically solve it.

### The honest conclusion

The extension engineering is valuable. The current research evidence for the classifier is not yet adequate. We should preserve the product foundation and redesign the experiment.

### Important prior-art reality checks

These findings should prevent us from repeating well-known experiments or trusting convenient benchmarks too quickly:

- [VulRG](https://arxiv.org/abs/2209.12181) already ranks static-analysis warnings using syntax, control-flow and program-dependence representations. It reported recovering 90.9% of true warnings in the top 50% of its ranked alerts. Therefore, `analyzer → neural ranker` by itself is not a novel claim.
- [PrimeVul](https://arxiv.org/abs/2403.18624) found that a model scoring 68.26% F1 on BigVul fell to 3.09% F1 on its stricter benchmark. A strong result on BigVul/MegaVul-style function data alone is not evidence of production detection ability.
- [Top Score on the Wrong Exam](https://arxiv.org/abs/2408.12986) argues that function-level vulnerable/clean classification is often under-specified because callers, types, globals and project invariants are missing. This directly supports moving away from the current isolated-function task.
- D2A's own label audit demonstrates that differential labels remain noisy. An alert disappearing after a patch is evidence, not proof.

These do not mean the project is pointless. They tell us where the contribution must be stronger: contextual alert records, multi-tool evidence, uncertainty, realistic splits, developer workflow and independent verification.

---

## 2. First principles that should constrain every plan

### 2.1 No first-stage detector finds everything

| Candidate source | What it is good at | What it misses or requires |
|---|---|---|
| Semgrep/pattern rules | Fast local patterns; good IDE latency | Deep program behavior and unfamiliar patterns |
| Cppcheck/Clang analysis | C/C++ semantics and common data-flow issues | Build/model limitations and unsupported behaviors |
| CodeQL | Interprocedural and taint-flow queries | Correct extraction, build context, time and storage |
| Compiler warnings | Type and correctness issues | Many security flaws are valid compilations |
| Sanitizers | Concrete runtime memory/undefined-behavior evidence | Executed paths, tests or harnesses, a working build |
| Fuzzing | Finds concrete failures and crashing inputs | Harnesses, execution time and reachable paths |
| Symbolic execution | Reasoning about paths and constraints | Path explosion and difficult setup |
| Direct ML detection | Can score code without an analyzer alert | Weak localization, domain shift, label noise and calibration |
| LLM code review | Broad semantic reasoning and explanations | Inconsistency, hallucinations, cost and weak confidence guarantees |
| Dependency scanning | Known vulnerable third-party components | Does not find most flaws in first-party code |

There is no honest pipeline that guarantees complete vulnerability discovery. Our design should make limitations visible rather than continuously adding components to hide them.

### 2.2 Candidate discovery and alert triage are different tasks

```text
Candidate discovery asks: What suspicious locations can we find?
Alert triage asks: Which reported locations deserve attention first?
```

A triage model cannot recover vulnerabilities for which no candidate exists. Candidate-generator recall and triage quality must be evaluated separately.

### 2.3 Explanation is not verification

An LLM can give a convincing explanation that is wrong. A patch can compile while remaining vulnerable. An analyzer alert can disappear because the code was obscured rather than repaired.

Verification must report separate evidence:

- the modified file compiles;
- the originating alert disappears;
- no new analyzer alerts appear;
- existing tests pass;
- sanitizer/runtime checks pass, when available;
- the behavioral contract remains satisfied, when testable.

### 2.4 A simpler baseline must be allowed to win

If a logistic-regression, gradient-boosting, or deterministic evidence score beats a code transformer, we should use the simpler system. The project should demonstrate value, not protect a predetermined model.

### 2.5 We need an abstain state

Forcing every result into `true positive` or `false positive` creates unsafe labels and unsafe product behavior. At minimum, use:

```text
high priority
needs review
low priority
```

Low priority should remain visible until the model is proven safe enough for suppression.

---

## 3. Criteria for choosing a direction

We should judge each idea using the same questions:

1. **Clear research question:** Can we state exactly what is being tested?
2. **Ground truth:** Can we obtain trustworthy labels and a frozen test set?
3. **Strong baselines:** Can we compare against simpler alternatives?
4. **Measurable outcome:** Do metrics correspond to actual developer value?
5. **Feasibility:** Can one FYP implement and evaluate it properly?
6. **Reuse:** Does it preserve useful work already completed?
7. **Novelty:** Is the contribution more than connecting existing tools?
8. **Failure fallback:** If the ML experiment fails, is there still a defensible project?
9. **Future extensibility:** Can it later support more tools or languages without being designed around one analyzer?

### Plain-English glossary

| Term | Meaning in this project |
|---|---|
| Analyzer | A tool such as Semgrep, Cppcheck or CodeQL that reports suspicious code |
| Alert/finding | One specific warning produced by an analyzer |
| Candidate | A possible vulnerability passed to later stages; not yet proven genuine |
| Candidate recall | How many known target vulnerabilities produced at least one useful analyzer alert |
| False positive | An alert claiming a problem that is not actually present under the relevant conditions |
| Triage/ranking | Deciding which alerts developers should inspect first |
| Calibration | Whether confidence scores correspond to how often predictions are correct |
| Abstention | The model says `uncertain` instead of forcing an unsafe answer |
| Ground truth | Evidence trusted enough to evaluate whether a target or alert is real |
| Gold label | High-confidence, authoritative or carefully reviewed ground truth |
| Silver label | Useful automatically generated evidence that is still expected to contain mistakes |
| CWE | A standardized category of software weakness, such as buffer overflow or use-after-free |
| Ablation | Re-evaluating after removing one component to see whether it genuinely contributes |

---

## 4. Core project directions

These are alternative central directions. Choose one primary direction; a few supporting features can be added later.

### Direction A — Learned alert ranking with verified remediation

**Status:** Recommended balanced option.

**Main question:**

> Does an alert-level model using code, analyzer, and cross-tool evidence place genuine findings earlier than raw analyzer severity and deterministic prioritization?

**Pipeline:**

```text
Semgrep + Cppcheck + optional CodeQL
                ↓
Common alert schema and deduplication
                ↓
Context/evidence extraction
                ↓
Rule-based baseline + learned attention score
                ↓
Prioritized queue with abstention
                ↓
Grounded explanation, fix, and verification
```

**Model input:**

- analyzer and rule ID;
- reported CWE and severity;
- alert message and trace;
- flagged line and containing function;
- definitions/uses near the alert;
- agreement or disagreement between tools;
- empirical reliability of the rule;
- build, test, generated-code, vendor-code, and Git-diff context;
- deterministic validator outputs.

**Model output:**

```json
{
  "attention_score": 0.87,
  "decision": "high_priority",
  "confidence": 0.74,
  "predicted_family": "memory_bounds",
  "reason_codes": [
    "multiple_tools_agree",
    "known_destination_size_conflict"
  ]
}
```

**Best metrics:** Precision@5/10/20, Recall@K, mean average precision, NDCG, calibration error, coverage versus accuracy when abstaining, review-effort reduction, and latency.

**Strengths:** Meaningful ML role; solves demonstrated noise; reuses most extension work; has a non-ML fallback.

**Risks:** Alert-level labels are difficult; basic alert ranking already has prior art; synthetic data may not transfer.

**How to make it distinctive:** Cross-tool transfer, calibrated abstention, changed-code context, specialist evidence, and verified remediation in an IDE.

**Verdict:** Best overall balance if we are willing to rebuild the dataset correctly.

---

### Direction B — Verified vulnerability-repair assistant

**Status:** Strongest low-data alternative.

**Main question:**

> Does an independent compile/test/analyzer verification loop produce safer vulnerability patches than an unverified LLM fixer?

**Pipeline:**

```text
Confirmed or benchmark-provided vulnerability
                ↓
Root-cause context extraction
                ↓
Generate several bounded patch candidates
                ↓
Compile each candidate
                ↓
Re-scan + tests + optional sanitizers
                ↓
Rank candidates and show verification evidence
```

**Dataset:** Vulnerable/fixed pairs from real CVEs, selected Juliet cases, and small testable programs with hidden tests. MegaVul becomes more useful here because it contains historical patches, but repository context and testability remain limitations.

**Metrics:** Compilation rate, original-alert removal, regression alerts, tests passed, semantic correctness, patch similarity only as a secondary metric, and human acceptability.

**Strengths:** Direct developer value; current extension already contains much of the workflow; objective checks are easier than alert truth labels.

**Risks:** Removing an alert does not prove a correct repair; hidden tests and buildable real projects are expensive; generated patches may overfit the analyzer.

**Verdict:** Best fallback if alert-level dataset construction becomes unreliable or the ranker fails to beat a simple baseline.

---

### Direction C — Deterministic multi-analyzer evidence fusion

**Status:** Safest engineering direction; moderate research novelty.

**Main question:**

> Can normalized multi-tool evidence and CWE-specific validators improve alert prioritization and confidence over raw independent analyzer output?

**Pipeline:**

```text
Semgrep + Cppcheck + optional CodeQL
                ↓
Normalize and correlate
                ↓
CWE-family specialist validators
                ↓
Transparent evidence score
                ↓
Explain and verify
```

This removes the learned classifier initially. The score is based on explainable signals such as analyzer agreement, rule history, data-flow availability, known buffer sizes, nearby guards, and source/sink relationships.

**Strengths:** Highly explainable, fast, easier to debug, no noisy training set, useful baseline.

**Risks:** Lower novelty; specialists take manual engineering; rule logic may not generalize.

**Verdict:** Build this baseline even if Direction A is selected. It becomes the finished project if ML adds no measurable value.

---

### Direction D — Changed-code security reviewer

**Status:** Excellent product focus and manageable research addition.

**Main question:**

> Does prioritizing newly introduced or worsened findings reduce review burden without hiding relevant security regressions?

**Pipeline:**

```text
Git diff + affected functions/callers
                ↓
Fast analyzer scan
                ↓
Compare against baseline fingerprints
                ↓
Rank new/worsened findings
                ↓
Explain, repair, and verify
```

**Useful behavior:** Distinguish existing debt from new problems, survive moved lines through fingerprints, and show which changed line influenced the alert.

**Metrics:** Newly introduced finding recall, false-new rate after refactoring, scan latency, and alerts reviewed per change.

**Strengths:** Matches real developer workflow; reduces noise without claiming global detection; easy to explain in a demo.

**Risks:** Call-graph impact is nontrivial; requires Git history; alone, novelty is moderate.

**Verdict:** Add a limited version to Direction A or B after the core evaluation works.

---

### Direction E — CWE-specialist adjudication system

**Status:** Focused alternative to one general classifier.

**Main question:**

> Do vulnerability-family specialists provide better and more interpretable alert judgments than one general-purpose model?

**Pipeline:**

```text
Analyzer alert
      ↓
Route by CWE family
      ↓
Buffer / lifetime / injection / numeric specialist
      ↓
Calibrated combined decision
```

Each specialist may combine deterministic features with a small model. For example, a buffer specialist inspects allocation size, copy length, terminators and bounds; a lifetime specialist examines allocation/free/use ordering.

**Metrics:** Per-family precision/recall, macro-F1, calibration, abstention, and comparison with a single shared model.

**Strengths:** Easier reasoning; rare families do not disappear inside aggregate accuracy; aligns with the existing `adjudication.ts` direction.

**Risks:** Considerable feature engineering; an analyzer may report the wrong CWE; cross-family flaws remain difficult.

**Verdict:** A credible variant of Direction A if we deliberately limit the project to three or four CWE families.

---

### Direction F — Static analysis rule-quality laboratory

**Status:** Feasible pivot with clear measurement.

**Main question:**

> Can differential benchmark feedback systematically improve custom Semgrep rules without overfitting to Juliet?

**Pipeline:**

```text
Juliet + real vulnerable/fixed commits
                ↓
Run rule versions
                ↓
Attribute hits and misses
                ↓
Suggest/refine rule constraints
                ↓
Regression-test on frozen projects
```

This could include LLM-assisted rule generation, but every generated rule must pass positive, negative, and cross-project regression tests before being accepted.

**Metrics:** Rule-level precision/recall, test-case recall, regression rate, parse failures, runtime, and cross-dataset transfer.

**Strengths:** Directly addresses the current 6.37% exact recall and noisy rules; dataset automation is relatively strong; results are explainable.

**Risks:** Juliet overfitting; Semgrep cannot express all deep behaviors; may feel more like tool engineering than AI research.

**Verdict:** Useful subsystem, or a whole project if the degree specifically rewards static-analysis research.

---

### Direction G — Runtime-confirmed memory-safety assistant

**Status:** High-value but narrower and more difficult.

**Main question:**

> Can static findings be automatically converted into reproducible runtime evidence and then verified after repair?

**Pipeline:**

```text
Buildable C/C++ target
        ↓
Tests or generated harness
        ↓
ASan + UBSan, optionally libFuzzer/AFL++
        ↓
Crash deduplication and localization
        ↓
Explain, patch, and reproduce after repair
```

**Strengths:** Concrete crashing evidence, stack traces and inputs; strong memory-safety story.

**Risks:** Build and harness creation can consume the entire FYP; no crash does not mean safe; long-running fuzzing is unsuitable for normal editor use.

**Verdict:** Good optional deep-validation mode. As a core project, narrow it to buffer overflows/use-after-free and a small set of buildable targets.

---

### Direction H — Independent neural vulnerability discovery

**Status:** High-risk research pivot.

**Main question:**

> Can a model localize vulnerabilities that selected analyzers miss on unseen repositories?

**Pipeline:**

```text
Repository/function slices
        ↓
Independent code model
        ↓
Vulnerable line/CWE candidates
        ↓
Correlate with analyzer and runtime evidence
```

**Dataset:** MegaVul, DiverseVul, BigVul-like corpora, and real repository-level frozen tests. Patch pairs should be grouped by repository and commit family. Labels and vulnerable-line mappings need careful validation.

**Strengths:** Directly attacks analyzer false negatives and has potential research novelty.

**Risks:** Current function-level results are weak; datasets contain shortcuts and label noise; localization and cross-project generalization are difficult; false positives may overwhelm the extension.

**Verdict:** Do not choose unless the project is intentionally restarted as an ML research project and extension polish becomes secondary.

---

### Direction I — LLM-first repository security auditor

**Status:** Attractive demo, weak authority.

**Pipeline:**

```text
Repository map and security-sensitive slices
        ↓
LLM tool-assisted review
        ↓
Candidate findings
        ↓
Static/runtime attempts to validate
```

**Strengths:** May find business-logic issues and unfamiliar patterns; explanations come naturally.

**Risks:** Expensive, nondeterministic, difficult to calibrate and evaluate, sensitive to context selection, and prone to invented data flow.

**Verdict:** Use only as an optional reviewer for selected code. Do not make it the authority or sole first stage.

---

### Direction J — Historical-CVE retrieval and patch guidance

**Status:** Interesting supporting research direction.

**Main question:**

> Does retrieving structurally similar historical vulnerabilities and fixes improve explanation and patch quality?

**Pipeline:**

```text
Finding + local code context
        ↓
Search indexed MegaVul/CVE patch pairs
        ↓
Retrieve similar vulnerable/fixed examples
        ↓
Ground explanation and generate patch
        ↓
Verify independently
```

**Metrics:** Retrieval relevance, patch compilation, test correctness, alert removal, regression rate, and comparison with no retrieval.

**Strengths:** Makes existing MegaVul processing useful; can improve explanations and fixes; supports more languages later if indexed data exists.

**Risks:** Similar-looking patches may be semantically wrong; data leakage is easy; historical code licenses and context size need attention.

**Verdict:** A promising addition to Direction B, but not the first thing to implement.

---

### Direction K — Feedback-driven personalized triage

**Status:** Good future work.

**Main question:**

> Can developer accept/dismiss decisions personalize alert ranking to a repository without forgetting general security evidence?

**Pipeline:**

```text
Global ranking model
        ↓
Developer marks useful / not useful / uncertain
        ↓
Project-specific calibration
        ↓
Personalized future ordering
```

**Strengths:** Developer preferences and project conventions genuinely differ; feedback can create real alert labels.

**Risks:** Requires sustained user data or a convincing simulated longitudinal experiment; users can incorrectly dismiss real vulnerabilities; privacy matters.

**Verdict:** Design the schema to store feedback, but do not make this the core without access to real users.

---

### Direction L — Analyzer-neutral, multi-language security platform

**Status:** Long-term architecture, not immediate implementation.

**Main question:**

> Can one evidence and remediation framework support findings from language-specific analyzers without rewriting the extension?

Use stable interfaces:

```text
AnalyzerAdapter
AlertNormalizer
ContextExtractor
BuildContextProvider
FixVerifier
```

The common schema can be language-neutral while C/C++ uses Semgrep/Cppcheck/CodeQL/GCC, Java later uses Semgrep/SpotBugs/CodeQL/build tests, and JavaScript uses Semgrep/ESLint security tooling/tests.

**Strengths:** Preserves a path to multiple languages and avoids hardcoded C/C++ assumptions.

**Risks:** Implementing several languages now multiplies datasets, analyzers, build systems and verification logic.

**Verdict:** Refactor around adapters now only where inexpensive; evaluate and ship C/C++ first. Add one second-language proof only after the C/C++ core succeeds.

---

### Direction M — Alert-level dataset and benchmark as the contribution

**Status:** Academically credible if dataset quality is high.

**Main question:**

> Can we construct a leakage-resistant benchmark that separates analyzer target coverage, intrinsic alert validity, and triage quality?

The contribution would be the generation pipeline, labeling policy, dataset, baseline models and reproducible evaluations rather than a large extension feature set.

**Strengths:** The lack of trustworthy alert-level ground truth is a real bottleneck. D2A itself acknowledges that large automated labels are imperfect. A careful multi-analyzer dataset with explicit uncertainty could be useful.

**Risks:** High-quality manual adjudication is slow; a small dataset may limit model claims; dataset documentation must be exceptionally rigorous.

**Verdict:** Viable if the FYP can emphasize empirical software engineering/data quality. It also supports Direction A.

---

### Direction N — Full multi-evidence autonomous security platform

**Status:** Long-term vision only.

```text
Static analyzers + compiler + ML + LLM + fuzzing + symbolic execution
                         ↓
Unified evidence graph
                         ↓
Autonomous prioritization, repair and verification
```

**Why it is appealing:** It reduces dependence on any one detector.

**Why not now:** Every branch is a major project, each needs different ground truth, and evaluation becomes impossible to interpret. This would create breadth without credible depth.

**Verdict:** Put it in the report's future-work diagram, not the implementation plan.

---

### Direction O — Noise-aware weak supervision

**Status:** Research-heavy dataset alternative.

**Main question:**

> Can several imperfect signals create better probabilistic alert labels than patch proximity or differential analysis alone?

Possible weak signals include:

- the alert disappears after a security patch;
- the alert overlaps the changed hunk;
- the analyzer CWE matches the advisory CWE;
- another analyzer reports a compatible root cause;
- a trace reaches the changed sink;
- runtime evidence confirms the failure;
- the alert persists in an explicitly safe counterpart.

Rather than treating one signal as truth, a label model estimates confidence and leaves conflicting examples unlabeled.

**Strengths:** Makes large-scale automation possible while acknowledging noise; more defensible than direct patch-proxy labels.

**Risks:** Signals may be correlated and confidently wrong; still requires a manually reviewed audit set; weak-supervision machinery increases research complexity.

**Verdict:** Useful inside Direction A/M if simple strict labels are insufficient. Do not begin here before measuring the pilot's ambiguity.

---

### Direction P — Cost-aware analyzer routing

**Status:** Genuinely different performance-oriented idea.

**Main question:**

> Given a project and a time budget, can VulsDetector choose which analyzers/rule groups to run while preserving most useful detections?

**Pipeline:**

```text
Project/build characteristics + time budget
                    ↓
Predict useful analyzer/rule portfolio
                    ↓
Run selected quick/deep checks
                    ↓
Measure detections, latency and regret
```

**Metrics:** Percentage of full-portfolio confirmed findings preserved, runtime/memory saved, build success, and regret compared with an oracle selection.

**Strengths:** Addresses a real IDE constraint; makes CodeQL's cost part of the research question instead of merely an inconvenience; relatively novel within this project.

**Risks:** Needs every tool run on a sufficiently large benchmark first; timing is machine-dependent; CodeQL build failures may dominate.

**Verdict:** Interesting future paper or optional experiment. Not the fastest route from the current state.

---

### Direction Q — Scanner assurance through controlled mutation

**Status:** One of the strongest genuinely different alternatives.

**Main question:**

> Can controlled CWE-specific mutations measure weaknesses in a project's configured security scanners and recommend better rules/tools?

**Pipeline:**

```text
Real project
    ↓
Inject compile-preserving security mutants
    ↓
Run configured analyzers
    ↓
Calculate security mutation score
    ↓
Recommend missing rules or deeper scans
```

Examples could change a checked copy length to an unchecked one, remove a null guard, introduce an integer-wrap allocation, or move a use after a free. Mutants must be safe to generate and never committed automatically.

**Metrics:** Compilable-mutant rate, mutation detection score by CWE, correlation with held-out real vulnerabilities, and improvement after recommendations.

**Strengths:** Directly measures the first-stage weakness the user identified; does not assume analyzers catch everything; produces personalized coverage information; can be narrowed to a few CWE families.

**Risks:** Mutants may be unrealistic; creating semantically meaningful and compilable transformations is hard; mutation score is not real-vulnerability recall.

**Verdict:** Strong alternative if we want a fresh central idea without betting on a vulnerability classifier. Restrict it to three memory-safety transformations for feasibility.

---

### Direction R — Root-cause alert clustering

**Status:** Useful noise-reduction direction.

**Main question:**

> Can several alerts from different tools and locations be grouped into one underlying security incident without merging unrelated flaws?

**Pipeline:**

```text
Normalized multi-tool alerts
           ↓
Location/CWE/trace/data-flow similarity
           ↓
Root-cause clusters
           ↓
One developer-facing incident with all evidence
```

**Metrics:** Alert-count reduction, cluster purity, distinct-vulnerability recall, and over-merge/under-merge rates.

**Strengths:** Immediately useful; naturally complements analyzer fusion; may reduce noise before any classifier runs.

**Risks:** Real-world root-cause labels are difficult; nearby alerts can represent different bugs; distant alerts can share one cause.

**Verdict:** Implement basic deterministic deduplication regardless. Treat learned root-cause clustering as optional research, not the first milestone.

---

### Direction S — Exploitability/reachability prioritization

**Status:** High-value, high-difficulty security research.

**Main question:**

> Can source-to-sink, path and runtime evidence rank reachable/exploitable findings above merely possible warnings?

**Evidence:** Entry-point reachability, untrusted-input flow, branch constraints, CodeQL traces, tests, sanitizer crashes and reproducible inputs.

**Strengths:** Better aligns ranking with security impact than generic true/false labels.

**Risks:** Exploitability ground truth is exceptionally hard; lack of a demonstrated path does not establish unreachability; build context is mandatory.

**Verdict:** Too ambitious as the current core. A limited `runtime confirmed` badge can support Direction B/G.

---

### Direction T — Static-alert-guided fuzzing

**Status:** Strong future deep-scan mode.

**Main question:**

> Can static findings guide fuzzing toward vulnerable code and reduce time to a sanitizer-confirmed crash?

**Pipeline:**

```text
Static alert/trace
       ↓
Select targets and seeds
       ↓
Guided libFuzzer/AFL++ execution
       ↓
ASan/UBSan confirmation
       ↓
Reproduce after proposed repair
```

**Metrics:** Time to first crash, confirmed bugs per hour, coverage of target functions and fair comparison with unguided fuzzing.

**Strengths:** Connects speculative static evidence to concrete runtime proof.

**Risks:** Harness construction, build failures, nondeterministic long runs and benchmark engineering can consume the entire project.

**Verdict:** Future work unless we intentionally pivot to a small Magma/LAVA-style experiment.

---

### Direction U — Narrow contract-based vulnerability detector

**Status:** Focused substitute for relying entirely on general-purpose analyzers.

**Main question:**

> Can explicit API, buffer or ownership contracts outperform general Semgrep/Cppcheck rules for one narrowly defined vulnerability family?

**Pipeline:**

```text
Library/API contract definitions
            ↓
Clang AST + limited data-flow analysis
            ↓
Contract violation with auditable reasoning
            ↓
Explanation and repair guidance
```

Example scopes include allocation/copy-size contracts, ownership/free/use contracts, or tainted command-construction contracts.

**Strengths:** Exact and explainable semantics; directly improves candidate generation; a focused specialist may outperform broad rule sets.

**Risks:** This is effectively building a small static analyzer; interprocedural aliases and project-specific wrappers become difficult quickly.

**Verdict:** Credible only when limited to one family and a small contract language. Do not attempt a general analyzer.

---

## 5. Supporting ideas that can strengthen the chosen direction

These are features, not separate central claims.

### High-value supporting features

- **Changed-code mode:** prioritize findings introduced by the current diff.
- **Rule reliability profiles:** learn empirical precision/recall by analyzer rule and project type.
- **Cross-tool correlation:** combine compatible findings without treating agreement as proof.
- **Confidence calibration:** make `80%` mean something on frozen data.
- **Abstention:** allow the model to refuse unsafe decisions.
- **Finding fingerprints:** track alerts across moved lines and revisions.
- **Evidence provenance:** show exactly which tool, trace, rule or test supports each claim.
- **Patch verification levels:** avoid one misleading `fixed` badge.
- **Privacy mode:** keep source and models local where required.
- **Caching:** cache only when source, finding and model/version fingerprints match.
- **Failure transparency:** analyzer/model/build failures must appear in the report, not turn into a clean result.
- **Exportable experiment records:** preserve normalized inputs, outputs, versions and timings.

### Interesting but later features

- dependency/CVE scanning;
- project threat-model summaries;
- historical-patch retrieval;
- generated security regression tests;
- developer feedback personalization;
- sanitizer confirmation;
- second-language adapter;
- CI integration;
- team dashboards.

### Commodity features that should not become the thesis

- basic secret scanning;
- generic CWE descriptions;
- a chat window around source code;
- calling multiple LLM providers;
- displaying analyzer output in a webview;
- an AI-generated Semgrep rule without rigorous validation.

These are useful product features, but they do not by themselves establish research novelty.

---

## 6. Decision matrix

Scores are informed estimates from 1 (poor) to 5 (strong). `Risk` is reversed: 5 means highest risk.

| Direction | Feasibility | Research strength | User value | Label/data practicality | Reuses current work | Risk | Recommendation |
|---|---:|---:|---:|---:|---:|---:|---|
| A. Alert ranking + verified remediation | 4 | 4 | 5 | 3 | 5 | 3 | **Best balance** |
| B. Verified repair assistant | 4 | 4 | 5 | 4 | 5 | 3 | **Best fallback** |
| C. Deterministic evidence fusion | 5 | 3 | 4 | 5 | 5 | 2 | Required baseline |
| D. Changed-code reviewer | 5 | 3 | 5 | 4 | 4 | 2 | Strong supporting focus |
| E. CWE specialists | 4 | 4 | 4 | 3 | 4 | 3 | Good narrowed variant |
| F. Rule-quality laboratory | 4 | 3 | 3 | 4 | 4 | 2 | Useful subsystem/pivot |
| G. Runtime-confirmed memory mode | 3 | 4 | 4 | 3 | 3 | 4 | Optional/narrow only |
| H. Independent ML discovery | 2 | 4 | 3 | 2 | 3 | 5 | Avoid unless restarting research |
| I. LLM-first auditor | 3 | 2 | 3 | 2 | 4 | 5 | Optional reviewer only |
| J. CVE retrieval/patch guidance | 3 | 3 | 4 | 3 | 4 | 3 | Later addition |
| K. Personalized triage | 3 | 4 | 4 | 2 | 3 | 4 | Future work |
| L. Multi-language platform | 2 | 3 | 5 | 2 | 3 | 5 | Design for, do not build now |
| M. Alert dataset/benchmark | 4 | 4 | 3 | 2 | 4 | 3 | Strong empirical contribution |
| N. Full multi-evidence platform | 1 | 4 | 5 | 1 | 4 | 5 | Vision only |
| O. Noise-aware weak supervision | 3 | 4 | 3 | 3 | 4 | 4 | Conditional dataset method |
| P. Cost-aware analyzer routing | 3 | 4 | 4 | 3 | 4 | 4 | Interesting later experiment |
| Q. Scanner assurance by mutation | 3 | 4 | 4 | 4 | 3 | 3 | **Strong alternative pivot** |
| R. Root-cause alert clustering | 4 | 3 | 5 | 3 | 4 | 3 | Useful supporting research |
| S. Exploitability ranking | 2 | 5 | 5 | 1 | 3 | 5 | Too ambitious now |
| T. Static-guided fuzzing | 2 | 4 | 4 | 2 | 2 | 5 | Future deep mode |
| U. Narrow contract detector | 3 | 4 | 4 | 4 | 3 | 4 | Focused alternative only |

---

## 7. Four coherent packages we could actually choose

### Package 1 — Safe finish

Choose this if completing a reliable extension is more important than keeping ML central.

```text
Semgrep + Cppcheck
        ↓
Normalize/deduplicate
        ↓
Transparent deterministic evidence score
        ↓
Grounded explanation and patch
        ↓
Compile/test/rescan verification
```

**Primary direction:** C + B  
**Risk:** Low-medium  
**Research story:** Evidence-grounded, independently verified remediation.  
**What is removed:** Current classifier as a decision-maker.  
**Likely result:** Stronger product and evaluation, less ML novelty.

### Package 2 — Balanced research project

Choose this if ML must remain an important contribution.

```text
Semgrep + Cppcheck + optional CodeQL
        ↓
Normalized alert evidence
        ↓
Deterministic baseline
        ↓
Calibrated alert-level ranker with abstention
        ↓
Changed-code prioritization
        ↓
Grounded explanation and verified repair
```

**Primary direction:** A  
**Supporting directions:** C, D and B  
**Risk:** Medium  
**Research story:** Cross-tool, context-aware and calibrated alert prioritization in an IDE, followed by independent repair verification.  
**Likely result:** Best FYP balance if the new dataset is sound.

### Package 3 — Ambitious research reset

Choose this only if the goal is genuinely to discover analyzer misses and there is enough time for uncertain ML research.

```text
Static analyzer channel ───────┐
Independent ML discovery ─────┼─→ correlate and evaluate
Optional runtime evidence ────┘
```

**Primary direction:** H  
**Supporting direction:** G  
**Risk:** Very high  
**Research story:** Cross-project vulnerability localization beyond selected static analyzers.  
**What changes:** Dataset, model, evaluation and likely extension emphasis.  
**Likely result:** Potentially more novel, but greatest chance of an inconclusive FYP.

### Package 4 — Scanner-assurance pivot

Choose this if the most important question is the weakness of the first stage itself.

```text
Real C/C++ project
        ↓
Generate controlled CWE-specific mutants
        ↓
Semgrep/Cppcheck/optional CodeQL
        ↓
Measure which weaknesses the configured scanner misses
        ↓
Recommend and regression-test scanner improvements
```

**Primary direction:** Q  
**Supporting direction:** F  
**Risk:** Medium-high  
**Research story:** Mutation-based assurance and configuration improvement for vulnerability scanners.  
**Likely result:** More original than a plain alert classifier, but requires careful mutation design and validation.

### Quick choice guide

```text
Need the safest finish?
  → Package 1

Need ML to remain central?
  → Package 2

Want to measure/improve what scanners miss?
  → Package 4

Want an independent model to discover analyzer misses?
  → Package 3, accepting a research restart and high risk
```

---

## 8. Detailed recommended architecture

If we select Package 2, freeze the following architecture:

```text
Workspace + Git + build context
                ↓
     ┌─────────────────────────┐
     │ On-save: narrow Semgrep │
     │ Quick: Semgrep+Cppcheck │
     │ Deep: optional CodeQL   │
     └─────────────────────────┘
                ↓
Language-neutral normalized finding schema
                ↓
Deduplication and compatible-CWE correlation
                ↓
Structured evidence extraction
                ↓
Deterministic baseline score
                ↓
Alert-level learned ranker with abstention
                ↓
High priority / needs review / low priority
                ↓
Evidence-grounded LLM explanation
                ↓
One or more bounded patch candidates
                ↓
Compile + project tests + relevant analyzer re-scan
                ↓
Verified / partially verified / unresolved / regressed
```

### Explicit claims

The project may claim, if supported by experiments:

- better prioritization of analyzer findings;
- fewer false alerts reviewed before genuine findings;
- calibrated uncertainty on unseen projects;
- clearer evidence-backed explanations;
- a higher rate of compile- and test-valid proposed repairs;
- tool- and language-neutral internal architecture.

### Explicit non-claims

The project must not claim:

- all vulnerabilities are detected;
- low-ranked code is safe;
- analyzer agreement proves exploitability;
- disappearance of one alert proves a correct fix;
- Juliet performance equals real-world performance;
- automatically generated labels are gold ground truth;
- adding more tools always improves accuracy.

---

## 9. Dataset plan for the recommended direction

### 9.1 Correct unit of data

One record should represent **one analyzer finding in context**, not merely one function:

```json
{
  "sample_id": "stable-id",
  "project": "project-name",
  "revision": "commit-or-suite-version",
  "tool": "semgrep",
  "tool_version": "...",
  "rule_id": "...",
  "reported_cwe": "CWE-121",
  "severity": "high",
  "message": "...",
  "file": "...",
  "line": 42,
  "trace": [],
  "code_slice": "...",
  "function_context": "...",
  "other_tool_evidence": [],
  "deterministic_evidence": {},
  "benchmark_match": "target_match",
  "intrinsic_validity": "uncertain",
  "label_source": "juliet_exact_location",
  "review_confidence": "high",
  "group_id": "testcase-or-repository-family"
}
```

### 9.2 Keep two label concepts separate

Do not collapse these:

1. **Benchmark match:** Did the alert match the seeded/intended CWE and location?
2. **Intrinsic validity:** Is the alert itself a real security issue?

Recommended states:

```text
benchmark_match:
  target_match | target_nonmatch | outside_scope

intrinsic_validity:
  true_issue | false_positive | uncertain
```

This avoids poisoning the negative class. In Juliet, a target nonmatch may still be another real issue.

### 9.3 Data sources and their correct roles

| Source | Best role | Do not assume |
|---|---|---|
| Juliet | Controlled analyzer target coverage and synthetic training support | Every unmatched alert is false; synthetic transfer is real-world proof |
| MegaVul/DiverseVul | Real vulnerable/fixed code and patch retrieval | Every changed line is the vulnerability; function labels equal alert labels |
| D2A | Silver alert-level pretraining/baseline for Infer findings | Automated labels are gold or directly transfer to other analyzers |
| Real CVE repositories | Small external benchmark and repair cases | Commit messages/patches precisely identify every vulnerable line |
| Manually reviewed alerts | Frozen gold test and ambiguity resolution | A tiny convenient sample represents production distribution |
| Synthetic extension fixtures | Unit/invariant testing | Perfect fixture scores demonstrate real accuracy |

D2A is especially relevant because it labels Infer reports using before/after differential analysis. It generated a large corpus, but its paper's small manual validation found agreement for only 17 of 41 sampled auto-positive labels and 13 of 16 sampled negatives. That makes it valuable silver data and prior art, not trustworthy final ground truth.

### 9.4 Splitting policy

- Split by repository/project, not random alerts.
- Keep vulnerable/fixed pairs in one split.
- Keep Juliet good/bad variants and flow families in one split.
- Group forks and near-duplicate projects.
- Remove label-bearing identifiers/comments from model code input where relevant.
- Freeze the final test projects before model or threshold tuning.
- Store hashes so regenerated records cannot silently cross splits.

### 9.5 Label tiers

Use:

- **Gold:** independently reviewed or exact authoritative target evidence.
- **Silver:** differential/heuristic labels with stated assumptions.
- **Uncertain:** retained for abstention or later review.

Never relabel silver as gold because a model or another LLM agrees with it.

### 9.6 Start with structured baselines

Before fine-tuning a transformer, train:

1. analyzer severity/rule ordering;
2. empirical rule-prior score;
3. logistic regression;
4. gradient-boosted trees;
5. deterministic specialist score.

Only add code embeddings/GraphCodeBERT if they improve the frozen cross-project benchmark.

### 9.7 Consider positive-unlabeled learning instead of invented negatives

We are more likely to obtain trustworthy positives than trustworthy false-positive labels. When that happens, retain:

```text
known positive + unlabeled
```

instead of forcing every nonmatch into `false`. Possible experiments include pairwise ranking, positive-unlabeled learning, confidence-weighted loss and three-way prediction with abstention. Any weights assigned to gold/silver data must be selected on development data and audited; they should not be invented as universal truth.

### 9.8 A valuable generalization test

Train on one analyzer and test on another:

```text
Infer/D2A or Semgrep training alerts
                ↓
Manually reviewed Cppcheck/Semgrep test alerts
```

If performance collapses, the model probably learned analyzer-specific rule patterns rather than general vulnerability evidence. Cross-tool transfer is a stronger and more distinctive test than a random split of alerts from one tool.

### 9.9 Practical dataset sizes

These are reasonable targets, not magic numbers:

- **Pipeline pilot:** 300–500 automatically generated alert records, followed by a stratified label audit.
- **Training pool:** at least roughly 1,000 trustworthy/confidence-weighted records across several CWE families before considering a deep model; a lightweight model can start earlier.
- **Development review set:** approximately 100–150 real alert groups for feature and calibration decisions.
- **Frozen final set:** approximately 250–500 deduplicated alert groups from at least 10 unseen repositories, retaining natural class balance where possible.
- **Double review:** at least 20% of the real final set, with disagreement reported rather than erased.

If that manual-review burden is unrealistic, choose Package 1 or 4 rather than pretending automated labels are gold.

---

## 10. Evaluation plan

### 10.1 Separate the stages

#### Candidate discovery evaluation

- exact target recall;
- testcase/repository recall;
- recall by CWE family;
- additional unique findings per tool;
- scan/build success rate;
- latency and resource cost.

#### Ranking/triage evaluation

- Precision@5, @10 and @20;
- Recall@K;
- mean average precision or NDCG;
- false positives reviewed before the first/next true finding;
- calibration error/Brier score;
- selective accuracy versus coverage for abstention;
- cross-tool and cross-project generalization.

#### Explanation evaluation

- factual consistency with analyzer evidence;
- correct source/sink/trace usage;
- CWE correctness;
- unsupported-claim rate;
- human clarity rating on a small blinded sample.

#### Repair evaluation

- concrete patch generation rate;
- compilation rate;
- originating-alert removal;
- no-new-alert rate;
- test pass rate;
- sanitizer/runtime reproduction removal;
- regression rate;
- exact historical-patch similarity only as a secondary measure.

### 10.2 Required baselines

Compare the proposed system with:

1. raw analyzer output/severity;
2. analyzer-specific empirical rule priors;
3. deterministic evidence ranking;
4. current vulnerable/clean classifier;
5. structured ML without source embeddings;
6. full alert-level model;
7. full model without each major evidence source.

### 10.3 Ablations that matter

- without cross-analyzer agreement;
- without analyzer trace/data flow;
- without source-code context;
- without deterministic validators;
- without Git/change context;
- without ML;
- without confidence calibration;
- without retrieval, if retrieval is added.

The current eight-case benchmark is useful for regression testing but is far too small for these claims.

---

## 11. Step-by-step roadmap with stop/go gates

This roadmap prevents us from changing the entire architecture after every newly discovered weakness.

### Provisional success contract

These numbers should be finalized after inspecting natural class prevalence, but they give us an honest target:

- analyzer union contributes genuine findings beyond the best single quick analyzer;
- deduplication reduces displayed duplicates while preserving at least 95% of distinct confirmed root causes;
- ranking retains at least 95% of confirmed target alerts at its chosen review threshold;
- ranking demotes at least 25% of confirmed noise or improves Precision@20 materially over analyzer severity;
- performance remains better on project-held-out data, not only random/Juliet splits;
- confidence calibration and abstention reduce unsafe decisions;
- the proposed model beats rule priors, logistic regression/trees, and the deterministic evidence baseline;
- repair verification rejects intentionally incomplete or behavior-breaking patches.

If we cannot obtain roughly 1,000 trustworthy alert records across several families, we should not train a deep alert model. Use a lightweight model, narrow the CWE scope, or pivot to Package 1/4.

### Phase 0 — Freeze the question

**Deliverables:**

- one-sentence research question;
- explicit claims and non-claims;
- selected package from Section 7;
- frozen success metrics;
- list of postponed features.

**Gate:** Do not run another long CodeQL/dataset job until this is approved.

### Phase 1 — Establish trustworthy non-ML baselines

**Work:**

- narrow or disable demonstrably noisy Semgrep rules;
- integrate Cppcheck on a small pilot;
- finalize the common alert schema;
- implement deduplication/correlation;
- evaluate raw and deterministic ranking on existing Juliet output;
- expand the frozen benchmark beyond eight synthetic cases.

**Go condition:** We can reproduce stage-specific metrics and inspect individual records.

### Phase 2 — Prove the dataset pipeline on a pilot

**Work:**

- create a few hundred alert records from existing outputs;
- preserve target match versus intrinsic validity;
- audit a stratified sample manually;
- measure label noise and class balance;
- freeze repository/family-level splits.

**Stop condition:** If automatic negatives are too ambiguous, do not generate millions of them. Narrow the CWE families or pivot to Direction B/C.

### Phase 3 — Test whether ML is worth keeping

**Work:**

- train simple structured baselines;
- calibrate scores on validation projects;
- evaluate on frozen projects;
- add code embeddings only after the simple models;
- test abstention and ranking metrics.

**Keep-ML condition:** The model materially improves ranking or selective accuracy over the deterministic baseline on unseen projects.

**Remove-ML condition:** Improvement is absent, unstable, or caused by leakage. Continue with deterministic evidence fusion and verified remediation.

### Phase 4 — Strengthen the repair loop

**Work:**

- ground explanations in normalized evidence;
- generate bounded candidate patches;
- compile complete affected translation units where possible;
- run project tests and relevant scanners;
- expose verification levels rather than one success badge.

**Go condition:** Verification catches deliberately bad or incomplete patches in regression tests.

### Phase 5 — Real-world external evaluation

**Work:**

- select a small project-disjoint CVE/repository benchmark;
- keep it frozen;
- report tool build failures and unsupported cases;
- compare all baselines;
- document synthetic-to-real transfer honestly.

**Success:** At least one central claim is supported on unseen real projects, not only Juliet.

### Phase 6 — Optional feature

Choose only one:

- changed-code mode;
- CodeQL deep-scan evidence;
- sanitizer confirmation;
- CVE-patch retrieval;
- one second-language adapter proof.

---

## 12. What to keep, replace, postpone, and remove

### Keep

- VS Code UI and command framework;
- current scan orchestration;
- Semgrep and SARIF handling;
- CodeQL as optional deep evidence;
- evidence provenance and data-flow rendering;
- explanation and fix UI;
- compiler/re-scan verification groundwork;
- Juliet inventory/evaluation scripts;
- MegaVul patch corpus for repair/retrieval experiments;
- reproducibility and privacy features.

### Replace or redesign

- vulnerable/clean function classifier as the deployed triage model;
- classifier-as-gatekeeper behavior;
- forced binary labels;
- broad Semgrep rules shown to be noisy;
- tiny evaluation as evidence of accuracy;
- hardcoded language/tool assumptions where a small adapter interface is practical.

### Postpone

- full multi-language support;
- continuous CodeQL builds;
- fuzzing harness generation;
- symbolic execution;
- independent neural discovery;
- automatic suppression of security findings;
- autonomous patch application;
- team/cloud dashboards.

### Remove from the project claim

- “detects all vulnerabilities”;
- “AI verifies vulnerabilities” when it only predicts them;
- “verified fix” when only compilation or alert disappearance passed;
- “industry-grade accuracy” without a real external benchmark.

---

## 13. Suggested division of work

### Codex should own

- executable pipeline and extension changes;
- ground-truth-critical scripts;
- dataset schema and split enforcement;
- alert attribution and evaluator correctness;
- baselines, metrics, leakage checks and reproducibility;
- difficult debugging and integration;
- audits of automatically created labels.

### Gemini can help with

- readable documentation and report prose;
- CWE taxonomy summaries with citations;
- UI wording and user guidance;
- brainstorming test cases;
- reviewing explicitly exported cases with full context, while marking uncertainty;
- literature tables that Codex then verifies;
- non-authoritative manual-review assistance.

Gemini should not generate gold labels solely through a heuristic script, define final metrics, or alter frozen splits.

### You should only need to handle

- decisions that change the research goal;
- credentials or external services;
- very long local commands that would waste interactive usage;
- final human judgment on a small gold-review set;
- demonstration and report requirements from your university.

---

## 14. Answers to likely decision questions

### Should we start the entire extension from scratch?

No. Preserve the extension and evaluation infrastructure. Replace the research task and classifier dataset if Direction A is chosen.

### Should we use only MegaVul/BigVul-style data?

No. They are useful for vulnerable/fixed functions, retrieval and repair, but they do not directly label whether a particular analyzer alert is valid.

### Should we use only Juliet?

No. Use it for controlled target coverage and pipeline debugging. Final claims need project-disjoint real code.

### Should we assume analyzers find every vulnerability?

No. Report candidate recall separately. The recommended project improves handling of discovered candidates; it is not a completeness proof.

### Should the classifier remove false positives?

Initially, no. It should rank and abstain. Consider suppression only after a frozen benchmark demonstrates a very low false-negative rate at a chosen threshold.

### Should CodeQL remain?

Yes, as optional deep-scan evidence. Do not make it part of every save or require a massive Juliet database to continue the project.

### Should we immediately support several languages?

No. Define analyzer/context/verifier adapters, finish C/C++, and later prove the abstraction with one small second-language experiment.

### Is the recommended project innovative?

The bare pipeline `analyzer → classifier` is not new. The defensible contribution is a carefully evaluated combination of cross-tool evidence, source context, calibrated abstention, changed-code prioritization, IDE presentation, and independent repair verification. We must prove which components add value through ablations.

---

## 15. Final recommendation and fallback

### Recommended project

> **VulsDetector: A cross-analyzer, uncertainty-aware security finding prioritization and verified-remediation assistant for C/C++ development.**

Recommended research question:

> **Can an alert-level model that combines analyzer reports, source context and deterministic evidence reduce the number of false findings reviewed before genuine findings, while calibrated abstention preserves candidate recall on unseen C/C++ projects?**

Recommended secondary question:

> **Does independent compile/test/analyzer verification improve the reliability of LLM-generated vulnerability patches?**

### Fallback if ML does not help

> **VulsDetector: An evidence-grounded multi-analyzer and verified-remediation assistant.**

Use the deterministic evidence system, changed-code prioritization, and repair verification. Report honestly that the learned model did not outperform the simpler baseline. A negative ML result does not invalidate the extension if the remaining system is useful and rigorously evaluated.

### The decision rule

Choose **Package 2** unless there is too little time to build and audit an alert-level dataset. In that case choose **Package 1**. Choose **Package 3** only if you deliberately accept a research restart and much higher failure risk.

The next action should be a scope decision—not another long scan.

---

## 16. Immediate next five actions after choosing Package 2

1. Freeze the research question, labels and metrics in a one-page experiment specification.
2. Build a small trustworthy alert-level pilot from the Semgrep Juliet output already generated; do not run CodeQL yet.
3. Implement raw-severity and deterministic-evidence ranking baselines.
4. Audit the pilot labels and measure ambiguity before scaling dataset generation.
5. Train a simple structured ranker and keep ML only if it beats the baseline on a frozen family/project-disjoint split.

This sequence gives us an early answer about viability before spending hours on CodeQL or days training another mismatched model.
