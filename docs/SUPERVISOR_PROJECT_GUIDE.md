# VulsDetector: Supervisor Project Guide

**Current working-state briefing — 9 September 2026**

## 1. The project in one sentence

VulsDetector is a Visual Studio Code extension that scans C and C++ programs for security problems, ranks the alerts by risk, and shows the evidence behind each result so that a developer can decide what to investigate and fix first.

## 2. A short explanation for a supervisor

Traditional static-analysis tools can generate many warnings. Some are serious, some are duplicates, and some cannot be decided without more information. A developer may therefore spend considerable time working out which warning matters first.

VulsDetector combines several existing security analyzers and adds a middle pipeline between scanning and presentation. This pipeline normalizes the warnings, groups related warnings, calculates a risk score, and tries to build a source-linked evidence contract for each finding. The extension does not silently hide uncertain findings. It reports whether the available evidence supports a violation, supports a bounded safety argument, remains unresolved, or could not be analyzed.

The central research idea is that a security assistant should explain what it knows, what it assumes, and what information is missing. An optional language model may help locate context or explain a result, but it is not allowed to invent security facts or decide that an alert is safe by itself.

## 3. The problem being addressed

C and C++ give programmers direct control over memory. This makes them useful for operating systems, embedded software, performance-sensitive applications, and infrastructure, but it also makes memory errors possible. Examples include writing beyond a buffer, using memory after it has been freed, freeing memory twice, dereferencing a null pointer, and using unsafe format strings.

Static analyzers can find patterns associated with these bugs, but their raw output creates three practical problems:

1. Different analyzers can report the same underlying problem in different formats.
2. A large list gives the developer little help deciding which warning to inspect first.
3. A warning often lacks enough evidence to prove whether the code is unsafe or safe.

VulsDetector addresses these problems through aggregation, ranking, evidence analysis, and guarded repair support inside the editor where the programmer already works.

## 4. The project objectives

The project aims to:

- combine complementary C/C++ analyzers in one VS Code workflow;
- preserve every underlying scanner alert instead of suppressing inconvenient results;
- group duplicate or closely related alerts into reviewable clusters;
- rank alerts by security risk so the most important work appears first;
- attach inspectable, source-linked evidence to findings;
- state uncertainty explicitly when the available evidence is insufficient;
- use AI only as an optional assistant under deterministic checks;
- verify proposed repairs before allowing them to change source code;
- measure the system honestly with controlled, reviewed, and held-out evaluations.

## 5. Main components

### Semgrep

Semgrep is the fast pattern-based scanner. It searches source code using security rules and is suitable for repository scans and lightweight diagnostics when files are saved. VulsDetector ships its own C/C++ Semgrep rules and can also use configured rule sets.

### Cppcheck

Cppcheck adds another independent view of C/C++ defects. Agreement between scanners can strengthen the reason to inspect an alert, but agreement alone is not treated as proof.

### CodeQL

CodeQL provides deeper repository-aware analysis. It creates a database from the compiled program and evaluates security queries over that database. It is slower and requires a working build, so it is an optional escalation rather than part of every save-time scan.

The supervisor demonstration database has been built successfully. A recent failure was traced to an incomplete CodeQL tuple-pool cache. VulsDetector now recognizes that exact cache-corruption error, retries once with CodeQL's `--rerun` option, and reports the real diagnostic if analysis still fails. The combined standard and VulsDetector query set subsequently completed successfully.

### Normalization and stable identity

Each scanner uses its own output format. VulsDetector converts the results into a common finding format and assigns stable fingerprints. These fingerprints help the extension recognize the same finding across scans and prevent actions from an old scan being applied to a newer one.

### Clustering

Related alerts can describe the same source location or root cause. VulsDetector groups them so the developer can inspect the code once while retaining the evidence from every analyzer. Cluster grouping improves presentation; it does not delete scanner results.

### Risk ranking

The report shows a numerical risk score and orders work by risk. The score combines deterministic inputs such as analyzer likelihood, security severity, strong invariants, and review state. It is a priority score, not a mathematically calibrated probability that the code is vulnerable.

The interface keeps members of the same cluster together. The position of a cluster is based on its highest-risk member, which prevents related warnings from being scattered throughout the report.

### Proximity-to-proof ladder

The project also has an internal ordering for unresolved findings. It estimates which findings are closest to being settled by obtaining one missing fact. This is useful for deciding where deeper analysis may be productive. It serves a different purpose from user-facing risk ranking.

A corrected comparison used 30 reviewed alerts containing 7 true positives. At the first five individual alerts, both the risk policy and the ladder achieved 4/5 precision. At 10 alerts, individual risk ordering found 6/10 true positives compared with 4/10 for the ladder. The sample is small, so these are descriptive results rather than proof that one policy will always be better. Risk ranking remains the interface default.

### Evidence contracts

An evidence contract is a structured record of the security question for one finding. It records:

- the source location and vulnerable operation;
- the property being checked;
- facts derived from the source code;
- assumptions used by the analysis;
- missing evidence;
- the analysis boundary;
- the resulting evidence category;
- hashes that help make the result reproducible.

The four result categories are:

| Result | Plain-English meaning |
|---|---|
| `violation-supported` | The available deterministic evidence supports the reported unsafe condition. |
| `bounded-safety-evidenced` | Within the stated analysis boundary, the available evidence supports a particular safety condition. This is not a whole-program guarantee. |
| `unresolved` | The alert remains visible because the system lacks enough evidence to decide. |
| `analysis-unavailable` | A required tool or analysis step could not run, so no decision was made. |

This vocabulary avoids the misleading claim that every warning is either definitely vulnerable or definitely safe.

## 6. Supported security reasoning

The current system has bounded support for these property families:

- buffer extent and range reasoning;
- allocation-size arithmetic and overflow;
- pointer lifetime, including use-after-free and double-free patterns;
- null dereference checks;
- format-string provenance;
- format argument and specifier compatibility.

The strongest reasoning is local to an enclosing function, with limited one-hop workspace lookup for declarations, structure definitions, arrays, and macros. It does not claim complete whole-program verification.

Areas such as concurrency errors, cryptographic misuse, complex heap shapes, command injection, and path traversal do not yet have equally strong evidence-contract support. A scanner may still report them, but the evidence layer should abstain when it cannot justify a verdict.

## 7. End-to-end workflow

1. **Scan:** Semgrep and Cppcheck inspect the source. CodeQL can be added for deeper repository analysis.
2. **Normalize:** Results are converted into one finding format with stable identities.
3. **Cluster:** Related results are grouped without discarding their original scanner evidence.
4. **Assess:** The middle pipeline calculates risk and builds an evidence contract.
5. **Present:** The report orders findings by risk and shows evidence, assumptions, and missing facts.
6. **Explain:** If requested, an AI provider can explain the bounded evidence in simpler language.
7. **Propose a repair:** An AI provider may suggest a patch, but the suggestion is still untrusted.
8. **Verify:** The extension compiles the patched source, reruns the originating rule and full rule set, replays the security property, and checks configured tests or witnesses.
9. **Approve:** The developer sees the proposed change and must explicitly approve it.
10. **Apply and guard:** After applying, the extension saves, recompiles, and rescans. It rolls back the change if verification fails.

## 8. Role of artificial intelligence

AI is deliberately placed behind deterministic analysis rather than being the source of truth.

It may:

- explain scanner and evidence-contract results;
- suggest a repair for user review;
- propose where a missing declaration, macro, or capacity fact might be found;
- return `needs_context` when it cannot answer from the supplied material.

It may not:

- suppress a scanner finding;
- invent a source fact;
- turn an unverified suggestion into evidence;
- apply a patch without explicit approval and verification;
- bypass privacy mode.

The planned Gemini Flash context-lookup pilot is limited to three approved alerts. The user sees the exact cohort before any request is sent. The API key is stored in VS Code SecretStorage, and scan-generation checks stop stale requests if the workspace is rescanned. Automated safeguards pass, but the live three-alert experiment has not yet produced an evidence file. Its usefulness therefore remains unverified.

## 9. Repair safety model

Generated fixes are treated as untrusted until they pass multiple gates:

- the patched source must compile;
- the rule that produced the alert must be replayed;
- the full active rule set must be rerun;
- the original security property must be checked again;
- configured project tests or witness commands must run against the patched file;
- a hash-bound verification certificate must describe what was checked;
- the user must approve the exact patch;
- the saved file must pass another compile and scan;
- failed post-application verification triggers rollback.

CodeQL-originated repair verification remains limited because rebuilding and replaying a modified CodeQL database for every proposed patch is not fully integrated.

## 10. Live editor behavior

VulsDetector supports fast feedback when a C/C++ file is saved. Save-time analysis uses lightweight scanning and avoids expensive CodeQL or cloud work. Rapid saves are coalesced, active work can be cancelled, and generation checks prevent an older scan from overwriting newer results.

An experimental persistent Semgrep worker exists for faster repeated scans, but it remains disabled by default. The normal command-line scanner is the safer fallback.

Likely hard-coded secrets can also be detected from unsaved editor text without sending that text to an external service.

## 11. Privacy and credentials

Privacy mode blocks cloud Gemini and Groq requests and restricts Ollama to a local address. Cloud API keys should be entered through VulsDetector commands and stored in VS Code SecretStorage rather than source files, settings files, or environment variables used by the project.

Before the experimental Gemini context pilot sends code, a modal dialog displays the chosen findings and requires explicit confirmation.

## 12. What has been tested

The project has several kinds of evidence, and they should not be confused.

### Controlled regression evidence

- The controlled corpus previously passed 114/114 expectations.
- Deterministic adjudication passed 78/78 checks in the recorded current-state suite.
- Evidence-contract regression passed 70/70 checks in the recorded suite.
- Dataset-audit integrity passed 22/22 checks.
- Report action dispatch passed 20/20 checks.
- Ranking parity passed its recorded 12/12 checks.
- The context-lookup pilot safeguards passed 22/22 checks before the most recent corrections.
- The corrected ranking evaluator has focused regression coverage.
- The CodeQL cache-recovery behavior now passes 8 focused checks.
- CodeQL refresh generation guards pass 10/10 integration checks.
- CodeQL deep-analysis production-path guards pass 7/7 checks.

These results show that specified behavior is repeatable. They do not prove that every real vulnerability will be found.

### Real-world and held-out evidence

Earlier project evidence included 1,862 findings across three repositories, of which 257 received decisive evidence outcomes: 13.8% decisive coverage. That number measures how often the evidence layer could decide within its bounded scope; it is not overall detection accuracy.

A separately reviewed real-alert study showed very low decisive coverage. The result is useful because it demonstrates honest abstention, but it also shows that context resolution and supported property families must improve.

An untouched libsndfile evaluation found no strict origin-region detections among nine expected locations. This is an important generalization warning and should be disclosed rather than tuned away.

### Packaging and desktop evidence

The extension has been packaged as a VSIX and smoke-tested for required bundles, configuration defaults, build provenance, and packaged artifacts. An isolated trusted VS Code workspace was previously used to verify activation, scanning, and report rendering. The newest CodeQL-recovery build has passed package smoke validation but still needs to replace the older installed build before its new behavior is visible in VS Code.

## 13. Current strengths

The strongest aspects of the project are:

- a coherent workflow from scanning to verified repair;
- transparent results rather than an opaque binary classifier;
- explicit abstention when evidence is missing;
- preservation of scanner findings instead of hiding them;
- risk-ranked presentation suitable for a supervisor demonstration;
- strong stale-scan and stale-action protection;
- multiple independent scanners;
- guarded AI use with privacy controls;
- extensive automated regression and release checks;
- honest separation of controlled evidence from real-world accuracy.

## 14. Current limitations

The important limitations are:

- Real-world decisive evidence coverage is still low.
- The strongest analysis is local or one-hop, not whole-program proof.
- The 30-alert ranking comparison is too small for a general conclusion.
- A risk score is a deterministic priority measure, not a vulnerability probability.
- CodeQL requires a compilable project and may capture only part of a repository. The latest demo analysis reported 5 of 7 C/C++ files captured.
- CodeQL analysis is slower and more resource-intensive than Semgrep or Cppcheck.
- CodeQL repair replay for modified databases is incomplete.
- Dynamic ASan/UBSan verification was unavailable in the recorded Windows toolchain because its sanitizer runtime libraries were missing.
- Dark and high-contrast report themes have less manual visual evidence than the tested light theme.
- The three-alert live Gemini context-retrieval pilot remains pending.
- The current source tree contains uncommitted implementation and evaluation changes. A final clean release checkpoint is still required.

## 15. What is novel about the project

The individual scanners are existing tools. The contribution is how VulsDetector coordinates them:

1. It carries evidence from detection through ranking, explanation, repair, and verification.
2. It represents uncertainty explicitly instead of forcing a yes/no classification.
3. It separates user-facing risk from proximity to obtaining a proof.
4. It constrains AI suggestions with deterministic source validation.
5. It binds repair approval to reproducible verification evidence.
6. It integrates this process into a practical VS Code workflow.

The defensible thesis claim is not that VulsDetector finds every C/C++ vulnerability. The stronger claim is that it provides a transparent and guarded way to prioritize analyzer warnings, collect bounded evidence, and verify proposed repairs.

## 16. Recommended supervisor demonstration

Use the small repository at `D:\FYP\vulsdetector-supervisor-demo`. It contains simple vulnerable and safe examples for buffer overflow, format-string misuse, use-after-free, double-free, and null dereference.

1. Install the newest `vulsdetector-0.1.0.vsix` package.
2. Open the supervisor demo folder in a trusted VS Code window.
3. Enable the rebuilt report panel if it is not already enabled.
4. Run **VulsDetector: Scan Repository**.
5. For a quick demonstration, skip CodeQL first.
6. Show that alerts are ordered by numerical risk.
7. Expand a high-risk alert and point to its source location, scanner evidence, and evidence category.
8. Compare a vulnerable function with the safe function beside it.
9. Explain that overlapping scanner reports are grouped but preserved.
10. Run the repository scan again with CodeQL if time permits. Explain that it performs deeper repository-aware analysis and takes longer.
11. If demonstrating AI, explain the privacy boundary before enabling it. Do not describe the live context pilot as validated until its evidence file has been reviewed.

The demonstration should focus on understandable behavior rather than an exact expected number of cards, because scanners can overlap and versions may produce slightly different raw warning counts.

## 17. Two-minute presentation script

> My project is VulsDetector, a VS Code security extension for C and C++. Static analyzers are useful, but they can produce many warnings with different formats and incomplete context. My project combines Semgrep, Cppcheck, and optional CodeQL, then adds a transparent middle pipeline.
>
> The pipeline gives each finding a stable identity, groups related warnings, ranks them by risk, and builds an evidence contract. The contract records the exact source facts, assumptions, missing information, and analysis boundary. It can say that evidence supports a violation, supports bounded safety, remains unresolved, or that analysis was unavailable. Uncertain alerts stay visible.
>
> The extension can optionally use an AI model to explain evidence, suggest a repair, or propose where missing context may exist. The AI cannot create trusted facts, suppress findings, or apply a patch. A repair must compile, pass scanner replay, satisfy the security property, and receive explicit user approval. The extension rescans after applying it and can roll it back if verification fails.
>
> The main contribution is therefore not a claim that AI can perfectly classify vulnerabilities. It is an evidence-carrying workflow that makes security triage and repair more transparent, reproducible, and guarded. The controlled tests are strong, while the real-world evaluation shows that broader context resolution and coverage remain important future work.

## 18. Likely supervisor questions and suggested answers

### Why use more than one scanner?

Different analyzers detect different patterns. Combining them broadens coverage and allows corroborating evidence, while normalization gives the developer one workflow.

### Does a high risk score mean the code is definitely vulnerable?

No. It is a deterministic priority score used to order investigation. The evidence category states what the system can actually justify.

### Why not let an LLM classify every alert?

Language models can hallucinate and their answers can change. VulsDetector uses them only for explanation, repair suggestions, or bounded context proposals. Source-derived deterministic checks remain authoritative.

### What happens when the system is uncertain?

The alert remains visible as unresolved, and the report states what evidence is missing.

### What is the difference between risk ranking and the proof ladder?

Risk ranking asks which alert is most important for a human to inspect. The proof ladder asks which unresolved alert may be easiest for deeper analysis to settle. They solve different scheduling problems.

### How do you prevent an old report action from changing new scan results?

Each scan has a distinct generation identifier. Actions and context requests must match the active generation. Work stops if a rescan replaces the approved findings.

### How is an AI-generated fix made safe?

The proposed patch is treated as untrusted. It must pass compilation, scanner replay, property checking, configured tests, explicit approval, and post-application verification. Failure triggers rejection or rollback.

### What do the evaluation numbers prove?

The regression suites prove that implemented contracts behave consistently on defined cases. The reviewed and held-out studies estimate behavior on broader data and reveal limitations. Neither proves perfect security or universal accuracy.

### What is the largest weakness today?

The evidence layer can make decisive statements for only a limited portion of real-world alerts. Expanding sound context resolution and property coverage is more valuable than forcing uncertain alerts into confident labels.

### What would you implement next?

First complete and audit the three-alert live Gemini context pilot. Then use its results to decide whether context retrieval should scale. Separately, improve the most frequent recoverable missing facts with small deterministic resolvers and test them on vulnerable, safe, and deceptive examples.

## 19. Immediate remaining work

1. Install the newest VSIX and repeat the supervisor demo after the CodeQL cache-recovery fix.
2. Run the approved three-alert live Gemini context pilot and review its evidence file.
3. Scale the pilot to 10 and then 20 only if it retrieves useful, correctly cited facts within acceptable latency and quota use.
4. Commit the reviewed ranking and CodeQL corrections as a clean checkpoint.
5. Run a fresh full release-candidate verification and package the final VSIX.
6. Record the final demo results and exact package hash.

## 20. Glossary

| Term | Meaning |
|---|---|
| Static analysis | Examining source code for problems without relying on normal program execution. |
| Finding or alert | A possible security problem reported by an analyzer. |
| False positive | An alert reported as suspicious even though the reviewed code is not vulnerable in that situation. |
| True positive | An alert that corresponds to a real vulnerability. |
| CWE | A standard category for a type of software weakness. |
| SARIF | A standard JSON-based format for static-analysis results. |
| Fingerprint | A stable identifier used to recognize the same finding across scans. |
| Cluster | A group of closely related analyzer findings presented together. |
| Evidence contract | A structured description of the property, facts, assumptions, missing evidence, boundary, and outcome for a finding. |
| Abstention | Explicitly declining to make a verdict when the evidence is insufficient. |
| Precision@K | The fraction of the first K inspected items that are true positives. |
| Recall@K | The fraction of all known true positives found within the first K items. |
| LLM | A large language model such as Gemini or an Ollama-hosted model. |
| SecretStorage | VS Code's protected facility for storing credentials such as API keys. |
| VSIX | The installable package format for a VS Code extension. |
| Regression test | A test that ensures previously implemented behavior continues to work. |
| Held-out evaluation | Testing on data that was not used to tune the system. |

## 21. Final position

VulsDetector is technically substantial and suitable for an FYP demonstration. Its strongest contribution is the transparent, evidence-carrying pipeline and guarded repair process. The extension has broad automated test coverage and a clear interactive demonstration. The project should be presented as a decision-support and verification assistant, with bounded evidence and honest abstention, rather than as a complete vulnerability prover or a universally accurate AI detector.
