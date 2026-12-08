# FYP-II report: working notes (evidence trail)

Updated 2026-12-06. This file lists every factual claim in the rewritten Chapters 1–2 and the source it was checked against. Backup of the pre-rewrite draft: `C:\Users\sfaiq\AppData\Local\Temp\claude\s\487855850915\scratchpad\draft-backup-1350\` (scratchpad; copy it somewhere durable if you need it).

## Chapter 1: project claims

| Claim | Source checked |
|---|---|
| Juliet: 46,540 alerts, 6.37% exact-location recall (early Semgrep configuration) | `FINDINGS.md` §1 |
| Reviewers abstained on ~60% of snippet-only alerts and named the missing fact; callee contract and destination capacity were the most common | `FINDINGS.md` §2 (119 coded abstentions: callee contract 54, destination capacity 53) |
| Cppcheck on by default; CodeQL optional; GCC analyzer opt-in (`enableGccAnalyzer=false`) | `vulsdetector-extension/vulsdetector/package.json` on master `34f1a685` |
| Explainer providers ollama / groq / gemini / auto; AI triage opt-in (`enableAiTriage=false`), supports/refutes/needs-context, never hides | `package.json` (setting descriptions) |
| Strict privacy mode blocks Groq/Gemini and requires a loopback Ollama URL | `package.json` `vulsdetector.privacyMode` description |
| Save-time live linting: 250 ms debounce, 512 KiB cap; elapsed time logged | `package.json` `liveLintDebounceMs`, `liveLintMaxFileSizeKb`; `src/extension.ts` ("published N finding(s) in X ms") |
| Finding baseline: new / changed / existing state | `package.json` `enableFindingBaseline` |
| Quick Fix code actions registered for C/C++ | `src/extension.ts` (`registerCodeActionsProvider`, `CodeActionKind.QuickFix`) |
| Six property families; unsupported categories | `docs/CURRENT_STATE.md` §4 (dated 2026-09-07; family list matches the evidence notes) |
| Repair gates: syntax, originating-rule replay, no new findings, property replay, optional tests/witness; rollback | `docs/CURRENT_STATE.md` §1; `package.json` `repairTestCommand`, `repairWitnessCommand` |
| Manual override labelled unverified, no certificate | `src/extension.ts` ~line 5490 (modal, "Manually applied, unverified") |
| API keys stored in secret storage through commands | `src/extension.ts` `context.secrets.store` for Groq and Gemini; commands `setGroqApiKey` and `setGeminiApiKey` |
| SND-1 regression gate (mutation cells, counter-fixtures, perturbations) | `FINDINGS.md` "Final measurements" table (137 / 86 / 240). The requirement names the gate but deliberately quotes no counts |
| Shared core (NFR-5) | master commits `14b328a7`…`34f1a685` (phase 2 merged) |

Not claimed, on purpose: the CLI, CI workflow and MCP server. Revision `f98e71f6` exists only on `feat/phase3-cli-mcp`. A LaTeX comment in Chapter 1 marks where an Interfaces module would go if that work is merged.

## Chapter 2: citations (each resolved 2026-12-06)

| Key | Verified against | Notes |
|---|---|---|
| li2024iris | arXiv 2405.17238 abstract; DBLP: ICLR 2025 | 27 vs 55 of 120; −5 pts FDR; 4 new vulnerabilities |
| li2024llift | ACM DL 10.1145/3649828 (PACMPL OOPSLA 2024) | ~300 undecided cases, ~50% precision, 13 new bugs |
| iranmanesh2025zerofalse | arXiv 2510.02534 | F1 0.912 (OWASP) and 0.955 (OpenVuln); preprint |
| wu2024lam4inv | ACM DL 10.1145/3691620.3695014; ASE'24 pp. 406–417 | 309 of 316; at least 90 more than baselines |
| ding2025primevul | arXiv 2403.18624; DOI 10.1109/ICSE55347.2025.00038 | 68.26% → 3.09% F1 |
| steenhoek2024err | arXiv 2403.17218 | 54.5% balanced accuracy. **No peer-reviewed venue found** (DBLP has no match), so it is cited as a preprint. FYP-I's "FSE 2024, pp. 150–172" could not be confirmed |
| lipp2022sast | ACM DL 10.1145/3533767.3534380; artifact repo | 6 analyzers, 27 projects, 192 CVEs, 47–80% missed |
| wei2023 | arXiv **2309.00608** (the draft had 2309.00001, which was wrong); ESEC/FSE 2023 | 27% / 47% more bugs fixed |
| sheng2025survey | DBLP: ACM CSUR 58(5):134:1–134:35, **2026** (the draft said 2025) | DOI 10.1145/3769082 resolves |

All six DOIs return a doi.org redirect. Dropped from Chapter 2 (still in `bib.bib` because the appendix cites some of them): hanif2022, NguyenReGVD, schreiber2025, carletti2025.

## RQ → Chapter 4 mapping (to do next)

| RQ | Existing Chapter 4 material | Gap |
|---|---|---|
| RQ1 facts and context | §4.2 retrieval ablation (60.0→83.6%), fact recovery 115/174 | Present the model reviewer as an instrument for studying the problem, not as the product's judge |
| RQ2 judge coverage and errors | §4.4 Juliet (6/79 decisive), §4.6 review (2/37, bound 16.1%), mutation audit (45) | Add the unseen-C scan: `external-repository-scan-unseen-c-v53-post12.md`, 1,862 findings, 13.8% decisive. The C++ v4 scan shows 0 decisive |
| RQ3 sound vs LLM judge | **missing from the draft** | `evaluation/results/comparison-table.md` and `docs/RELATED_WORK_SOUND_ABSTENTION.md`. Coverage 4.4–9.1% (sound) vs 80–93% (LLM). Hand-check on the 300-function sample: LLM 8 confirmed unsafe refutations vs sound 0 of 25 checked. Caveats: the hand-check was done by the assistant, not an independent human; the 500-scale candidates are unaudited; LLM calls failed 20–59 of 300. The sound judge's own blind review found 1 unsafe refutation (§4.6), so "0" holds only for that dataset audit |
| RQ4 repair | §4.7 (50 vs 48 of 94), IDE demo | None |

## Chapter 4 (rewritten 2026-12-06): claim → source

| Section | Claim | Source checked |
|---|---|---|
| Setup | Retrieval and repair model `gemini-3.5-flash-lite`, temperature 0, fallback `openai/gpt-oss-120b` | `phase2/PHASE2.md` §1; `phase3/PHASE3.md` §6.5 |
| Setup | LLM judge `gemini-3.1-flash-lite`; first 300 alerts per audit (`slice`, not random) | `scripts/lib/llmJudge.cjs`, `scripts/evaluate_llm_judge.cjs` |
| Setup | IDE demo `qwen3.8:27b-q4_K_M` on remote Ollama | `task-evidence/expanded-demo-2026-10-09/RESULTS.md` |
| Setup | Corpus labels LLM-generated; cross-model check 34/34 | `phase2/PHASE2.md` §6.1 |
| RQ1 | 344 alerts and 639 review events; 119 abstentions (54 callee, 53 capacity) | `corpus/CORPUS.md`; `FINDINGS.md` §2 |
| RQ1 | 115/174 facts; 58/89/21 alerts; per-category table; 16 of 30 capacity failures are pointers | `phase1/PHASE1.md` |
| RQ1 | 60.0→83.6 (n=110), 86.5→93.2 (n=133), 103/115 vs 109/124; 13 missed TPs vs 2 spurious at confidence 1.0 | `phase2/PHASE2.md` §2, §5 |
| RQ2 | Juliet 51→57/120; 63 missed by both; Cppcheck 40/40; Semgrep 12→18; 1,001 raw; 62/79; 6/79 decisive, 6/6 correct, 0 safety claims | `evaluation/panel-evaluation/JULIET_HELD_OUT_RESULT.md` (tracked on master `34f1a685`, rechecked 2026-12-06) |
| RQ2 | Reviewed corpus 36/100, precision 1.00/1.00 against labels | `FINDINGS.md` "Final measurements" |
| RQ2 | C scan v53-post12: 1,862 findings, 44 supported + 213 safety = 257 (13.8%), 195 errors, toybox 1,439 + 66 = 1,505, generated 2026-08-26 | `evaluation/results/external-repository-scan-unseen-c-v53-post12.md` |
| RQ2 | C++ v4: 80 findings, 0 decisive, generated 2026-08-09 | `external-repository-scan-unseen-cpp-v4.md` |
| RQ2 | TinyKV: 33 labels (20/12/1), 0/9 decisive | `panel-evaluation/PUBLISHED_BENCHMARK_METHOD.md`, `COMPARATOR_CROSSWALK_AND_METHODS.md` |
| RQ2 | Review v1 kappa 1.00, 8 decisive; v2 2/37, Clopper–Pearson 16.1%, 22 from unseen repos; init.c and cpio.c defects; not re-scored | `FINDINGS.md` §6–6.2 (line ~1469 for re-scoring) |
| RQ2 | Mutation audit: 45 unsafe refutations over 5 rounds, zero coverage cost; gate 137/86/240 | `FINDINGS.md` summary item 4 and "Final measurements" |
| RQ3 | Full audits: PrimeVul 627/610 alerts, 57/58 safety, 9.1%/9.5%; DiverseVul 621 alerts, 3 violations, 49 safety, 8.4%; SecVulEval 384 alerts, 17 safety, 4.4% | `evaluation/results/*-audit-summary.json` |
| RQ3 | Like-for-like on 300 alerts: sound 19/9/10; LLM 280/240/265 decisive, 214/184/218 refutes, 20/59/31 failed | `evaluation/results/*-llm-judge.json` |
| RQ3 | PrimeVul 57 candidates → 0 confirmed (36/11/7/1/2); paired 57 vs 58 | `PIPELINE_STATUS.md` ~line 1487 |
| RQ3 | Earlier pass: sound 25 candidates → 0; LLM 171 refutations → 21 locations → 8 confirmed unsafe; checks done by the assistant | `vulsdetector-extension/vulsdetector/docs/RELATED_WORK_SOUND_ABSTENTION.md` |
| RQ3 | Advisory probe: 2/15, 3/15, 4/10, 3/10; needs_context 43/50; labeller called 39 safe | `FINDINGS.md` §10 |
| RQ4 | 95→94 reproduce; 50 vs 48; 46/4/2/42; 83 pairs, 37 byte-identical | `phase3/PHASE3.md` |
| RQ4 | IDE demo: 9/9 files, 14 alerts, 4 blocked, control: no patch; 55–128 s upper bounds | `task-evidence/expanded-demo-2026-10-09/RESULTS.md` |
| RQ4 | Manual override modal; records "manually applied, unverified"; clears the patch | `src/extension.ts` ~line 5490 |

Removed from Chapter 4: the "Frozen Juliet function-level evaluation" (1/17, from an earlier rule generation, superseded by the held-out study) and "Parity across interfaces" (Phase 3, not on master; a LaTeX comment marks where it would go).

## Chapter 3, Chapter 5 and abstract (rewritten 2026-12-06): claim → source

| Claim | Source checked |
|---|---|
| Four verdicts: violation-supported, bounded-safety-evidenced, unresolved, analysis-unavailable | `src/evidenceContract.ts` `EvidenceContractOutcome` (line 33) |
| analysis-unavailable only when no enclosing-function source; unsupported pack / unverified anchor / conflict → unresolved; abstention reasons not-read, out-of-scope, no-static-bound, nothing-established | `src/evidenceContract.ts` ~1683–1780 |
| Fallback decision: strength ≥ 0.7 (violation) / ≥ 0.75 (safety), more than one fact, no unsupported construct reaching the sink | same, lines ~1754–1776 (Ch 3 says "fixed strength threshold" without the numbers) |
| Conditional premise (`VulnerabilityCondition`: premise, ifTrue); results view "Conditional" filter | `src/evidenceContract.ts` line 129; `src/reportRender.ts` lines 170, 243, 449 |
| Repair gates: compile, originating rule, no-new-findings (complete active rules), property replay, configured tests and witness | `src/core/patchVerifyCore.ts` `verifyPatchCore` ~860–885; regression ~533 |
| Certificate version 2, SHA-256 bound to source, replacement, rules, alert identity, compiler; revalidated before edit; outcomes applied_reverified / rejected / rolled_back / rollback_failed; rollback only if document equals patched text | `patchVerifyCore.ts` line 964; `docs/FIX_VERIFICATION_CERTIFICATES.md` |
| Clustering by (file, function), file-scope cluster for unknown function, decides nothing; ~1,614 unresolved → ~580 clusters (2.8×) | `src/findingClusters.ts` header comment (a recorded measurement, not re-run) |
| Toolbar filters (violation / unresolved / conditional / safe) and sorts (priority / severity / file) | `src/reportRender.ts` `renderTriageToolbar` |
| Proof trail steps (source, capacity, allocation, extent, guard, assignment, path, sink) | `src/proofTrail.ts`; command `vulsdetector.showProofTrail` |
| Exports JSON, CSV, Markdown, coverage CSV; SARIF export/import | `src/extension.ts` ~3476–3501, 5280–5288 |
| Ch 5 and abstract numbers | all taken from the rewritten Chapter 4 (see table above) |

Not claimed: CLI, CI workflow, MCP server (comments in Ch 1, 3, 4 mark where they would go). Ch 5 future work mentions a CLI only as possible future work.

## Appendix and front matter (2026-12-06)

- Appendix A is now "FYP-II Experiment Records" (`app:records`), a table mapping each result to its tracked file at `34f1a685`. All listed paths were checked with `git ls-files`.
- Appendix B (`app:prototype`) was trimmed from about 5,400 to about 900 words. It keeps the design, architecture figure, rule pack, hyperparameters, classifier results, IRIS summary table and batch evaluation. It drops the DFD, AST, taint triple, environment, IRIS background, phase-by-phase trace, cross-LLM table and training curves (all in the FYP-I report). Pre-trim copy: `C:\Users\sfaiq\AppData\Local\Temp\claude\s\487855850915\scratchpad\draft-backup-1350\sections\appendix1.pre-trim.tex`.
- Acknowledgements updated for FYP-II (Cppcheck, Juliet, PrimeVul, DiverseVul, SecVulEval, Gemini).
- Dean, director, HoD and FYP coordinator names are not in the repo or the FYP-I PDF, so `thesis.tex` still has placeholders.

## Still open for the user

- Work distribution table (Ch 1, lines ~189–191): the CLI/CI and MCP rows are kept, by the user's decision on 2026-12-06 (team work, though not on master).
- Reviewer identity for the two blind reviews is not recorded in the repo. Ch 5 says "one reviewer" per review.
- FYP-I commitments table (Ch 5): the five items were checked against FYP-I §5.4 in the PDF.
- Front-matter names (dean, director, HoD, coordinator): still placeholders in `thesis.tex`, but `fast-nuces-bs.cls` defines these macros without ever printing them, so nothing shows in the PDF.
- PDF built 2026-12-06 with MiKTeX 25.12 (user-scope winget install): 62 pages, 0 errors, 1 overfull box of 1.9 pt. Build copy and page renders are in the scratchpad `build` folder; the old draft PDF is backed up as `draft-backup-1350\thesis.original.pdf`. Cross-references render blank in Ghostscript because the class uses `ocgcolorlinks`; they show in normal PDF viewers.

## Page-by-page read of the PDF (2026-12-06)

Fixed: a broken `
ef{app:records}` in Ch 4 (printed "efapp:records"); lowercased bibliography names (IRIS, LLM, QLoRA, MegaVul, C/C++); the FYP-I architecture image removed from Appendix B because it showed a Python orchestrator and DeepSeek/Llama models that contradict the text; short List-of-Figures caption for Fig 3.1; Table 4.1 float so Chapter 4 no longer opens with a half-empty page; an "Acknowledgements" heading added in `thesis.tex` (the class prints none). Result: 61 pages, 0 errors.
Left as is: Section 2.2 sits on a nearly empty page before the landscape Table 2.1 (normal for pdflscape); one 1.9 pt overfull box.


## Phase 3 merged and screenshots added (2026-12-06)

- `master` fast-forwarded to `591af191` (12 commits after `34f1a685`), which includes Phase 3: the CLI, the PR workflow, the stdio MCP server and the trust-gated VS Code bridge. The report now covers it: Ch 1 Module 7 (FR-I1..I3) and NFR-5; Ch 3 §3.2.10 "Interfaces beyond the editor", the Figure 3.1 host box and caption; Ch 4 §4.6.3 "Parity across interfaces" (123/123 CLI golden findings, MCP both lifecycles, E2E 6 active and 3 skipped; GitHub run, headless CodeQL and interactive bridge unverified); Ch 5 product paragraph and future-work item; the abstract (197 words); Appendix A at `591af191` with Phase 3 and screenshot rows. Source: `docs/VULSDETECTOR_INTEGRATION.md` "High-impact port, phase 3", `.github/workflows/vulsdetector-ci.yml`, `src/mcp/tools.ts`, `package.json` (`enableMcpBridge` default false).
- New Ch 3 §3.3 "The Extension in Use" with Figures 3.2–3.5, copied to `ThesisFigs/ui-*.jpg` from `task-evidence/recall-coverage-v3/ui-new-acceptance-sol-2026-10-06/` (native Windows captures, 6 Oct 2026, tracked). The repair screenshots used a scripted test provider (`fixture_provider.py`); verification came from the extension (`extension.ts` ~2691 overwrites the model's field; `certificate-debug.json` shows clang++ and SHA-256 inputs). Captions say so. The kilo scan is `antirez/kilo` `kilo.c` (`real-source-receipt.json`). The screenshots predate the proof-trail stepper and the MCP bridge; the text says so.
- Certificate evidence label (`src/repairVerification/certificateEvidence.ts`): one sentence in Ch 3.
- Build: 64 pages, 0 errors, 1 overfull box of 1.9 pt.

## Reconciled with "Phase 3 review and merge" (2026-12-06, at b1f3e869)

Requested by the parent session. Sources: `docs/VULSDETECTOR_INTEGRATION.md` (review section wins where notes disagree), `src/cli/vulsdetectorCi.ts`, `src/mcp/tools.ts`, `.github/workflows/vulsdetector-ci.yml`. Added: Ch 3, `--fail-on` usually exits 3 without a compilation database (intended); the upload is skipped for fork PRs and the workflow does not gate; MCP `verify_patch` is verified only when `verifyPatchCore` and the certificate minting issue a certificate (tools.ts ~132–139). Ch 4 parity: the independent recheck list and the MCP-registration regression (master 3/3, branch failed 3/4, registration removed 2/2; fixed in `027630a1`). Ch 5 future work: the GitHub run, the interactive bridge, and the deferred CodeQL adapter, CLI patch-verification command, witness synthesis and patch challenger. Appendix A at `b1f3e869`. Not claimed: any GitHub run, or CodeQL in the CLI or MCP server. Build: 65 pages, 0 errors.

## 2026-12-06: statistics, self-check kit, consistency, AI-use draft

**Statistical tests added (Chapter 4, Section 4.1.1 "Statistical tests" paragraph plus results).**
- RQ1 targets: 110 alerts, 66 decided without retrieval and 92 with it; 33 gained a decision and 7 lost one; exact two-sided McNemar test p = 4.2e-05 (reported as p < 0.001). Controls: 133 alerts, 115 vs 124; 12 gained, 3 lost; p = 0.035. Computed by pairing `record_id` across `phase2/results_ablation_notools.jsonl` and `phase2/results_gemini_primary.jsonl` (decided means verdict != abstain; where a record appears twice, the later row wins). The 66/110 and 92/110 counts reproduce the published 60.0% and 83.6%.
- Juliet: 6 discordant regions, all in favour of the revised bundle; p = 0.031.
- RQ4: 4 vs 2 discordant pairs (Table 4.7: 46/4/2/42); p = 0.69.
- Wilson 95% intervals: C scan 257/1862 = 13.8% [12.3, 15.4]; RQ3 evidence judge at most 9.7% and LLM judge at least 75.1% (PV 6.3 [4.1, 9.7], DV 3.0 [1.6, 5.6], SV 3.3 [1.8, 6.0]; LLM PV 93.3 [89.9, 95.6], DV 80.0 [75.1, 84.1], SV 88.3 [84.2, 91.5]).
- Caveat stated in the text: the intervals treat alerts as independent. Same-file and same-function findings are correlated, so the repository-scan intervals are too narrow.

**Self-check kit:** `docs/fyp2-report/self-check-llm-refutations.md`. It lists the 8 LLM unsafe refutations with record IDs, sinks and fix commits.
- The DiverseVul commit IDs were recovered by re-running the seed-1 sampling of `scripts/evaluate_diversevul.cjs` (indices 103, 131, 132, 144, 145, 146), and a distinctive sink identifier was confirmed in each function.
- The SecVulEval commit IDs come from `datasets/secvuleval/secvuleval.jsonl`.
- Case 5 (vim, DiverseVul) is inferred: `vulnerable_132` was the only vim refutation in the hand-checked pass (`87cca7cc`), and the audit doc does not describe it separately.

**Consistency:** the spelling is already consistent Oxford style (-ize with labelled/behaviour/analysed), so it was not changed. "Decision coverage" is now "decisive coverage" in the Table 4.2 caption and the RQ1 conclusion. The key numbers were cross-checked across the abstract, Chapter 1, Chapter 4, the Conclusions and Appendix A.

**AI-use disclosure:** draft only, at `docs/fyp2-report/ai-use-disclosure-draft.md`. Not inserted; it is the user's decision.

The build produced 66 pages, 0 errors and 0 undefined references, and texcheck is clean.

## 2026-12-06 (later): AI-use disclosure, clustered interval, second-model runs

- **AI-use disclosure Version A** inserted in `thesis.tex`, inside the acknowledgements block under a "Use of AI Tools" heading. It fits on page 2. The tools named (Claude Code, Codex) match the git co-author lines and `docs/PHASE3_CODEX_PROMPT.md`. The user chose Version A, including "chose and reviewed every change".
- **C-scan interval** is now a file-cluster bootstrap: 10.6–17.5% (187 files, 10,000 replicates, seed 1). Function clusters give 11.4–16.5% (653 functions). The naive Wilson interval was 12.3–15.4%.
- **`docs/fyp2-report/analysis/report_stats.py`** reproduces every p-value and interval in Chapter 4, and is listed in Appendix A.
- **Second-model runs started in the background** (both pinned, with no fallback, so models are never mixed):
  - **RQ3:** `evaluate_llm_judge.cjs --judge=groq:qwen/qwen3.8-27b --out-suffix=-qwen38 --delay-ms=22000` on the same first 300 alerts per dataset. The alerts were confirmed identical: every original refutation ID is in the first 300, and the evidence judge's counts are unchanged (19/9/10). Outputs go to `evaluation/results/*-llm-judge-qwen38.json`. Groq allows this model 1,000 requests a day and 8,000 tokens a minute.
  - **RQ1:** `finetune_v2/phase2_agent.py --provider groq --model openai/gpt-oss-20b`, a no-tools arm and then a tooled arm, `--context-chars 4000`. Outputs go to `phase2/results_gptoss20b_{notools,tooled}.jsonl`. It can resume if the daily quota runs out.
  - Probing showed `qwen/qwen3.6-27b` and `llama-3.3-70b-versatile` are no longer served on Groq (HTTP 404).

## 2026-12-06 (evening): new screenshots, simple check sheet

- **Figures 3.6 (proof trail) and 3.7 (MCP bridge)** were added to §3.3, captured from a VSIX built at `b1f3e869`.
  - A scripted run in a clean VS Code profile did the capture (`docs/fyp2-report/analysis/screenshot-capture/`, cited in Appendix A).
  - The scan reported 51 alerts; CodeQL was disabled and the GCC analyzer failed, and both are shown as such.
  - Fig 3.7 shows only that the server is registered (status "Stopped"); the caption says so.
- **Side effects:**
  - The user's main VS Code now has the `b1f3e869` build installed. To revert, reinstall `vulsdetector-0.1.0.vsix`.
  - `D:\demo\kilo\kilo.c` was created as the demo workspace.
- **Capture mistakes:** the first two attempts used screen-copy and captured other windows on the user's desktop. Those images were deleted unused, and the method was switched to `PrintWindow`.
- **Simple check sheet:** `docs/fyp2-report/self-check-simple.html`, with the 8 cases, the real fix diffs (fetched from GitHub and android.googlesource) and one Yes/No question each.
- **Case 5 finding:** commit `9c23f9bb` fixes a double free in `get_function_body` and never touches `sprintf(numbuf, ...)`, so the original audit's confirmation of case 5 looks unsupported.

## 2026-12-06 (night): the project member's re-check of the 8 LLM refutations

- **Result:** Yes on 1, 2, 4, 6, 8; No on 3 (libebml), 5 (vim, DiverseVul) and 7 (libxsmm). Recorded in `docs/fyp2-report/self-check-llm-refutations.md`.
- **Report updated:** "8" is now "5" in the abstract, §4.5 (RQ3 text, limitations), the Chapter 4 summary, the conclusions (RQ3, Table 5.1, threats) and Appendix A. The libebml example was removed from the confirmed list. The text says the assistant's first pass reported 8, that only its positive calls were re-checked, and that no reviewer outside the project took part.
- **Background runs:** both were killed when the earlier session ended.
  - RQ3 Qwen: no output had been written yet (the file is only written at the end). Restarted.
  - RQ1 gpt-oss-20b: 113 of 243 no-tools rows were saved. Resumed from there.

## 2026-12-06 (late): audit for outdated content

- **CodeQL default corrected** in FR-2, FR-S2 and §3.2.1. The source has `enableCodeQL` default true and `askBeforeCodeQL`/`askBeforeRepoCodeQL` default true, so CodeQL is on but asks before each scan, and builds its database automatically unless `codeqlDbPath` is set.
- **Live save scan** described as running without CodeQL or model calls (from the `enableLiveLinting` description in package.json).
- **Verified unchanged against source:** the 6 property packs (`EvidencePropertyPack` in `evidenceContract.ts`); verdict, abstention and repair-outcome names; certificate `version: 2`; 250 ms debounce and 512 KiB cap; providers ollama/groq/gemini/auto with Ollama the default; privacy mode; MCP bridge default off.
- **CI workflow:** it triggers on `pull_request` only, and the repository is private (API 404), so "checked locally only" still stands.
- **Not changed (flagged to the user):** the FYP-II work-distribution row "Final report preparation" credits only Maham.
- **Content split:** about 7% FYP-I material, about 20% background, about 73% FYP-II. 2.2% of words appear in 8-word runs shared with the FYP-I PDF.

## 2026-12-06 (late night): four new diagrams

- Figure 3.2 (`fig:judge_flow`, Section 3.2.3): TikZ flowchart of how the evidence judge decides one alert. Matches Algorithm 3.1 and the abstention reasons in `src/evidenceContract.ts` (not-read, out-of-scope, no-static-bound, nothing-established). The strong-evidence threshold rule is omitted and the caption says so.
- Figure 3.3 (`fig:repair_flow`, Section 3.2.7): TikZ flowchart of gates g1-g5 on a snapshot, Version 2 certificate, approval, revalidation, save, re-check, and the outcomes applied_reverified / rolled_back / rollback_failed, plus the manual override labelled unverified with no certificate.
- Figure 4.1 (`fig:retrieval_coverage`): the old `context_coverage.pdf` was replaced by `ThesisFigs/rq1-ablation.tex` (pgfplots), which adds 95% Wilson intervals, counts, gained/lost and the exact McNemar p-values.
- Figure 4.2 (`fig:rq3_judges`, end of RQ3 results): `ThesisFigs/rq3-judges.tex`, coverage of both judges on the same 300 alerts per dataset with Wilson intervals; the legend gives 0 vs 5 confirmed unsafe refutations.
- Every value was recomputed with `report_stats.wilson`. Colours: palette slots 1 and 2 (#257de0, #f47230), which pass the dataviz validator's colour-vision checks. Orange is below 3:1 contrast, so every bar also has a direct label.
- `thesis.tex` now loads pgfplots (compat 1.18) and defines vdBlue, vdOrange, vdText and vdMuted. Appendix A has a row for the chart sources.
- The build has 0 errors and no overfull hboxes, and is now 68 pages. Not committed.

## 2026-12-06: AI-use paragraph removed

- At the user's request, the "Use of AI Tools" heading and paragraph were removed from the acknowledgements in `thesis.tex`. The draft is still in `docs/fyp2-report/ai-use-disclosure-draft.md`. Section 4.5.3 still says the first pass of hand checks was done by the AI assistant. Build: 0 errors, 68 pages.

## 2026-12-06: checked against the official FYP-II template

- Template (Revised Final Report Research FYP2 zip) checked section by section; the structure matches.
- Added a "Hardware and software" paragraph to Section 4.1 (the template asks for a reproducible setup, and its example lists hardware). Machine facts were read from this laptop: Core Ultra 7 155U, 16 GB RAM, Windows 11 Home, Node 24.18, Python 3.14, VS Code 1.149. The user should confirm the experiments ran on this machine.
- The official class cannot build our front matter: it has no \acknowledgements or \setabstract commands (4 errors). Our class edits are needed. Without them the acknowledgements and abstract print before the title page.
- Build: 0 errors, 69 pages.

## 2026-12-06: second-model runs stopped

- The user decided the free-tier runs were not worth days of keeping the laptop on. Both were stopped. RQ1 (gpt-oss-20b) had 118 usable no-tools rows of 243 and no tooled arm; RQ3 (Qwen) had written no output. Nothing from them is used. The report keeps the single-model limitation in Chapter 4 (Tools and models) and Chapter 5.

## 2026-12-06: revised version adopted as the main report

- The user compared `docs/fyp2-report` with `docs/fyp2-report-revised` and adopted the revised version.
- Checked before adopting:
  - Per-repository C-scan numbers (toybox 253/1,505, 44 violations and 209 safety verdicts; jansson 3/87; libpng 1/270; analysis errors 164/8/23) match `external-repository-scan-unseen-c-v53-post12.json`.
  - kilo.c alerts are 49 Semgrep + 2 Cppcheck, as the screenshot shows.
  - The 10 new citations resolve.
  - The Sheng et al. paragraph mentions RAG and "execution setups", which the survey's abstract does not; not confirmed.
- Changed after adopting: hyperref link colours are now black (link, url, cite) in `fast-nuces-bs.cls`, so links stay clickable but print as normal text. The revised version had removed `ocgcolorlinks`, which made links print blue and red.
- Copied the revised `thesis.tex`, `bib.bib`, `fast-nuces-bs.cls`, `sections/*` and `ThesisFigs/*` into `docs/fyp2-report`, plus the rebuilt `thesis.pdf` (70 pages, 0 errors, no overfull boxes, no undefined references).
- The previous version is in `docs/fyp2-report-v1-backup/`. The old `ui-*.jpg` screenshots are still in ThesisFigs but no longer used (the revised chapters use `.png`).
- Future builds: copy the main folder, including `tikz-uml.sty`, to a scratch directory and run pdflatex, bibtex, then pdflatex twice.

## 2026-12-06: plainer notation, cursor removal, figure placement

- Chapter 3 notation:
  - Greek letters replaced with names: pi(a) -> Pack(a), phi_a -> Safe(a), kappa -> cert.
  - Logic symbols replaced with words: models -> "proves" / "shows", wedge -> "and", neg -> "fails", emptyset -> "none" / "empty".
  - Script A -> X, ell(f) -> loc(f).
  - The coverage, UR and FV metrics are written in words.
  - A plain-English reading follows the verdict equation.
  - Figure 3.2 labels are in words.
  - Cohen's kappa in Chapter 4 is unchanged.
- Screenshots: removed the mouse cursor and its blue highlight from Figures 3.4, 3.6 and 3.7.
  - The halo was inverted as a radial colour blend, and the arrow filled with the local background.
  - In Figure 3.4 the covered "o" and "r" of "workspace" were copied from "kilo" and "real" in the same title.
  - Script: scratchpad decursor.py (not kept). Unedited originals: `docs/fyp2-report-revised/ThesisFigs/`.
- Placement:
  - `thesis.tex` sets topfraction 0.9, bottomfraction 0.8, textfraction 0.07, floatpagefraction 0.8, and loads placeins.
  - A `\FloatBarrier` sits before Section 3.4.
  - Figures 3.5–3.7 are narrowed to 0.78–0.80 of the text width, so 3.5+3.6 and 3.7+3.8 share pages.
- Build: 0 errors, no overfull boxes, 68 pages.

## 2026-12-06 (late): Chapter 3 screenshots recaptured

- All six UI figures (3.4–3.9) were recaptured from build `b1f3e869` in a clean VS Code profile, zoomed in, as PNG, and cropped to their subjects. No pixel edits beyond cropping. How it was done: `docs/fyp2-report/analysis/screenshot-capture/README.md`.
- The repair figures now show the current flow. *Explain & fix* (scripted provider) leads to *Verify fix with CodeQL*, which runs fresh CMake builds and CodeQL on the original and the patch; the certificate is `2f1379769126`. *Apply* then shows "Applied and reverified suggested fix for CWE-416". §3.3 no longer claims a clang++ replay for this flow.
- Figure 3.4 now gives 51 alerts (49 Semgrep, 2 Cppcheck, CodeQL disabled); the old "49 alerts, nothing hidden" text is gone. Figure 3.7 is two crops of one screenshot (editor and notification).
- Also fixed: two over-wide equations in §3.4 (verdict cases, metrics), worded without symbols. Build: 68 pages, 0 errors, 0 overfull boxes.
- Gap found: the report gives the v53 unseen-repository numbers (1,862 findings) but never describes the parse-recovery work that produced them. That work recovered 15 files Semgrep could not parse (about 38,500 lines), using C++-keyword renaming for toybox and preprocessing with generated build headers for libpng and jansson, and took findings from 1,520 to 1,866 (+22.8%), all of them unresolved or safe. Source: `PIPELINE_STATUS.md` §7 and §10.9. Not yet added.
- Added (same day): a "Reading the whole repository" paragraph in §4.4.2 on parse recovery. The numbers were checked against the v46, v48 and v53 JSON artifacts: 1,520 to 1,866, violations 44 both times, safety +17, scanner errors 195 both times. Also added an Appendix A evidence row for it.
- Added (same day): §2.3 "Further Related Work" with 11 new references, taking the total from 24 to 35: Johnson 2013, Sadowski 2018, Distefano 2019, Devign, Big-Vul, ReVeal (Chakraborty 2022), LineVul, Ullah 2024, Pearce 2023, VulRepair and Cousot 1977. Each DOI and author list was checked on Crossref, Devign on arXiv, and the attributed claims against the abstracts. Research-gap bullets 2 and 4 now cite them as well. Build: 70 pages, 0 errors, 0 overfull, no undefined citations.
- Confirmed: docs/fyp2-report is the user's revised version plus this session's edits (diff against docs/fyp2-report-revised).
