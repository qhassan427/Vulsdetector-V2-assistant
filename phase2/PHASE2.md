# Phase 2 — agentic context resolution

**Status: complete.** Both runs finished 243/243 with zero errors. The headline
is the *ablation delta*, not raw coverage, measured on all 243 alerts run under
both conditions.

> On alerts that defeated human reviewers, withholding the resolvers drops
> coverage from **0.836 to 0.600**. On alerts that were decidable from a snippet
> anyway, the same change costs only 0.068. Context resolution earns its keep
> precisely where the problem is hard.

**Regenerate:**

```bash
python finetune_v2/phase2_agent.py --provider gemini --fallback groq --role both --no-tools --context-chars 4000 --out ablation_notools
python finetune_v2/phase2_agent.py --provider gemini --fallback groq --role both --context-chars 4000 --out gemini_primary
python finetune_v2/phase2_analyze.py
```

---

## 1. Design

Phase 1 established that deterministic resolvers recover 66% of the facts
reviewers lacked, but that a fixed rule over those facts decides only 2.3% of
gold alerts. The bottleneck was combining evidence, not fetching it. Phase 2
therefore lets a model decide *which* facts to fetch, in what order, and when it
has enough.

The model never supplies facts. Every value comes from the Phase 1 resolvers
querying the real repository at the exact commit, so each claim carries a
`file:line` the harness produced. The model chooses questions; the index answers
them.

Three Phase 1 lessons are built into the prompt:

- **The rule's question is stated explicitly.** After the `terminatestrncpy`
  failure, the agent is told when a rule is *not* asking about buffer bounds.
- **Abstention is a first-class verdict** requiring a named missing fact — the
  same discipline the human reviewers worked under.
- **Round exhaustion becomes abstention**, never a forced answer.

Model: `gemini-3.5-flash-lite`, with `openai/gpt-oss-120b` as fallback,
temperature 0, 8-round budget, 4000 characters of function context.

---

## 2. The ablation — the result that matters

Raw coverage cannot be attributed. Phase 2 changed *two* things at once relative
to Phase 1: it added resolvers, and it replaced a fixed rule with an LLM. The
ablation holds everything constant and removes only the resolvers.

| | Tools | LLM |
|---|:--:|:--:|
| Phase 1 (fixed rule) | yes | no |
| Phase 2 tooled | yes | yes |
| **Phase 2 ablation** | **no** | yes |

Paired over **all 243 alerts, both runs complete** — same alert, same model,
same prompt:

| Population | n | No-tools | Tooled | **Delta** |
|---|---:|---:|---:|---:|
| **Control** (gold; decidable from a snippet by construction) | 133 | 0.865 | 0.932 | **+0.068** |
| **Target** (abstentions; defeated human reviewers) | 110 | **0.600** | **0.836** | **+0.236** |

The delta on the hard population is **3.5x** the delta on the easy one.

The mechanism is visible in how verdicts moved when tools were granted:

| Population | abstain → verdict | verdict → abstain |
|---|---:|---:|
| Control | 12 | 3 |
| **Target** | **33** | 7 |

**Accuracy is essentially unchanged**: 0.896 without tools, 0.879 with them
(103/115 versus 109/124). Tools convert abstentions into verdicts at roughly the
model's existing accuracy rather than trading correctness for coverage. The
small decrease is consistent with the newly-decided alerts being the harder
ones, and it is well inside sampling noise at this n.

### Why the two populations differ so much

This asymmetry is the point, not a curiosity. The control set consists of alerts
human reviewers *could* decide from a snippet — so a model reading that same
snippet does well unaided (0.865), and there is little room for tools to help.

The target set is the opposite: alerts where reviewers wrote things like *"the
packet does not provide the capacity of `sc->strbuff`"* and abstained. There the
model alone manages 0.600, and resolution lifts it to 0.836.

Had the ablation landed near 0.84 on targets, the honest conclusion would have
been that a capable LLM is doing the work and the resolvers are decoration. It
did not.

---

## 3. Against the Phase 1 floor

Phase 1 set the bar at **2.3% coverage with 3/3 accuracy** on the control set —
perfect on almost nothing.

| | Phase 1 | Phase 2 tooled |
|---|---:|---:|
| Control coverage | 0.023 | **0.932** (41×) |
| Control accuracy | 3/3 | **0.879** (109/124) |
| Target coverage | 0.073 | **0.836** |

Per engine, control: cppcheck coverage 0.89 / accuracy 0.857; semgrep 0.97 /
0.897. Reported separately because the corpus's engine confound (CORPUS.md §3.2)
makes pooled figures uninterpretable — here both engines behave alike, so the
confound is not driving the result.

---

## 4. Tool usage

| Tool | Control | Target |
|---|---:|---:|
| `read_source` | 106 | 73 |
| `resolve_macro` | 9 | 52 |
| `resolve_declaration` | 21 | 35 |
| `resolve_type_definition` | 11 | 19 |
| `resolve_function_definition` | — | 15 |
| `find_callers` | 4 | — |
| `resolve_capacity` | 4 | — |

Mean rounds: 3.16 control, 4.35 target — the agent works measurably harder on the
alerts that defeated humans, which is the behaviour the design intends.

**41 of 133 control alerts used no tools at all**, versus 9 of 110 targets. That
is the confound the ablation was built to quantify, and it explains why the
control delta is small: a third of that population never invoked the mechanism
under test.

---

## 5. Failure modes

### Errors are asymmetric and confidence is not calibrated

On the control set: **13 missed true positives against 2 spurious.** Dismissing a
real defect is the expensive direction, and the model does it at **confidence
1.0**.

Several misses are `terminatestrncpy` — the same rule family that broke the
Phase 1 decision rule. The model reasons about whether the buffer ends up
terminated in practice; the rule flags the unsafe construct itself.

**Confidence therefore cannot be used as a suppression gate.** Any deployment
must keep low-ranked alerts visible.

### Round-budget exhaustion

6 control and 7 target alerts hit the 8-round budget and were recorded as
abstentions. These are counted against coverage rather than excluded.

---

## 6. Threats to validity

1. **Labels are LLM-generated.** Everything here is agreement with Codex-produced
   labels, not verified ground truth. A cross-model check (different model family,
   same blind batch) agreed on 34/34 decisive records, kappa 1.00, with 3
   abstentions — supporting evidence only, since correlated error across LLMs
   produces exactly that result. A blind **human** review of `validation/batch_v1/`
   is still outstanding and remains the single largest risk.
2. **Both runs are complete** (243/243, zero errors), so the paired comparison
   covers the whole corpus subset with no attrition.
3. **8 of 243 tooled alerts were triaged before a field-resolution fix** (see
   PHASE1.md §2) and used the older, occasionally wrong, name-based lookup.
4. **Target coverage has no accuracy figure.** By definition those alerts have no
   gold label, so we can measure how many became decidable but not how many
   became *correctly* decided. Establishing that needs human review of a sample
   of the newly-decided targets — the natural follow-up to §6.1.
5. **Single model.** All results are `gemini-3.5-flash-lite`. Whether the delta
   holds for other models is untested; the harness supports Groq and Ollama for
   exactly this comparison.

---

## 7. Operational notes

Free-tier quota, not model capability, was the binding constraint throughout.

- The ablation ran **243/243 with zero rate-limit errors** at ~1.2 calls per
  alert.
- The tooled run needs 3–8 calls per alert and exhausted Gemini's daily quota
  twice and Groq's token-per-minute budget once.
- A circuit breaker (`--abort-after-errors`, default 5) stops a run when quota
  dies. Without it an exhausted quota still costs the full retry ladder per
  alert — roughly 11 minutes each — while producing only error rows, which reads
  as progress in the row count. An earlier run wasted about 5.7 hours this way.
- **Probes must be representative.** An early `check_quota.py` sent a one-token
  request, which an exhausted provider still answers. That produced a run where
  the primary passed its startup probe, became primary, and then paid its full
  five-retry ladder — about seven minutes — on *every* call before falling back.
  The probe now sends a ~2.5k-token request, and the agent swaps to its fallback
  when the primary fails rather than aborting or limping.

Resuming skips completed alerts and retries errored ones; `phase2_analyze.py`
deduplicates by `record_id`, preferring non-error rows, so retries never
double-count.

---

## 8. Files

| File | Contents |
|---|---|
| `finetune_v2/phase2_agent.py` | Agent loop, JSON tool protocol, `--no-tools` ablation |
| `finetune_v2/llm_client.py` | Gemini / Groq / Ollama behind one interface |
| `finetune_v2/phase2_analyze.py` | Coverage, accuracy, per-engine, deduplication |
| `finetune_v2/check_quota.py` | Pre-run provider reachability check |
| `phase2/results_ablation_notools.jsonl` | 243/243, tools withheld |
| `phase2/results_gemini_primary.jsonl` | 243/243, tools enabled |
| `phase2/analysis.json` | Machine-readable summary |
