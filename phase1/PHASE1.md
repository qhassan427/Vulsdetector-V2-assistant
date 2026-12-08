# Phase 1 — deterministic context resolution

**Status: complete.** Deterministic resolvers recover **66.1%** of the facts
reviewers said were missing, but a fixed decision rule built on those facts
settles only **2–7%** of alerts. Both halves of that sentence matter, and the
second one is the finding that shapes Phase 2.

**Regenerate:**

```bash
python finetune_v2/phase1_resolve.py
python finetune_v2/phase1_decide.py
```

---

## 1. What Phase 1 measures, and why

Phase 1 uses no LLM, so it cannot measure *decidability* — that requires a
judgement. It measures something objectively checkable instead.

Every abstention in the corpus states which fact the reviewer lacked
(`corpus/uncertain_coded.jsonl`). So the question becomes: **did a resolver
retrieve that specific fact?** No new judgement, no re-review, no LLM. The
answer is either a value with a `file:line`, or a failure with a reason.

Two populations:

- **target** — 110 abstentions, the alerts resolution is supposed to help.
- **control** — 133 gold-labelled alerts, used to check the decision rule's accuracy.

---

## 2. Evidence recovery — the headline

| | |
|---|---:|
| Fact instances demanded | 174 |
| Fact instances recovered | **115 (66.1%)** |
| Excluding facts that parsing cannot answer | 67.3% |
| Alerts with **every** demanded fact recovered | **58 / 110 (53%)** |
| Alerts with at least one fact recovered | 89 / 110 (81%) |
| Alerts with nothing recovered | 21 / 110 (19%) |

### By missing-fact category

| Category | Recovered | Rate |
|---|---:|---:|
| `callee_contract_unknown` | 44 / 50 | **0.88** |
| `macro_or_constant_unknown` | 28 / 32 | **0.88** |
| `caller_contract_unknown` | 14 / 17 | **0.82** |
| `type_size_or_range_unknown` | 5 / 7 | 0.71 |
| `reachability_unknown` | 2 / 3 | 0.67 |
| `dst_capacity_unknown` | 20 / 50 | **0.40** |
| `src_extent_unknown` | 2 / 11 | **0.18** |
| `struct_field_invariant_unknown` | 0 / 1 | 0.00 |
| `platform_model_unknown` | 0 / 3 | 0.00 *(expected — needs a build)* |

The split is sharp and informative. **Symbol lookup is close to solved**
(0.82–0.88): finding a callee's definition, a macro's value, or a function's
call sites is reliable. **Buffer capacity is still the weak point** (0.18–0.40),
and it is the single most-demanded fact.

### Why capacity is hard

Of 30 remaining destination-capacity failures:

| Cause | Count |
|---|---:|
| Destination is a pointer with no array size | 16 |
| Callers found, but none pass a sized buffer | 5 |
| Declaration not found at all | 3 |
| Constant defined in a **system header**, outside the repo (`PATH_MAX`) | 2 |
| Flagged line unavailable in the source dataset (see below) | 2 |
| No base symbol extractable | 2 |

These are genuine limits of parse-only analysis rather than defects: struct
fields that are themselves pointers, C++ expressions such as `str.c_str()`, and
globals whose size needs ABI knowledge a build would supply.

A pointer has no intrinsic capacity — the fact lives elsewhere. Three
cross-function chains were implemented to chase it, and together with
type-directed field lookup they lifted the category from 0.16 to 0.40:

| Mechanism | Capacities recovered |
|---|---:|
| Direct array declaration (macros expanded) | 7 |
| Type-directed field lookup (`obj->field` via the base object's type) | 7 |
| Pointer alias (`p = sc->strbuff`, one hop) | 5 |
| Caller-supplied buffer (parameter → call sites) | 1 |
| Source-side declaration | 2 |

#### Field resolution must go through the base object's type

Resolving a field by name alone is unsound at repository scale. `local->gb` in
the NFC stack matched **88 declarations named `gb`**, and the one selected was an
unrelated `s16` in an OMAP display driver — a confidently wrong answer. Resolving
the declared type of `local` first, then locating `gb` inside
`struct nfc_llcp_local`, gives the correct 48 (`NFC_MAX_GT_LEN`) with the
citation `net/nfc/llcp.h:63`. This single change accounts for 7 of the 20
recovered capacities and removes a whole class of silent errors.

### Worked example — the full chain

GIMP, `atom2str`. The reviewer wrote: *"the packet does not provide the capacity
of `sc->strbuff`."*

```
flagged:  strcpy(p, "#\\");
  p is a local pointer, no array size
  -> alias:    p = sc->strbuff          scheme.c:633
  -> field:    char strbuff[LINESIZE]   scheme-private.h:63
  -> macro:    LINESIZE = 1024
  -> capacity 1024
```

atheme, `xmlrpc_char_encode`. The reviewer wrote: *"neither that macro's value
nor the capacity promised for the caller-owned `outbuffer` is supplied."*

```
flagged:  memcpy(outbuffer, s->str, XMLRPC_BUFSIZE);
  outbuffer is a char* parameter -> no intrinsic capacity
  -> find_callers(xmlrpc_char_encode) -> 1 call site, xmlrpclib.c:548
  -> caller passes a buffer of capacity 4096
  -> macro: XMLRPC_BUFSIZE = 4096
```

Both facts the reviewer named are now retrieved, with citations. This is the
Phase 1 thesis working exactly as designed.

---

## 3. The deterministic decision rule — a negative result

Recovering facts is not the same as answering the alert. A deliberately narrow
rule was added: where resolution yields **both** a concrete destination capacity
and a concrete write length, compare them. Everything else abstains.

| | Control (gold) | Target (abstentions) |
|---|---:|---:|
| Alerts | 133 | 110 |
| Decided | **3 (2.3%)** | **8 (7.3%)** |
| Abstained | 130 | 102 |
| Accuracy on decided | **3 / 3 (100%)** | n/a (no labels) |

**Coverage is the finding, not accuracy.** A fixed rule over recovered evidence
answers essentially nothing. Even when both quantities are concrete, deciding
the alert usually needs reasoning the rule cannot express: whether a loop bounds
the index, whether a guard dominates the sink, whether the length is
attacker-controlled.

### The applicability bug this exposed

The rule initially scored **50% (3/6)** on the control set. All three errors were
the same cppcheck rule, `terminatestrncpy`:

```
strncpy(fstr, (cp + 1), 7);      capacity 64, length 7 -> rule said "fits, false positive"
                                  gold label: true_positive
```

The rule was right that the write fits and wrong about the alert.
`terminatestrncpy` asks whether `strncpy` NUL-terminates, not whether it
overflows — a copy that fits comfortably can still fail to terminate. The fix
was to restrict the rule to alerts that actually ask a bounds question
(`BOUNDS_CWES`, minus a deny-list), not to adjust any threshold.

This is worth stating plainly in the report: **applying bounds reasoning to a
non-bounds alert produces confident, wrong answers.** Any later stage — including
an LLM — needs to know what question the rule is asking, not just what the code
does.

---

## 4. Soundness limitations

1. **Caller minimum is not a true minimum.** For a caller-supplied buffer the
   rule takes the smallest capacity among *resolvable* call sites. Callers whose
   buffer cannot be resolved are ignored, so the result is not a sound lower
   bound. In the one case that fired, all call sites (1 of 1) were resolved, but
   the mechanism does not guarantee this in general. Verdicts from this path
   should be treated as provisional.
2. **Name-based resolution can collide.** `resolve_declaration` prefers the
   alert's scope, then fields, then anything. In a large repository a common name
   may resolve to the wrong declaration — see the `gb` case above, where 88
   candidates existed. Field accesses now go through the base object's declared
   type, which removes the collision for `obj->field`. Bare identifiers are still
   resolved by name; `candidate_count` is recorded so consumers can detect
   ambiguity, but the rule does not yet reject on it.
3. **No preprocessing.** Macros with several `#define` sites are treated as
   ambiguous and refused rather than guessed. Constants from system headers
   (`PATH_MAX`) are outside the checkout and reported as such — not assumed.
4. **One-hop alias only.** `p = q; q = r->buf;` is not followed.
5. **`strcat` always abstains** — prior buffer content is unknown, so a length
   cannot be established from the call alone.
6. **38 of 344 corpus alerts (11%) carry no usable flagged line.** MegaVul stores
   the placeholder `requires login` (26 records) or an empty string (12) where it
   could not extract the matched code. These are reported as
   `unusable_alert` rather than counted as resolver failures, and they are a
   data-quality limit of the upstream dataset, not of the resolvers.

---

## 5. What this means for Phase 2

The two results point the same way.

- **Evidence retrieval mostly works.** 62.6% of named facts, 49% of alerts fully
  supplied, and the weakest category has identified, fixable causes.
- **Fixed rules cannot use it.** 2.3% coverage on gold. The bottleneck has moved
  from *having the facts* to *reasoning over them*.

That is precisely the gap an agentic stage is for, and Phase 1 now justifies it
with measurements instead of assumption. Phase 2 should:

1. Feed the recovered evidence packet — not raw code — to the model, and let it
   decide **which further resolvers to call** rather than fixing the chain in
   advance. The 21 alerts where nothing was recovered are where adaptive querying
   should help most.
2. Keep abstention first-class. The 3 `platform_model_unknown` alerts must stay
   abstained; no amount of reasoning recovers a build flag.
3. Carry the rule's question with the evidence, so bounds facts are not used to
   answer termination questions (§3).
4. Be measured against the same control set. Phase 1's 3/3 at 2.3% coverage is
   the floor any Phase 2 result must beat on **coverage at equal or better
   accuracy**.

---

## 6. Files

| File | Contents |
|---|---|
| `finetune_v2/resolvers.py` | Resolver library over the Phase 0 index |
| `finetune_v2/phase1_resolve.py` | Evidence-recovery measurement |
| `finetune_v2/phase1_decide.py` | Decision rule + control evaluation |
| `phase1/resolution.jsonl` | Per alert, per demanded fact, with evidence |
| `phase1/report.json` | Recovery rates by category and engine |
| `phase1/decisions.jsonl` | Per alert verdict or abstention |
| `phase1/decision_report.json` | Coverage and control accuracy |

### Per-engine recovery

| Engine | Alerts | All facts recovered | Rate |
|---|---:|---:|---:|
| cppcheck | 24 | 22 | 0.92 |
| semgrep | 86 | 32 | 0.37 |

Reported separately because the corpus's engine confound (CORPUS.md §3.2) makes
any pooled figure uninterpretable. Cppcheck abstentions are dominated by macro
and callee lookups, which resolve well; Semgrep abstentions are dominated by
buffer capacity, which does not.
