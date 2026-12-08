# Phase 0 — repository substrate

**Status: complete.** Every reviewed alert in the corpus can now be put back into
the real source tree it came from, with a queryable symbol index over that tree.

**Regenerate:**

```bash
python finetune_v2/phase0_build_manifest.py
python finetune_v2/phase0_fetch_repos.py
python finetune_v2/phase0_build_index.py
python finetune_v2/phase0_verify.py
```

---

## 1. Success criterion — met

Phase 0 only counts as done if a resolver would reason about *the same code the
reviewer read*. Verified per alert in `verification.jsonl`:

| Check | Target (abstentions) | Control (gold) |
|---|---:|---:|
| File present at commit | 110 / 110 | 133 / 133 |
| **Body matches verbatim** | **110 / 110** | **133 / 133** |
| Containing function indexed | 108 / 110 | 133 / 133 |
| Fully re-materialised | 108 / 110 | 133 / 133 |

243 of 243 alerts re-materialise with an exact whitespace-normalised body match.
No file is missing and no body drifted.

The two misses are both bash `report_error` in `error.c`, which is defined across
an `#ifdef PREFER_STDARG` / K&R `va_dcl` split. Without preprocessing the parser
cannot pick a single declarator. This is the known parse-only limitation
behaving exactly as documented, at 0.8%.

---

## 2. What was fetched

| | |
|---|---:|
| Unique checkouts | 154 |
| Distinct repositories | 118 |
| Fetch failures | **0** |
| C/C++ source files | 329,420 |
| Source on disk | 5.2 GB (7.0 GB incl. git metadata) |

Fetch strategy: `git init` + single-SHA `fetch --depth 1 --filter=blob:none` +
non-cone sparse-checkout limited to C/C++ suffixes. One commit, no history, and
blob download restricted to files a parser will read. Nothing is ever built or
executed from a fetched repository.

### Which commit

An alert found on the vulnerable body is checked out at the patch's **parent**
commit; one found on the fixed body at the **patch** commit. Getting this wrong
silently analyses already-fixed code — it was a real bug during this phase,
caught by the body-match check (every `fixed-alert-*` record failed), and traced
back to `build_corpus.restore_provenance` trusting the upstream row's `revision`
field instead of which body actually matched.

### Forge handling

114 of 154 checkouts are GitHub. The rest needed per-forge rewriting of the
commit-view URL recorded in `pairs_manifest.git_url`, which is not a clone URL.
Fixes required: kernel.org paths were double-prefixed with `pub/scm/`;
cgit.freedesktop.org is retired (projects moved to GitLab); sourceware rate-limits
HTTP fetches with 429 while allowing `git://`; several bare `repo_name` values do
not form valid GitHub paths and are mapped explicitly in `GITHUB_MIRRORS` /
`EXTRA_URLS`.

---

## 3. The symbol index

One SQLite database per checkout at `phase0/index/<checkout_id>.db`, built with
tree-sitter (C and C++ grammars).

| Table | Rows | Answers |
|---|---:|---|
| `functions` | 3,680,498 | `resolve_function_definition` |
| `calls` | 26,097,909 | `find_callers`, `resolve_allocation_site` |
| `decls` | 24,029,825 | `resolve_declaration` (incl. array capacity) |
| `macros` | 10,922,545 | `resolve_macro` |
| `types` | — | `resolve_type_definition` |
| `files` | 363,353 | path lookup |

Indexed on every name column. 162 checkouts indexed with 0 errors.

### Worked example — a real abstention, resolved

Reviewer's stated reason for abstaining on the GIMP `strcpy`/`sprintf` alerts:

> *"the packet does not provide the capacity of `sc->strbuff`, so the destination
> bound required by the rubric is unavailable."*

Two index queries against `GNOME_gimp@bd29a29eff61.db`:

```
resolve_declaration('strbuff')
  -> char strbuff[LINESIZE]   plug-ins/script-fu/tinyscheme/scheme-private.h:119
resolve_macro('LINESIZE')
  -> 1024                     plug-ins/script-fu/tinyscheme/scheme-private.h:118
```

The destination capacity is 1024. The fact the reviewer said was unavailable is
now two lookups away. `find_callers('atom2str')` additionally returns both call
sites with their argument text.

This is the whole Phase 0 thesis in one example, and it covers 5 of the 110
target alerts by itself.

---

## 4. Files

| File | Contents |
|---|---|
| `targets.jsonl` | 243 alerts: 110 target (abstentions), 133 control (gold) |
| `checkout_manifest.jsonl` | 154 unique (repo, commit) fetches with clone candidates |
| `fetch_status.jsonl` | Per-checkout fetch outcome, URL used, file counts |
| `index_status.jsonl` | Per-checkout index outcome and row counts |
| `verification.jsonl` | Per-alert re-materialisation evidence |
| `verification_report.json` | Aggregate success criterion |
| `repos/<repo>/<commit12>/` | Sparse source tree at that commit |
| `index/<checkout_id>.db` | SQLite symbol index |

---

## 5. Coverage and gaps

Of the corpus's 344 alerts, 243 entered Phase 0. Excluded, with reasons:

| Excluded | Count | Why |
|---|---:|---|
| Retracted round 1 | 40 | Failed its agreement gate; labels rejected |
| `silver_contested` | 32 | Single decisive vote against ≥1 abstention |
| `silver` | 7 | Single decisive vote |
| `disputed` | 4 | Conflicting votes, no majority |
| No provenance | 18 | Juliet (no repo) or unresolved content match |

So **110 of 119 usable abstentions (92%)** and **133 of 142 usable gold labels
(94%)** are now backed by real source.

### Standing limitations

1. **No preprocessing.** All `#ifdef` branches are indexed together and macro
   bodies are stored unexpanded. Where this makes an answer ambiguous, a resolver
   must abstain rather than guess. Cost measured so far: 2/243.
2. **No build.** Target data model (32- vs 64-bit `size_t`) is unavailable, which
   the taxonomy already flagged as unanswerable for 3 abstentions. Those should
   stay abstained.
3. **Header-only capacity.** Sparse checkout keeps C/C++ sources only; capacities
   defined in non-source files (build-generated headers, config) are absent.
4. **Windows path limits.** Repositories containing paths Windows rejects (the
   kernel's `aux.c`) check out partially. `skipped_paths` records the count per
   checkout; no target alert was affected.

---

## 6. Ready for Phase 1

The deterministic resolvers can now be implemented against a stable substrate:

- **Target population:** 110 abstentions across 60 repositories, every one with
  its exact reviewed body present in a real tree.
- **Negative control:** 133 gold-labelled alerts a resolver must not flip.
- **Demand is known:** `corpus/missing_fact_taxonomy.json` ranks which resolvers
  matter — `resolve_declaration`/`resolve_allocation_site` (64),
  `resolve_function_definition` (54), `resolve_macro` (36), `find_callers` (17).
- **Every resolver in that list is backed by an indexed table.**

Phase 1's measurable question: of the 110 abstentions, how many become decidable
from deterministic resolution alone, and what is the accuracy on those?
