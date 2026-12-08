# Calibration Packet Labeling Rubric & Adjudication Protocol

- **Rubric Version**: `panel-calibration-rubric-v1.1` (supersedes unversioned draft `v1.0`)
- **Applies To**: Both `reviewer_a_form.csv` and `reviewer_b_form.csv` (must carry identical `rubric_version` in every row), plus `adjudication_form.csv`
- **Summary of `v1.1` Clarifications**:
  1. Standard allocators (`calloc`, `malloc`, `realloc`) and `fopen` may return `NULL`; bare `calloc` is **not** fail-stop.
  2. `memset` fills destination bytes with no source buffer, whereas `memcpy`/`memmove`/`strcpy`/`sprintf` require both destination capacity and readable source extent.
  3. Internal-caller vs. external-caller preconditions, error-helper termination checks, and `insufficient_evidence` boundaries are defined symmetrically.

---

## 1. Blinding & Independence Rules

1. **Two Independent Human Reviewers (`reviewer_a_form.csv`, `reviewer_b_form.csv`)**: Evaluate all 25 alerts (`CAL-01` .. `CAL-25`) independently without communicating with the other reviewer or consulting any automated tool outcome, priority score, LLM assistant, or external CVE/patch tracker.
2. **Permitted Inspection Scope**: Base verdicts strictly on the pinned source revisions and documented build flags — using [`PACKET.md`](PACKET.md) (source snippet, build configuration, referenced macros/declarations) and, whenever an internal helper, error routine, macro, or caller precondition is needed, reading the corresponding file in the pinned repository commit.
3. **Zero Forced Guesses**: Preserve genuine uncertainty as `insufficient_evidence` whenever pinned source and documented build context are insufficient to settle safety vs. violation.

---

## 2. Classification Labels (Allowed Values Only)

Enter one exact string in the `verdict` column:

| Verdict | Definition | Qualifying Criteria |
| :--- | :--- | :--- |
| **`true_alert`** | A **feasible path** in the pinned source and build configuration can violate the named CWE property at or driven directly by the flagged site. | Standard `malloc`/`calloc`/`realloc`/`fopen` result dereferenced without an intervening guard or non-returning error handler; `p = realloc(p, sz)` clobbering `p` before `NULL` check; write (`memcpy`, `memset`, `strcpy`, indexing, pointer increment) exceeding destination bounds on reachable local/internal inputs; integer overflow/underflow reaching allocation or copy sizing; non-literal or externally controllable format string passed to a formatting sink. |
| **`false_alarm`** | The pinned source and build configuration **prove** that the named CWE property holds on every feasible path through the flagged site. | Explicit `NULL` guard (returning cleanly or calling a terminating handler verified in source) or verified fail-stop wrapper (`xmalloc`/`xcalloc`-style helper proven in repo source to abort/exit on `NULL`) before dereference; explicit bounds guard or static sizing establishing `write_bytes <= dst_capacity` (and readable/NUL-terminated `src` for copy functions); loop invariant proving monotonic bounded indexing; format argument constrained to compile-time string literals along all paths; pointer overwritten with fresh valid storage before subsequent use. |
| **`insufficient_evidence`** | Neither violation nor safety can be determined reliably from the pinned source tree and documented build configuration without assuming unverified external caller invariants, opaque third-party behavior, or unresolved build/macro branches. | Exported library API, template, or callback whose safety strictly requires an unchecked external caller precondition (e.g., caller-provided output buffer capacity, padding, valid range, or non-null guarantee) with neither internal validation nor closed internal callers; critical behavior hidden in absent third-party SDK headers or `#ifdef` branches left open by build flags; open function-pointer dispatch or multi-module runtime invariants not settleable statically. Record the exact missing assumption in `rationale`. |

### Required Supporting Columns
- **`confidence`**: `high`, `medium`, or `low`.
- **`evidence_lines`**: `file:line` pointers (e.g., `src/module.c:42-48`) supporting the verdict.
- **`rationale`**: 1–3 concise sentences naming the verified check/invariant, the feasible failing path, or the exact unverified assumption.
- **`rubric_version` (pre-filled, read-only)**: Must equal `panel-calibration-rubric-v1.1` on every row of `reviewer_a_form.csv`, `reviewer_b_form.csv`, and `adjudication_form.csv`.

---

## 3. Property-Pack Guidance & Disambiguation

1. **`null-dereference` (`CWE-476`, `CWE-690`)**:
   - **`calloc` / `malloc` / `realloc` may return `NULL`**: Standard `calloc(...)` is **not** fail-stop and is **not** self-guarding. A `false_alarm` requires (a) an explicit null check before dereference/use (for `assert(...)`, confirm `-DNDEBUG` is **not** set in the documented build flags), (b) a verified fail-stop wrapper whose repository implementation aborts/exits/throws cleanly on `NULL`, or (c) equivalent source evidence proving the dereference is unreachable when `NULL`.
   - **Check called error handlers**: If a branch calls an error-reporting helper before continuing to a dereference or cleanup call, inspect the helper's implementation in the pinned repo to verify whether it terminates execution (`exit`/`abort`) or returns to the caller.

2. **`extent-range` (`CWE-119`, `CWE-120`, `CWE-121`, `CWE-122`, `CWE-125`, `CWE-126`, `CWE-127`, `CWE-131`, `CWE-170`, `CWE-467`, `CWE-787`, `CWE-788`)**:
   - **`memset` vs. copying from a source**:
     - `memset(dst, ch, n)` fills destination bytes with a byte scalar and **has no source buffer**. Check only destination validity (`dst != NULL` when `n > 0`) and `n <= dst_writable_capacity`.
     - Source-copying operations (`memcpy`, `memmove`, `strcpy`, `strncpy`, `sprintf`/`snprintf`) access **both** `dst` and `src`. Verify destination write capacity, readable source byte count (or bounded NUL termination), integer bounds/sign conversion on `n`, and non-overlap (`memcpy`, `strcpy`).
   - **Bounds from context**: Check whether buffer capacity and index/offset upper bounds live inside the enclosing function (e.g., fixed stack array + bounded loop counter -> `false_alarm`) vs in globals, caller arguments, or helper contracts inspectable elsewhere in the repository.

3. **`allocation-arithmetic` (`CWE-190`, `CWE-191`, `CWE-789`)**:
   - Inspect operand signedness and upper/lower range limits: signed integer overflow is undefined behavior in C/C++; unsigned subtraction `a - b` wraps around to a very large `size_t` whenever `a < b`.
   - Separate unvalidated input multiplications/additions (`malloc(cnt * elem_size)` or `calloc(a * b, sz)`) or unchecked subtractions from arithmetic constrained by loop conditions, range guards, or verified callee postconditions (`b >= a` prior to `b - a`). Note that two-argument `calloc(count, size)` performs internal multiplication inside the C library without a user-space multiplication expression, whereas `(size_t)n * sz` evaluated in caller arguments occurs prior to calling `malloc`/`calloc`.

4. **`pointer-lifetime` (`CWE-401`, `CWE-415`, `CWE-416`)**:
   - **Reassignment vs. use-after-free (`CWE-416`)**: Verify whether the freed pointer variable (or an alias/field) is actually dereferenced or passed while still holding the freed address, or whether it is reassigned a fresh valid allocation (`free(p); p = alloc_fn(...); use(p);`) before subsequent use (checking all error/branch paths between `free` and reassignment). `free(NULL)` is a valid no-op.
   - **`realloc` and leak paths (`CWE-401`)**: `p = realloc(p, sz)` drops the original pointer if `realloc` returns `NULL`, creating a leak (unless immediately exiting cleanly) and a subsequent null hazard. Distinguish functions that return newly allocated ownership to a caller (`false_alarm` when the returned object owns the buffer) from allocations dropped without freeing on normal/error return paths (`true_alert`). Check whether fatal cleanup branches terminate the process immediately via verified exit helpers.

5. **`format-provenance` (`CWE-134`)**:
   - Inspect the exact format-string argument and the callee's signature/body. Compile-time string literals, fixed literal tables, ternary expressions selecting purely among literals, and gettext calls wrapping compile-time literals are `false_alarm`. Variable/non-literal templates or pre-formatted strings passed directly into a `printf`-style format argument (where attacker/user substitutions containing `%` could be parsed as directives) are `true_alert` (or `insufficient_evidence` if provenance hinges on external/opaque state). If the callee prints its argument safely via `%s` rather than forwarding it as a `va_list`/format parameter, check the callee body.

6. **Missing Caller Preconditions (`false_alarm` vs. `true_alert` vs. `insufficient_evidence`)**:
   - **Internal functions with closed repo call sites**: Inspect callers in the pinned repository. If all reachable callers establish the precondition, mark `false_alarm`; if a reachable caller or local error path omits/violates it, mark `true_alert`.
   - **Exported/public library APIs & templates**: If a function assumes caller-supplied buffer sizes or invariants without internal enforcement and callers lie outside the pinned repository, **do not assume external callers are safe**: mark `insufficient_evidence` when validity depends strictly on an undocumented/external caller contract, or `true_alert` when valid documented inputs / parser inputs inside the repository directly trigger an unsafe path.

*(Unsupported non-memory CWEs such as `CWE-78` or `CWE-22` were filtered out before sampling.)*

---

## 4. Disagreement Logging & Third-Reviewer Adjudication Procedure

1. **Independent Submission**: Reviewer A completes `reviewer_a_form.csv` and Reviewer B completes `reviewer_b_form.csv` independently. Keep `alert_id`, `rubric_version`, and alert metadata untouched.
2. **Automated Comparison (`adjudication_form.csv`)**:
   - **Match (`reviewer_a == reviewer_b`)**: Record `final_verdict` directly with `disagreement = false` and `adjudicated_by_third_reviewer = false`.
   - **Mismatch (`reviewer_a != reviewer_b`, including `true_alert`/`false_alarm` vs. `insufficient_evidence`)**: Set `disagreement = true` and route to the third-reviewer adjudicator.
3. **Third-Reviewer Resolution**:
   - The third reviewer examines [`PACKET.md`](PACKET.md), pinned repository source/build files, and both reviewers' `evidence_lines` + `rationale`, records `final_verdict` (`true_alert`, `false_alarm`, or `insufficient_evidence`), sets `adjudicated_by_third_reviewer = true`, and records `adjudicator_rationale`.
4. **No Silent Exclusions or Coercion**:
   - Never drop disagreements or collapse `insufficient_evidence` into `false_alarm`. Both 3-class and determinate agreement (`raw_agreement`, Cohen's $\kappa$) plus indeterminate counts are preserved in final calibration scoring.
