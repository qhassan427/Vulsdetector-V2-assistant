# Manual review of decisive external-repository evidence

Generated from the fixed-seed external scan on 2026-07-28. No rules, thresholds,
or evidence logic were changed after repository selection.

This review evaluates whether the *categorical evidence statement* is justified
by the local source available to the evidence contract. It is not a claim that
the repositories contain or do not contain exploitable vulnerabilities.

| Repository | Location | Contract outcome | Manual assessment | Reason |
|---|---|---|---|---|
| clib | `deps/commander/commander.c:137` | violation-supported | Risk signal, not decisive proof | `alloc * sizeof(char *)` lacks a checked upper bound, but absence of a guard does not establish a reachable overflow. |
| clib | `deps/commander/commander.c:147` | violation-supported | Risk signal, not decisive proof | The growing `alloc` value is unchecked, but no concrete overflowing range is established. |
| clib | `deps/commander/commander.c:157` | violation-supported | Incorrect/mismatched | The sink is `malloc(len + 1)`, while the evidence summary refers to the earlier `alloc * sizeof(char *)` expression. |
| clib | `deps/path-join/path-join.c:29` | violation-supported | Incorrect/mismatched | Multiplication by `sizeof(char)` cannot itself overflow; any problem occurs earlier in the `strlen` addition/conversion. |
| clib | `deps/substr/substr.c:30` | bounded-safety-evidenced | Incorrect/mismatched | Proving `sizeof(char) == 1` does not discharge the rule's `+ 1` arithmetic obligation. |
| mongoose | `src/drivers/cyw.c:1197`, CWE-119 | bounded-safety-evidenced | Defensible local evidence | `len <= 4` dominates the copy into the four-byte `pad` destination. |
| mongoose | `src/drivers/cyw.c:1197`, CWE-125 | bounded-safety-evidenced | Needs caller context | The destination guard does not prove that source pointer `data` has at least `len` readable bytes. |
| mongoose | `src/fs_posix.c:77` | bounded-safety-evidenced | Defensible local evidence | `buf[sizeof(buf) - 1] = '\0'` immediately enforces termination after `strncpy`. |
| mongoose | `src/md5.c:199`, CWE-119 | bounded-safety-evidenced | Needs caller context | A C array parameter annotation decays to a pointer and does not prove the caller supplied 16 writable bytes. |
| mongoose | `src/md5.c:199`, CWE-125 | bounded-safety-evidenced | Incorrect/mismatched | Destination evidence does not establish the readable extent of `ctx->buf`; its type definition is outside the enclosing function. |
| mongoose | `src/sha1.c:55`, CWE-119 | violation-supported | Incorrect | `block[1]` is one 64-byte union, not a one-byte destination; copying 64 bytes is intentional. |
| mongoose | `src/sha1.c:55`, CWE-125 | violation-supported | Incorrect | The contract reuses the mistaken destination capacity and does not establish a source-read violation. |
| mongoose | `src/sha256.c:156` | bounded-safety-evidenced | Needs caller context | `keysz < 64` protects destination `k`; it does not prove that source `key` points to `keysz` readable bytes. |
| mongoose | `tutorials/device-dashboard/array/dashboard.c:45` | violation-supported | Risk signal, not decisive proof | The multiplication lacks an explicit overflow guard, but no reachable overflowing value for `s_count` is established. |

## Strict interpretation

- Defensible from local evidence: **2/14 (14.3%)**
- Useful unchecked-arithmetic risk signals that are too strong as categorical
  `violation-supported` verdicts: **3/14 (21.4%)**
- Needs caller/type context: **3/14 (21.4%)**
- Incorrect or mismatched evidence: **6/14 (42.9%)**

If risk signals are counted as useful prioritization rather than decisive
verification, 5/14 outputs are useful. Under the pipeline's stated categorical
evidence semantics, only 2/14 are locally justified.

## Gaps exposed

1. Byte capacity must account for element type size, nested arrays, unions, and
   structs; an outer array count is not a byte capacity.
2. Source-read and destination-write obligations must be proved independently.
3. The evidence sink must be anchored to the exact scanner expression instead
   of another allocation in the enclosing function.
4. Multiplication and addition obligations must remain separate.
5. Missing overflow guards are risk evidence, not a concrete proof that an
   overflow is reachable.
6. C array parameter syntax is an interface expectation, not proof of the
   caller-provided object's capacity.
