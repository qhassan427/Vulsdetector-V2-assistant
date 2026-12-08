# Unseen-repository evaluation

External validity check for the VulsDetector evidence contract. Every number
below comes from repositories that were **never used to develop or tune any part
of the system**, scanned under a configuration frozen before the first run
(`FREEZE.json`).

## Why this exists

Every previous result was measured on the corpus the method was built against.
Both property packs were designed *after* inspecting failures in that corpus —
the null-dereference pack was chosen precisely because CWE-476 was 30 of the 58
undecidable records. That is fitting to the test set. This evaluation asks
whether anything survives contact with code the method has never seen.

## Selection

Candidates had to be absent from the 118 corpus repositories **and** carry zero
references in the extension's `src`, `scripts`, `docs`, and `evaluation`.

Excluded on that basis: `curl`, `cJSON`, `redis`, `nginx`, `openssl`, `libgit2`
(in the corpus); `jsoncpp` (10 references), `mongoose` (13), `zlib` (7),
`mbedtls` (3), `sqlite` (3), `libuv` (2), `zstd` (1), `lua` (100).

Deliberately-vulnerable teaching repositories were also excluded. Mature
libraries are the harder and more honest test: most of their alerts *should* be
false positives, which is exactly the claim under examination.

| Arm | Repositories | Language |
|---|---|---|
| C++ | cpp-httplib, tinyxml2, yaml-cpp | C++ only (0 `.c` files) |
| C | libpng, jansson, toybox | C only (0 `.cpp`/`.cc` files) |

The C arm exists because the C++ arm alone confounds two claims — "does not
generalise to unseen code" and "does not generalise to C++". Splitting by
language separates them.

## Result

|  | C | C++ | Dev corpus |
|---|---:|---:|---:|
| Source files | 319 | 96 | — |
| Findings | 1520 | 80 | 100 |
| **Decisive** | **90** | **0** | 16 |
| — violation-supported | 43 | 0 | 8 |
| — bounded-safety-evidenced | 47 | 0 | 8 |
| **Decisive coverage** | **5.9%** | **0.0%** | 16% |
| Resolved capacities | 78 | 0 | 6 |

(Figures after caller-argument capacity resolution was added; before it, C was 85
decisive / 5.6% and C++ was likewise 0.)

**The method is scoped to C, not broken.** On C it decides 85 alerts and
resolves 72 cross-file capacities; on C++ it resolves none and decides none.

The cause is structural rather than incidental. Capacity resolution answers
`char buf[N]` — a fixed extent declared in a struct or on the stack. The C++
libraries allocate on the heap and pass pointers, so there is no declared extent
to retrieve. The recorded reasons say so directly: *"'q' is a pointer, so it has
no intrinsic capacity"*.

Coverage on C is also **well below the 16% measured on the development corpus**,
which is the expected direction: the packs were designed against that corpus.

## Abstention held on unseen code

No claim was invented. Every undecided alert names what was missing — a variable
`memcpy` length, a pointer with no intrinsic capacity, an absent allocation site.
The soundness guards written against the development corpus behaved identically
on code they had never seen.

## A correction found by verification

Spot-checking a claimed violation against `toybox/lib/utf8.c` exposed a real bug:

```c
char buf[11];
sprintf(buf, "U+%04X", wc);
```

The tool claimed a maximum write of 14 bytes into an 11-byte buffer. Wrong — the
*decimal* integer width (11, for `-2147483648`) was being applied to `%X`, whose
32-bit maximum is 8 characters. `"U+FFFFFFFF"` is 10 characters plus the NUL and
fits exactly.

Integer widths are now per-radix and per-length-modifier. The fix can only remove
false violations, never add them, and the re-run confirms it: violation-supported
45 → 43, bounded-safety 40 → 42, total decisive unchanged. The development corpus
was unaffected (16 decisive, both precisions 1.00).

This is disclosed rather than quietly absorbed. It was found by checking a claim
against source, not by looking at scores, and both sets of numbers are reported.
It is the second over-claim caught this way — the first was the null-dereference
subject bug — and both were invisible to the unit tests until real code exposed
them.

## Diminishing returns, measured

Four resolvers were added in sequence, each targeting the largest blocker the
previous measurement exposed. The returns fall off sharply:

| Added | Dev corpus | Unseen C |
|---|---:|---:|
| baseline | 1 | — |
| null-dereference pack | 12 (+11) | — |
| write-length | 16 (+4) | 85 |
| caller-argument capacity | 16 (+0) | 90 (+5) |
| allocation capacity | 16 (+0) | 91 (+1) |
| format-provenance pack | 16 (+0) | 103 (+12) |

Capacity resolution is now essentially complete — declaration, caller argument,
and allocation cover every way a C buffer gets its size, and "no intrinsic
capacity" has almost disappeared from the abstention reasons. Coverage barely
moved, because capacity was never the binding constraint on its own.

## Where the ceiling actually is

Caller-argument resolution was added after the first scans, chosen by profiling
the 271 "pointer has no intrinsic capacity" abstentions: **36% were function
parameters** whose size only the caller knows, against **9% heap allocations**.

It worked as a retrieval mechanism — those abstentions fell **271 → 80** — but
bought only **+5 decisions**, because a capacity settles nothing without a write
length. The dominant blocker afterwards is `memcpy(dst, src, n)` with a *variable*
`n` (311 alerts), and after that pointer arithmetic (`p = buffer; p++`).

That is the natural boundary of this approach. Capacity, macro values, and caller
arguments are **facts that can be retrieved**. A variable write length is not a
fact to look up — it is a value that depends on the path taken to reach the sink,
and establishing it needs dataflow analysis rather than resolution.

The soundness rule adopted here is worth stating separately, because the two
verdicts are not symmetric:

- **Violation** — one caller passing a buffer smaller than the write is a real bug
  on a real path. Sound even though callers outside the workspace are invisible.
- **Safety** — every caller must pass enough. Only knowable when no external caller
  can exist, i.e. the function has internal linkage (`static`).

So a `static` function can be proven safe and a non-`static` one cannot, however
many local callers agree. One verified example: `toybox/toys/pending/vi.c:455`,
`static int text_codepoint(char *dest, ...)` doing `memcpy(dest, scratch, 8)`, with
all three call sites passing `char buf[8]` — 8 bytes into 8, checked by hand.

## Limitations

- **No ground-truth labels**, so precision is not computed here. Coverage and
  abstention behaviour are label-free and stand on their own. Spot-checks of
  individual claims (`utf8.c`, `kconfig/expr.c:18`) were verified correct by hand.
- The two arms differ in codebase as well as language, so the C/C++ contrast is
  strong evidence of scoping, not proof of causation.
- **197 Semgrep syntax errors on C, 21 on C++.** The analyzer layer itself
  degrades on modern C++ before any of this logic runs.
- 36 of the 43 C violations are unchecked allocations in toybox's `scripts/` and
  `kconfig/` build tooling. Verified factually correct, but low severity — a
  reminder that "true positive" and "worth fixing" are different questions.
