# Cycle 7 — the self-sizeof write, and what is left after it

## Measurement first

Sized against `external-repository-scan-unseen-c-v35.json` (1520 findings, 1344
unresolved) before anything was proposed, per §4.12. Probe scripts are in the
session scratchpad; the counts below are reproduced by the spike step in
Verification.

| Candidate lever | Population | Decisive target | Decision |
|---|---|---:|---|
| **Self-sizeof writes** — `memset(&x, 0, sizeof(x))` | **69** (64 sole-blocker) | **66** | **build (P1)** |
| Destination normalisation — casts, `&chain`, `base+off` | 83 blocked | ~2 | build (P2) |
| Conditional verdicts for `base + variable` | 46 | **0 by design** | build (P3) |
| CWE-22 path provenance | 90 | ~3 | decline |
| File-scope arrays with brace initialisers | 12 | ~0 | decline |
| `TT` and toybox generated headers | 11 | 0 | impossible |
| Aggregate layout (re-gate) | 11 → ~20 after P2 | ≤20 | still declined |

### Why the biggest-looking lever is not the answer

`unsupported` is the largest single pack at 118, and **90 of those are CWE-22**
path traversal. Tracing the path argument of every one of them to its origin:

| Path provenance | Findings |
|---|---:|
| function parameter | 37 |
| external (`argv`, `getenv`, `optarg`, `toys.optargs`, `TT.*`) | 17 |
| template containing `%s` | 12 |
| unparseable / indirect | 19 |
| **string literal** | **3** |
| **template with integer-only conversions** | **2** |

Fifty-four of ninety are genuinely user-controlled, where **abstaining is the
correct answer** — those alerts are real and a path pack should not touch them.
The decidable remainder is `fopen(pp = "/proc/net/if_inet6", "r")` and two
`"/proc/%d/stat"`-shaped templates, where integer conversions cannot emit `..`
or `/`. Three findings does not buy a property pack.

## P1 — The self-sizeof write (the centrepiece, 66 findings)

**The observation.** `memset(&ws, 0, sizeof(ws))` writes exactly as many bytes
as `ws` occupies, starting at `ws`. It fits **by construction, whatever
`sizeof(ws)` is**. No layout, no data model, no capacity resolution, no
interprocedural reasoning. The reason these 69 abstain today is that the
pipeline tries to *compute* `sizeof(ws)` — which needs aggregate layout (§4.14,
declined) — and then compare it to a capacity that needs the same layout again.
The comparison is unnecessary: syntactic identity settles it.

This is the largest decidable population found since cycle 5's file-scope
globals, and unlike that one it needs no new facts at all.

**The rule.** After normalising both expressions — strip casts, collapse
whitespace — refute a destination-extent claim when:

1. the destination is `&E` and the `sizeof` operand is exactly `E`; **or**
2. the destination is a bare `E` and the declaration index reports `E` as an
   **array with a known extent** (never a pointer), and the operand is `E`.

All 69 findings in this corpus are form (1). Form (2) is implemented anyway
because form (2) *without* the array check is a real bug shape, and the
counter-fixture below states it.

**Four ways this goes wrong, each a counter-fixture.**

- `memset(p, 0, sizeof(p))` where `p` is `char *`. Destination and operand are
  syntactically identical, and refuting is **wrong**: this writes
  `sizeof(char *)` bytes through `p`, the classic pointer-instead-of-pointee
  bug. Form (2)'s array check is what rejects it. **Must not refute.**
- `memset(&s.field, 0, sizeof(s))`. Operand is the enclosing struct, destination
  one member — writes the whole struct's size into one field. Normalised forms
  differ, so no match; the fixture holds that they must never be conflated.
- **CWE-125 must be excluded.** `memcpy(&req.arp_ha, &ifre.ifr_hwaddr,
  sizeof(req.arp_ha))` (toybox `toys/pending/arp.c:160`) carries *two* findings:
  a destination-write rule and `cwe-125-memcpy-src-unbounded`. Self-sizeof
  bounds the **destination**; it says nothing about whether the **source** is
  that long. Refuting the CWE-125 finding would be answering a question the pack
  was not asked — the §5.4 failure mode. 3 of the 69 are this, which is why the
  decisive target is 66 and not 69.
- `memset(&toys, 0, offsetof(struct toy_context, rebound))` (toybox
  `main.c:260`) sits one line above a genuine self-sizeof. The length is
  `offsetof`, not `sizeof`, and must not match — a fixture pins it.

**Scope and provenance.** The proof's entire evidence is the reported
statement's own text, so it is `evidenceScope: 'sink-statement'` and
`pathSensitive: false`, exactly like the constant-fold proof: no construct
elsewhere in the function can change what the expression writes. That is also
why 64 of the 69 are sole-blocker — the control-flow veto would otherwise still
hold many of them. It claims **refutation only**, never a violation.

**Honest expectation.** 66 findings have this as their only named blocker. The
count is an estimate from a probe that joins up to two source lines, and the
`main.c:260` case shows that window can mis-attribute; the implementation keys
off `findingCode`, and **the first verification step re-derives the count
in-pipeline** rather than trusting the probe.

Files: `src/writeLength.ts` (recognise the shape), `src/evidenceContract.ts`
(the proof and its assumption), `tests/soundness/fixtures.cjs`,
`scripts/soundness_audit.cjs`.

## P2 — Normalise the destination expression (~2 decisive, unblocks P1 edges)

83 findings abstain with `not a simple field access` (45) or `no base symbol in
expression` (38) — both *parse* complaints, which tell a reviewer nothing.
Decomposed:

| Destination shape | Findings |
|---|---:|
| `base + variable` | 47 |
| sink not on the reported line | 16 |
| `(cast)&a.b.c` | 4 |
| `base + constant` | 4 |
| `(cast)pointer` | 3 |
| other | 9 |

The parse work is: strip casts, strip a single leading `&`, and split a
top-level `+` into base and offset. Then resolve the base's capacity through the
machinery that already exists.

**Decisive gain is small and stated up front: about 2.** Of the 83, only 10 have
a literal write length and 8 of those write through `options_list[count].val`,
a pointer member with no intrinsic capacity. This is a parse repair whose value
is mostly P3.

## P3 — Conditional verdicts for `base + offset` (46 findings, zero coverage)

The 47 `base + variable` destinations are the §4.8 residual in a new costume:
`strbuff->value + strbuff->length` with a runtime offset is genuinely unbounded,
and **no coverage is claimed for them.** But once P2 parses the destination, the
abstention can stop being a parse complaint and become the named question §4.9
exists for:

> destination `strbuff->value`, capacity 4096 from `strbuffer.h:12`; safe iff
> `strbuff->length + size ≤ 4096`

That is the W1/W2 category from §4.7 — **no coverage, better diagnosis** — on
the largest remaining population in the scan. The outcome stays `unresolved`;
the conditional count rises from 122 by roughly 46. Any drift in *decisive*
coverage from P3 is a defect, not a win, and the paired scan must show zero.

## P4 — Re-gate aggregate layout (do not build unless the count changes)

§4.14 declined layout at 3 reachable records. P2 changes that arithmetic: `(void
*)&gstate.send.send_pkt` with `sizeof(gstate.send.send_pkt)` currently fails to
parse, and after P2 it reaches the layout wall instead. Predicted population
after P1–P3: **~20**, up from 3 — because P1 removes the self-sizeof cases from
it and P2 adds the newly-parsed ones.

Re-count after P3 lands. Build **only** if the count clears ~20 *and* the sound
interval holds every counter-fixture: `[min, max]` never an exact number, and
outright refusal on bitfields, `__attribute__((packed))`, flexible array
members, unresolved member types, and `unknown` data model. The standing
objection is unchanged — a wrong `sizeof` is a wrong capacity is an unsafe
refutation, and the mutation audit is structurally blind to a wrong padding
rule.

## Declined, with the measurement as the reason

- **CWE-22 path provenance** — 90 findings, 54 genuinely user-controlled, ~3
  decidable. Recorded as a result: the path-traversal alerts in this corpus are
  mostly *correct*, and the tool abstaining on them is the right behaviour.
- **File-scope arrays with brace initialisers** — `indexFileScopeGlobals` skips
  any line that opens a brace, so `static option_val_t options_list[] = {` is
  never indexed (12 findings, sole blocker in 6). Fixing the indexing moves them
  to `sizeof(options_list)`, which needs layout — the wall P4 gates. Zero
  decisive gain until P4, so it rides with P4 or not at all.
- **`TT` and friends** — 11 findings. toybox's `GLOBALS(...)` macro expands to
  **nothing** in `toys.h`; the real struct comes from generated build headers.
  Not derivable from source at any effort, and worth stating once in FINDINGS so
  it is not re-proposed.

## Verification

Base cases **before** measurement, per the standing rule.

- P1 base: a self-sizeof write whose refutation must hold; mutants —
  `sizeof`→`offsetof`, operand changed to the enclosing struct, destination
  changed to a sibling member, and `&` removed with the object a pointer. Each
  must **stop** the refutation.
- P1 counter-fixtures (must never refute): `memset(p, 0, sizeof(p))` on a
  pointer; `memset(&s.field, 0, sizeof(s))`; the CWE-125 finding on a correct
  self-sizeof destination.
- P2/P3: a base case for `base + constant` that refutes; a fixture asserting a
  `base + variable` destination yields `unresolved` **with** a condition and
  **never** a decisive outcome.

```bash
cd D:\FYP\vulsdetector-extension\vulsdetector
node scripts/cycle7_spike.cjs                 # re-derive the 69/66 from findingCode
cmd /c npm run soundness:audit                # new bases + counter-fixtures
cmd /c npm run accuracy:gate                  # precision 1.00 both ways, unsafeRefutations 0
node scripts/evaluate_external_repositories.cjs D:\FYP\unseen_evaluation\repos_c --tag=unseen-c-v36
python scripts/compare_external_scans.py unseen-c-v35 unseen-c-v36   # BY LOCATION
```

Each of P1/P2/P3 gets its own paired arm and its own reported delta, including
zero. **Every P1 refutation is hand-checked against source before it is
believed** — the rule that caught three defects in cycle 5 and one in cycle 6.

Success is: the self-sizeof population decided at precision 1.00 with zero
withdrawals; the parse-level abstentions replaced by named conditions rather
than parse complaints; and P4 re-counted and reported whichever way it falls.
