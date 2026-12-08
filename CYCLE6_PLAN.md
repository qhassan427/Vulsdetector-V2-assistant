# Cycle 6 — the type-visibility gap

## Why this plan is not the three-pillar plan

The proposed cycle-6 plan (aggregate layout, escape analysis, inter-procedural
write lengths) contained no counts. Cycle 5 established why that matters: G1
succeeded because its population was measured first (167 abstentions, 90 on one
symbol); G2 was a null because its population was assumed. Every pillar was
therefore sized against the v30 unseen scan (1520 findings, 1356 unresolved)
before anything was planned. Spike scripts and raw output:
`evaluation/results/cycle6-spike.json`.

| Candidate lever | Claimed | Measured addressable | Verdict |
|---|---|---|---|
| Pillar 3 — inter-procedural write length | "many" | 167 → 78 closed-world → **0** with all call sites bounded | **dead** |
| Pillar 1 — aggregate layout | "quick win" | 18 cited → 10 true aggregate → **6** defined in workspace | marginal |
| Pillar 2 — escape analysis | 3 packs | **16**, all CWE-416/415; **0** CWE-401 leaks anywhere | **wrong analysis** |
| *(unplanned)* type-header indexing gap | — | **29** | **best available** |
| *(unplanned)* extent disagreement | — | 39 → 4, all pointer/scalar → 0 gain | dead |
| *(unplanned)* control flow | — | 148, but sole blocker in only **6** | dead standalone |

Three findings drive the plan:

**Pillar 3 has a ceiling of zero.** Of 167 "pointer, so no intrinsic capacity"
abstentions, 78 survive a sound closed-world test (static, address never taken,
≤12 resolvable call sites). Of those 78, **zero** have every call site passing a
bounded actual. Verified by hand rather than trusted: `addr2str`'s length is
`TT.wpad`, a `-W` command-line option; `scan_uevent` writes an unbounded dirtree
path into `toybuf`. This independently reconfirms the cycle-3 result that
unresolved alerts are genuinely unbounded — the bound is not one frame up, it
does not exist.

**Pillar 2 targets a class the data does not contain.** Its rule — "if not
escaped, a missing `free()` is a definitive leak" — addresses CWE-401. There are
**zero** CWE-401 findings across all 1520. The 16 unresolved `pointer-lifetime`
records are use-after-free (10) and double-free (6), which need free-then-use
*ordering*, not escape. Separately the pillar inverts the project's safety
posture: it uses evidence to *support* a violation, so a wrong answer is a false
positive, and its escape rule set misses by-value ownership transfer
(`list_add(l, p)`), the dominant C idiom.

**The best lever is one nobody planned.** 71 findings abstain with "type X is not
defined in the indexed workspace". 29 of those types **are** defined in the
scanned repository — `indexTypes` cannot see them. Two concrete defects, both of
the same character as the G1 regex bug that produced the only real coverage
movement since cycle 1.

## A1 — Type-header indexing repair (29 abstentions)

`indexTypes` (`src/declarationIndex.ts:265`) uses:

```
/\b(struct|union|class)\s+([A-Za-z_]\w*)?\s*(?:final\s*)?(?::[^{;]*)?\{/g
```

**Defect 1 — an attribute between the keyword and the tag kills the match (27).**
toybox writes `typedef struct __attribute__((__may_alias__)) server_state_s {…}
server_state_t;`. After `struct\s+`, the optional name captures `__attribute__`,
and the remainder `((__may_alias__)) server_state_s {` does not match
`\s*(?::[^{;]*)?\{`. The header never matches, so the type, **all of its
fields**, and every capacity derived from them are invisible.
Affected: `server_state_t` (14), `dhcp6_raw_t` (6), `dhcp_raw_t` (5),
`DHCP_DATA` (2).

**Defect 2 — a tagged typedef drops its alias (2).** Line 278 reads
`const name = match[2] || trailing?.[1]`. For
`typedef struct dhcpc_state_s {…} dhcpc_result_t;` the tag wins and the alias is
never recorded, so code written against the alias cannot resolve.
Affected: `dhcpc_result_t` (2).

**Change.**
- Allow an attribute/qualifier sequence on both sides of the tag:
  `__attribute__((…))` with balanced inner parens, `__packed`, `__aligned(…)`.
  Match the *tag*, not the first identifier.
- Record **both** names when a tagged aggregate carries a trailing typedef
  alias: index the same `TypeRecord` under tag and alias. This is a pure
  aliasing of an existing record, not a second parse.
- Keep the existing member/typedef discrimination intact: a tagged aggregate
  with a trailing declarator still declares a member
  (`struct Inner {…} nested;`), and that path must not start treating `nested`
  as a type name. The discriminator is the `typedef` keyword at the head of the
  declaration, which is currently not consulted at all.

**Honest ceiling.** 29 abstentions gain a resolvable type. The type is the *only*
named blocker in **20** of them; the other 9 have a second blocker and cannot
become decisive from this change alone. A resolved type yields field extents,
which still need a write length to decide, so the expected decisive gain is
single digits to low teens — reported whichever way it lands.

## A2 — Route `sizeof` operands that need no ABI (4 abstentions)

Of the 18 abstentions citing "depends on a type's layout", 4 do not depend on
layout at all and are being refused by the wrong rule:

- **field extent (3)** — `sizeof(s->temp.buf)`, `sizeof(pi.cmd)`. The operand is
  an object, not a type; its extent is the field's declared array bound, which
  `DeclarationIndex` already resolves.
- **pointee width (1)** — `sizeof(*rot)`, decidable when the pointee is a scalar
  of known width under a declared data model.

**Change.** In the `sizeof` path of `constantFold.ts`, classify the operand
before refusing it: an operand containing `.`, `->` or `[` is an object
expression → hand to the existing capacity resolver; a leading `*` → pointee
width; only a bare type name reaches the layout refusal. Aggregate operands
continue to abstain, and the abstention reason stops overclaiming.

## A3 — Aggregate size as a sound interval (6 abstentions), gated on A1

Only 6 of the 18 are true aggregates whose definition is in the workspace, and
**A1 is what makes them visible at all** — so A3 is worthless before A1 lands
and must be re-measured after it.

The proposed "apply standard C ABI padding rules" is the single most dangerous
change in the original plan: a wrong `sizeof` is a wrong capacity, which is an
unsafe refutation — precisely what the soundness programme exists to prevent.
Today's abstention is safe; an engine right 95% of the time manufactures a 5%
unsafe-refutation rate. The mutation audit is structurally blind to it, because
operators perturb a fixture's properties and cannot tell you a padding rule is
wrong.

**Change.** Compute a sound *interval*, never an exact number:
- `min` = sum of member widths with zero padding
- `max` = `min` + worst-case internal padding + tail padding, bounded by the
  largest member alignment
- Use `min` only where a *lower* bound is sound, `max` only where an *upper*
  bound is sound; when the interval spans the decision boundary, abstain.
- **Refuse outright** (named abstention, no interval) on: bitfields,
  `__attribute__((packed))` / `#pragma pack`, flexible array members, any member
  whose type is itself unresolved, and any aggregate under `unknown` data model.
- Record `assumes <model> aggregate layout` in `assumptions`, the way G2 records
  the data model. A verdict silently depending on an undeclared ABI is the §5
  failure mode.

Every wrong answer then lands on the abstention side by construction.

## Dropped, with the measurement as the reason

- **Pillar 3** — ceiling 0 of 167. Recorded in FINDINGS as a second, independent
  confirmation that unresolved alerts are unbounded.
- **Pillar 2** — 0 findings in the class it addresses; the 16 real lifetime
  records need ordering analysis, and the pack would breach precision in the
  violation direction.
- **Same-file extent preference** — 39 → 4 candidates, and all 4 are
  pointer/scalar with no extent to gain. Zero.
- **Control-flow coverage** — sole blocker in 6 of 148. I raised this in review
  as a possible missed lever; the measurement says no, and it is recorded as a
  negative result rather than dropped silently.

## Verification (the standing gate, which the original plan under-specified)

Base cases **before** measurement, per the standing rule that new refutation
surface gets fixtures first:

- A1: a base case whose capacity comes from a field of an attributed,
  alias-typedef'd struct; mutants — `neighbour-declarator` on the member list,
  a shadowing local, and a second definition disagreeing on the field extent.
- A1 counter-fixture: `struct Inner {…} nested;` must **not** register `nested`
  as a type.
- A2: base cases for field-extent and pointee-width operands; a mutant that
  changes the field's bound must stop the refutation.
- A3: a base case decided by the interval, plus counter-fixtures for a bitfield
  member, a packed attribute, and a flexible array member — each must abstain.

```bash
cd D:\FYP\vulsdetector-extension\vulsdetector
cmd /c npm run declaration-index:test
cmd /c npm run soundness:audit      # incl. counter-fixtures
cmd /c npm run accuracy:gate        # precision 1.00 both directions, unsafeRefutations 0
node scripts/evaluate_external_repositories.cjs D:\FYP\unseen_evaluation\repos_c --tag=unseen-c-v31
python scripts/compare_external_scans.py unseen-c-v30 unseen-c-v31   # diffed BY LOCATION, never by totals
```

Success is: the 29 type abstentions measurably shrink, precision holds at 1.00
with zero unexplained withdrawals, every layout-dependent verdict carries its
assumption, and each of A1/A2/A3 is reported with its own delta — including if
that delta is zero.
