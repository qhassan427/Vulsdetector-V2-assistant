# Report UI Redesign — Design

**Date:** 2026-08-24
**Status:** Draft — pending review
**Scope:** The VulsDetector report webview (`getWebviewContent` and everything it renders)

## Problem

The report panel opens into the pile. On toybox (295 files) the panel is
built as one HTML string containing every alert:

| Measurement | Value |
| --- | --- |
| `document.body.innerHTML` | 17.2 MB |
| Interactive finding elements in the DOM | 8,351, rendered eagerly |
| Default filter | `All` — first sight is all 1,508 alerts |
| Per-card render | ~235 lines of HTML, identical for decisive and unresolved alerts |
| Coverage warning (189 unread files) | collapsed inside a `<details>` in the summary strip |

Three consequences:

1. **The thesis is buried.** That 247 alerts were decided and 189 files were
   never fully read are the two facts that make the project defensible. Today
   they are a sentence and a disclosure triangle.
2. **The vocabulary is internal.** Strings such as `bounded-safety-evidenced`,
   "evidence ledger", and "a supported extent/range, allocation-arithmetic,
   null-dereference, format, or format-argument property pack" are shown
   verbatim. These are names from this codebase, not from the field.
3. **The presentation layer cannot be iterated on.** It is ~1,300 lines of
   template literals inside a 9,747-line `extension.ts`. Its only test slices
   `initTriage()` out of the source by string offset and runs it against a
   hand-written DOM shim, and asserts the script contains no `${}` so the
   slicing keeps working. Any refactor breaks that test.

## Goals

- An examiner meeting the tool for ten minutes grasps what it found, what it
  ruled out, and what it could not read — without being walked through it.
- Readable by a competent developer who is not a security specialist, with no
  loss of rigour for one who is.
- Opens quickly and stays responsive at 1,508 alerts; looks deliberate, not
  empty, at 12.
- The presentation layer becomes independently testable and cheap to change.

## Non-goals

- Changing any analysis, ranking, clustering, or evidence logic. This work
  reorders and relabels what is already computed; it decides nothing.
- Suppressing, collapsing away, or de-emphasising any alert. Every alert
  remains reachable, as today. Narrowed by
  `2026-08-26-abstention-banding-design.md` §10: no alert is removed or made
  unreachable; a facet may open collapsed with its count always visible.
- Changing the export format or the verification/patch flow.

## Audience and success criteria

Primary audience is an FYP examiner viewing a live demo; the demo repository
may be large (toybox, 1,508 alerts) or small (a curated fixture), so the design
assumes the large case as worst case and must degrade gracefully to the small
one.

Success criteria:

1. Panel is interactive in under one second at 1,508 alerts.
2. The unread-files count is visible on the landing surface without any click.
3. Every internal vocabulary term shown to a user has a mapped label and gloss,
   enforced by a test.
4. Every alert's exact internal contract remains reachable, verbatim, within
   two clicks.

## Architecture

The extension host stops emitting HTML. It computes a plain, serialisable
**view model**; the webview is a bundled TypeScript app that renders it.

```
Finding[] + ScanSummary
        │
        ▼
  reportViewModel.ts        pure; no vscode import
        │  ReportModel (plain objects)
        ▼
  reportPanel.ts (host)     panel lifecycle, postMessage, existing handlers
        │  postMessage
        ▼
  client/main.ts            renders, virtualises, owns filter/sort state
```

Rendering becomes a pure function of a plain object. That is the change that
makes everything downstream testable in node without a DOM shim or source-offset
slicing.

**No new runtime dependencies.** The client is vanilla TypeScript bundled by the
existing esbuild setup. The `default-src 'none'` + nonce CSP is unchanged; the
bundle is injected as a single nonce-carrying `<script>`. A component library
(Preact, lit) was considered and rejected: the ergonomic gain is small at this
size and does not justify a new dependency plus a rewritten testing story on
this timeline.

### Payload strategy: two-tier model

`Finding` carries 40+ fields, including `code` — the full enclosing function
source — per alert. Serialising all of it for 1,508 alerts reproduces the size
problem in JSON instead of HTML.

The model is therefore two-tier:

- **Row model** (sent up front, all alerts): identity, location, CWE, rule,
  status, priority, cluster membership, headline text. Small and flat —
  everything the list, search, filter, sort, and virtualiser need.
- **Detail model** (fetched per alert on expand, via `postMessage`): source
  slice, evidence ledger, contract, certificate, taint path.

The list is fully functional on the row model alone. Detail is requested only
for cards a user actually opens, and cached client-side once fetched.

## Information architecture

The panel opens into an **overview**. The worklist is one step in. Nothing is
removed; what you meet first changes.

```
┌─ VulsDetector — toybox ──────────────────────────── [Export] ─┐
│                                                               │
│  295 files scanned · 1,508 alerts · nothing hidden            │
│                                                               │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐           │
│  │      12      │ │     235      │ │    1,261     │           │
│  │ Proved unsafe│ │ Proved safe  │ │ Couldn't     │           │
│  │              │ │              │ │ decide       │           │
│  │ start here → │ │ ruled out  → │ │ and why    → │           │
│  └──────────────┘ └──────────────┘ └──────────────┘           │
│                                                               │
│  ⚠ 189 of 295 files were not fully read                       │
│    1 couldn't be parsed at all · 188 partially.               │
│    These are not clean results — they're unread.   [see list] │
│                                                               │
│  Semgrep 1,682 raw · Cppcheck 72 (63 new) · CodeQL skipped    │
└───────────────────────────────────────────────────────────────┘
```

Counts are from the toybox run: 295 files, 1,508 alerts, 1,261 undecided, 189
not fully read. The 12 / 235 split of the 247 decisive alerts is illustrative —
that run reported the 247 in aggregate, and the real split is whatever the view
model computes.

Four decisions embedded there:

**The three doors replace `All` as the front door.** These are the filters that
already exist, promoted from chips to primary navigation. The first decision
becomes *which kind of answer do I want* rather than *how do I get through
1,508 rows*.

**"Proved safe" gets equal billing.** It is currently a chip named `safe`
between four others. Ruling an alert out is the most unusual thing the tool
does — most scanners can only fail to raise an alert, not discharge one. A door
makes an examiner ask how it is known, which is the right question.

**The coverage warning leaves the `<details>`.** It sits on the landing surface
permanently, with counts, understated in tone and unmissable in position.

**"Couldn't decide" is a door, not a dumping ground.** Behind it the 1,261 are
grouped **by reason**, keyed on the existing `missingEvidence` values — "we
don't know how much data arrives here" (n), "the buffer is allocated in another
function we couldn't see" (n). The largest and most discouraging number in the
report becomes a map of exactly where sound analysis runs out.

The worklist, clusters, search, and sort survive intact behind these doors. This
is a new entry surface, not a replacement.

## The alert card: three layers

Each alert discloses in three layers. This is how "easy to follow" and "without
sacrificing detail" coexist: the plain form is what you meet, the exact form is
always present, never more than two clicks down, and never reworded.

**Layer 1 — always visible.** Status pill, concrete headline, location.

> **Proved unsafe** · `lib/xwrap.c:212` · `xstrndup()`
> Writes up to 64 bytes into a 32-byte buffer.

**Layer 2 — "Show the evidence".** The facts behind the claim, each linked to
the source line it came from: the sizes and lengths that are known, where each
was established, and the path. For a "couldn't decide" alert, this states
precisely which fact is missing and why it could not be obtained.

**Layer 3 — "Technical detail".** The internal contract, verbatim and
unchanged: `violation-supported`, rule id, CWE, the `missingEvidence` array,
certificate SHA-256 digests, compiler and tool versions. This is the audit
trail and it is not paraphrased.

Card weight tracks status: a decisive alert renders its evidence section by
default; an unresolved one leads with what is missing. The uniform 235-line
card is retired.

## Vocabulary layer

`evidenceVocabulary.ts` is the single place where an internal term becomes
something a reader can act on. The rule is **glossing, not simplifying**: the
field's vocabulary is kept and defined in place; vocabulary invented in this
repository is replaced.

**Kept, glossed on first use:** `CWE-787`, use-after-free, double-free, null
dereference, buffer overflow, taint path, sink, Semgrep, Cppcheck, CodeQL.
These are standard and searchable; a reader is better off having met them.

**Replaced, because they are ours and not the field's:**

| Internal | Label | Gloss |
| --- | --- | --- |
| `violation-supported` | Proved unsafe | We found input that breaks this, and the values that do it. |
| `bounded-safety-evidenced` | Proved safe | We proved this cannot overflow, within the bounds listed. |
| `unresolved` | Couldn't decide | Not enough information to say either way. Here is what is missing. |
| `analysis-unavailable` | Couldn't analyse | The analyser could not run on this code. |
| `likely_false_positive` | Probably not a bug | — |
| evidence ledger | What we know | — |
| property pack | kind of check | — |
| proof span | the code we could prove over | — |
| extent/range | buffer size / index range | — |
| focused program slice | the relevant code | — |
| write-length bound | how much data can be written | — |

A `—` means the label needs no further gloss; the replacement is
self-explanatory and the original term remains available at layer 3.

`bounded-safety-evidenced` is the clearest case: the concept is exactly what
makes the project interesting and the label is the only bad part. It becomes
**Proved safe**, with *"within these bounds: …"* directly beneath — rigour
untouched, invented compound adjective gone.

Missing-evidence reasons get the same treatment. `a supported extent/range,
allocation-arithmetic, null-dereference, format, or format-argument property
pack` becomes *"this kind of check isn't supported yet"* at layer 2, with the
original string at layer 3.

## Module structure

```
src/report/
  model.ts                 ReportModel / RowModel / DetailModel types
  reportViewModel.ts       Finding[] + ScanSummary -> ReportModel (pure)
  evidenceVocabulary.ts    internal term -> { label, gloss, technical }
  host/
    reportPanel.ts         panel lifecycle, postMessage, existing handlers
  client/
    main.ts                entry; receives model, mounts
    overview.ts            landing surface
    worklist.ts            virtualised list
    virtualList.ts         windowing primitive
    findingCard.ts         three-layer card
    triageToolbar.ts       search / filter / sort
    coveragePanel.ts       unread files
    state.ts               filter, sort, expansion; persisted
  styles.css
```

`extension.ts` keeps orchestration and loses ~1,300 lines of rendering.

## Testing

- `reportViewModel` — unit tested in node against fixture `Finding[]`. No
  vscode, no DOM.
- `evidenceVocabulary` — **exhaustiveness test**: every evidence outcome, tier,
  and `missingEvidence` reason emitted anywhere in `src/` must have a mapping.
  Adding a new internal term without a gloss fails the build. This is what
  keeps the vocabulary from regressing once the initial pass is done.
- Client modules — imported and tested directly against a DOM shim, replacing
  the source-offset slicing in `report_panel_filter_test.cjs`.
- `report_panel_filter_test.cjs` is kept, unchanged, until the new filter tests
  demonstrably cover its cases; then it is removed in the same commit that
  proves the coverage.
- A rendering smoke test at 1,508 fixture alerts asserting DOM node count stays
  bounded — the regression guard for virtualisation.

## Rollout

Strangler pattern behind `vulsdetector.useNewReportPanel` (default `false`).
The existing renderer stays until the new panel reaches parity on: every filter
and sort, cluster accordions, export, explain, deep-analysis and sanitizer
buttons, patch application, and the coverage warning. The flag flips to `true`
by default in the commit that records parity; the old renderer is deleted one
commit later.

This keeps a working demo available at every point, which matters given the
defense timeline.

## Risks

| Risk | Mitigation |
| --- | --- |
| Virtualisation conflicts with `<details>` expansion state | Expansion state lives in `state.ts` keyed by fingerprint, not in the DOM; rows rebuild from state |
| Two-tier payload adds a round trip on card expand | Detail cached after first fetch; prefetch the top N rows of the active filter |
| Parity gaps found late | Flag-gated rollout; parity checklist is explicit above |
| Vocabulary drift after the initial pass | Exhaustiveness test fails the build on unmapped terms |
| Scope growth eating writeup time | Overview + vocabulary + virtualisation ship first; keyboard flow and persistent cross-scan triage state are the last two items and are droppable |

## Out of scope

Keyboard-driven triage flow and triage state persisted across scans are
desirable and explicitly deferred. They become tractable once the view model
exists; they are not required for the demo.
