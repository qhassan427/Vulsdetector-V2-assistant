# Surfacing the analyzer path on the new report card — design

## 1. Problem

Every CodeQL taint finding (and every VulsDetector interprocedural
lifetime/buffer finding) carries a full source→sink path. `extractCodeQLPathEvidence`
(`src/extension.ts:2070`) parses the SARIF `codeFlows` into `Finding.dataFlow`,
and that path is already:

- consumed by the symbolic judge — a ≥2-node path is the proof behind an
  interprocedural use-after-free verdict, a ≥3-node path behind a buffer
  overflow (`src/evidenceContract.ts:894`, `:922`); for other packs the path
  is attached as a corroborating fact (`:1564`);
- consumed by ranking (`src/adjudication.ts:1777`, +0.12 for a ≥2-node path);
- rendered to the user — **but only in the legacy webview**
  (`src/extension.ts:6047`), an ordered `SOURCE → STEP → SINK` list.

The new report UI (`src/report/*`, gated behind `useNewReportPanel`) that now
carries the faceted worklist has **no path field at all**. As the new panel
replaces the legacy one, the path evidence silently disappears from view — the
same regression shape as the dead `undecidedReason` field the last review
found. A developer looking at a CodeQL alert in the new panel sees the sink
line and nothing of the path that reached it.

## 2. Goal

Carry the already-computed `Finding.dataFlow` path into the new report model
and render it in the card's Layer-2 evidence section, mirroring what the legacy
panel shows. Nothing more.

## 3. Non-goals

- **No change to any verdict.** This is display-only. `buildReportModel`'s
  `counts`, `facetCounts`, `gapGroups`, and every row's `status`/`facet` are
  byte-identical before and after. The path is read only in `buildDetailModel`
  (the expand-detail path), never in the row/summary path.
- **No new decision rule.** Making a raw CodeQL taint path *decide* a verdict
  (rather than corroborate one) is explicitly out of scope — that is a separate,
  soundness-gated piece of work. This change surfaces what the judge already
  produces; it does not change what the judge concludes.
- **No re-parsing.** `extractCodeQLPathEvidence` already produces the path
  correctly; this change consumes its output, it does not touch SARIF parsing.
- **No dependency creep.** `src/report/reportViewModel.ts` and
  `src/report/model.ts` stay free of `vscode` and of any `extension.ts` import,
  exactly as they are today. The path node shape is declared structurally in
  the report model, the way `evidenceContract` already is.

## 4. The seam

Four additive links, host → client:

```
Finding.dataFlow                         (exists — src/extension.ts:122)
   │  AnalyzerPathEvidence { engine, source, nodes: AnalyzerPathNode[] }
   ▼
PanelFinding  (host: reportPanel.ts)     spread {...f} already carries it
   ▼
ViewModelFinding.dataFlow?               (NEW structural field — reportViewModel.ts)
   │  { engine?, source?, nodes?: Array<{file,startLine,endLine,message?}> }
   ▼
buildDetailModel → DetailModel.analyzerPath?   (NEW — model.ts + reportViewModel.ts)
   │  { engine: string; steps: AnalyzerPathStep[] }
   ▼
renderCardLayers23  (client: findingCard.ts)   ordered list, every field escaped
```

### 4.1 Types (`src/report/model.ts`)

Add:

```ts
export interface AnalyzerPathStep {
    role: 'source' | 'step' | 'sink';
    file: string;
    startLine: number;
    endLine: number;
    message?: string;
}
```

Extend `DetailModel` with one optional field:

```ts
    /** Layer 2: the analyzer's source→sink path, when one was captured. */
    analyzerPath?: { engine: string; steps: AnalyzerPathStep[] };
```

Add a pure role helper beside `facetOf` (single source of truth, mirrors the
legacy `getAnalyzerPathRole`):

```ts
export function analyzerPathRole(index: number, total: number): AnalyzerPathStep['role'] {
    if (index === 0) { return 'source'; }
    if (index === total - 1) { return 'sink'; }
    return 'step';
}
```

### 4.2 View model (`src/report/reportViewModel.ts`)

Extend the structural `ViewModelFinding` interface with:

```ts
    dataFlow?: {
        engine?: string;
        source?: string;
        nodes?: Array<{ file: string; startLine: number; endLine: number; message?: string }>;
    };
```

`Finding.dataFlow` (from `extension.ts`) is a structural superset of this
(it also carries `startColumn`/`endColumn`, which the report ignores), so it is
assignable with no change on the host side beyond the type now being declared.

In `buildDetailModel`, populate `analyzerPath` when `dataFlow` has ≥2 nodes:

```ts
const nodes = f.dataFlow?.nodes ?? [];
const analyzerPath = nodes.length >= 2
    ? {
        engine: f.dataFlow?.engine || 'analyzer',
        steps: nodes.map((n, i) => ({
            role: analyzerPathRole(i, nodes.length),
            file: n.file,
            startLine: n.startLine,
            endLine: n.endLine,
            message: n.message
        }))
    }
    : undefined;
```

A single node is not a path; the ≥2 threshold matches the legacy panel's own
`nodes.length` guard and the judge's minimum.

### 4.3 Render (`src/report/client/findingCard.ts`)

In `renderCardLayers23`, inside the existing `.card-detail` container and
immediately after the Layer-2 evidence `<section>` (before the Layer-3
`<details>` technical block), add a section rendered only when
`detail.analyzerPath` is present:

```ts
const path = detail.analyzerPath;
const analyzerPath = path ? `
    <section class="analyzer-path" data-layer="2">
        <h4>Analyzer path &middot; ${path.steps.length} steps</h4>
        <ol>${path.steps.map(s => {
            const loc = `${escapeHtml(s.file)}:${s.startLine}`;
            const msg = s.message ? ` &mdash; ${escapeHtml(s.message)}` : '';
            return `<li><span class="path-role path-role-${s.role}">${s.role}</span>
                <code>${loc}</code>${msg}</li>`;
        }).join('')}</ol>
    </section>` : '';
```

Every scan-derived field — `s.file` and `s.message` — passes through
`escapeHtml`. `role`, `startLine`, and `s.role` are enum/number values the code
produces, not scanner text. `role` is interpolated into a class name from a
closed set of three literals.

### 4.4 Styling (`src/report/client/styles.css`)

Add `.analyzer-path` (ordered list spacing) and three `.path-role-*` chip
colours (source / step / sink), themed through the existing CSS variables the
stylesheet already defines. No new colour tokens invented outside the existing
palette.

## 5. Escaping — the load-bearing safety property

`s.file` and `s.message` originate in scanner/CodeQL output and reach
`innerHTML` through the card. This is the exact class the previous whole-branch
review caught (Task 12: partial escaping of scan-derived strings). The
invariant: **no analyzer-path field reaches the DOM un-escaped.** It is pinned
by an adversarial test (§7) that injects an HTML payload into both a node
`message` and a node `file`, and asserts the raw payload never appears while the
escaped form does.

## 6. Global constraints

- `useNewReportPanel` gates the whole new panel; this rides the same flag, no
  new setting.
- `buildReportModel` output (counts, facets, gap groups, row facets/bands) is
  unchanged — provable because the new field is read only in `buildDetailModel`.
  A test asserts a finding with and without `dataFlow` produces identical
  `ReportModel` row/count/facet output.
- No `vscode` import and no `extension.ts` import added to
  `reportViewModel.ts` / `model.ts`.

## 7. Testing

`scripts/report_view_model_test.cjs`:

- `buildDetailModel` emits `analyzerPath` with correct `source`/`step`/`sink`
  roles from a ≥2-node `dataFlow`.
- A single-node `dataFlow` yields no `analyzerPath` (not a path).
- A finding with no `dataFlow` yields no `analyzerPath`.
- `buildReportModel` row/count/facet output is identical with and without
  `dataFlow` present (the non-goal §3, made executable).

`scripts/report_finding_card_test.cjs`:

- `renderCardLayers23` renders the ordered path with role labels and locations.
- **Adversarial escaping:** a node whose `message` is
  `<img src=x onerror=alert(1)>` and a node whose `file` carries an HTML
  payload both render escaped — `&lt;img` present, `<img src=x` absent.
- No `analyzerPath` section when the detail has none.

All existing report/abstention suites stay green; `npm run compile-tests`
(with `abstention guard: ok`) stays green.

## 8. Vocabulary

The card heading reads "Analyzer path · N steps". Each step is labelled
`source` / `step` / `sink` — the plainest words for where attacker-reachable
data enters, passes through, and lands. No engine jargon ("taint", "dataflow",
"codeflow") on the front of the card; the engine name is available in the
Layer-3 technical block, unchanged.

## 9. Relationship to prior work

This is the display half of the "maximise CodeQL" idea. The measurement half —
counting how many currently-undecided alerts carry a usable taint path, to
decide whether a *decisive* CodeQL-path proof rule is worth building — becomes
possible precisely because this change makes the paths visible on the alerts.
That measurement and any resulting proof rule are separate, later work (with
their own soundness audit); this spec deliberately stops at display.
