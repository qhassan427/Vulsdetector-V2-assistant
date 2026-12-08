# Analyzer Path on the Report Card — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Surface the already-computed CodeQL/analyzer source→sink path (`Finding.dataFlow`) on the new report card's expandable detail, mirroring the legacy panel.

**Architecture:** The path is already parsed (`extractCodeQLPathEvidence`), already feeds the judge and ranking, and already renders in the *legacy* webview — but the new report UI (`src/report/*`) carries no path field. This plan threads that existing field through the new model into the card: a structural `dataFlow` field on `ViewModelFinding`, an `analyzerPath` on `DetailModel` populated in `buildDetailModel`, and an escaped ordered-list render in `renderCardLayers23`. Display-only; no verdict logic is touched. The path node shape is declared structurally in the report model so `src/report/*` keeps its zero-dependency stance (no `vscode`, no `extension.ts` import).

**Tech Stack:** TypeScript compiled via `npm run compile-tests` to `out/`; plain-Node test scripts in `scripts/*_test.cjs` (a `check(name, fn)` harness + `assert`); esbuild bundles the client. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-08-27-codeql-path-report-card-design.md`

## Global Constraints

- **No verdict may change.** This is display-only. `buildReportModel`'s `counts`, `facetCounts`, `gapGroups`, and every row's `status`/`facet`/`abstentionBand` are byte-identical with and without `dataFlow`. The path is read **only** in `buildDetailModel` (the expand-detail path), never in the row/summary path. Task 2 makes this executable as a test.
- **No new dependency in the report model.** Do not add a `vscode` import or an `extension.ts` import to `src/report/reportViewModel.ts` or `src/report/model.ts`. The path node shape is declared structurally, exactly as `evidenceContract` already is on `ViewModelFinding`.
- **Every scan-derived field is escaped before it reaches the DOM.** Node `file` and `message` originate in scanner/CodeQL output and are rendered via `insertAdjacentHTML`. Both pass through `escapeHtml`. This is the Task-12 escaping class from the last whole-branch review; Task 3 pins it with an adversarial test.
- **Rides the existing `useNewReportPanel` flag.** No new setting is introduced.
- **A path is ≥2 nodes.** A single node is not a path; `buildDetailModel` emits no `analyzerPath` below two nodes. This matches the legacy panel's guard and the judge's minimum.

---

### Task 1: Path types and the role helper (`model.ts`)

**Files:**
- Modify: `src/report/model.ts` (add `AnalyzerPathStep`, extend `DetailModel`, add `analyzerPathRole`)
- Test: `scripts/report_model_test.cjs`

**Interfaces:**
- Consumes: nothing (leaf types).
- Produces:
  - `interface AnalyzerPathStep { role: 'source' | 'step' | 'sink'; file: string; startLine: number; endLine: number; message?: string; }`
  - `DetailModel.analyzerPath?: { engine: string; steps: AnalyzerPathStep[] }`
  - `function analyzerPathRole(index: number, total: number): AnalyzerPathStep['role']`

- [ ] **Step 1: Write the failing test**

Add to `scripts/report_model_test.cjs`. Change the import line at the top from:

```js
const { summariseCoverage, facetOf, FACET_ORDER } = require('../out/report/model.js');
```

to:

```js
const { summariseCoverage, facetOf, FACET_ORDER, analyzerPathRole } = require('../out/report/model.js');
```

Then insert these checks immediately before the final `console.log(\`\n${passed} passed\`);` line:

```js
console.log('\nanalyzerPathRole');
check('first node is the source, last is the sink, middle nodes are steps', () => {
    assert.strictEqual(analyzerPathRole(0, 3), 'source');
    assert.strictEqual(analyzerPathRole(1, 3), 'step');
    assert.strictEqual(analyzerPathRole(2, 3), 'sink');
});
check('a two-node path is source then sink, with no middle step', () => {
    assert.strictEqual(analyzerPathRole(0, 2), 'source');
    assert.strictEqual(analyzerPathRole(1, 2), 'sink');
});
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `npm run report-model:test`
Expected: FAIL — `TypeError: analyzerPathRole is not a function` (the export does not exist yet).

- [ ] **Step 3: Write the minimal implementation**

In `src/report/model.ts`, add the `AnalyzerPathStep` interface and the `analyzerPathRole` function immediately after the existing `facetOf` function (keep it beside the other pure model helpers):

```ts
export interface AnalyzerPathStep {
    role: 'source' | 'step' | 'sink';
    file: string;
    startLine: number;
    endLine: number;
    message?: string;
}

/** Mirrors the legacy panel's role labels: first node is where tainted data
 *  enters, last is where it lands, the rest are transit. */
export function analyzerPathRole(index: number, total: number): AnalyzerPathStep['role'] {
    if (index === 0) { return 'source'; }
    if (index === total - 1) { return 'sink'; }
    return 'step';
}
```

Then extend the `DetailModel` interface. Find the existing `DetailModel` interface and add this field immediately after its `technical` field:

```ts
    /** Layer 2: the analyzer's source->sink path, when one was captured. */
    analyzerPath?: { engine: string; steps: AnalyzerPathStep[] };
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `npm run report-model:test`
Expected: PASS — all existing checks plus the two new `analyzerPathRole` checks print `ok`.

- [ ] **Step 5: Commit**

```bash
git add src/report/model.ts scripts/report_model_test.cjs
git commit -m "Add analyzer-path types and role helper to the report model

Co-Authored-By: Claude Sonnet 5 <noreply@anthropic.com>"
```

---

### Task 2: Carry the path into the detail model (`reportViewModel.ts`)

**Files:**
- Modify: `src/report/reportViewModel.ts` (extend `ViewModelFinding`, import `analyzerPathRole`, populate `analyzerPath` in `buildDetailModel`)
- Test: `scripts/report_view_model_test.cjs`

**Interfaces:**
- Consumes: `analyzerPathRole`, `AnalyzerPathStep`, `DetailModel.analyzerPath` (Task 1).
- Produces: `buildDetailModel(f: ViewModelFinding): DetailModel` now sets `analyzerPath` when `f.dataFlow` has ≥2 nodes. `ViewModelFinding` now declares an optional `dataFlow` field (structural), so the host's `{...f}` spread carries `Finding.dataFlow` through unchanged.

- [ ] **Step 1: Write the failing tests**

Add to `scripts/report_view_model_test.cjs`. Insert these checks immediately before the final `console.log(\`\n${passed} passed\`);` line. (The `summary` constant they reference is already defined at the top of this file.)

```js
console.log('analyzer path');
const pathFinding = {
    file: 'io.c', startLine: 70, endLine: 70, cwe: 'CWE-134', ruleId: 'r', engine: 'codeql',
    evidenceContract: { outcome: 'unresolved' },
    dataFlow: { engine: 'codeql', source: 'sarif-codeflow', nodes: [
        { file: 'main.c', startLine: 40, endLine: 40, message: 'user data enters at recv()' },
        { file: 'main.c', startLine: 55, endLine: 55, message: 'flows through parse()' },
        { file: 'io.c', startLine: 70, endLine: 70, message: 'reaches printf' }
    ] }
};
check('buildDetailModel surfaces the path with source/step/sink roles', () => {
    const d = buildDetailModel(pathFinding);
    assert.ok(d.analyzerPath, 'expected an analyzerPath');
    assert.strictEqual(d.analyzerPath.engine, 'codeql');
    assert.strictEqual(d.analyzerPath.steps.length, 3);
    assert.strictEqual(d.analyzerPath.steps[0].role, 'source');
    assert.strictEqual(d.analyzerPath.steps[1].role, 'step');
    assert.strictEqual(d.analyzerPath.steps[2].role, 'sink');
    assert.strictEqual(d.analyzerPath.steps[2].file, 'io.c');
    assert.strictEqual(d.analyzerPath.steps[0].message, 'user data enters at recv()');
});
check('a single-node dataFlow is not a path', () => {
    const d = buildDetailModel({ ...pathFinding,
        dataFlow: { engine: 'codeql', nodes: [pathFinding.dataFlow.nodes[0]] } });
    assert.strictEqual(d.analyzerPath, undefined);
});
check('a finding with no dataFlow has no analyzer path', () => {
    const d = buildDetailModel({ file: 'a.c', startLine: 1, endLine: 1, cwe: 'CWE-787',
        ruleId: 'r', engine: 'semgrep' });
    assert.strictEqual(d.analyzerPath, undefined);
});
check('dataFlow changes no row, count, or facet in the report model (display-only)', () => {
    const base = [
        { file: 'a.c', startLine: 10, endLine: 10, cwe: 'CWE-787', ruleId: 'r1', engine: 'semgrep',
          priorityScore: 9, evidenceContract: { outcome: 'violation-supported', missingEvidence: [] } }
    ];
    const withPath = base.map(f => ({ ...f, dataFlow: { engine: 'codeql', nodes: [
        { file: 'a.c', startLine: 4, endLine: 4 }, { file: 'a.c', startLine: 10, endLine: 10 }
    ] } }));
    const a = buildReportModel(base, summary, 't');
    const b = buildReportModel(withPath, summary, 't');
    assert.deepStrictEqual(a.counts, b.counts);
    assert.deepStrictEqual(a.facetCounts, b.facetCounts);
    assert.deepStrictEqual(a.rows.map(r => r.facet), b.rows.map(r => r.facet));
    assert.deepStrictEqual(a.rows.map(r => r.status), b.rows.map(r => r.status));
});
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `npm run report-view-model:test`
Expected: FAIL — the first new check throws `expected an analyzerPath` (`buildDetailModel` does not yet set the field, so `d.analyzerPath` is `undefined`). The display-only check will pass already (it is a guard against regression), but the suite as a whole fails on the first three.

- [ ] **Step 3: Write the minimal implementation**

In `src/report/reportViewModel.ts`:

First, add `analyzerPathRole` to the existing `./model` import. Change:

```ts
import { RowModel, DetailModel, ReportModel, ScanSummary, RowStatus, summariseCoverage, Facet, facetOf, facetRank } from './model';
```

to:

```ts
import { RowModel, DetailModel, ReportModel, ScanSummary, RowStatus, summariseCoverage, Facet, facetOf, facetRank, analyzerPathRole } from './model';
```

Second, extend the structural `ViewModelFinding` interface. Add this field to it (alongside the existing optional fields such as `clusterId` and `evidenceContract`):

```ts
    dataFlow?: {
        engine?: string;
        source?: string;
        nodes?: Array<{ file: string; startLine: number; endLine: number; message?: string }>;
    };
```

Third, in `buildDetailModel`, compute the path before the `return` and include it in the returned object. Insert immediately before the `return {` line:

```ts
    const pathNodes = f.dataFlow?.nodes ?? [];
    const analyzerPath = pathNodes.length >= 2
        ? {
            engine: f.dataFlow?.engine || 'analyzer',
            steps: pathNodes.map((n, i) => ({
                role: analyzerPathRole(i, pathNodes.length),
                file: n.file,
                startLine: n.startLine,
                endLine: n.endLine,
                message: n.message
            }))
        }
        : undefined;
```

Then add `analyzerPath` to the returned object (after the `technical` property):

```ts
        technical,
        analyzerPath
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `npm run report-view-model:test`
Expected: PASS — all existing checks plus the four new ones print `ok`.

- [ ] **Step 5: Verify the host still compiles (the field flows through untouched)**

Run: `npm run compile`
Expected: clean (`tsc --noEmit`, `eslint src`, esbuild all succeed). This confirms `Finding.dataFlow` (from `extension.ts`, a structural superset carrying extra `startColumn`/`endColumn`) is assignable to the new `ViewModelFinding.dataFlow` and that the host's `toViewModelFinding` spread carries it with no host-file change.

- [ ] **Step 6: Commit**

```bash
git add src/report/reportViewModel.ts scripts/report_view_model_test.cjs
git commit -m "Populate DetailModel.analyzerPath from the finding's dataFlow

Co-Authored-By: Claude Sonnet 5 <noreply@anthropic.com>"
```

---

### Task 3: Render the path on the card, escaped (`findingCard.ts` + `styles.css`)

**Files:**
- Modify: `src/report/client/findingCard.ts` (render the path section in `renderCardLayers23`)
- Modify: `src/report/client/styles.css` (add `.analyzer-path` and `.path-role-*`)
- Test: `scripts/report_finding_card_test.cjs`

**Interfaces:**
- Consumes: `DetailModel.analyzerPath` (Task 1), populated by Task 2.
- Produces: `renderCardLayers23` output now includes an `<section class="analyzer-path" data-layer="2">` when `detail.analyzerPath` is present.

- [ ] **Step 1: Write the failing tests**

Add to `scripts/report_finding_card_test.cjs`. Insert these checks immediately before the final `console.log(\`\n${passed} passed\`);` line. (The `detail` constant they extend is already defined at the top of this file.)

```js
console.log('analyzer path');
const pathDetail = { ...detail, analyzerPath: { engine: 'codeql', steps: [
    { role: 'source', file: 'main.c', startLine: 40, message: 'user data enters at recv()' },
    { role: 'step', file: 'main.c', startLine: 55, message: 'flows through parse()' },
    { role: 'sink', file: 'io.c', startLine: 70, message: 'reaches memcpy' }
] } };
check('renders the path as an ordered source-to-sink list with locations', () => {
    const html = renderCardLayers23(pathDetail);
    assert.match(html, /Analyzer path/);
    assert.match(html, /source/);
    assert.match(html, /sink/);
    assert.match(html, /main\.c:40/);
    assert.match(html, /io\.c:70/);
});
check('escapes a hostile node message and a hostile node path', () => {
    const nasty = { ...detail, analyzerPath: { engine: 'codeql', steps: [
        { role: 'source', file: 'a.c', startLine: 1, message: '<img src=x onerror=alert(1)>' },
        { role: 'sink', file: '<img src=y onerror=alert(2)>', startLine: 2 }
    ] } };
    const html = renderCardLayers23(nasty);
    assert.doesNotMatch(html, /<img src=x/);
    assert.doesNotMatch(html, /<img src=y/);
    assert.match(html, /&lt;img/);
});
check('no analyzer-path section when the detail has none', () => {
    const html = renderCardLayers23(detail);
    assert.doesNotMatch(html, /Analyzer path/);
    assert.doesNotMatch(html, /analyzer-path/);
});
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `npm run report-finding-card:test`
Expected: FAIL — the first new check fails on `assert.match(html, /Analyzer path/)` because `renderCardLayers23` does not render the section yet.

- [ ] **Step 3: Write the minimal implementation**

In `src/report/client/findingCard.ts`, inside `renderCardLayers23`, build the path section and insert it between the Layer-2 evidence `<section>` and the Layer-3 `<details>` block.

Add this before the `return` statement (after the existing `technical` const):

```ts
    const path = detail.analyzerPath;
    const analyzerPath = path ? `
        <section class="analyzer-path" data-layer="2">
            <h4>Analyzer path &middot; ${path.steps.length} steps</h4>
            <ol>${path.steps.map(s => {
                const loc = `${escapeHtml(s.file)}:${s.startLine}`;
                const msg = s.message ? ` &mdash; ${escapeHtml(s.message)}` : '';
                return `<li><span class="path-role path-role-${s.role}">${s.role}</span> <code>${loc}</code>${msg}</li>`;
            }).join('')}</ol>
        </section>` : '';
```

(Binding `detail.analyzerPath` to a local `const path` first is deliberate: it keeps the non-`undefined` narrowing across the `.map` closure so `npm run compile` stays clean under `strictNullChecks`.)

Then, in the returned template string, insert `${analyzerPath}` immediately after the closing `</section>` of the Layer-2 evidence block and before the `<details data-layer="3">` block:

```ts
    return `<div class="card-detail">
        <section data-layer="2">
            <h4>What we know</h4>
            <ul class="evidence">${evidence}</ul>
            <pre class="source">${escapeHtml(detail.sourceCode)}</pre>
        </section>
        ${analyzerPath}
        <details data-layer="3">
            <summary>Technical detail</summary>
            <div class="technical">${technical}</div>
        </details>
    </div>`;
```

Note: `s.role` is interpolated into the class name `path-role-${s.role}` from a closed set of three code-produced literals (`source`/`step`/`sink`), never scanner text. `s.file` and `s.message` are the only scan-derived fields and both go through `escapeHtml`.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `npm run report-finding-card:test`
Expected: PASS — all existing checks plus the three new ones print `ok`, including the adversarial escaping check.

- [ ] **Step 5: Add the styling**

In `src/report/client/styles.css`, add these rules (they reuse the existing `--vd-*` variables the file already defines, so they are theme-aware with no new tokens). Place them near the other `.card-detail` rules:

```css
.card-detail .analyzer-path {
    margin: 0 0 8px;
}
.card-detail .analyzer-path ol {
    margin: 4px 0 0;
    padding-left: 18px;
}
.card-detail .analyzer-path li {
    padding: 1px 0;
}
.path-role {
    display: inline-block;
    padding: 0 6px;
    border-radius: 9px;
    font-size: 0.75em;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    border: 1px solid var(--vd-border);
    color: var(--vd-muted);
}
.path-role-source { color: var(--vd-safe); }
.path-role-sink { color: var(--vd-unsafe); }
```

- [ ] **Step 6: Verify the client still bundles**

Run: `npm run compile`
Expected: clean. esbuild rebuilds the client bundle including the new CSS and render branch with no error.

- [ ] **Step 7: Commit**

```bash
git add src/report/client/findingCard.ts src/report/client/styles.css scripts/report_finding_card_test.cjs
git commit -m "Render the analyzer path on the report card, fully escaped

Co-Authored-By: Claude Sonnet 5 <noreply@anthropic.com>"
```

---

## Post-plan verification

1. `npm run compile-tests` green (`abstention guard: ok`).
2. `npm run report-model:test`, `npm run report-view-model:test`, `npm run report-finding-card:test` all green.
3. `npm run report-bundle:test` and `npm run report-client-wiring:test` green — the client still bundles and wires with the new render branch.
4. The display-only invariant is proved by the Task 2 check `dataFlow changes no row, count, or facet in the report model`; no evaluation re-scan is required because no `evidenceOutcomes`-producing code path was touched.

## Self-review notes

- **Spec coverage:** §4.1 types → Task 1; §4.2 view model → Task 2; §4.3 render → Task 3; §4.4 styling → Task 3 Step 5; §5 escaping → Task 3 Step 1 adversarial check; §6 display-only invariant → Task 2 final check; §7 testing → all three tasks; §8 vocabulary ("Analyzer path · N steps", `source`/`step`/`sink`) → Task 3 render. No spec section is unimplemented.
- **Type consistency:** `AnalyzerPathStep`, `analyzerPathRole`, and `DetailModel.analyzerPath` are defined in Task 1 and consumed under the same names/signatures in Tasks 2 and 3. `ViewModelFinding.dataFlow`'s node shape (`{file,startLine,endLine,message?}`) matches the fields Task 2 reads and is a subset of `extension.ts`'s `AnalyzerPathNode`.
- **No placeholders:** every code and test step contains the literal code to write.
