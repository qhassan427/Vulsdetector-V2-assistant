# Report UI Redesign Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the report webview's monolithic HTML-string renderer with a view-model boundary, a plain-language vocabulary layer, and a virtualised client app that opens instantly at 1,508 alerts.

**Architecture:** The extension host stops emitting HTML. `reportViewModel.ts` turns `Finding[] + ScanSummary` into a plain serialisable `ReportModel` (a small row model for all alerts, detail fetched per-card on expand). A vanilla-TypeScript client bundle under `src/report/client/` renders it with windowing. Rendering becomes a pure function of a plain object, so it is unit-testable in node without a DOM shim or source-offset slicing.

**Tech Stack:** TypeScript, esbuild (second browser-target entrypoint), node `assert` test scripts in `scripts/*.cjs`, VS Code webview API. No new runtime dependencies.

**Spec:** `docs/superpowers/specs/2026-08-24-report-ui-redesign-design.md`

## Global Constraints

- **No new runtime dependencies.** Client is vanilla TypeScript bundled by the existing esbuild setup.
- **CSP is unchanged:** `default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}'`. The client bundle is injected as a single nonce-carrying `<script>`.
- **No analysis, ranking, clustering, or evidence logic changes.** This work reorders and relabels what is already computed; it decides nothing.
- **No alert may be suppressed or made unreachable.** Every alert stays reachable, as today.
- **Every alert's exact internal contract stays reachable verbatim within two clicks.**
- **All work is flag-gated** behind `vulsdetector.useNewReportPanel` (default `false`) until Task 12.
- **Test convention:** `scripts/<name>_test.cjs`, plain node + `assert`, requiring compiled output from `../out/`. Register an npm script `<name>:test` running `npm run compile-tests && node scripts/<name>_test.cjs`.
- **Vocabulary rule:** keep the field's terms (`CWE-787`, use-after-free, null dereference, buffer overflow, taint path, sink); replace terms invented in this repository (`bounded-safety-evidenced`, "evidence ledger", "property pack", "proof span", "extent/range", "focused program slice", "write-length bound").

---

## File Structure

**Created:**

| File | Responsibility |
| --- | --- |
| `src/report/model.ts` | `ReportModel`, `RowModel`, `DetailModel`, and the relocated `ScanSummary` / `UnanalyzedFile` types. Shared host↔client. No imports. |
| `src/report/evidenceVocabulary.ts` | Internal term → `{ label, gloss, technical }`. Pure. |
| `src/report/reportViewModel.ts` | `Finding[] + ScanSummary` → `ReportModel`. Pure, no `vscode` import. |
| `src/report/host/reportPanel.ts` | Panel lifecycle, `postMessage`, detail requests. Owns the `vscode` dependency. |
| `src/report/client/main.ts` | Client entry; receives model, mounts, routes messages. |
| `src/report/client/filter.ts` | Pure filter/sort/search over `RowModel[]`. |
| `src/report/client/virtualList.ts` | Pure windowing maths (which indices are visible). |
| `src/report/client/worklist.ts` | Renders the windowed rows and cluster accordions. |
| `src/report/client/overview.ts` | Landing surface: three doors, coverage panel, scanner line. |
| `src/report/client/findingCard.ts` | Three-layer alert card. |
| `src/report/client/state.ts` | Filter/sort/expansion state, keyed by fingerprint. |
| `src/report/client/styles.css` | Panel styles, injected under the style nonce. |

**Modified:**

| File | Change |
| --- | --- |
| `src/extension.ts` | Export/relocate `ScanSummary` + `UnanalyzedFile`; wire the four `getWebviewContent` call sites (lines 8088, 8289, 8550, 8624) behind the flag; eventually delete the legacy renderer. |
| `esbuild.js` | Second entrypoint: `src/report/client/main.ts` → `dist/reportClient.js`, `platform: 'browser'`, `format: 'iife'`. |
| `package.json` | New `vulsdetector.useNewReportPanel` setting; new `*:test` scripts. |

---

## Task 1: Shared model types

**Files:**
- Create: `src/report/model.ts`
- Modify: `src/extension.ts` (remove local `ScanSummary` at ~line 9117 and `UnanalyzedFile` at ~line 8930; import from the new module)
- Test: `scripts/report_model_test.cjs`

**Interfaces:**
- Consumes: nothing.
- Produces: `RowModel`, `DetailModel`, `ReportModel`, `ScanSummary`, `UnanalyzedFile`, `CoverageSummary`, and `summariseCoverage(unanalyzed?: UnanalyzedFile[]): CoverageSummary`.

`ScanSummary` and `UnanalyzedFile` are currently **local, non-exported** interfaces inside `extension.ts`. They must move here first, or nothing downstream can be pure.

- [ ] **Step 1: Write the failing test**

```javascript
// scripts/report_model_test.cjs
'use strict';
const assert = require('assert');
const { summariseCoverage } = require('../out/report/model.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

console.log('summariseCoverage');
check('no unanalyzed files means fully read', () => {
    const c = summariseCoverage(undefined);
    assert.strictEqual(c.total, 0);
    assert.strictEqual(c.fullyRead, true);
});
check('counts total and partial separately', () => {
    const c = summariseCoverage([
        { file: 'a.c', severity: 'total', reason: 'could not parse' },
        { file: 'b.c', severity: 'partial', reason: 'skipped part' },
        { file: 'c.c', severity: 'partial', reason: 'skipped part' }
    ]);
    assert.strictEqual(c.total, 3);
    assert.strictEqual(c.notParsedAtAll, 1);
    assert.strictEqual(c.partial, 2);
    assert.strictEqual(c.fullyRead, false);
});
console.log(`\n${passed} passed`);
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npm run compile-tests && node scripts/report_model_test.cjs`
Expected: FAIL — `Cannot find module '../out/report/model.js'`

- [ ] **Step 3: Write minimal implementation**

```typescript
// src/report/model.ts
export interface UnanalyzedFile {
    file: string;
    /** 'partial' skipped some regions; 'total' means nothing was parsed. */
    severity: 'partial' | 'total';
    reason: string;
}

export interface CoverageSummary {
    total: number;
    notParsedAtAll: number;
    partial: number;
    fullyRead: boolean;
    files: UnanalyzedFile[];
}

export function summariseCoverage(unanalyzed?: UnanalyzedFile[]): CoverageSummary {
    const files = unanalyzed || [];
    const notParsedAtAll = files.filter(f => f.severity === 'total').length;
    return {
        total: files.length,
        notParsedAtAll,
        partial: files.length - notParsedAtAll,
        fullyRead: files.length === 0,
        files
    };
}
```

Add `RowModel`, `DetailModel`, `ReportModel`, and move `ScanSummary` verbatim from `extension.ts`:

```typescript
export type RowStatus = 'proved-unsafe' | 'proved-safe' | 'undecided' | 'not-analysed';

export interface RowModel {
    /** Stable identity; also the expansion-state key. */
    id: string;
    file: string;
    startLine: number;
    endLine: number;
    functionName: string;
    cwe: string;
    ruleId: string;
    engine: string;
    status: RowStatus;
    /** Plain-language one-liner, e.g. "Writes up to 64 bytes into a 32-byte buffer." */
    headline: string;
    /** For undecided rows: the grouping key behind the "Couldn't decide" door. */
    undecidedReason?: string;
    priorityScore: number;
    clusterId?: string;
    inChangedLines: boolean;
}

export interface DetailModel {
    id: string;
    sourceCode: string;
    codeStartLine: number;
    /** Layer 2: plain-language evidence entries, each linked to a source line. */
    evidence: Array<{ text: string; file?: string; line?: number }>;
    /** Layer 3: verbatim internal contract. Never paraphrased. */
    technical: Array<{ key: string; value: string }>;
}

export interface ReportModel {
    title: string;
    rootPath?: string;
    rows: RowModel[];
    counts: Record<RowStatus, number>;
    coverage: CoverageSummary;
    summary: ScanSummary;
    /** Reason -> count, for the "Couldn't decide" door. */
    undecidedReasons: Array<{ reason: string; count: number }>;
}
```

In `extension.ts`, delete both local interfaces and add `import { ScanSummary, UnanalyzedFile } from './report/model';`.

- [ ] **Step 4: Run test to verify it passes**

Run: `npm run compile-tests && node scripts/report_model_test.cjs`
Expected: PASS, `2 passed`

Also run `npm run check-types` — expected clean, proving the `extension.ts` interface move did not break its ~40 existing usages.

- [ ] **Step 5: Commit**

```bash
git add src/report/model.ts src/extension.ts scripts/report_model_test.cjs package.json
git commit -m "Add shared report model types and relocate ScanSummary"
```

---

## Task 2: Vocabulary layer with exhaustiveness guard

**Files:**
- Create: `src/report/evidenceVocabulary.ts`
- Test: `scripts/evidence_vocabulary_test.cjs`

**Interfaces:**
- Consumes: `EvidenceContractOutcome`, `EvidencePropertyPack` from `src/evidenceContract.ts`.
- Produces: `describeOutcome(o: EvidenceContractOutcome): Term`, `describePack(p: EvidencePropertyPack): Term`, `plainReason(raw: string): string`, `statusOf(o: EvidenceContractOutcome): RowStatus`, and `Term = { label: string; gloss: string; technical: string }`.

The exhaustiveness test is the point of this task. It is what stops the vocabulary decaying the first time someone adds a property pack.

- [ ] **Step 1: Write the failing test**

```javascript
// scripts/evidence_vocabulary_test.cjs
'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { describeOutcome, describePack, plainReason, statusOf } = require('../out/report/evidenceVocabulary.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

console.log('vocabulary');
check('invented labels are replaced, technical term preserved', () => {
    const t = describeOutcome('bounded-safety-evidenced');
    assert.strictEqual(t.label, 'Proved safe');
    assert.match(t.gloss, /within the bounds/i);
    assert.strictEqual(t.technical, 'bounded-safety-evidenced');
});
check('every outcome maps to a status', () => {
    assert.strictEqual(statusOf('violation-supported'), 'proved-unsafe');
    assert.strictEqual(statusOf('bounded-safety-evidenced'), 'proved-safe');
    assert.strictEqual(statusOf('unresolved'), 'undecided');
    assert.strictEqual(statusOf('analysis-unavailable'), 'not-analysed');
});
check('the property-pack reason string becomes plain language', () => {
    const raw = 'a supported extent/range, allocation-arithmetic, null-dereference, format, or format-argument property pack';
    const out = plainReason(raw);
    assert.doesNotMatch(out, /property pack/i);
    assert.ok(out.length > 0);
});

console.log('exhaustiveness');
check('every EvidenceContractOutcome has a mapping', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'src', 'evidenceContract.ts'), 'utf8');
    const block = src.match(/export type EvidenceContractOutcome =([\s\S]*?);/)[1];
    const values = [...block.matchAll(/'([^']+)'/g)].map(m => m[1]);
    assert.ok(values.length >= 4, 'expected at least 4 outcomes');
    for (const v of values) {
        const t = describeOutcome(v);
        assert.ok(t && t.label, `no vocabulary mapping for outcome '${v}'`);
    }
});
check('every EvidencePropertyPack has a mapping', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'src', 'evidenceContract.ts'), 'utf8');
    const block = src.match(/export type EvidencePropertyPack =([\s\S]*?);/)[1];
    const values = [...block.matchAll(/'([^']+)'/g)].map(m => m[1]);
    for (const v of values) {
        const t = describePack(v);
        assert.ok(t && t.label, `no vocabulary mapping for property pack '${v}'`);
    }
});
console.log(`\n${passed} passed`);
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npm run compile-tests && node scripts/evidence_vocabulary_test.cjs`
Expected: FAIL — `Cannot find module '../out/report/evidenceVocabulary.js'`

- [ ] **Step 3: Write minimal implementation**

```typescript
// src/report/evidenceVocabulary.ts
import { EvidenceContractOutcome, EvidencePropertyPack } from '../evidenceContract';
import { RowStatus } from './model';

export interface Term { label: string; gloss: string; technical: string; }

const OUTCOMES: Record<EvidenceContractOutcome, Term> = {
    'violation-supported': {
        label: 'Proved unsafe',
        gloss: 'We found input that breaks this, and the values that do it.',
        technical: 'violation-supported'
    },
    'bounded-safety-evidenced': {
        label: 'Proved safe',
        gloss: 'We proved this cannot overflow, within the bounds listed.',
        technical: 'bounded-safety-evidenced'
    },
    'unresolved': {
        label: "Couldn't decide",
        gloss: 'Not enough information to say either way. Here is what is missing.',
        technical: 'unresolved'
    },
    'analysis-unavailable': {
        label: "Couldn't analyse",
        gloss: 'The analyser could not run on this code.',
        technical: 'analysis-unavailable'
    }
};

const STATUS: Record<EvidenceContractOutcome, RowStatus> = {
    'violation-supported': 'proved-unsafe',
    'bounded-safety-evidenced': 'proved-safe',
    'unresolved': 'undecided',
    'analysis-unavailable': 'not-analysed'
};

const PACKS: Record<EvidencePropertyPack, Term> = {
    'extent-range': { label: 'buffer size and index range', gloss: '', technical: 'extent-range' },
    'allocation-arithmetic': { label: 'allocation size arithmetic', gloss: '', technical: 'allocation-arithmetic' },
    'pointer-lifetime': { label: 'pointer lifetime', gloss: '', technical: 'pointer-lifetime' },
    'null-dereference': { label: 'null dereference', gloss: '', technical: 'null-dereference' },
    'format-provenance': { label: 'format string origin', gloss: '', technical: 'format-provenance' },
    'format-argument-type': { label: 'format argument types', gloss: '', technical: 'format-argument-type' },
    'unsupported': { label: 'a kind of check we do not support yet', gloss: '', technical: 'unsupported' }
};

export function describeOutcome(o: EvidenceContractOutcome): Term { return OUTCOMES[o]; }
export function describePack(p: EvidencePropertyPack): Term { return PACKS[p]; }
export function statusOf(o: EvidenceContractOutcome): RowStatus { return STATUS[o]; }

/** Rewrites of internal reason strings. Order matters: first match wins. */
const REASON_REWRITES: Array<[RegExp, string]> = [
    [/property pack/i, "this kind of check isn't supported yet"],
    [/enclosing-function source/i, "we couldn't see the function this sits in"],
    [/exact scanner sink/i, "we couldn't find the exact line the scanner flagged"],
    [/a proof span free of/i, 'the surrounding code uses something we cannot reason through'],
    [/conflicting supporting and safety evidence/i, 'the evidence points both ways'],
    [/write-length bound/i, "we don't know how much data can be written here"]
];

export function plainReason(raw: string): string {
    for (const [pattern, plain] of REASON_REWRITES) {
        if (pattern.test(raw)) { return plain; }
    }
    return raw;
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `npm run compile-tests && node scripts/evidence_vocabulary_test.cjs`
Expected: PASS, `5 passed`

The `Record<EvidenceContractOutcome, Term>` type also makes this a *compile-time* guard: adding a union member without a mapping fails `npm run check-types`.

- [ ] **Step 5: Commit**

```bash
git add src/report/evidenceVocabulary.ts scripts/evidence_vocabulary_test.cjs package.json
git commit -m "Add evidence vocabulary layer with exhaustiveness guard"
```

---

## Task 3: View model builder

**Files:**
- Create: `src/report/reportViewModel.ts`
- Test: `scripts/report_view_model_test.cjs`

**Interfaces:**
- Consumes: `RowModel`, `ReportModel`, `summariseCoverage` (Task 1); `describeOutcome`, `statusOf`, `plainReason` (Task 2).
- Produces: `buildReportModel(findings: Finding[], summary: ScanSummary, title: string, changedLines?: Set<string>): ReportModel` and `buildDetailModel(finding: Finding): DetailModel`.

Must not import `vscode`. That is what makes it testable.

- [ ] **Step 1: Write the failing test**

```javascript
// scripts/report_view_model_test.cjs
'use strict';
const assert = require('assert');
const { buildReportModel, buildDetailModel } = require('../out/report/reportViewModel.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

const summary = {
    semgrepCount: 2, cppcheckStatus: 'none', cppcheckCount: 0, cppcheckAdditionalCount: 0,
    codeqlStatus: 'skipped', codeqlCount: 0, codeqlAdditionalCount: 0,
    rankingLabel: 'test', explainerLabel: 'test', scannedFiles: 3,
    unanalyzed: [{ file: 'x.c', severity: 'total', reason: 'could not parse' }]
};
const findings = [
    { file: 'a.c', startLine: 10, endLine: 10, cwe: 'CWE-787', ruleId: 'r1', engine: 'semgrep',
      priorityScore: 9, evidenceContract: { outcome: 'violation-supported', missingEvidence: [] } },
    { file: 'b.c', startLine: 20, endLine: 20, cwe: 'CWE-125', ruleId: 'r2', engine: 'semgrep',
      priorityScore: 3, evidenceContract: { outcome: 'unresolved', missingEvidence: ['a write-length bound'] } }
];

console.log('buildReportModel');
check('counts rows by status', () => {
    const m = buildReportModel(findings, summary, 'test');
    assert.strictEqual(m.counts['proved-unsafe'], 1);
    assert.strictEqual(m.counts['undecided'], 1);
    assert.strictEqual(m.rows.length, 2);
});
check('carries coverage through', () => {
    const m = buildReportModel(findings, summary, 'test');
    assert.strictEqual(m.coverage.notParsedAtAll, 1);
    assert.strictEqual(m.coverage.fullyRead, false);
});
check('groups undecided rows by plain-language reason', () => {
    const m = buildReportModel(findings, summary, 'test');
    assert.strictEqual(m.undecidedReasons.length, 1);
    assert.doesNotMatch(m.undecidedReasons[0].reason, /write-length bound/);
    assert.strictEqual(m.undecidedReasons[0].count, 1);
});
check('row ids are unique and stable across two builds', () => {
    const a = buildReportModel(findings, summary, 'test').rows.map(r => r.id);
    const b = buildReportModel(findings, summary, 'test').rows.map(r => r.id);
    assert.deepStrictEqual(a, b);
    assert.strictEqual(new Set(a).size, a.length);
});

console.log('buildDetailModel');
check('technical layer preserves the raw outcome verbatim', () => {
    const d = buildDetailModel(findings[0]);
    const outcome = d.technical.find(t => t.key === 'outcome');
    assert.strictEqual(outcome.value, 'violation-supported');
});
console.log(`\n${passed} passed`);
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npm run compile-tests && node scripts/report_view_model_test.cjs`
Expected: FAIL — `Cannot find module '../out/report/reportViewModel.js'`

- [ ] **Step 3: Write minimal implementation**

```typescript
// src/report/reportViewModel.ts
import { RowModel, DetailModel, ReportModel, ScanSummary, RowStatus, summariseCoverage } from './model';
import { statusOf, plainReason } from './evidenceVocabulary';

/** Structural shape this module needs. Avoids importing extension.ts. */
export interface ViewModelFinding {
    file: string; startLine: number; endLine: number; cwe: string; ruleId: string; engine: string;
    message?: string; code?: string; codeStartLine?: number; priorityScore?: number;
    fingerprint?: string; clusterId?: string; findingCode?: string;
    evidenceContract?: { outcome: string; missingEvidence?: string[] };
    evidenceLedger?: Array<{ text?: string; file?: string; line?: number }>;
}

function rowId(f: ViewModelFinding): string {
    return f.fingerprint || `${f.file}:${f.startLine}:${f.ruleId}`;
}

function headlineOf(f: ViewModelFinding): string {
    return (f.message || '').trim() || `${f.cwe} reported by ${f.engine}`;
}

export function buildReportModel(
    findings: ViewModelFinding[],
    summary: ScanSummary,
    title: string,
    changedLines?: Set<string>
): ReportModel {
    const counts: Record<RowStatus, number> = {
        'proved-unsafe': 0, 'proved-safe': 0, 'undecided': 0, 'not-analysed': 0
    };
    const reasonCounts = new Map<string, number>();

    const rows: RowModel[] = findings.map(f => {
        const outcome = (f.evidenceContract?.outcome || 'unresolved') as never;
        const status = statusOf(outcome);
        counts[status]++;

        let undecidedReason: string | undefined;
        if (status === 'undecided') {
            const raw = f.evidenceContract?.missingEvidence?.[0];
            undecidedReason = raw ? plainReason(raw) : 'no reason recorded';
            reasonCounts.set(undecidedReason, (reasonCounts.get(undecidedReason) || 0) + 1);
        }

        return {
            id: rowId(f),
            file: f.file,
            startLine: f.startLine,
            endLine: f.endLine,
            functionName: '',
            cwe: f.cwe,
            ruleId: f.ruleId,
            engine: f.engine,
            status,
            headline: headlineOf(f),
            undecidedReason,
            priorityScore: f.priorityScore ?? 0,
            clusterId: f.clusterId,
            inChangedLines: changedLines ? changedLines.has(`${f.file}:${f.startLine}`) : false
        };
    });

    const undecidedReasons = [...reasonCounts.entries()]
        .map(([reason, count]) => ({ reason, count }))
        .sort((a, b) => b.count - a.count);

    return {
        title,
        rows,
        counts,
        coverage: summariseCoverage(summary.unanalyzed),
        summary,
        undecidedReasons
    };
}

export function buildDetailModel(f: ViewModelFinding): DetailModel {
    const technical: Array<{ key: string; value: string }> = [
        { key: 'outcome', value: f.evidenceContract?.outcome || 'unresolved' },
        { key: 'ruleId', value: f.ruleId },
        { key: 'cwe', value: f.cwe },
        { key: 'engine', value: f.engine }
    ];
    for (const missing of f.evidenceContract?.missingEvidence || []) {
        technical.push({ key: 'missingEvidence', value: missing });
    }
    return {
        id: rowId(f),
        sourceCode: f.code || '',
        codeStartLine: f.codeStartLine ?? f.startLine,
        evidence: (f.evidenceLedger || []).map(e => ({ text: e.text || '', file: e.file, line: e.line })),
        technical
    };
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `npm run compile-tests && node scripts/report_view_model_test.cjs`
Expected: PASS, `5 passed`

- [ ] **Step 5: Commit**

```bash
git add src/report/reportViewModel.ts scripts/report_view_model_test.cjs package.json
git commit -m "Add pure report view model builder"
```

---

## Task 4: Client bundle and CSP wiring

**Files:**
- Create: `src/report/client/main.ts`
- Modify: `esbuild.js`
- Modify: `package.json` (add `vulsdetector.useNewReportPanel`)
- Test: `scripts/report_bundle_test.cjs`

**Interfaces:**
- Consumes: `ReportModel` (Task 1).
- Produces: `dist/reportClient.js`, an IIFE bundle safe to inject under the existing nonce CSP.

- [ ] **Step 1: Write the failing test**

```javascript
// scripts/report_bundle_test.cjs
'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

const bundle = path.join(__dirname, '..', 'dist', 'reportClient.js');

console.log('client bundle');
check('bundle is produced by the build', () => {
    assert.ok(fs.existsSync(bundle), 'dist/reportClient.js must exist after `npm run compile`');
});
check('bundle is browser-safe: no node builtins or require()', () => {
    const src = fs.readFileSync(bundle, 'utf8');
    assert.doesNotMatch(src, /require\(["']vscode["']\)/, 'client must not import vscode');
    assert.doesNotMatch(src, /require\(["'](fs|path|crypto|child_process)["']\)/, 'client must not use node builtins');
});
check('bundle carries no inline eval, which the CSP forbids', () => {
    const src = fs.readFileSync(bundle, 'utf8');
    assert.doesNotMatch(src, /\beval\(/);
    assert.doesNotMatch(src, /new Function\(/);
});
console.log(`\n${passed} passed`);
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npm run compile && node scripts/report_bundle_test.cjs`
Expected: FAIL — `dist/reportClient.js must exist after npm run compile`

- [ ] **Step 3: Write minimal implementation**

Create the client entry:

```typescript
// src/report/client/main.ts
import { ReportModel } from '../model';

declare function acquireVsCodeApi(): { postMessage(msg: unknown): void };

const vscode = acquireVsCodeApi();
let model: ReportModel | undefined;

window.addEventListener('message', (event: MessageEvent) => {
    const msg = event.data as { type: string; model?: ReportModel };
    if (msg.type === 'report/model' && msg.model) {
        model = msg.model;
        render();
    }
});

function render(): void {
    const root = document.getElementById('root');
    if (!root || !model) { return; }
    root.textContent = `${model.rows.length} alerts`;
}

vscode.postMessage({ type: 'report/ready' });
```

In `esbuild.js`, replace the single `esbuild.context({...})` with two contexts built together:

```javascript
	const shared = { bundle: true, minify: production, sourcemap: !production,
		sourcesContent: false, logLevel: 'silent', plugins: [esbuildProblemMatcherPlugin] };

	const hostCtx = await esbuild.context({ ...shared,
		entryPoints: ['src/extension.ts'], format: 'cjs', platform: 'node',
		outfile: 'dist/extension.js', external: ['vscode'] });

	const clientCtx = await esbuild.context({ ...shared,
		entryPoints: ['src/report/client/main.ts'], format: 'iife', platform: 'browser',
		outfile: 'dist/reportClient.js' });

	if (watch) {
		await Promise.all([hostCtx.watch(), clientCtx.watch()]);
	} else {
		await Promise.all([hostCtx.rebuild(), clientCtx.rebuild()]);
		await Promise.all([hostCtx.dispose(), clientCtx.dispose()]);
	}
```

Add the setting to `package.json` under `contributes.configuration.properties`:

```json
"vulsdetector.useNewReportPanel": {
  "type": "boolean",
  "default": false,
  "description": "Use the rebuilt report panel. The previous panel remains available until parity is confirmed."
}
```

Add to `.vscodeignore` checks: `dist/reportClient.js` **must** ship in the VSIX. Verify with Task 12's packaging step.

- [ ] **Step 4: Run test to verify it passes**

Run: `npm run compile && node scripts/report_bundle_test.cjs`
Expected: PASS, `3 passed`

- [ ] **Step 5: Commit**

```bash
git add esbuild.js src/report/client/main.ts scripts/report_bundle_test.cjs package.json
git commit -m "Add browser-target client bundle and useNewReportPanel flag"
```

---

## Task 5: Pure filter, sort, and search

**Files:**
- Create: `src/report/client/filter.ts`
- Test: `scripts/report_filter_test.cjs`

**Interfaces:**
- Consumes: `RowModel`, `RowStatus` (Task 1).
- Produces: `applyTriage(rows: RowModel[], q: TriageQuery): RowModel[]` and `TriageQuery = { filter: TriageFilter; sort: TriageSort; search: string }`, where `TriageFilter = 'all' | 'changed' | RowStatus` and `TriageSort = 'priority' | 'severity' | 'file'`.

Kept free of DOM so it is directly unit-testable — this is what replaces the source-offset slicing in `report_panel_filter_test.cjs`.

- [ ] **Step 1: Write the failing test**

```javascript
// scripts/report_filter_test.cjs
'use strict';
const assert = require('assert');
const { applyTriage } = require('../out/report/client/filter.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

const rows = [
    { id: '1', file: 'a.c', startLine: 1, endLine: 1, functionName: 'f', cwe: 'CWE-787', ruleId: 'r1',
      engine: 'semgrep', status: 'proved-unsafe', headline: 'writes past the end', priorityScore: 9, inChangedLines: true },
    { id: '2', file: 'b.c', startLine: 2, endLine: 2, functionName: 'g', cwe: 'CWE-125', ruleId: 'r2',
      engine: 'semgrep', status: 'undecided', headline: 'unknown length', priorityScore: 5, inChangedLines: false },
    { id: '3', file: 'c.c', startLine: 3, endLine: 3, functionName: 'h', cwe: 'CWE-476', ruleId: 'r3',
      engine: 'cppcheck', status: 'proved-safe', headline: 'bounded', priorityScore: 1, inChangedLines: false }
];
const base = { filter: 'all', sort: 'priority', search: '' };

console.log('applyTriage');
check('all filter returns every row', () => {
    assert.strictEqual(applyTriage(rows, base).length, 3);
});
check('status filter selects only that status', () => {
    const out = applyTriage(rows, { ...base, filter: 'undecided' });
    assert.deepStrictEqual(out.map(r => r.id), ['2']);
});
check('changed filter selects rows on changed lines', () => {
    const out = applyTriage(rows, { ...base, filter: 'changed' });
    assert.deepStrictEqual(out.map(r => r.id), ['1']);
});
check('search matches file, cwe, rule, and headline', () => {
    assert.deepStrictEqual(applyTriage(rows, { ...base, search: 'b.c' }).map(r => r.id), ['2']);
    assert.deepStrictEqual(applyTriage(rows, { ...base, search: 'CWE-476' }).map(r => r.id), ['3']);
    assert.deepStrictEqual(applyTriage(rows, { ...base, search: 'past the end' }).map(r => r.id), ['1']);
});
check('search is case-insensitive', () => {
    assert.deepStrictEqual(applyTriage(rows, { ...base, search: 'cwe-476' }).map(r => r.id), ['3']);
});
check('priority sort is descending by score', () => {
    assert.deepStrictEqual(applyTriage(rows, base).map(r => r.id), ['1', '2', '3']);
});
check('file sort is alphabetical', () => {
    const out = applyTriage(rows, { ...base, sort: 'file' });
    assert.deepStrictEqual(out.map(r => r.file), ['a.c', 'b.c', 'c.c']);
});
check('filtering never mutates the input array', () => {
    const before = rows.map(r => r.id);
    applyTriage(rows, { ...base, sort: 'file' });
    assert.deepStrictEqual(rows.map(r => r.id), before);
});
console.log(`\n${passed} passed`);
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npm run compile-tests && node scripts/report_filter_test.cjs`
Expected: FAIL — `Cannot find module '../out/report/client/filter.js'`

- [ ] **Step 3: Write minimal implementation**

```typescript
// src/report/client/filter.ts
import { RowModel, RowStatus } from '../model';

export type TriageFilter = 'all' | 'changed' | RowStatus;
export type TriageSort = 'priority' | 'severity' | 'file';
export interface TriageQuery { filter: TriageFilter; sort: TriageSort; search: string; }

const SEVERITY_RANK: Record<RowStatus, number> = {
    'proved-unsafe': 0, 'undecided': 1, 'not-analysed': 2, 'proved-safe': 3
};

function matches(row: RowModel, needle: string): boolean {
    if (!needle) { return true; }
    const n = needle.toLowerCase();
    return row.file.toLowerCase().includes(n)
        || row.cwe.toLowerCase().includes(n)
        || row.ruleId.toLowerCase().includes(n)
        || row.functionName.toLowerCase().includes(n)
        || row.headline.toLowerCase().includes(n);
}

export function applyTriage(rows: RowModel[], q: TriageQuery): RowModel[] {
    const filtered = rows.filter(row => {
        if (!matches(row, q.search)) { return false; }
        if (q.filter === 'all') { return true; }
        if (q.filter === 'changed') { return row.inChangedLines; }
        return row.status === q.filter;
    });
    // Copy before sorting: callers keep their array order.
    return filtered.slice().sort((a, b) => {
        if (q.sort === 'file') { return a.file.localeCompare(b.file) || a.startLine - b.startLine; }
        if (q.sort === 'severity') {
            return SEVERITY_RANK[a.status] - SEVERITY_RANK[b.status] || b.priorityScore - a.priorityScore;
        }
        return b.priorityScore - a.priorityScore;
    });
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `npm run compile-tests && node scripts/report_filter_test.cjs`
Expected: PASS, `8 passed`

- [ ] **Step 5: Commit**

```bash
git add src/report/client/filter.ts scripts/report_filter_test.cjs package.json
git commit -m "Add pure triage filter, sort, and search"
```

---

## Task 6: Virtual list windowing

**Files:**
- Create: `src/report/client/virtualList.ts`
- Test: `scripts/report_virtual_list_test.cjs`

**Interfaces:**
- Consumes: nothing.
- Produces: `computeWindow(opts: WindowOpts): WindowResult`, where `WindowOpts = { total: number; rowHeight: number; viewportHeight: number; scrollTop: number; overscan?: number }` and `WindowResult = { startIndex: number; endIndex: number; padTop: number; padBottom: number }`.

Pure maths, so it is testable without a DOM. This is the piece that stops DOM size tracking alert count.

- [ ] **Step 1: Write the failing test**

```javascript
// scripts/report_virtual_list_test.cjs
'use strict';
const assert = require('assert');
const { computeWindow } = require('../out/report/client/virtualList.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

const base = { total: 1508, rowHeight: 40, viewportHeight: 800, scrollTop: 0, overscan: 5 };

console.log('computeWindow');
check('at the top, starts at zero', () => {
    const w = computeWindow(base);
    assert.strictEqual(w.startIndex, 0);
    assert.strictEqual(w.padTop, 0);
});
check('window is bounded regardless of total', () => {
    const w = computeWindow(base);
    assert.ok(w.endIndex - w.startIndex < 40, 'rendered window must stay small');
});
check('1508 rows and 20 rows produce the same window size at the top', () => {
    const big = computeWindow(base);
    const small = computeWindow({ ...base, total: 40 });
    assert.strictEqual(big.endIndex - big.startIndex, small.endIndex - small.startIndex);
});
check('scrolling advances the window and the top pad', () => {
    const w = computeWindow({ ...base, scrollTop: 4000 });
    assert.strictEqual(w.startIndex, 95); // 4000/40 = 100, minus overscan 5
    assert.strictEqual(w.padTop, 95 * 40);
});
check('never runs past the end', () => {
    const w = computeWindow({ ...base, scrollTop: 1508 * 40 });
    assert.strictEqual(w.endIndex, 1508);
    assert.strictEqual(w.padBottom, 0);
});
check('empty list yields an empty window', () => {
    const w = computeWindow({ ...base, total: 0 });
    assert.strictEqual(w.startIndex, 0);
    assert.strictEqual(w.endIndex, 0);
    assert.strictEqual(w.padTop, 0);
    assert.strictEqual(w.padBottom, 0);
});
console.log(`\n${passed} passed`);
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npm run compile-tests && node scripts/report_virtual_list_test.cjs`
Expected: FAIL — `Cannot find module '../out/report/client/virtualList.js'`

- [ ] **Step 3: Write minimal implementation**

```typescript
// src/report/client/virtualList.ts
export interface WindowOpts {
    total: number; rowHeight: number; viewportHeight: number; scrollTop: number; overscan?: number;
}
export interface WindowResult {
    startIndex: number; endIndex: number; padTop: number; padBottom: number;
}

export function computeWindow(opts: WindowOpts): WindowResult {
    const overscan = opts.overscan ?? 5;
    if (opts.total <= 0 || opts.rowHeight <= 0) {
        return { startIndex: 0, endIndex: 0, padTop: 0, padBottom: 0 };
    }
    const visibleCount = Math.ceil(opts.viewportHeight / opts.rowHeight) + overscan * 2;
    const rawStart = Math.floor(opts.scrollTop / opts.rowHeight) - overscan;
    const startIndex = Math.max(0, Math.min(rawStart, Math.max(0, opts.total - visibleCount)));
    const endIndex = Math.min(opts.total, startIndex + visibleCount);
    return {
        startIndex,
        endIndex,
        padTop: startIndex * opts.rowHeight,
        padBottom: (opts.total - endIndex) * opts.rowHeight
    };
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `npm run compile-tests && node scripts/report_virtual_list_test.cjs`
Expected: PASS, `6 passed`

- [ ] **Step 5: Commit**

```bash
git add src/report/client/virtualList.ts scripts/report_virtual_list_test.cjs package.json
git commit -m "Add virtual list windowing"
```

---

## Task 7: Client state

**Files:**
- Create: `src/report/client/state.ts`
- Test: `scripts/report_state_test.cjs`

**Interfaces:**
- Consumes: `TriageQuery` (Task 5).
- Produces: `createState(initial?: Partial<TriageState>)` returning `{ get(): TriageState; setQuery(q: Partial<TriageQuery>): void; setView(v: 'overview' | 'worklist'): void; toggleExpanded(id: string): void; isExpanded(id: string): boolean; subscribe(fn: () => void): void }`, where `TriageState = { query: TriageQuery; expanded: Set<string>; view: 'overview' | 'worklist' }`.

Expansion state lives here keyed by row id, **not** in the DOM — that is what makes virtualisation and `<details>` coexist (spec risk 1).

- [ ] **Step 1: Write the failing test**

```javascript
// scripts/report_state_test.cjs
'use strict';
const assert = require('assert');
const { createState } = require('../out/report/client/state.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

console.log('createState');
check('defaults to the overview with the all filter', () => {
    const s = createState();
    assert.strictEqual(s.get().view, 'overview');
    assert.strictEqual(s.get().query.filter, 'all');
});
check('setQuery merges rather than replaces', () => {
    const s = createState();
    s.setQuery({ search: 'memcpy' });
    s.setQuery({ sort: 'file' });
    assert.strictEqual(s.get().query.search, 'memcpy');
    assert.strictEqual(s.get().query.sort, 'file');
});
check('expansion survives a query change, which is what virtualisation needs', () => {
    const s = createState();
    s.toggleExpanded('row-1');
    s.setQuery({ filter: 'undecided' });
    assert.strictEqual(s.isExpanded('row-1'), true);
});
check('toggle is symmetric', () => {
    const s = createState();
    s.toggleExpanded('row-1');
    s.toggleExpanded('row-1');
    assert.strictEqual(s.isExpanded('row-1'), false);
});
check('subscribers fire on change', () => {
    const s = createState();
    let calls = 0;
    s.subscribe(() => { calls++; });
    s.setQuery({ search: 'x' });
    s.toggleExpanded('row-1');
    assert.strictEqual(calls, 2);
});
console.log(`\n${passed} passed`);
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npm run compile-tests && node scripts/report_state_test.cjs`
Expected: FAIL — `Cannot find module '../out/report/client/state.js'`

- [ ] **Step 3: Write minimal implementation**

```typescript
// src/report/client/state.ts
import { TriageQuery } from './filter';

export interface TriageState {
    query: TriageQuery;
    expanded: Set<string>;
    view: 'overview' | 'worklist';
}

export function createState(initial?: Partial<TriageState>) {
    const state: TriageState = {
        query: { filter: 'all', sort: 'priority', search: '' },
        expanded: new Set<string>(),
        view: 'overview',
        ...initial
    };
    const listeners: Array<() => void> = [];
    const notify = () => { for (const fn of listeners) { fn(); } };

    return {
        get: (): TriageState => state,
        setQuery(q: Partial<TriageQuery>): void { Object.assign(state.query, q); notify(); },
        setView(view: TriageState['view']): void { state.view = view; notify(); },
        toggleExpanded(id: string): void {
            if (state.expanded.has(id)) { state.expanded.delete(id); } else { state.expanded.add(id); }
            notify();
        },
        isExpanded: (id: string): boolean => state.expanded.has(id),
        subscribe(fn: () => void): void { listeners.push(fn); }
    };
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `npm run compile-tests && node scripts/report_state_test.cjs`
Expected: PASS, `5 passed`

- [ ] **Step 5: Commit**

```bash
git add src/report/client/state.ts scripts/report_state_test.cjs package.json
git commit -m "Add client triage state with fingerprint-keyed expansion"
```

---

## Task 8: Overview landing surface

**Files:**
- Create: `src/report/client/overview.ts`
- Test: `scripts/report_overview_test.cjs`

**Interfaces:**
- Consumes: `ReportModel` (Task 1).
- Produces: `renderOverview(model: ReportModel): string`, `overviewDoors(model: ReportModel): Door[]` where `Door = { filter: TriageFilter; label: string; count: number; hint: string }`, `renderUndecidedReasons(model: ReportModel): string`, and `escapeHtml(s: string): string` (reused by Tasks 9 and 10).

Splitting `overviewDoors` out from `renderOverview` keeps the decision logic testable without a DOM.

- [ ] **Step 1: Write the failing test**

```javascript
// scripts/report_overview_test.cjs
'use strict';
const assert = require('assert');
const { renderOverview, overviewDoors, renderUndecidedReasons } = require('../out/report/client/overview.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

const model = {
    title: 'toybox',
    rows: [],
    counts: { 'proved-unsafe': 12, 'proved-safe': 235, 'undecided': 1261, 'not-analysed': 0 },
    coverage: { total: 189, notParsedAtAll: 1, partial: 188, fullyRead: false, files: [] },
    summary: { semgrepCount: 1682, cppcheckStatus: '72 security findings', cppcheckCount: 72,
        cppcheckAdditionalCount: 63, codeqlStatus: 'skipped by user', codeqlCount: 0,
        codeqlAdditionalCount: 0, rankingLabel: 'x', explainerLabel: 'y', scannedFiles: 295 },
    undecidedReasons: [{ reason: "we don't know how much data can be written here", count: 900 }]
};

console.log('overviewDoors');
check('three doors, in triage order', () => {
    const doors = overviewDoors(model);
    assert.deepStrictEqual(doors.map(d => d.filter), ['proved-unsafe', 'proved-safe', 'undecided']);
    assert.deepStrictEqual(doors.map(d => d.count), [12, 235, 1261]);
});

console.log('renderOverview');
check('coverage warning is on the surface, not behind a details element', () => {
    const html = renderOverview(model);
    assert.match(html, /189/);
    assert.match(html, /not fully read/i);
    assert.doesNotMatch(html, /<details[^>]*class="coverage/);
});
check('states plainly that unread is not clean', () => {
    assert.match(renderOverview(model), /not clean/i);
});
check('a fully-read scan shows no warning', () => {
    const clean = { ...model, coverage: { total: 0, notParsedAtAll: 0, partial: 0, fullyRead: true, files: [] } };
    assert.doesNotMatch(renderOverview(clean), /not fully read/i);
});
check('escapes the scan target rather than interpolating it raw', () => {
    const nasty = { ...model, title: '<img src=x onerror=alert(1)>' };
    const html = renderOverview(nasty);
    assert.doesNotMatch(html, /<img src=x/);
    assert.match(html, /&lt;img/);
});

console.log('renderUndecidedReasons');
check('the undecided door opens onto reasons, not a flat list', () => {
    const html = renderUndecidedReasons(model);
    assert.match(html, /how much data can be written/);
    assert.match(html, /900/);
});
check('each reason is itself a filter into the worklist', () => {
    assert.match(renderUndecidedReasons(model), /data-reason=/);
});
check('no undecided alerts renders nothing', () => {
    assert.strictEqual(renderUndecidedReasons({ ...model, undecidedReasons: [] }), '');
});
console.log(`\n${passed} passed`);
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npm run compile-tests && node scripts/report_overview_test.cjs`
Expected: FAIL — `Cannot find module '../out/report/client/overview.js'`

- [ ] **Step 3: Write minimal implementation**

```typescript
// src/report/client/overview.ts
import { ReportModel } from '../model';
import { TriageFilter } from './filter';

export interface Door { filter: TriageFilter; label: string; count: number; hint: string; }

export function escapeHtml(s: string): string {
    return s.replace(/[&<>"']/g, c =>
        ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c] as string));
}

export function overviewDoors(model: ReportModel): Door[] {
    return [
        { filter: 'proved-unsafe', label: 'Proved unsafe', count: model.counts['proved-unsafe'], hint: 'start here' },
        { filter: 'proved-safe', label: 'Proved safe', count: model.counts['proved-safe'], hint: 'ruled out' },
        { filter: 'undecided', label: "Couldn't decide", count: model.counts['undecided'], hint: 'and why' }
    ];
}

function coverageBlock(model: ReportModel): string {
    const c = model.coverage;
    if (c.fullyRead) { return ''; }
    const scanned = model.summary.scannedFiles ?? 0;
    return `<section class="coverage-banner">
        <strong>${c.total} of ${scanned} files were not fully read</strong>
        <p>${c.notParsedAtAll} couldn't be parsed at all &middot; ${c.partial} partially.
           These are not clean results &mdash; they're unread.</p>
        <button class="coverage-list" data-action="show-coverage">See the list</button>
    </section>`;
}

/**
 * The "Couldn't decide" door's destination. The largest number in the report
 * becomes a map of where sound analysis runs out, rather than a flat pile.
 */
export function renderUndecidedReasons(model: ReportModel): string {
    if (model.undecidedReasons.length === 0) { return ''; }
    const items = model.undecidedReasons.map(r => `
        <li><button class="reason" data-reason="${escapeHtml(r.reason)}">
            <span class="reason-count">${r.count.toLocaleString()}</span>
            <span class="reason-text">${escapeHtml(r.reason)}</span>
        </button></li>`).join('');
    return `<section class="undecided-reasons">
        <h2>Why we couldn't decide</h2>
        <ul>${items}</ul>
    </section>`;
}

export function renderOverview(model: ReportModel): string {
    const s = model.summary;
    const doors = overviewDoors(model).map(d => `
        <button class="door" data-filter="${d.filter}">
            <span class="door-count">${d.count.toLocaleString()}</span>
            <span class="door-label">${escapeHtml(d.label)}</span>
            <span class="door-hint">${escapeHtml(d.hint)} &rarr;</span>
        </button>`).join('');

    return `<section class="overview">
        <h1>VulsDetector &mdash; ${escapeHtml(model.title)}</h1>
        <p class="overview-line">${s.scannedFiles ?? 0} files scanned &middot;
           ${model.rows.length.toLocaleString()} alerts &middot; nothing hidden</p>
        <div class="doors">${doors}</div>
        ${coverageBlock(model)}
        <p class="scanner-line">Semgrep ${s.semgrepCount} raw &middot;
           Cppcheck ${escapeHtml(s.cppcheckStatus)} &middot; CodeQL ${escapeHtml(s.codeqlStatus)}</p>
    </section>`;
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `npm run compile-tests && node scripts/report_overview_test.cjs`
Expected: PASS, `8 passed`

- [ ] **Step 5: Commit**

```bash
git add src/report/client/overview.ts scripts/report_overview_test.cjs package.json
git commit -m "Add overview landing surface with three doors and surfaced coverage"
```

---

## Task 9: Three-layer finding card

**Files:**
- Create: `src/report/client/findingCard.ts`
- Test: `scripts/report_finding_card_test.cjs`

**Interfaces:**
- Consumes: `RowModel`, `DetailModel` (Task 1); `describeOutcome` (Task 2); `escapeHtml` (Task 8).
- Produces: `renderCardLayer1(row: RowModel): string`, `renderCardLayers23(detail: DetailModel): string`.

- [ ] **Step 1: Write the failing test**

```javascript
// scripts/report_finding_card_test.cjs
'use strict';
const assert = require('assert');
const { renderCardLayer1, renderCardLayers23 } = require('../out/report/client/findingCard.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

const row = { id: 'r1', file: 'lib/xwrap.c', startLine: 212, endLine: 212, functionName: 'xstrndup',
    cwe: 'CWE-787', ruleId: 'rules.write', engine: 'semgrep', status: 'proved-unsafe',
    headline: 'Writes up to 64 bytes into a 32-byte buffer.', priorityScore: 9, inChangedLines: false };

const detail = { id: 'r1', sourceCode: 'char b[32];', codeStartLine: 210,
    evidence: [{ text: 'buffer is 32 bytes', file: 'lib/xwrap.c', line: 210 }],
    technical: [{ key: 'outcome', value: 'violation-supported' }, { key: 'ruleId', value: 'rules.write' }] };

console.log('layer 1');
check('shows plain label, not the internal outcome string', () => {
    const html = renderCardLayer1(row);
    assert.match(html, /Proved unsafe/);
    assert.doesNotMatch(html, /violation-supported/);
});
check('shows location and headline', () => {
    const html = renderCardLayer1(row);
    assert.match(html, /lib\/xwrap\.c/);
    assert.match(html, /212/);
    assert.match(html, /32-byte buffer/);
});
check('escapes a hostile headline', () => {
    const html = renderCardLayer1({ ...row, headline: '<script>x</script>' });
    assert.doesNotMatch(html, /<script>x/);
});

console.log('layers 2 and 3');
check('layer 3 preserves the internal outcome verbatim', () => {
    const html = renderCardLayers23(detail);
    assert.match(html, /violation-supported/);
});
check('layer 2 links evidence to its source line', () => {
    const html = renderCardLayers23(detail);
    assert.match(html, /buffer is 32 bytes/);
    assert.match(html, /210/);
});
check('both layers are present so detail is at most two clicks away', () => {
    const html = renderCardLayers23(detail);
    assert.match(html, /data-layer="2"/);
    assert.match(html, /data-layer="3"/);
});
console.log(`\n${passed} passed`);
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npm run compile-tests && node scripts/report_finding_card_test.cjs`
Expected: FAIL — `Cannot find module '../out/report/client/findingCard.js'`

- [ ] **Step 3: Write minimal implementation**

```typescript
// src/report/client/findingCard.ts
import { RowModel, DetailModel, RowStatus } from '../model';
import { escapeHtml } from './overview';

const STATUS_LABEL: Record<RowStatus, string> = {
    'proved-unsafe': 'Proved unsafe',
    'proved-safe': 'Proved safe',
    'undecided': "Couldn't decide",
    'not-analysed': "Couldn't analyse"
};

export function renderCardLayer1(row: RowModel): string {
    const where = `${escapeHtml(row.file)}:${row.startLine}`;
    const fn = row.functionName ? ` &middot; <code>${escapeHtml(row.functionName)}()</code>` : '';
    const why = row.status === 'undecided' && row.undecidedReason
        ? `<p class="card-why">${escapeHtml(row.undecidedReason)}</p>` : '';
    return `<article class="card status-${row.status}" data-id="${escapeHtml(row.id)}">
        <header>
            <span class="pill pill-${row.status}">${escapeHtml(STATUS_LABEL[row.status])}</span>
            <code class="card-where">${where}</code>${fn}
            <span class="card-cwe">${escapeHtml(row.cwe)}</span>
        </header>
        <p class="card-headline">${escapeHtml(row.headline)}</p>
        ${why}
        <button class="card-expand" data-action="expand" data-id="${escapeHtml(row.id)}">Show the evidence</button>
    </article>`;
}

export function renderCardLayers23(detail: DetailModel): string {
    const evidence = detail.evidence.map(e => {
        const loc = e.file && e.line ? ` <code>${escapeHtml(e.file)}:${e.line}</code>` : '';
        return `<li>${escapeHtml(e.text)}${loc}</li>`;
    }).join('');
    const technical = detail.technical
        .map(t => `<div><span class="tk">${escapeHtml(t.key)}</span>: <code>${escapeHtml(t.value)}</code></div>`)
        .join('');
    return `<div class="card-detail">
        <section data-layer="2">
            <h4>What we know</h4>
            <ul class="evidence">${evidence}</ul>
            <pre class="source">${escapeHtml(detail.sourceCode)}</pre>
        </section>
        <details data-layer="3">
            <summary>Technical detail</summary>
            <div class="technical">${technical}</div>
        </details>
    </div>`;
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `npm run compile-tests && node scripts/report_finding_card_test.cjs`
Expected: PASS, `6 passed`

- [ ] **Step 5: Commit**

```bash
git add src/report/client/findingCard.ts scripts/report_finding_card_test.cjs package.json
git commit -m "Add three-layer finding card"
```

---

## Task 10: Worklist with virtualisation

**Files:**
- Create: `src/report/client/worklist.ts`
- Modify: `src/report/client/main.ts`
- Test: `scripts/report_worklist_test.cjs`

**Interfaces:**
- Consumes: `computeWindow` (Task 6), `applyTriage` (Task 5), `renderCardLayer1` (Task 9), state (Task 7).
- Produces: `renderWorklist(rows: RowModel[], win: WindowResult): string` and `groupByCluster(rows: RowModel[]): Group[]` where `Group = { clusterId?: string; rows: RowModel[] }`.

Clustering is applied **within the rendered window**, not across the whole
list. Grouping across the full 1,508 would require measuring every row's height
before windowing, which defeats virtualisation. A cluster spanning a window
boundary renders as two adjacent accordions — acceptable, and the alternative
costs the performance this task exists to deliver.

- [ ] **Step 1: Write the failing test**

```javascript
// scripts/report_worklist_test.cjs
'use strict';
const assert = require('assert');
const { renderWorklist, groupByCluster } = require('../out/report/client/worklist.js');
const { computeWindow } = require('../out/report/client/virtualList.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

const rows = Array.from({ length: 1508 }, (_, i) => ({
    id: `r${i}`, file: `f${i}.c`, startLine: i, endLine: i, functionName: 'fn',
    cwe: 'CWE-787', ruleId: 'r', engine: 'semgrep', status: 'undecided',
    headline: `finding ${i}`, priorityScore: i, inChangedLines: false
}));

console.log('renderWorklist');
check('renders only the window, not all 1508 rows', () => {
    const win = computeWindow({ total: rows.length, rowHeight: 40, viewportHeight: 800, scrollTop: 0 });
    const html = renderWorklist(rows, win);
    const cards = (html.match(/class="card /g) || []).length;
    assert.ok(cards < 40, `expected a small window, rendered ${cards}`);
    assert.ok(cards > 0, 'expected at least one card');
});
check('DOM size does not grow with total alert count', () => {
    const smallWin = computeWindow({ total: 40, rowHeight: 40, viewportHeight: 800, scrollTop: 0 });
    const bigWin = computeWindow({ total: 1508, rowHeight: 40, viewportHeight: 800, scrollTop: 0 });
    const small = (renderWorklist(rows.slice(0, 40), smallWin).match(/class="card /g) || []).length;
    const big = (renderWorklist(rows, bigWin).match(/class="card /g) || []).length;
    assert.strictEqual(small, big);
});
check('spacers preserve total scroll height', () => {
    const win = computeWindow({ total: rows.length, rowHeight: 40, viewportHeight: 800, scrollTop: 4000 });
    const html = renderWorklist(rows, win);
    assert.match(html, new RegExp(`height:\\s*${win.padTop}px`));
    assert.match(html, new RegExp(`height:\\s*${win.padBottom}px`));
});
check('empty result set renders the no-results message', () => {
    const win = computeWindow({ total: 0, rowHeight: 40, viewportHeight: 800, scrollTop: 0 });
    assert.match(renderWorklist([], win), /no findings match/i);
});

console.log('groupByCluster');
check('rows sharing a cluster id collapse into one group', () => {
    const clustered = [
        { ...rows[0], id: 'a', clusterId: 'c1' },
        { ...rows[1], id: 'b', clusterId: 'c1' },
        { ...rows[2], id: 'c', clusterId: 'c2' }
    ];
    const groups = groupByCluster(clustered);
    assert.strictEqual(groups.length, 2);
    assert.strictEqual(groups[0].rows.length, 2);
});
check('rows without a cluster id stay individual', () => {
    const loose = [{ ...rows[0], id: 'a' }, { ...rows[1], id: 'b' }];
    assert.strictEqual(groupByCluster(loose).length, 2);
});
check('a multi-row cluster renders as an accordion, a single row does not', () => {
    const win = computeWindow({ total: 3, rowHeight: 40, viewportHeight: 800, scrollTop: 0 });
    const clustered = [
        { ...rows[0], id: 'a', clusterId: 'c1' },
        { ...rows[1], id: 'b', clusterId: 'c1' },
        { ...rows[2], id: 'c' }
    ];
    const html = renderWorklist(clustered, win);
    assert.strictEqual((html.match(/<details class="cluster-group"/g) || []).length, 1);
});
console.log(`\n${passed} passed`);
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npm run compile-tests && node scripts/report_worklist_test.cjs`
Expected: FAIL — `Cannot find module '../out/report/client/worklist.js'`

- [ ] **Step 3: Write minimal implementation**

```typescript
// src/report/client/worklist.ts
import { RowModel } from '../model';
import { WindowResult } from './virtualList';
import { renderCardLayer1 } from './findingCard';
import { escapeHtml } from './overview';

export interface Group { clusterId?: string; rows: RowModel[]; }

/** Groups adjacent rows sharing a cluster id. Order is preserved. */
export function groupByCluster(rows: RowModel[]): Group[] {
    const groups: Group[] = [];
    for (const row of rows) {
        const last = groups[groups.length - 1];
        if (row.clusterId && last && last.clusterId === row.clusterId) {
            last.rows.push(row);
        } else {
            groups.push({ clusterId: row.clusterId, rows: [row] });
        }
    }
    return groups;
}

function renderGroup(group: Group): string {
    // A one-finding "cluster" is just that finding — no accordion around it.
    if (group.rows.length < 2) { return renderCardLayer1(group.rows[0]); }
    const head = group.rows[0];
    const cards = group.rows.map(renderCardLayer1).join('');
    return `<details class="cluster-group" data-cluster="${escapeHtml(group.clusterId || '')}">
        <summary>
            <span class="cg-count">${group.rows.length}&times;</span>
            <span class="cg-title">${escapeHtml(head.functionName || head.file)}
                <small>${escapeHtml(head.file)}</small></span>
        </summary>
        <div class="cg-body">${cards}</div>
    </details>`;
}

export function renderWorklist(rows: RowModel[], win: WindowResult): string {
    if (rows.length === 0) {
        return `<div class="no-results">No findings match the current filter.</div>`;
    }
    const windowed = rows.slice(win.startIndex, win.endIndex);
    const body = groupByCluster(windowed).map(renderGroup).join('');
    return `<div class="worklist">
        <div class="spacer" style="height: ${win.padTop}px"></div>
        ${body}
        <div class="spacer" style="height: ${win.padBottom}px"></div>
    </div>`;
}
```

Wire it into `main.ts`, replacing the placeholder `render()`:

```typescript
import { createState } from './state';
import { applyTriage } from './filter';
import { computeWindow } from './virtualList';
import { renderOverview } from './overview';
import { renderWorklist } from './worklist';

const state = createState();
const ROW_HEIGHT = 40;

/** Resolved once at module scope so the scroll listener has a stable target. */
const root = document.getElementById('root') as HTMLElement | null;

function render(): void {
    if (!root || !model) { return; }
    if (state.get().view === 'overview') {
        root.innerHTML = renderOverview(model);
        return;
    }
    const rows = applyTriage(model.rows, state.get().query);
    const win = computeWindow({
        total: rows.length, rowHeight: ROW_HEIGHT,
        viewportHeight: root.clientHeight || 800, scrollTop: root.scrollTop
    });
    root.innerHTML = renderWorklist(rows, win);
}

state.subscribe(render);
root?.addEventListener('scroll', render, { passive: true });
```

- [ ] **Step 4: Run test to verify it passes**

Run: `npm run compile-tests && node scripts/report_worklist_test.cjs && npm run compile`
Expected: PASS, `7 passed`, and a clean build.

- [ ] **Step 5: Commit**

```bash
git add src/report/client/worklist.ts src/report/client/main.ts scripts/report_worklist_test.cjs package.json
git commit -m "Add virtualised worklist rendering"
```

---

## Task 11: Host panel and detail protocol

**Files:**
- Create: `src/report/host/reportPanel.ts`
- Modify: `src/extension.ts` (call sites at lines 8088, 8289, 8550, 8624)
- Test: `scripts/report_panel_host_test.cjs`

**Interfaces:**
- Consumes: `buildReportModel`, `buildDetailModel` (Task 3).
- Produces: `createReportPanel(deps: ReportPanelDeps): ReportPanelHandle` and `handleClientMessage(msg, ctx): HostReply | undefined`.

`handleClientMessage` is separated from the `vscode` panel object precisely so it can be tested without VS Code.

- [ ] **Step 1: Write the failing test**

```javascript
// scripts/report_panel_host_test.cjs
'use strict';
const assert = require('assert');
const { handleClientMessage } = require('../out/report/host/reportPanel.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

const findings = [{ file: 'a.c', startLine: 1, endLine: 1, cwe: 'CWE-787', ruleId: 'r1',
    engine: 'semgrep', fingerprint: 'fp1', code: 'char b[32];',
    evidenceContract: { outcome: 'violation-supported', missingEvidence: [] } }];
const ctx = { findings, model: { rows: [{ id: 'fp1' }] } };

console.log('handleClientMessage');
check('ready request replies with the full model', () => {
    const reply = handleClientMessage({ type: 'report/ready' }, ctx);
    assert.strictEqual(reply.type, 'report/model');
    assert.ok(reply.model);
});
check('detail request replies with only that row detail', () => {
    const reply = handleClientMessage({ type: 'report/detail', id: 'fp1' }, ctx);
    assert.strictEqual(reply.type, 'report/detail');
    assert.strictEqual(reply.detail.id, 'fp1');
    assert.match(reply.detail.sourceCode, /char b\[32\]/);
});
check('unknown id yields no reply rather than throwing', () => {
    assert.strictEqual(handleClientMessage({ type: 'report/detail', id: 'nope' }, ctx), undefined);
});
check('unknown message type yields no reply', () => {
    assert.strictEqual(handleClientMessage({ type: 'nonsense' }, ctx), undefined);
});
console.log(`\n${passed} passed`);
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npm run compile-tests && node scripts/report_panel_host_test.cjs`
Expected: FAIL — `Cannot find module '../out/report/host/reportPanel.js'`

- [ ] **Step 3: Write minimal implementation**

```typescript
// src/report/host/reportPanel.ts
import { ReportModel, DetailModel } from '../model';
import { ViewModelFinding, buildDetailModel } from '../reportViewModel';

export interface HostContext { findings: ViewModelFinding[]; model: ReportModel; }
export type HostReply =
    | { type: 'report/model'; model: ReportModel }
    | { type: 'report/detail'; detail: DetailModel };

function idOf(f: ViewModelFinding): string {
    return f.fingerprint || `${f.file}:${f.startLine}:${f.ruleId}`;
}

export function handleClientMessage(msg: { type: string; id?: string }, ctx: HostContext): HostReply | undefined {
    if (msg.type === 'report/ready') { return { type: 'report/model', model: ctx.model }; }
    if (msg.type === 'report/detail' && msg.id) {
        const finding = ctx.findings.find(f => idOf(f) === msg.id);
        if (!finding) { return undefined; }
        return { type: 'report/detail', detail: buildDetailModel(finding) };
    }
    return undefined;
}
```

Add the HTML shell in the same file. The CSP line is copied verbatim from the
current `getWebviewContent` (extension.ts:6443) — do not weaken it:

```typescript
export function reportShellHtml(scriptUri: string, styleUri: string, nonce: string): string {
    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}';">
<title>VulsDetector Results</title>
<link rel="stylesheet" href="${styleUri}" nonce="${nonce}">
</head>
<body>
<div id="root"></div>
<script nonce="${nonce}" src="${scriptUri}"></script>
</body>
</html>`;
}
```

`scriptUri` comes from `panel.webview.asWebviewUri(vscode.Uri.joinPath(context.extensionUri, 'dist', 'reportClient.js'))`.

Then wire the flag. In `extension.ts`, at each of the four call sites, replace `panel.webview.html = getWebviewContent(...)` with:

```typescript
if (config.get<boolean>('useNewReportPanel', false)) {
    mountNewReportPanel(panel, context, allFindings, summary, title);
} else {
    panel.webview.html = getWebviewContent(allFindings, summary, scope);
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `npm run compile-tests && node scripts/report_panel_host_test.cjs && npm run check-types`
Expected: PASS, `4 passed`, and clean types.

- [ ] **Step 5: Commit**

```bash
git add src/report/host/reportPanel.ts src/extension.ts scripts/report_panel_host_test.cjs package.json
git commit -m "Add report panel host and detail protocol behind the flag"
```

---

## Task 12: Parity, cutover, and removal of the legacy renderer

**Files:**
- Modify: `src/extension.ts` (delete `getWebviewContent`, `renderFindingCard`, `renderSummaryBreakdown`, `renderCoverageWarning`, `renderTriageToolbar`, `renderWorklist`)
- Delete: `scripts/report_panel_filter_test.cjs`
- Modify: `package.json` (`useNewReportPanel` default → `true`)
- Test: `scripts/report_parity_test.cjs`

**Interfaces:**
- Consumes: everything from Tasks 1–11.
- Produces: no new interfaces. This task removes code.

**Parity checklist — every item must pass before the flag flips:** every filter and sort, cluster accordions, export, explain, deep-analysis and sanitizer buttons, patch application, coverage warning.

- [ ] **Step 1: Write the failing parity test**

```javascript
// scripts/report_parity_test.cjs
'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

const ext = fs.readFileSync(path.join(__dirname, '..', 'src', 'extension.ts'), 'utf8');
const pkg = require('../package.json');

console.log('cutover');
check('the new panel is the default', () => {
    assert.strictEqual(
        pkg.contributes.configuration.properties['vulsdetector.useNewReportPanel'].default, true);
});
check('the legacy renderer is gone', () => {
    for (const fn of ['function getWebviewContent', 'function renderFindingCard',
                      'function renderSummaryBreakdown', 'function renderTriageToolbar']) {
        assert.ok(!ext.includes(fn), `${fn} must be removed`);
    }
});
check('extension.ts shed the rendering bulk', () => {
    const lines = ext.split('\n').length;
    assert.ok(lines < 8600, `expected under 8600 lines after removal, got ${lines}`);
});
check('the client bundle ships in the package', () => {
    const ignore = fs.readFileSync(path.join(__dirname, '..', '.vscodeignore'), 'utf8');
    assert.doesNotMatch(ignore, /^dist\/reportClient\.js$/m);
});
console.log(`\n${passed} passed`);
```

- [ ] **Step 2: Run test to verify it fails**

Run: `node scripts/report_parity_test.cjs`
Expected: FAIL — default is still `false` and `getWebviewContent` still exists.

- [ ] **Step 3: Work the parity checklist, then cut over**

Walk each checklist item against a real scan with the flag on, then:
1. Delete the six legacy render functions from `extension.ts`.
2. Remove the `if (useNewReportPanel)` branches, calling `mountNewReportPanel` unconditionally.
3. Set the setting default to `true`.
4. Delete `scripts/report_panel_filter_test.cjs` — Task 5's `report_filter_test.cjs` covers its cases directly, without source-offset slicing.
5. Remove its `report-panel:test` npm script.

- [ ] **Step 4: Run the full suite**

```bash
npm run compile
node scripts/report_parity_test.cjs
npm run corpus:test && npm run adjudication:test && npm run ranking:test
npm run integration:fast
npm run package:vsix && npm run package:vsix:smoke
```

Expected: all pass. The VSIX smoke test is what proves `dist/reportClient.js` actually ships.

- [ ] **Step 5: Commit**

```bash
git add -A src/ scripts/ package.json .vscodeignore
git commit -m "Make the rebuilt report panel the default and remove the legacy renderer"
```

---

## Deferred (explicitly out of scope)

Keyboard-driven triage flow and triage state persisted across scans. Both become tractable once the view model exists. Neither is required for the demo, and both are the first things to cut if this starts eating writeup time.
