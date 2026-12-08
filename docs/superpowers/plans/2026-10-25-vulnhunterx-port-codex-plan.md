# VulnHunterX-to-VulsDetector Symbolic & Infrastructure Port Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Port every sound, deterministic, and infrastructure-hardening mechanism from `vinsoc-cyber/VulnHunterX` (`#118` sink-anchor verification, `#119` consequence-gated `CWE-467` `sizeof`-on-pointer proof, `#122` pre-analysis `VerificationCase` deduplication, `P2a/P2b` evidence admissibility & index exhaustiveness guards, `P3c` cross-family applicability handoff, `free_sites`/`field_writes` indexing, custom C/C++ CodeQL queries, and `KeyPool` 429 cooldown rotation) into VulsDetector while strictly preserving 0 unsafe refutations and keeping the LLM out of Job 2's decisive path.

**Architecture:** VulsDetector's two-job split (`Job 1 FIND` = Semgrep/Cppcheck/CodeQL; `Job 2 JUDGE` = deterministic symbolic `evidenceContract.ts`) remains untouched in authority: where VulnHunterX uses an LLM to populate `fact_slots` inside `policy/closure.py`, VulsDetector resolves those slots deterministically from C/C++ source and `DeclarationIndex`. Every new module is pure, zero-VS-Code-runtime-import TypeScript under `vulsdetector-extension/vulsdetector/src/` tested via CommonJS scripts in `vulsdetector-extension/vulsdetector/scripts/*_test.cjs` and gated by `scripts/abstention_guard.cjs` and `scripts/soundness_audit.cjs`.

**Tech Stack:** TypeScript 5.5 (`tsc -p . --outDir out`), Node.js CommonJS test scripts (`assert`), Semgrep, Cppcheck, CodeQL CLI, VS Code Extension API (`^1.85.0`).

**Spec:** Derived from comparative audit of `vinsoc-cyber/VulnHunterX` (`commit f2edc15`) against [`FINDINGS.md`](D:/FYP/FINDINGS.md), [`CYCLE10_PLAN.md`](D:/FYP/CYCLE10_PLAN.md), [`CYCLE11_PLAN.md`](D:/FYP/CYCLE11_PLAN.md), [`CYCLE12_PLAN.md`](D:/FYP/CYCLE12_PLAN.md), and [`RELATED_WORK_LLM_STATIC.md`](D:/FYP/RELATED_WORK_LLM_STATIC.md).

## Global Constraints

- **Zero Silent Suppression:** Never hide, drop, or pre-filter scanner findings. `VerificationCase` deduplication shares verification work across identical observations and stamps the result back onto every member finding.
- **No LLM in Job 2:** The LLM never populates slots or decides `violation-supported` / `bounded-safety-evidenced`. All slot resolution in `pointerSizeofProof.ts`, `sinkAnchor.ts`, and `packApplicability.ts` is 100% deterministic.
- **Abstention Guard Compliance:** Every abstention in `src/evidenceContract.ts` MUST go through `AbstentionCollector.record(band, text, subject)` (`'not-read' | 'no-static-bound' | 'nothing-established' | 'out-of-scope'`). Any resolver object literal with a `reason:` property MUST carry a `band:` property within 3 lines (`scripts/abstention_guard.cjs`).
- **Soundness Gate:** `npm run accuracy:gate` and `npm run soundness:audit` must hold at **0 unsafe refutations**, **1.00 / 1.00** violation/safety precision on the reviewed corpus, and **0** base/recall regressions.
- **Explicit Declines Respected:** Do NOT implement LLM multi-turn slot-filling (`FINDINGS.md` §10 declined at `0.133–0.400` agreement), `CWE-22` path-traversal refutation (`FINDINGS.md` §9 proved 54/90 unseen alerts are genuinely user-controlled), or lexical C/C++ test-only caller suppression (`VulnHunterX` `#162` explicitly abstains on C/C++).
- **Working Directory:** All shell commands run inside `D:/FYP/vulsdetector-extension/vulsdetector` unless stated otherwise. Prefix verbose CLI invocations with `rtk` where available.

---

## File Structure & Responsibility Map

| File | Action | Responsibility |
|---|---|---|
| `scripts/vulnhunterx_port_sizing_probe.cjs` | Create | Counts target populations on frozen unseen scan (`v46`) and reviewed corpus before/after implementation |
| `src/findingTypes.ts` | Modify | Add optional `sinkSnippet?: string`, `startColumn?: number`, `endColumn?: number`, `anchorResolution?: SinkAnchorResolution`, `verificationCaseId?: string` to `Finding` |
| `src/sarifMapping.ts` | Modify | Retain `region.snippet.text`, `region.startColumn`, `region.endColumn` in Semgrep, Cppcheck, and CodeQL SARIF mappers |
| `src/sinkAnchor.ts` | Create | Deterministic sink-anchor verifier (`exact`, `reanchored_unique`, `located_unverified`, `ambiguous`, `absent`) ported from VulnHunterX `#118` |
| `scripts/sink_anchor_test.cjs` | Create | Unit & SARIF round-trip tests for `sinkAnchor.ts` and `sarifMapping.ts` |
| `src/verificationCase.ts` | Create | Pre-analysis `VerificationCase` grouping for exact-duplicate observations ported from VulnHunterX `#122` |
| `scripts/verification_case_test.cjs` | Create | Unit tests for `caseKey` and `buildVerificationCases` |
| `src/evidenceAdmissibility.ts` | Create | Typed `EvidenceScope`, `EvidenceLookupStatus`, and `AdmissibilityProfile` (`LOCAL_POSITIVE`, `CONCRETE_PATH`, `LOCAL_OR_EXHAUSTIVE`, `COMPLETE_REPO_ABSENCE`) ported from VulnHunterX `P2a/P2b` |
| `scripts/evidence_admissibility_test.cjs` | Create | Unit tests proving `incomplete_index` and open-world lookups fail closed |
| `src/pointerSizeofProof.ts` | Create | Deterministic 3-slot `CWE-467` (`sizeof`-on-pointer) proof (`sink_binding`, `size_consequence`, `size_correctness`) ported from VulnHunterX `#119` |
| `scripts/pointer_sizeof_proof_test.cjs` | Create | Positive, negative, and mutation-perturbation tests for `pointerSizeofProof.ts` |
| `src/packApplicability.ts` | Create | Cross-family applicability pre-check (`applicable`, `not_applicable`, `unresolved`) ported from VulnHunterX `P3c` (`handoff.py`) |
| `scripts/pack_applicability_test.cjs` | Create | Unit tests ensuring a mis-tagged rule never produces a cross-family false refutation |
| `src/declarationIndex.ts` | Modify | Add `FreeSiteRecord` and `FieldWriteRecord` lexical indexing (ported from VulnHunterX `free_sites.ql` and `field_writes.ql`) |
| `scripts/free_and_field_index_test.cjs` | Create | Unit tests for repository-wide `free_sites` and `field_writes` indexing |
| `src/evidenceContract.ts` | Modify | Wire `resolveSinkAnchor`, `classifyPackApplicability`, `pointerSizeofProof`, and `isAdmissibleForRefutation` into `buildVulnerabilityEvidenceContract` |
| `src/keyPool.ts` | Create | Thread/async-safe round-robin API key pool with HTTP `429` `Retry-After` parking and SHA-256 state persistence ported from VulnHunterX `key_pool.py` |
| `src/llmProviders.ts` | Modify | Integrate `KeyPool` helper functions for multi-key Groq/Gemini rotation |
| `scripts/key_pool_test.cjs` | Create | Unit tests for round-robin rotation, `429` parking, earliest-available fallback, and hashed disk persistence |
| `D:/FYP/RELATED_WORK_LLM_STATIC.md` | Modify | Add formal comparative section on `vinsoc-cyber/VulnHunterX` |

---

### Task 1: Sizing Probe on Frozen Unseen & Reviewed Corpora

**Files:**
- Create: `D:/FYP/vulsdetector-extension/vulsdetector/scripts/vulnhunterx_port_sizing_probe.cjs`

**Interfaces:**
- Consumes: `evaluation/results/external-repository-scan-unseen-c-v46.json`, `evaluation/results/reviewed-alert-ranking.context-on.json`
- Produces: Console and JSON summary of target populations (`cwe467Count`, `duplicateSinkGroupCount`, `lifetimeAlertCount`, `misalignedOrMissingSnippetCount`)

- [ ] **Step 1: Write the sizing probe script**

```javascript
// D:/FYP/vulsdetector-extension/vulsdetector/scripts/vulnhunterx_port_sizing_probe.cjs
'use strict';
const fs = require('fs');
const path = require('path');
const assert = require('assert');

function loadJsonIfPresent(relPath) {
  const full = path.join(__dirname, '..', relPath);
  if (!fs.existsSync(full)) {
    return null;
  }
  return JSON.parse(fs.readFileSync(full, 'utf8'));
}

function summarizeFindings(findings) {
  const cwe467 = findings.filter(f =>
    String(f.cwe || '').toUpperCase() === 'CWE-467' ||
    /sizeof.*pointer|suspicious-sizeof|pointer-sizeof/i.test(`${f.ruleId || ''} ${f.message || ''} ${f.findingCode || ''}`)
  );
  const lifetime = findings.filter(f =>
    ['CWE-415', 'CWE-416'].includes(String(f.cwe || '').toUpperCase()) ||
    /double-free|use-after-free/i.test(String(f.ruleId || ''))
  );
  const missingSnippet = findings.filter(f => !String(f.findingCode || '').trim());

  const byCaseKey = new Map();
  for (const f of findings) {
    const snippet = String(f.findingCode || '').trim().replace(/\s+/g, ' ');
    if (!snippet) { continue; }
    const key = `${String(f.file || '').toLowerCase()}|${f.startLine}|${snippet}|${f.ruleId}`;
    byCaseKey.set(key, (byCaseKey.get(key) || 0) + 1);
  }
  let duplicateGroups = 0;
  let duplicateExtraObservations = 0;
  for (const count of byCaseKey.values()) {
    if (count > 1) {
      duplicateGroups++;
      duplicateExtraObservations += (count - 1);
    }
  }

  return {
    total: findings.length,
    cwe467Count: cwe467.length,
    lifetimeAlertCount: lifetime.length,
    missingSnippetCount: missingSnippet.length,
    duplicateGroups,
    duplicateExtraObservations
  };
}

function main() {
  const unseenDoc = loadJsonIfPresent('evaluation/results/external-repository-scan-unseen-c-v46.json');
  const reviewedDoc = loadJsonIfPresent('evaluation/results/reviewed-alert-ranking.context-on.json');

  const unseenFindings = unseenDoc?.findings || unseenDoc?.results || [];
  const reviewedFindings = reviewedDoc?.findings || reviewedDoc?.records || reviewedDoc?.alerts || [];

  const summary = {
    unseenV46: summarizeFindings(Array.isArray(unseenFindings) ? unseenFindings : []),
    reviewedCorpus: summarizeFindings(Array.isArray(reviewedFindings) ? reviewedFindings : [])
  };

  assert.strictEqual(typeof summary.unseenV46.total, 'number');
  assert.strictEqual(typeof summary.reviewedCorpus.total, 'number');
  console.log('VulnHunterX port sizing probe:', JSON.stringify(summary, null, 2));
}

if (require.main === module) {
  main();
}

module.exports = { summarizeFindings };
```

- [ ] **Step 2: Run the sizing probe to record baseline numbers**

Run: `rtk node scripts/vulnhunterx_port_sizing_probe.cjs`
Expected: PASS with printed JSON object containing `unseenV46` and `reviewedCorpus` counts.

- [ ] **Step 3: Commit**

```bash
git add scripts/vulnhunterx_port_sizing_probe.cjs
git commit -m "chore(probe): add VulnHunterX port population sizing probe"
```

---

### Task 2: Deterministic Sink-Anchor Verification & SARIF Snippet Retention (`#118`)

**Files:**
- Modify: `D:/FYP/vulsdetector-extension/vulsdetector/src/findingTypes.ts:14-73`
- Modify: `D:/FYP/vulsdetector-extension/vulsdetector/src/sarifMapping.ts:47-144,219-245`
- Create: `D:/FYP/vulsdetector-extension/vulsdetector/src/sinkAnchor.ts`
- Test: `D:/FYP/vulsdetector-extension/vulsdetector/scripts/sink_anchor_test.cjs`

**Interfaces:**
- Produces in `src/sinkAnchor.ts`:
  ```ts
  export type SinkAnchorStatus = 'exact' | 'reanchored_unique' | 'located_unverified' | 'ambiguous' | 'absent';
  export interface SinkAnchorResolution {
      reportedLine: number;
      analysisLine: number;
      status: SinkAnchorStatus;
      detail?: string;
  }
  export const STRUCTURAL_ABSTAIN_ANCHOR_STATUSES: ReadonlySet<SinkAnchorStatus>;
  export function resolveSinkAnchor(reportedLine: number, sinkSnippet: string | undefined, fileText: string | undefined): SinkAnchorResolution;
  ```

- [ ] **Step 1: Write the failing test in `scripts/sink_anchor_test.cjs`**

```javascript
// D:/FYP/vulsdetector-extension/vulsdetector/scripts/sink_anchor_test.cjs
'use strict';
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  resolveSinkAnchor,
  STRUCTURAL_ABSTAIN_ANCHOR_STATUSES
} = require('../out/sinkAnchor.js');
const {
  mapSemgrepResults,
  mapCppcheckSarifPure,
  parseCodeQLSarifPure
} = require('../out/sarifMapping.js');

// 1. Exact line match
{
  const src = ['void f(char *p) {', '  int x = 1;', '  free(p);', '}'].join('\n');
  const res = resolveSinkAnchor(3, 'free(p);', src);
  assert.strictEqual(res.status, 'exact');
  assert.strictEqual(res.analysisLine, 3);
  assert.strictEqual(STRUCTURAL_ABSTAIN_ANCHOR_STATUSES.has(res.status), false);
}

// 2. Unique re-anchored match when lines shifted
{
  const src = ['void f(char *p) {', '  // added comment', '  int x = 1;', '  free(p);', '}'].join('\n');
  const res = resolveSinkAnchor(3, 'free(p);', src);
  assert.strictEqual(res.status, 'reanchored_unique');
  assert.strictEqual(res.reportedLine, 3);
  assert.strictEqual(res.analysisLine, 4);
}

// 3. Ambiguous when construct appears on multiple lines and neither is reportedLine
{
  const src = ['void f(char *p) {', '  free(p);', '  int x = 1;', '  free(p);', '}'].join('\n');
  const res = resolveSinkAnchor(3, 'free(p);', src);
  assert.strictEqual(res.status, 'ambiguous');
  assert.strictEqual(STRUCTURAL_ABSTAIN_ANCHOR_STATUSES.has(res.status), true);
}

// 4. Absent when construct no longer exists in file
{
  const src = ['void f(char *p) {', '  int x = 1;', '}'].join('\n');
  const res = resolveSinkAnchor(2, 'free(p);', src);
  assert.strictEqual(res.status, 'absent');
  assert.strictEqual(STRUCTURAL_ABSTAIN_ANCHOR_STATUSES.has(res.status), true);
}

// 5. Empty snippet falls back to located_unverified
{
  const src = 'void f() {}\n';
  const res = resolveSinkAnchor(1, '', src);
  assert.strictEqual(res.status, 'located_unverified');
  assert.strictEqual(res.analysisLine, 1);
}

// 6. SARIF mappers retain sinkSnippet, startColumn, endColumn
{
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-sarif-anchor-'));
  const sarifPath = path.join(tmpDir, 'codeql.sarif');
  const doc = {
    runs: [{
      tool: { driver: { name: 'CodeQL', rules: [{ id: 'cpp/double-free', properties: { tags: ['external/cwe/cwe-415'] } }] } },
      results: [{
        ruleId: 'cpp/double-free',
        message: { text: 'double free of buff1' },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: 'imgRead.c' },
            region: {
              startLine: 34,
              endLine: 34,
              startColumn: 5,
              endColumn: 17,
              snippet: { text: 'free(buff1);' }
            }
          }
        }]
      }]
    }]
  };
  fs.writeFileSync(sarifPath, JSON.stringify(doc), 'utf8');
  const parsed = parseCodeQLSarifPure(tmpDir, sarifPath, undefined);
  assert.strictEqual(parsed.length, 1);
  assert.strictEqual(parsed[0].sinkSnippet, 'free(buff1);');
  assert.strictEqual(parsed[0].startColumn, 5);
  assert.strictEqual(parsed[0].endColumn, 17);

  const semgrepMapped = mapSemgrepResults({
    results: [{
      path: 'imgRead.c',
      start: { line: 10, col: 3 },
      end: { line: 10, col: 20 },
      check_id: 'c.lang.strcpy',
      extra: { message: 'unsafe strcpy', lines: '  strcpy(dst, src);', metadata: { cwe: 'CWE-120' } }
    }]
  }, [path.join(tmpDir, 'imgRead.c')]);
  assert.strictEqual(semgrepMapped[0].sinkSnippet, 'strcpy(dst, src);');
  assert.strictEqual(semgrepMapped[0].startColumn, 3);
  assert.strictEqual(semgrepMapped[0].endColumn, 20);

  const cppcheckMapped = mapCppcheckSarifPure(JSON.stringify(doc), [path.join(tmpDir, 'imgRead.c')], true);
  assert.strictEqual(cppcheckMapped[0].sinkSnippet, 'free(buff1);');
  assert.strictEqual(cppcheckMapped[0].startColumn, 5);
  assert.strictEqual(cppcheckMapped[0].endColumn, 17);
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

console.log('sink_anchor_test: ALL PASSED');
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `rtk npm run compile-tests && node scripts/sink_anchor_test.cjs`
Expected: FAIL with `Cannot find module '../out/sinkAnchor.js'`

- [ ] **Step 3: Create `src/sinkAnchor.ts` and update `src/findingTypes.ts` and `src/sarifMapping.ts`**

Create `D:/FYP/vulsdetector-extension/vulsdetector/src/sinkAnchor.ts`:

```typescript
// Deterministic sink-anchor resolution (ported from VulnHunterX #118).
// Confirms the scanner's reported line against the actual source text,
// re-aligns to a unique shifted line when edits moved the statement, or flags
// ambiguous/absent anchors so the symbolic judge never refutes a misaligned slice.

export type SinkAnchorStatus =
    | 'exact'
    | 'reanchored_unique'
    | 'located_unverified'
    | 'ambiguous'
    | 'absent';

export interface SinkAnchorResolution {
    reportedLine: number;
    analysisLine: number;
    status: SinkAnchorStatus;
    detail?: string;
}

export const STRUCTURAL_ABSTAIN_ANCHOR_STATUSES: ReadonlySet<SinkAnchorStatus> = new Set<SinkAnchorStatus>([
    'ambiguous',
    'absent'
]);

export function normalizeAnchorSnippet(text: string): string {
    return text.trim().replace(/\s+/g, ' ');
}

function firstMeaningfulSnippetLine(snippet: string): string {
    for (const rawLine of snippet.split(/\r?\n/)) {
        const trimmed = rawLine.trim();
        if (trimmed && !/^Placeholder\b/i.test(trimmed)) {
            return normalizeAnchorSnippet(trimmed);
        }
    }
    return normalizeAnchorSnippet(snippet);
}

export function resolveSinkAnchor(
    reportedLine: number,
    sinkSnippet: string | undefined,
    fileText: string | undefined
): SinkAnchorResolution {
    const safeReported = Math.max(1, Number(reportedLine || 1));
    const rawSnippet = (sinkSnippet || '').trim();
    if (!rawSnippet || fileText === undefined) {
        return {
            reportedLine: safeReported,
            analysisLine: safeReported,
            status: 'located_unverified'
        };
    }

    const key = firstMeaningfulSnippetLine(rawSnippet);
    if (!key) {
        return {
            reportedLine: safeReported,
            analysisLine: safeReported,
            status: 'located_unverified'
        };
    }

    const lines = fileText.split(/\r?\n/);
    const compactKey = key.replace(/\s+/g, '');

    const matchesLine = (zeroBasedIdx: number): boolean => {
        if (zeroBasedIdx < 0 || zeroBasedIdx >= lines.length) {
            return false;
        }
        const normLine = normalizeAnchorSnippet(lines[zeroBasedIdx]);
        if (normLine.includes(key)) {
            return true;
        }
        return normLine.replace(/\s+/g, '').includes(compactKey);
    };

    if (matchesLine(safeReported - 1)) {
        return {
            reportedLine: safeReported,
            analysisLine: safeReported,
            status: 'exact'
        };
    }

    const hits: number[] = [];
    for (let i = 0; i < lines.length; i++) {
        if (matchesLine(i)) {
            hits.push(i + 1);
        }
    }

    if (hits.length === 1) {
        return {
            reportedLine: safeReported,
            analysisLine: hits[0],
            status: 'reanchored_unique',
            detail: `scanner reported line ${safeReported}, but the flagged construct resolves uniquely to line ${hits[0]}`
        };
    }

    if (hits.length === 0) {
        return {
            reportedLine: safeReported,
            analysisLine: safeReported,
            status: 'absent',
            detail: `flagged construct '${key}' not found in source`
        };
    }

    return {
        reportedLine: safeReported,
        analysisLine: safeReported,
        status: 'ambiguous',
        detail: `flagged construct '${key}' matches ${hits.length} lines in source`
    };
}
```

In `D:/FYP/vulsdetector-extension/vulsdetector/src/findingTypes.ts`, import `SinkAnchorResolution` and add the optional fields to `Finding`:

```typescript
import type { SinkAnchorResolution } from './sinkAnchor';
```
And inside `export interface Finding`:
```typescript
    findingCode?: string;
    sinkSnippet?: string;
    startColumn?: number;
    endColumn?: number;
    anchorResolution?: SinkAnchorResolution;
    verificationCaseId?: string;
```

In `D:/FYP/vulsdetector-extension/vulsdetector/src/sarifMapping.ts`, update `regionLines`, `mapSemgrepResults`, `mapCppcheckSarifPure`, and `parseCodeQLSarifPure` to preserve `sinkSnippet`, `startColumn`, and `endColumn`:

```typescript
function regionSnippetAndColumns(region: { startColumn?: number; endColumn?: number; snippet?: { text?: string } } | undefined): {
    sinkSnippet?: string;
    startColumn?: number;
    endColumn?: number;
} {
    const snippetText = typeof region?.snippet?.text === 'string' ? region.snippet.text.trim() : '';
    const startColumn = typeof region?.startColumn === 'number' ? region.startColumn : undefined;
    const endColumn = typeof region?.endColumn === 'number' ? region.endColumn : undefined;
    return {
        ...(snippetText ? { sinkSnippet: snippetText } : {}),
        ...(startColumn !== undefined ? { startColumn } : {}),
        ...(endColumn !== undefined ? { endColumn } : {})
    };
}
```
In `mapSemgrepResults`:
```typescript
export function mapSemgrepResults(result: any, filePaths: string[]): Finding[] {
    return (result.results || []).map((r: any) => {
        const extraLines = typeof r.extra?.lines === 'string' ? r.extra.lines.trim() : '';
        return {
            file: resolveSemgrepResultPath(r.path, filePaths),
            startLine: r.start.line,
            endLine: r.end.line,
            ...(typeof r.start?.col === 'number' ? { startColumn: r.start.col } : {}),
            ...(typeof r.end?.col === 'number' ? { endColumn: r.end.col } : {}),
            ...(extraLines && extraLines !== 'requires login' ? { sinkSnippet: extraLines } : {}),
            cwe: extractCwe(r.extra?.metadata?.cwe || r.check_id),
            ruleId: r.check_id,
            engine: 'semgrep',
            message: r.extra?.message,
            confidence: r.extra?.metadata?.confidence
        };
    });
}
```
In `mapCppcheckSarifPure` location mapping:
```typescript
                    return {
                        file: resolveCppcheckResultPath(uri, filePaths),
                        ...regionLines(region),
                        ...regionSnippetAndColumns(region)
                    };
```
And when pushing to `findings` in `mapCppcheckSarifPure`:
```typescript
            findings.push({
                file: primary.file,
                startLine: primary.startLine,
                endLine: primary.endLine,
                ...(primary.sinkSnippet ? { sinkSnippet: primary.sinkSnippet } : {}),
                ...(primary.startColumn !== undefined ? { startColumn: primary.startColumn } : {}),
                ...(primary.endColumn !== undefined ? { endColumn: primary.endColumn } : {}),
                cwe,
                ruleId,
                engine: 'cppcheck',
                message: result.message?.text,
                confidence: rule.properties?.precision
            });
```
And in `parseCodeQLSarifPure`:
```typescript
            findings.push({
                file: filePath,
                ...regionLines(loc.region),
                ...regionSnippetAndColumns(loc.region),
                cwe: extractSarifResultCwe(run, result),
                ruleId: result.ruleId,
                engine: 'codeql',
                message: result.message?.text,
                dataFlow: extractCodeQLPathEvidence(rootPath, result)
            });
```

- [ ] **Step 4: Run test to verify it passes**

Run: `rtk npm run compile-tests && node scripts/sink_anchor_test.cjs`
Expected: PASS (`sink_anchor_test: ALL PASSED`)

- [ ] **Step 5: Commit**

```bash
git add src/sinkAnchor.ts src/findingTypes.ts src/sarifMapping.ts scripts/sink_anchor_test.cjs
git commit -m "feat(anchor): add deterministic sink-anchor resolution and SARIF snippet retention"
```

---

### Task 3: Pre-Adjudication `VerificationCase` Deduplication (`#122`)

**Files:**
- Create: `D:/FYP/vulsdetector-extension/vulsdetector/src/verificationCase.ts`
- Test: `D:/FYP/vulsdetector-extension/vulsdetector/scripts/verification_case_test.cjs`

**Interfaces:**
- Consumes: `Finding` (`src/findingTypes.ts`), `SinkAnchorResolution`, `STRUCTURAL_ABSTAIN_ANCHOR_STATUSES`, `normalizeAnchorSnippet` (`src/sinkAnchor.ts`)
- Produces in `src/verificationCase.ts`:
  ```ts
  export interface VerificationCase {
      representativeIndex: number;
      observationIndices: number[];
      caseId: string;
  }
  export function verificationCaseKey(finding: Finding, anchor: SinkAnchorResolution, workspaceRoot?: string): string | undefined;
  export function buildVerificationCases(findings: Finding[], anchors: SinkAnchorResolution[], workspaceRoot?: string): VerificationCase[];
  ```

- [ ] **Step 1: Write the failing test in `scripts/verification_case_test.cjs`**

```javascript
// D:/FYP/vulsdetector-extension/vulsdetector/scripts/verification_case_test.cjs
'use strict';
const assert = require('assert');
const {
  verificationCaseKey,
  buildVerificationCases
} = require('../out/verificationCase.js');

function makeFinding(overrides = {}) {
  return {
    file: 'D:\\repo\\src\\imgRead.c',
    startLine: 62,
    endLine: 62,
    cwe: 'CWE-415',
    ruleId: 'cpp/double-free',
    engine: 'codeql',
    sinkSnippet: '  free(buff1); ',
    startColumn: 5,
    endColumn: 17,
    ...overrides
  };
}

// 1. Two identical observations merge into one case with a deterministic 12-hex caseId
{
  const f1 = makeFinding();
  const f2 = makeFinding({ sinkSnippet: 'free(buff1);' });
  const a1 = { reportedLine: 62, analysisLine: 62, status: 'exact' };
  const a2 = { reportedLine: 62, analysisLine: 62, status: 'exact' };
  const cases = buildVerificationCases([f1, f2], [a1, a2], 'D:\\repo');
  assert.strictEqual(cases.length, 1);
  assert.strictEqual(cases[0].representativeIndex, 0);
  assert.deepStrictEqual(cases[0].observationIndices, [0, 1]);
  assert.strictEqual(cases[0].caseId.length, 12);
}

// 2. Different columns on exact anchor stay distinct (two constructs on same line)
{
  const f1 = makeFinding({ startColumn: 5, endColumn: 17 });
  const f2 = makeFinding({ startColumn: 20, endColumn: 32 });
  const a = { reportedLine: 62, analysisLine: 62, status: 'exact' };
  const cases = buildVerificationCases([f1, f2], [a, a], 'D:\\repo');
  assert.strictEqual(cases.length, 2);
}

// 3. After reanchored_unique, stale reported columns are ignored so shifted duplicates still merge
{
  const f1 = makeFinding({ startLine: 60, startColumn: 5, endColumn: 17 });
  const f2 = makeFinding({ startLine: 61, startColumn: 9, endColumn: 21 });
  const a1 = { reportedLine: 60, analysisLine: 62, status: 'reanchored_unique' };
  const a2 = { reportedLine: 61, analysisLine: 62, status: 'reanchored_unique' };
  const cases = buildVerificationCases([f1, f2], [a1, a2], 'D:\\repo');
  assert.strictEqual(cases.length, 1);
  assert.deepStrictEqual(cases[0].observationIndices, [0, 1]);
}

// 4. Ambiguous/absent anchors or empty snippets never merge (singleton cases)
{
  const f1 = makeFinding();
  const f2 = makeFinding();
  const amb = { reportedLine: 62, analysisLine: 62, status: 'ambiguous' };
  const cases = buildVerificationCases([f1, f2], [amb, amb], 'D:\\repo');
  assert.strictEqual(cases.length, 2);
  assert.strictEqual(cases[0].caseId, '');

  const noSnippet = makeFinding({ sinkSnippet: '', findingCode: '' });
  assert.strictEqual(verificationCaseKey(noSnippet, { reportedLine: 62, analysisLine: 62, status: 'exact' }), undefined);
}

console.log('verification_case_test: ALL PASSED');
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `rtk npm run compile-tests && node scripts/verification_case_test.cjs`
Expected: FAIL with `Cannot find module '../out/verificationCase.js'`

- [ ] **Step 3: Implement `src/verificationCase.ts`**

Create `D:/FYP/vulsdetector-extension/vulsdetector/src/verificationCase.ts`:

```typescript
// Pre-analysis case identity for duplicate scanner observations (ported from VulnHunterX #122).
// Groups observations into VerificationCase objects BEFORE expensive verification when
// every semantic input (canonical file, resolved analysis line, normalized sink snippet,
// ruleId, dataflow path, and trustworthy column span) is identical.

import * as crypto from 'crypto';
import * as path from 'path';
import type { Finding } from './findingTypes';
import {
    type SinkAnchorResolution,
     type SinkAnchorStatus,
    STRUCTURAL_ABSTAIN_ANCHOR_STATUSES,
    normalizeAnchorSnippet
} from './sinkAnchor';

const COLUMN_TRUSTWORTHY = new Set<SinkAnchorStatus>(['exact', 'located_unverified']);

export interface VerificationCase {
    representativeIndex: number;
    observationIndices: number[];
    caseId: string;
}

function normalizeRepoRelativePath(file: string, workspaceRoot?: string): string {
    const resolved = path.resolve(file);
    const relative = workspaceRoot ? path.relative(path.resolve(workspaceRoot), resolved) : resolved;
    return relative.replace(/\\/g, '/').toLowerCase();
}

function serializeDataFlow(finding: Finding): string {
    const nodes = finding.dataFlow?.nodes;
    if (!nodes || !nodes.length) {
        return '';
    }
    return nodes
        .map(n => `${n.file.replace(/\\/g, '/').toLowerCase()}:${n.startLine}:${n.startColumn ?? 0}-${n.endColumn ?? 0}`)
        .join('->');
}

export function verificationCaseKey(
    finding: Finding,
    anchor: SinkAnchorResolution,
    workspaceRoot?: string
): string | undefined {
    const rawSnippet = finding.sinkSnippet || finding.findingCode || '';
    const snippet = normalizeAnchorSnippet(rawSnippet);
    if (!snippet) {
        return undefined;
    }
    if (STRUCTURAL_ABSTAIN_ANCHOR_STATUSES.has(anchor.status)) {
        return undefined;
    }
    const span = COLUMN_TRUSTWORTHY.has(anchor.status)
        ? `${finding.startColumn ?? 0}:${finding.endColumn ?? 0}`
        : 'reanchored';

    return JSON.stringify([
        normalizeRepoRelativePath(finding.file, workspaceRoot),
        anchor.analysisLine,
        snippet,
        finding.ruleId.toLowerCase(),
        serializeDataFlow(finding),
        span
    ]);
}

export function buildVerificationCases(
    findings: Finding[],
    anchors: SinkAnchorResolution[],
    workspaceRoot?: string
): VerificationCase[] {
    const groups = new Map<string, VerificationCase>();
    const cases: VerificationCase[] = [];

    for (let idx = 0; idx < findings.length; idx++) {
        const anchor = anchors[idx] ?? {
            reportedLine: findings[idx].startLine,
            analysisLine: findings[idx].startLine,
            status: 'located_unverified' as const
        };
        const key = verificationCaseKey(findings[idx], anchor, workspaceRoot);
        if (key === undefined) {
            cases.push({
                representativeIndex: idx,
                observationIndices: [idx],
                caseId: ''
            });
            continue;
        }
        const existing = groups.get(key);
        if (!existing) {
            const created: VerificationCase = {
                representativeIndex: idx,
                observationIndices: [idx],
                caseId: ''
            };
            groups.set(key, created);
            cases.push(created);
        } else {
            existing.observationIndices.push(idx);
        }
    }

    for (const [key, vcase] of groups.entries()) {
        if (vcase.observationIndices.length > 1) {
            vcase.caseId = crypto.createHash('sha1').update(key).digest('hex').slice(0, 12);
        }
    }

    return cases;
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `rtk npm run compile-tests && node scripts/verification_case_test.cjs`
Expected: PASS (`verification_case_test: ALL PASSED`)

- [ ] **Step 5: Commit**

```bash
git add src/verificationCase.ts scripts/verification_case_test.cjs
git commit -m "feat(dedup): add pre-analysis VerificationCase deduplication (#122)"
```

---

### Task 4: Typed Evidence Admissibility & Exhaustiveness Guard (`P2a/P2b`)

**Files:**
- Create: `D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceAdmissibility.ts`
- Test: `D:/FYP/vulsdetector-extension/vulsdetector/scripts/evidence_admissibility_test.cjs`

**Interfaces:**
- Produces in `src/evidenceAdmissibility.ts`:
  ```ts
  export type EvidenceLookupStatus = 'found' | 'not_found_complete' | 'ambiguous' | 'incomplete_index' | 'unsupported';
  export type EvidenceScope = 'sink-statement' | 'enclosing-function' | 'file' | 'repository-index' | 'repository-source';
  export type AdmissibilityProfile = 'LOCAL_POSITIVE' | 'CONCRETE_PATH' | 'LOCAL_OR_EXHAUSTIVE' | 'COMPLETE_REPO_ABSENCE';
  export interface TypedEvidenceRecord {
      status: EvidenceLookupStatus;
      scope: EvidenceScope;
      exhaustive: boolean;
      closedWorld: boolean;
      authoritativeForAbsence: boolean;
  }
  export function checkEvidenceAdmissibility(profile: AdmissibilityProfile, record: TypedEvidenceRecord): boolean;
  export function capacityLookupToEvidenceRecord(lookup: { found: boolean; capacity?: number; closedWorld?: boolean; ambiguous?: boolean }): TypedEvidenceRecord;
  ```

- [ ] **Step 1: Write the failing test in `scripts/evidence_admissibility_test.cjs`**

```javascript
// D:/FYP/vulsdetector-extension/vulsdetector/scripts/evidence_admissibility_test.cjs
'use strict';
const assert = require('assert');
const {
  checkEvidenceAdmissibility,
  capacityLookupToEvidenceRecord
} = require('../out/evidenceAdmissibility.js');

// 1. Local positive evidence satisfies LOCAL_POSITIVE and LOCAL_OR_EXHAUSTIVE
{
  const localRec = {
    status: 'found',
    scope: 'enclosing-function',
    exhaustive: true,
    closedWorld: true,
    authoritativeForAbsence: false
  };
  assert.strictEqual(checkEvidenceAdmissibility('LOCAL_POSITIVE', localRec), true);
  assert.strictEqual(checkEvidenceAdmissibility('LOCAL_OR_EXHAUSTIVE', localRec), true);
}

// 2. Open-world caller lookup (closedWorld: false) is NOT exhaustive and fails LOCAL_OR_EXHAUSTIVE
{
  const openWorldCaller = capacityLookupToEvidenceRecord({
    found: true,
    capacity: 128,
    closedWorld: false
  });
  assert.strictEqual(openWorldCaller.exhaustive, false);
  assert.strictEqual(checkEvidenceAdmissibility('CONCRETE_PATH', openWorldCaller), true);
  assert.strictEqual(checkEvidenceAdmissibility('LOCAL_OR_EXHAUSTIVE', openWorldCaller), false);
}

// 3. Index miss in symbol/declaration index is incomplete_index and NEVER satisfies COMPLETE_REPO_ABSENCE
{
  const indexMiss = capacityLookupToEvidenceRecord({
    found: false,
    closedWorld: false
  });
  assert.strictEqual(indexMiss.status, 'incomplete_index');
  assert.strictEqual(checkEvidenceAdmissibility('COMPLETE_REPO_ABSENCE', indexMiss), false);
  assert.strictEqual(checkEvidenceAdmissibility('LOCAL_OR_EXHAUSTIVE', indexMiss), false);
}

// 4. Ambiguous lookup fails all profiles
{
  const amb = capacityLookupToEvidenceRecord({
    found: false,
    ambiguous: true
  });
  assert.strictEqual(amb.status, 'ambiguous');
  assert.strictEqual(checkEvidenceAdmissibility('CONCRETE_PATH', amb), false);
  assert.strictEqual(checkEvidenceAdmissibility('LOCAL_POSITIVE', amb), false);
}

console.log('evidence_admissibility_test: ALL PASSED');
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `rtk npm run compile-tests && node scripts/evidence_admissibility_test.cjs`
Expected: FAIL with `Cannot find module '../out/evidenceAdmissibility.js'`

- [ ] **Step 3: Implement `src/evidenceAdmissibility.ts`**

Create `D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceAdmissibility.ts`:

```typescript
// Declarative evidence-shape admissibility profiles (ported from VulnHunterX P2a/P2b).
// Enforces that a non-exhaustive or open-world lookup can support a concrete
// violation path (CONCRETE_PATH) but can NEVER establish all-path safety
// (LOCAL_OR_EXHAUSTIVE) or complete absence (COMPLETE_REPO_ABSENCE).

export type EvidenceLookupStatus =
    | 'found'
    | 'not_found_complete'
    | 'ambiguous'
    | 'incomplete_index'
    | 'unsupported';

export type EvidenceScope =
    | 'sink-statement'
    | 'enclosing-function'
    | 'file'
    | 'repository-index'
    | 'repository-source';

export type AdmissibilityProfile =
    | 'LOCAL_POSITIVE'
    | 'CONCRETE_PATH'
    | 'LOCAL_OR_EXHAUSTIVE'
    | 'COMPLETE_REPO_ABSENCE';

export interface TypedEvidenceRecord {
    status: EvidenceLookupStatus;
    scope: EvidenceScope;
    exhaustive: boolean;
    closedWorld: boolean;
    authoritativeForAbsence: boolean;
}

const LOCAL_SCOPES: ReadonlySet<EvidenceScope> = new Set<EvidenceScope>([
    'sink-statement',
    'enclosing-function'
]);

export function checkEvidenceAdmissibility(
    profile: AdmissibilityProfile,
    record: TypedEvidenceRecord
): boolean {
    if (record.status === 'ambiguous' || record.status === 'unsupported') {
        return false;
    }

    switch (profile) {
        case 'LOCAL_POSITIVE':
            return record.status === 'found' && LOCAL_SCOPES.has(record.scope);

        case 'CONCRETE_PATH':
            // One witnessed path (even open-world) suffices to witness a violation.
            return record.status === 'found';

        case 'LOCAL_OR_EXHAUSTIVE':
            if (record.status !== 'found') {
                return false;
            }
            if (LOCAL_SCOPES.has(record.scope)) {
                return true;
            }
            return record.exhaustive === true && record.closedWorld === true;

        case 'COMPLETE_REPO_ABSENCE':
            return (
                record.status === 'not_found_complete' &&
                record.scope === 'repository-source' &&
                record.exhaustive === true &&
                record.authoritativeForAbsence === true
            );
    }
}

export function capacityLookupToEvidenceRecord(lookup: {
    found: boolean;
    capacity?: number;
    closedWorld?: boolean;
    ambiguous?: boolean;
    via?: string;
}): TypedEvidenceRecord {
    if (lookup.ambiguous) {
        return {
            status: 'ambiguous',
            scope: 'repository-index',
            exhaustive: false,
            closedWorld: false,
            authoritativeForAbsence: false
        };
    }
    if (!lookup.found || lookup.capacity === undefined) {
        // Symbol/call-graph index misses are never authoritative proofs of absence.
        return {
            status: 'incomplete_index',
            scope: 'repository-index',
            exhaustive: false,
            closedWorld: false,
            authoritativeForAbsence: false
        };
    }
    const isClosed = lookup.closedWorld !== false;
    const isLocal = lookup.via === 'local-declaration';
    return {
        status: 'found',
        scope: isLocal ? 'enclosing-function' : 'repository-index',
        exhaustive: isClosed,
        closedWorld: isClosed,
        authoritativeForAbsence: false
    };
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `rtk npm run compile-tests && node scripts/evidence_admissibility_test.cjs`
Expected: PASS (`evidence_admissibility_test: ALL PASSED`)

- [ ] **Step 5: Commit**

```bash
git add src/evidenceAdmissibility.ts scripts/evidence_admissibility_test.cjs
git commit -m "feat(admissibility): add typed evidence admissibility profiles (P2a/P2b)"
```

---

### Task 5: Consequence-Gated `CWE-467` `sizeof`-on-Pointer Symbolic Proof (`#119`)

**Files:**
- Create: `D:/FYP/vulsdetector-extension/vulsdetector/src/pointerSizeofProof.ts`
- Test: `D:/FYP/vulsdetector-extension/vulsdetector/scripts/pointer_sizeof_proof_test.cjs`

**Interfaces:**
- Produces in `src/pointerSizeofProof.ts`:
  ```ts
  export type PointerSizeofBinding = 'SIZEOF_ON_POINTER' | 'NOT_SIZEOF_ON_POINTER' | 'UNRESOLVED';
  export type PointerSizeofConsequence = 'BOUNDS_MEMORY_OPERATION' | 'NO_MEMORY_CONSEQUENCE' | 'UNRESOLVED';
  export type PointerSizeofCorrectness = 'UNDERSIZED_FOR_OPERATION' | 'CORRECT_FOR_OPERATION' | 'UNRESOLVED';
  export interface PointerSizeofEvaluation {
      applicable: boolean;
      slots: {
          sink_binding: PointerSizeofBinding;
          size_consequence: PointerSizeofConsequence;
          size_correctness: PointerSizeofCorrectness;
      };
      outcome?: 'violation-supported' | 'bounded-safety-evidenced';
      summary?: string;
      statement?: string;
      assumptions?: string[];
  }
  export function evaluatePointerSizeof(cwe: string, ruleId: string, sinkText: string, enclosingCode: string): PointerSizeofEvaluation;
  ```

- [ ] **Step 1: Write the failing test in `scripts/pointer_sizeof_proof_test.cjs`**

```javascript
// D:/FYP/vulsdetector-extension/vulsdetector/scripts/pointer_sizeof_proof_test.cjs
'use strict';
const assert = require('assert');
const { evaluatePointerSizeof } = require('../out/pointerSizeofProof.js');

// 1. Diagnostic print of sizeof(ptr) has NO_MEMORY_CONSEQUENCE -> bounded-safety-evidenced
{
  const code = [
    'void log_ptr(const char *buf) {',
    '  printf("ptr width: %zu\\n", sizeof(buf));',
    '}'
  ].join('\n');
  const res = evaluatePointerSizeof('CWE-467', 'cpp/suspicious-sizeof', 'printf("ptr width: %zu\\n", sizeof(buf));', code);
  assert.strictEqual(res.applicable, true);
  assert.strictEqual(res.slots.sink_binding, 'SIZEOF_ON_POINTER');
  assert.strictEqual(res.slots.size_consequence, 'NO_MEMORY_CONSEQUENCE');
  assert.strictEqual(res.outcome, 'bounded-safety-evidenced');
}

// 2. sizeof(arr) where arr is an in-scope fixed array [64] -> NOT_SIZEOF_ON_POINTER -> bounded-safety-evidenced
{
  const code = [
    'void clear_local(void) {',
    '  char buf[64];',
    '  memset(buf, 0, sizeof(buf));',
    '}'
  ].join('\n');
  const res = evaluatePointerSizeof('CWE-467', 'cpp/suspicious-sizeof', 'memset(buf, 0, sizeof(buf));', code);
  assert.strictEqual(res.applicable, true);
  assert.strictEqual(res.slots.sink_binding, 'NOT_SIZEOF_ON_POINTER');
  assert.strictEqual(res.outcome, 'bounded-safety-evidenced');
}

// 3. Classic bug: memset(ptr, 0, sizeof(ptr)) on a pointer parameter -> violation-supported
{
  const code = [
    'void clear_param(struct Packet *pkt) {',
    '  memset(pkt, 0, sizeof(pkt));',
    '}'
  ].join('\n');
  const res = evaluatePointerSizeof('CWE-467', 'cpp/suspicious-sizeof', 'memset(pkt, 0, sizeof(pkt));', code);
  assert.strictEqual(res.applicable, true);
  assert.strictEqual(res.slots.sink_binding, 'SIZEOF_ON_POINTER');
  assert.strictEqual(res.slots.size_consequence, 'BOUNDS_MEMORY_OPERATION');
  assert.strictEqual(res.slots.size_correctness, 'UNDERSIZED_FOR_OPERATION');
  assert.strictEqual(res.outcome, 'violation-supported');
}

// 4. Array parameter decay: void zero(char buf[128]) { memset(buf, 0, sizeof(buf)); } -> violation-supported
{
  const code = [
    'void zero(char buf[128]) {',
    '  memset(buf, 0, sizeof(buf));',
    '}'
  ].join('\n');
  const res = evaluatePointerSizeof('CWE-467', 'cpp/suspicious-sizeof', 'memset(buf, 0, sizeof(buf));', code);
  assert.strictEqual(res.applicable, true);
  assert.strictEqual(res.slots.sink_binding, 'SIZEOF_ON_POINTER');
  assert.strictEqual(res.slots.size_consequence, 'BOUNDS_MEMORY_OPERATION');
  assert.strictEqual(res.slots.size_correctness, 'UNDERSIZED_FOR_OPERATION');
  assert.strictEqual(res.outcome, 'violation-supported');
}

// 5. Intentional pointer-slot copy: memcpy(&slot, &ptr, sizeof(ptr)) -> CORRECT_FOR_OPERATION -> bounded-safety-evidenced
{
  const code = [
    'void store_handle(void *ptr, void *slot) {',
    '  memcpy(&slot, &ptr, sizeof(ptr));',
    '}'
  ].join('\n');
  const res = evaluatePointerSizeof('CWE-467', 'cpp/suspicious-sizeof', 'memcpy(&slot, &ptr, sizeof(ptr));', code);
  assert.strictEqual(res.applicable, true);
  assert.strictEqual(res.slots.sink_binding, 'SIZEOF_ON_POINTER');
  assert.strictEqual(res.slots.size_consequence, 'BOUNDS_MEMORY_OPERATION');
  assert.strictEqual(res.slots.size_correctness, 'CORRECT_FOR_OPERATION');
  assert.strictEqual(res.outcome, 'bounded-safety-evidenced');
}

console.log('pointer_sizeof_proof_test: ALL PASSED');
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `rtk npm run compile-tests && node scripts/pointer_sizeof_proof_test.cjs`
Expected: FAIL with `Cannot find module '../out/pointerSizeofProof.js'`

- [ ] **Step 3: Implement `src/pointerSizeofProof.ts`**

Create `D:/FYP/vulsdetector-extension/vulsdetector/src/pointerSizeofProof.ts`:

```typescript
// Deterministic 3-slot entailment for CWE-467 (Use of sizeof() on a Pointer Type),
// adapted from VulnHunterX config/policies/pointer_sizeof.yaml (#119) with 100%
// symbolic slot resolution (zero LLM involvement).

import { maskCppLexicalText } from './adjudication';
import { splitArguments } from './writeLength';

export type PointerSizeofBinding = 'SIZEOF_ON_POINTER' | 'NOT_SIZEOF_ON_POINTER' | 'UNRESOLVED';
export type PointerSizeofConsequence = 'BOUNDS_MEMORY_OPERATION' | 'NO_MEMORY_CONSEQUENCE' | 'UNRESOLVED';
export type PointerSizeofCorrectness = 'UNDERSIZED_FOR_OPERATION' | 'CORRECT_FOR_OPERATION' | 'UNRESOLVED';

export interface PointerSizeofEvaluation {
    applicable: boolean;
    slots: {
        sink_binding: PointerSizeofBinding;
        size_consequence: PointerSizeofConsequence;
        size_correctness: PointerSizeofCorrectness;
    };
    outcome?: 'violation-supported' | 'bounded-safety-evidenced';
    summary?: string;
    statement?: string;
    assumptions?: string[];
}

const DIAGNOSTIC_CALLEES = new Set([
    'printf', 'fprintf', 'dprintf', 'vprintf', 'vfprintf', 'syslog', 'perror', 'puts'
]);

const MEMORY_BOUNDED_SINKS: Record<string, { destIdx: number; lenIdx: number }> = {
    memcpy: { destIdx: 0, lenIdx: 2 },
    memmove: { destIdx: 0, lenIdx: 2 },
    memset: { destIdx: 0, lenIdx: 2 },
    strncpy: { destIdx: 0, lenIdx: 2 },
    strncat: { destIdx: 0, lenIdx: 2 },
    snprintf: { destIdx: 0, lenIdx: 1 },
    vsnprintf: { destIdx: 0, lenIdx: 1 },
    read: { destIdx: 1, lenIdx: 2 },
    recv: { destIdx: 1, lenIdx: 2 },
    fgets: { destIdx: 0, lenIdx: 1 }
};

function isCwe467OrSizeofRule(cwe: string, ruleId: string): boolean {
    if (cwe.toUpperCase() === 'CWE-467') {
        return true;
    }
    return /suspicious-sizeof|sizeof-on-pointer|sizeof-pointer|pointer-sizeof|divide-by-sizeof/i.test(ruleId);
}

function classifyOperandBinding(operand: string, enclosingCode: string): PointerSizeofBinding {
    const ident = operand.trim();
    if (!/^[A-Za-z_]\w*$/.test(ident)) {
        return 'UNRESOLVED';
    }
    const masked = maskCppLexicalText(enclosingCode);
    const lines = masked.split(/\r?\n/);

    // Check function header parameters first (including array parameters `T name[N]` which decay to pointers in C/C++).
    const openBraceIdx = masked.indexOf('{');
    const header = openBraceIdx >= 0 ? masked.slice(0, openBraceIdx) : lines[0] || '';
    const paramBlockMatch = /\(([\s\S]*)\)/.exec(header);
    if (paramBlockMatch) {
        const params = splitArguments(paramBlockMatch[1]);
        for (const param of params) {
            const pointerParam = new RegExp(`\\*\\s*(?:const\\s+|volatile\\s+|restrict\\s+)*\\b${ident}\\b`).test(param);
            const decayedArrayParam = new RegExp(`\\b${ident}\\s*\\[[^\\]]*\\]`).test(param);
            if (pointerParam || decayedArrayParam) {
                return 'SIZEOF_ON_POINTER';
            }
        }
    }

    // Check local declarations inside the function body
    const body = openBraceIdx >= 0 ? masked.slice(openBraceIdx + 1) : masked;
    const localArrayDecl = new RegExp(
        `\\b(?:char|unsigned|signed|int|short|long|uint\\d+_t|int\\d+_t|size_t|wchar_t|struct\\s+\\w+|\\w+_t)\\s+${ident}\\s*\\[[^\\]]+\\]`,
        'm'
    );
    if (localArrayDecl.test(body)) {
        return 'NOT_SIZEOF_ON_POINTER';
    }

    const localPointerDecl = new RegExp(
        `\\b(?:const\\s+|volatile\\s+)*(?:struct\\s+\\w+|void|char|unsigned|signed|int|short|long|\\w+)\\s*\\*+\\s*(?:const\\s+)*${ident}\\b`,
        'm'
    );
    if (localPointerDecl.test(body)) {
        return 'SIZEOF_ON_POINTER';
    }

    return 'UNRESOLVED';
}

export function evaluatePointerSizeof(
    cwe: string,
    ruleId: string,
    sinkText: string,
    enclosingCode: string
): PointerSizeofEvaluation {
    const emptySlots = {
        sink_binding: 'UNRESOLVED' as PointerSizeofBinding,
        size_consequence: 'UNRESOLVED' as PointerSizeofConsequence,
        size_correctness: 'UNRESOLVED' as PointerSizeofCorrectness
    };
    if (!isCwe467OrSizeofRule(cwe, ruleId)) {
        return { applicable: false, slots: emptySlots };
    }

    const sizeofMatch = /\bsizeof\s*\(\s*([A-Za-z_]\w*)\s*\)/.exec(sinkText || '');
    if (!sizeofMatch) {
        return { applicable: true, slots: emptySlots };
    }

    const operand = sizeofMatch[1];
    const binding = classifyOperandBinding(operand, enclosingCode);
    if (binding === 'NOT_SIZEOF_ON_POINTER') {
        return {
            applicable: true,
            slots: {
                sink_binding: 'NOT_SIZEOF_ON_POINTER',
                size_consequence: 'UNRESOLVED',
                size_correctness: 'CORRECT_FOR_OPERATION'
            },
            outcome: 'bounded-safety-evidenced',
            summary: `sizeof(${operand}) measures an in-scope array declaration rather than a pointer.`,
            statement: sinkText.trim(),
            assumptions: [`${operand} is declared as an in-scope array in the enclosing function, not a pointer or decayed array parameter.`]
        };
    }

    if (binding !== 'SIZEOF_ON_POINTER') {
        return { applicable: true, slots: emptySlots };
    }

    const callMatch = /\b([A-Za-z_]\w*)\s*\(([\s\S]*)\)/.exec(sinkText.trim());
    if (!callMatch) {
        return {
            applicable: true,
            slots: { ...emptySlots, sink_binding: 'SIZEOF_ON_POINTER' }
        };
    }

    const callee = callMatch[1];
    const args = splitArguments(callMatch[2]);

    if (DIAGNOSTIC_CALLEES.has(callee)) {
        return {
            applicable: true,
            slots: {
                sink_binding: 'SIZEOF_ON_POINTER',
                size_consequence: 'NO_MEMORY_CONSEQUENCE',
                size_correctness: 'CORRECT_FOR_OPERATION'
            },
            outcome: 'bounded-safety-evidenced',
            summary: `sizeof(${operand}) is passed only to diagnostic call ${callee} and bounds no memory operation.`,
            statement: sinkText.trim(),
            assumptions: [`${callee} formats or logs the pointer width without sizing a buffer allocation, read, or write.`]
        };
    }

    const memSpec = MEMORY_BOUNDED_SINKS[callee];
    if (!memSpec) {
        return {
            applicable: true,
            slots: { ...emptySlots, sink_binding: 'SIZEOF_ON_POINTER' }
        };
    }

    const destArg = (args[memSpec.destIdx] || '').trim();
    const lenArg = (args[memSpec.lenIdx] || '').trim();
    if (!new RegExp(`^sizeof\\s*\\(\\s*${operand}\\s*\\)$`).test(lenArg)) {
        return {
            applicable: true,
            slots: {
                sink_binding: 'SIZEOF_ON_POINTER',
                size_consequence: 'BOUNDS_MEMORY_OPERATION',
                size_correctness: 'UNRESOLVED'
            }
        };
    }

    // If destination is `&ptr` (or `&otherPtr` when copying a pointer handle itself), pointer width is exact.
    if (/^&\s*[A-Za-z_]\w*$/.test(destArg)) {
        return {
            applicable: true,
            slots: {
                sink_binding: 'SIZEOF_ON_POINTER',
                size_consequence: 'BOUNDS_MEMORY_OPERATION',
                size_correctness: 'CORRECT_FOR_OPERATION'
            },
            outcome: 'bounded-safety-evidenced',
            summary: `${callee} writes sizeof(${operand}) bytes into ${destArg} (a pointer-sized address target), which matches the pointer width.`,
            statement: sinkText.trim(),
            assumptions: [`${destArg} takes the address of a pointer variable, so copying sizeof(${operand}) bytes copies the pointer value itself.`]
        };
    }

    // If destination is the pointer variable `operand` itself (e.g., `memset(pkt, 0, sizeof(pkt))`),
    // it bounds the operation on the pointee buffer by the pointer's own width.
    if (destArg === operand) {
        return {
            applicable: true,
            slots: {
                sink_binding: 'SIZEOF_ON_POINTER',
                size_consequence: 'BOUNDS_MEMORY_OPERATION',
                size_correctness: 'UNDERSIZED_FOR_OPERATION'
            },
            outcome: 'violation-supported',
            summary: `${callee} bounds an operation on pointer ${operand} using sizeof(${operand}) (pointer width) instead of the pointee extent (CWE-467).`,
            statement: sinkText.trim(),
            assumptions: [`${operand} has pointer type at the sink; sizeof(${operand}) evaluates to the pointer width rather than the pointed-to object size.`]
        };
    }

    return {
        applicable: true,
        slots: {
            sink_binding: 'SIZEOF_ON_POINTER',
            size_consequence: 'BOUNDS_MEMORY_OPERATION',
            size_correctness: 'UNRESOLVED'
        }
    };
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `rtk npm run compile-tests && node scripts/pointer_sizeof_proof_test.cjs`
Expected: PASS (`pointer_sizeof_proof_test: ALL PASSED`)

- [ ] **Step 5: Commit**

```bash
git add src/pointerSizeofProof.ts scripts/pointer_sizeof_proof_test.cjs
git commit -m "feat(cwe-467): add deterministic 3-slot pointer_sizeof proof (#119)"
```

---

### Task 6: Cross-Family Applicability & Handoff Guard (`P3c`) + Wiring into `evidenceContract.ts`

**Files:**
- Create: `D:/FYP/vulsdetector-extension/vulsdetector/src/packApplicability.ts`
- Modify: `D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts:1352-1362,1461-1565`
- Test: `D:/FYP/vulsdetector-extension/vulsdetector/scripts/pack_applicability_test.cjs`

**Interfaces:**
- Produces in `src/packApplicability.ts`:
  ```ts
  export type PackApplicabilityStatus = 'applicable' | 'not_applicable' | 'unresolved';
  export interface PackApplicabilityResult {
      status: PackApplicabilityStatus;
      handoffPack?: EvidencePropertyPack;
      reason?: string;
  }
  export function classifyPackApplicability(pack: EvidencePropertyPack, cwe: string, sinkText: string): PackApplicabilityResult;
  ```

- [ ] **Step 1: Write the failing test in `scripts/pack_applicability_test.cjs`**

```javascript
// D:/FYP/vulsdetector-extension/vulsdetector/scripts/pack_applicability_test.cjs
'use strict';
const assert = require('assert');
const { classifyPackApplicability } = require('../out/packApplicability.js');
const { buildVulnerabilityEvidenceContract } = require('../out/evidenceContract.js');

// 1. A pure free(p) sink mis-tagged as CWE-119 (extent-range) is not_applicable for extent-range and hands off to pointer-lifetime
{
  const app = classifyPackApplicability('extent-range', 'CWE-119', 'free(ptr);');
  assert.strictEqual(app.status, 'not_applicable');
  assert.strictEqual(app.handoffPack, 'pointer-lifetime');
}

// 2. CWE-467 diagnostic printf is adjudicated as bounded-safety-evidenced by buildVulnerabilityEvidenceContract
{
  const contract = buildVulnerabilityEvidenceContract({
    file: 'diag.c',
    startLine: 2,
    endLine: 2,
    cwe: 'CWE-467',
    ruleId: 'cpp/suspicious-sizeof',
    engine: 'codeql',
    findingCode: 'printf("%zu\\n", sizeof(p));',
    code: 'void f(char *p) {\n  printf("%zu\\n", sizeof(p));\n}'
  });
  assert.strictEqual(contract.outcome, 'bounded-safety-evidenced');
}

// 3. CWE-467 memset(p, 0, sizeof(p)) on pointer parameter is adjudicated as violation-supported
{
  const contract = buildVulnerabilityEvidenceContract({
    file: 'bug.c',
    startLine: 2,
    endLine: 2,
    cwe: 'CWE-467',
    ruleId: 'cpp/suspicious-sizeof',
    engine: 'codeql',
    findingCode: 'memset(p, 0, sizeof(p));',
    code: 'void f(char *p) {\n  memset(p, 0, sizeof(p));\n}'
  });
  assert.strictEqual(contract.outcome, 'violation-supported');
}

console.log('pack_applicability_test: ALL PASSED');
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `rtk npm run compile-tests && node scripts/pack_applicability_test.cjs`
Expected: FAIL with `Cannot find module '../out/packApplicability.js'`

- [ ] **Step 3: Create `src/packApplicability.ts` and wire `pointerSizeofProof` and `classifyPackApplicability` into `src/evidenceContract.ts`**

Create `D:/FYP/vulsdetector-extension/vulsdetector/src/packApplicability.ts`:

```typescript
// Cross-family applicability guard (ported from VulnHunterX P3c handoff.py).
// Evaluates whether a finding's actual sink statement belongs to the routed
// property pack BEFORE any refutation runs, preventing a size proof from
// refuting a lifetime or nullness claim.

import type { EvidencePropertyPack } from './evidenceContract';

export type PackApplicabilityStatus = 'applicable' | 'not_applicable' | 'unresolved';

export interface PackApplicabilityResult {
    status: PackApplicabilityStatus;
    handoffPack?: EvidencePropertyPack;
    reason?: string;
}

const PURE_DEALLOCATION_CALL = /^\s*(?:free|kfree|vfree|g_free|xfree|delete(?:\s*\[\s*\])?)\s*\(/;

export function classifyPackApplicability(
    pack: EvidencePropertyPack,
    cwe: string,
    sinkText: string
): PackApplicabilityResult {
    const trimmed = (sinkText || '').trim();
    if (!trimmed) {
        return { status: 'unresolved' };
    }

    if (pack === 'extent-range' && PURE_DEALLOCATION_CALL.test(trimmed) && cwe.toUpperCase() !== 'CWE-467') {
        return {
            status: 'not_applicable',
            handoffPack: 'pointer-lifetime',
            reason: 'sink is a pure deallocation call rather than a bounded read/write operation'
        };
    }

    return { status: 'applicable' };
}
```

In `D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts`:
1. Add imports at the top of `src/evidenceContract.ts`:
```typescript
import { evaluatePointerSizeof } from './pointerSizeofProof';
import { classifyPackApplicability } from './packApplicability';
```
2. Add helper `pointerSizeofDirectProof(alert: AlertInput, context: StructuralContext): DirectPropertyProof | undefined` right above `sinkStatementProof` (around line 1350):
```typescript
function pointerSizeofDirectProof(
    alert: AlertInput, context: StructuralContext
): DirectPropertyProof | undefined {
    if (!(alert.findingCode || '').trim()) { return undefined; }
    const evaluated = evaluatePointerSizeof(alert.cwe, alert.ruleId, context.sinkText, context.code);
    if (!evaluated.applicable || !evaluated.outcome || !evaluated.summary) {
        return undefined;
    }
    return {
        outcome: evaluated.outcome,
        summary: evaluated.summary,
        facts: [{
            kind: 'sink',
            statement: evaluated.statement || context.sinkText.trim(),
            range: context.sinkRange,
            provenance: 'structural'
        }],
        assumptions: evaluated.assumptions || [],
        pathSensitive: false,
        evidenceScope: 'sink-statement'
    };
}
```
3. In `sinkStatementProof` (`src/evidenceContract.ts:1352-1362`), include `pointerSizeofDirectProof(alert, context)`:
```typescript
function sinkStatementProof(
    alert: AlertInput, context: StructuralContext, pack: EvidencePropertyPack,
    resolution?: ContextResolutionProvider
): DirectPropertyProof | undefined {
    const proof = pack === 'allocation-arithmetic' ? allocationArithmeticProof(alert, context)
        : pack === 'extent-range' ? (pointerSizeofDirectProof(alert, context)
            || selfSizeofProof(alert, context, resolution)
            || literalSourceReadProof(alert, context)
            || sourceSelfSizeofProof(alert, context, resolution))
            : undefined;
    return proof?.evidenceScope === 'sink-statement' ? proof : undefined;
}
```
4. In `buildVulnerabilityEvidenceContract` (`src/evidenceContract.ts:1465-1467`), check `classifyPackApplicability`:
```typescript
    const context = structuralContext(alert);
    const rawPack = classifyPropertyPack(alert);
    const applicability = classifyPackApplicability(rawPack, alert.cwe, context.sinkText);
    const pack = applicability.status === 'not_applicable' && applicability.handoffPack
        ? applicability.handoffPack
        : rawPack;
```
And in the direct-proof chain (`src/evidenceContract.ts:1558`), include `pointerSizeofDirectProof(alert, context)`:
```typescript
            || (pack === 'extent-range' ? (pointerSizeofDirectProof(alert, context) || selfSizeofProof(alert, context, resolution)) : undefined);
```

- [ ] **Step 4: Run `pack_applicability_test.cjs`, `evidence-contract:test`, and `soundness:audit` to verify all pass**

Run: `rtk npm run compile-tests && node scripts/pack_applicability_test.cjs && rtk npm run evidence-contract:test && rtk npm run soundness:audit`
Expected: PASS with `abstention guard: ok`, `pack_applicability_test: ALL PASSED`, and `0` unsafe refutations in `soundness:audit`.

- [ ] **Step 5: Commit**

```bash
git add src/packApplicability.ts src/evidenceContract.ts scripts/pack_applicability_test.cjs
git commit -m "feat(contract): wire CWE-467 pointerSizeofProof and cross-family pack applicability"
```

---

### Task 7: Repository-Wide `free_sites` & Struct `field_writes` Indexing

**Files:**
- Modify: `D:/FYP/vulsdetector-extension/vulsdetector/src/declarationIndex.ts`
- Test: `D:/FYP/vulsdetector-extension/vulsdetector/scripts/free_and_field_index_test.cjs`

**Interfaces:**
- Produces in `src/declarationIndex.ts`:
  ```ts
  export interface FreeSiteRecord {
      pointerExpression: string;
      freeCallee: string;
      enclosingFunction: string;
      file: string;
      line: number;
  }
  export interface FieldWriteRecord {
      baseExpression: string;
      fieldName: string;
      rhsExpression: string;
      enclosingFunction: string;
      file: string;
      line: number;
  }
  ```
  Plus methods on `DeclarationIndex`:
  - `findFreeSites(pointerName: string): FreeSiteRecord[]`
  - `findFieldWrites(fieldName: string): FieldWriteRecord[]`

- [ ] **Step 1: Write the failing test in `scripts/free_and_field_index_test.cjs`**

```javascript
// D:/FYP/vulsdetector-extension/vulsdetector/scripts/free_and_field_index_test.cjs
'use strict';
const assert = require('assert');
const { DeclarationIndex } = require('../out/declarationIndex.js');

const sampleFile = [
  'struct Session {',
  '  char *token;',
  '};',
  'void session_close(struct Session *s) {',
  '  kfree(s->token);',
  '  s->token = 0;',
  '}',
  'void session_reset(struct Session *s, char *next) {',
  '  free(s->token);',
  '  s->token = next;',
  '}'
].join('\n');

const idx = new DeclarationIndex();
idx.indexFile('session.c', sampleFile);

// 1. Free sites indexed across functions
const frees = idx.findFreeSites('s->token');
assert.strictEqual(frees.length, 2);
assert.strictEqual(frees[0].freeCallee, 'kfree');
assert.strictEqual(frees[0].enclosingFunction, 'session_close');
assert.strictEqual(frees[0].line, 5);
assert.strictEqual(frees[1].freeCallee, 'free');
assert.strictEqual(frees[1].enclosingFunction, 'session_reset');
assert.strictEqual(frees[1].line, 9);

// 2. Field writes indexed across functions
const writes = idx.findFieldWrites('token');
assert.strictEqual(writes.length, 2);
assert.strictEqual(writes[0].baseExpression, 's');
assert.strictEqual(writes[0].rhsExpression, '0');
assert.strictEqual(writes[0].enclosingFunction, 'session_close');
assert.strictEqual(writes[1].rhsExpression, 'next');
assert.strictEqual(writes[1].enclosingFunction, 'session_reset');

console.log('free_and_field_index_test: ALL PASSED');
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `rtk npm run compile-tests && node scripts/free_and_field_index_test.cjs`
Expected: FAIL with `idx.findFreeSites is not a function`

- [ ] **Step 3: Add `FreeSiteRecord` and `FieldWriteRecord` indexing to `src/declarationIndex.ts`**

In `D:/FYP/vulsdetector-extension/vulsdetector/src/declarationIndex.ts`, export `FreeSiteRecord` and `FieldWriteRecord` and populate them inside `DeclarationIndex.indexFile`:

```typescript
export interface FreeSiteRecord {
    pointerExpression: string;
    freeCallee: string;
    enclosingFunction: string;
    file: string;
    line: number;
}

export interface FieldWriteRecord {
    baseExpression: string;
    fieldName: string;
    rhsExpression: string;
    enclosingFunction: string;
    file: string;
    line: number;
}
```

Inside `class DeclarationIndex`:
```typescript
    private readonly freeSites = new Map<string, FreeSiteRecord[]>();
    private readonly fieldWrites = new Map<string, FieldWriteRecord[]>();
```
Add helper extraction called at the end of `indexFile(file: string, content: string)`:
```typescript
    private indexFreeAndFieldSites(file: string, content: string): void {
        const masked = maskCppLexicalText(content);
        const fns = parseFunctions(content);
        for (const fn of fns) {
            const fnLines = masked.split(/\r?\n/).slice(fn.startLine - 1, fn.endLine);
            fnLines.forEach((rawLine, offset) => {
                const lineNo = fn.startLine + offset;
                const freeMatch = /\b(free|kfree|vfree|kzfree|g_free|xfree|[A-Za-z_]\w*_(?:free|destroy|release|dispose)|(?:free|destroy|release)_[A-Za-z_]\w*)\s*\(\s*([^,;()]+?)\s*\)/.exec(rawLine);
                if (freeMatch) {
                    const ptrExpr = freeMatch[2].trim().replace(/^\(\s*void\s*\*\s*\)\s*/, '');
                    const key = ptrExpr.replace(/\s+/g, '');
                    const list = this.freeSites.get(key) || [];
                    list.push({
                        pointerExpression: ptrExpr,
                        freeCallee: freeMatch[1],
                        enclosingFunction: fn.name,
                        file,
                        line: lineNo
                    });
                    this.freeSites.set(key, list);
                }

                const fieldWriteMatch = /\b([A-Za-z_]\w*)\s*(?:->|\.)\s*([A-Za-z_]\w*)\s*=\s*([^;=]+);/.exec(rawLine);
                if (fieldWriteMatch) {
                    const fieldName = fieldWriteMatch[2];
                    const list = this.fieldWrites.get(fieldName) || [];
                    list.push({
                        baseExpression: fieldWriteMatch[1],
                        fieldName,
                        rhsExpression: fieldWriteMatch[3].trim(),
                        enclosingFunction: fn.name,
                        file,
                        line: lineNo
                    });
                    this.fieldWrites.set(fieldName, list);
                }
            });
        }
    }

    findFreeSites(pointerExpression: string): FreeSiteRecord[] {
        const key = pointerExpression.trim().replace(/\s+/g, '');
        return [...(this.freeSites.get(key) || [])];
    }

    findFieldWrites(fieldName: string): FieldWriteRecord[] {
        return [...(this.fieldWrites.get(fieldName.trim()) || [])];
    }
```

- [ ] **Step 4: Run test and `abstention:guard` to verify they pass**

Run: `rtk npm run compile-tests && node scripts/free_and_field_index_test.cjs`
Expected: PASS (`abstention guard: ok` and `free_and_field_index_test: ALL PASSED`)

- [ ] **Step 5: Commit**

```bash
git add src/declarationIndex.ts scripts/free_and_field_index_test.cjs
git commit -m "feat(index): index repository-wide free_sites and struct field_writes"
```

---

### Task 8: Hashed Multi-Key Rotation & Persistent Cooldown Pool (`src/keyPool.ts`)

**Files:**
- Create: `D:/FYP/vulsdetector-extension/vulsdetector/src/keyPool.ts`
- Modify: `D:/FYP/vulsdetector-extension/vulsdetector/src/llmProviders.ts`
- Test: `D:/FYP/vulsdetector-extension/vulsdetector/scripts/key_pool_test.cjs`

**Interfaces:**
- Produces in `src/keyPool.ts`:
  ```ts
  export class ApiKeyPool {
      constructor(keys: string[], stateFilePath?: string, nowFn?: () => number);
      static fromDelimitedString(raw: string | undefined, stateFilePath?: string, nowFn?: () => number): ApiKeyPool;
      get size(): number;
      acquire(): string | undefined;
      cooldown(key: string, seconds: number): boolean;
      status(): Array<{ keySuffix: string; secondsRemaining: number }>;
  }
  ```

- [ ] **Step 1: Write the failing test in `scripts/key_pool_test.cjs`**

```javascript
// D:/FYP/vulsdetector-extension/vulsdetector/scripts/key_pool_test.cjs
'use strict';
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { ApiKeyPool } = require('../out/keyPool.js');

// 1. Round-robin acquisition across multiple comma-separated keys
{
  let nowMs = 1_000_000;
  const pool = ApiKeyPool.fromDelimitedString('gsk_key_one1111, gsk_key_two2222 , gsk_key_three3333', undefined, () => nowMs);
  assert.strictEqual(pool.size, 3);
  assert.strictEqual(pool.acquire(), 'gsk_key_one1111');
  assert.strictEqual(pool.acquire(), 'gsk_key_two2222');
  assert.strictEqual(pool.acquire(), 'gsk_key_three3333');
  assert.strictEqual(pool.acquire(), 'gsk_key_one1111');
}

// 2. Cooldown parks a 429 key and routes around it; returns earliest if all are cooling
{
  let nowMs = 1_000_000;
  const pool = new ApiKeyPool(['key_aaaa', 'key_bbbb'], undefined, () => nowMs);
  assert.strictEqual(pool.cooldown('key_aaaa', 60), true);
  assert.strictEqual(pool.cooldown('key_aaaa', 30), false); // already cooling
  assert.strictEqual(pool.acquire(), 'key_bbbb');
  assert.strictEqual(pool.acquire(), 'key_bbbb');

  // Park key_bbbb for 10s -> earliest available is key_bbbb (+10s vs +60s)
  assert.strictEqual(pool.cooldown('key_bbbb', 10), true);
  assert.strictEqual(pool.acquire(), 'key_bbbb');

  // Advance clock past 60s -> key_aaaa available again
  nowMs += 61_000;
  assert.strictEqual(pool.acquire(), 'key_aaaa');
}

// 3. Disk persistence stores only SHA-256 hashes (never raw secret keys)
{
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-keypool-'));
  const statePath = path.join(tmpDir, 'cooldowns.json');
  let nowMs = 2_000_000;
  const pool1 = new ApiKeyPool(['secret_alpha_9999', 'secret_beta_8888'], statePath, () => nowMs);
  pool1.cooldown('secret_alpha_9999', 120);

  const onDisk = fs.readFileSync(statePath, 'utf8');
  assert.strictEqual(onDisk.includes('secret_alpha_9999'), false);

  const pool2 = new ApiKeyPool(['secret_alpha_9999', 'secret_beta_8888'], statePath, () => nowMs + 10_000);
  assert.strictEqual(pool2.acquire(), 'secret_beta_8888');
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

console.log('key_pool_test: ALL PASSED');
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `rtk npm run compile-tests && node scripts/key_pool_test.cjs`
Expected: FAIL with `Cannot find module '../out/keyPool.js'`

- [ ] **Step 3: Implement `src/keyPool.ts` and export from `src/llmProviders.ts`**

Create `D:/FYP/vulsdetector-extension/vulsdetector/src/keyPool.ts`:

```typescript
// Round-robin API-key pool with per-key 429 cooldown and SHA-256 hashed persistence
// (ported from VulnHunterX src/vuln_hunter_x/llm/key_pool.py).

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

interface KeyEntry {
    key: string;
    hash: string;
    availableAtMs: number;
}

function hashKey(key: string): string {
    return crypto.createHash('sha256').update(key, 'utf8').digest('hex');
}

export class ApiKeyPool {
    private readonly entries: KeyEntry[];
    private cursor = 0;
    private readonly stateFilePath?: string;
    private readonly nowFn: () => number;

    constructor(keys: string[], stateFilePath?: string, nowFn: () => number = () => Date.now()) {
        const unique = [...new Set(keys.map(k => k.trim()).filter(Boolean))];
        this.entries = unique.map(key => ({
            key,
            hash: hashKey(key),
            availableAtMs: 0
        }));
        this.stateFilePath = stateFilePath;
        this.nowFn = nowFn;
        if (this.stateFilePath) {
            this.loadState();
        }
    }

    static fromDelimitedString(
        raw: string | undefined,
        stateFilePath?: string,
        nowFn?: () => number
    ): ApiKeyPool {
        const parts = (raw || '')
            .split(/[,;\r\n]+/)
            .map(s => s.trim())
            .filter(Boolean);
        return new ApiKeyPool(parts, stateFilePath, nowFn);
    }

    get size(): number {
        return this.entries.length;
    }

    acquire(): string | undefined {
        const n = this.entries.length;
        if (n === 0) {
            return undefined;
        }
        const now = this.nowFn();
        for (let i = 0; i < n; i++) {
            const idx = (this.cursor + i) % n;
            if (this.entries[idx].availableAtMs <= now) {
                this.cursor = (idx + 1) % n;
                return this.entries[idx].key;
            }
        }
        let soonestIdx = 0;
        for (let i = 1; i < n; i++) {
            if (this.entries[i].availableAtMs < this.entries[soonestIdx].availableAtMs) {
                soonestIdx = i;
            }
        }
        this.cursor = (soonestIdx + 1) % n;
        return this.entries[soonestIdx].key;
    }

    cooldown(key: string, seconds: number): boolean {
        const now = this.nowFn();
        const durationMs = Math.max(0, seconds) * 1000;
        for (const entry of this.entries) {
            if (entry.key === key) {
                const wasActive = entry.availableAtMs <= now;
                entry.availableAtMs = Math.max(entry.availableAtMs, now + durationMs);
                this.saveState();
                return wasActive;
            }
        }
        return false;
    }

    status(): Array<{ keySuffix: string; secondsRemaining: number }> {
        const now = this.nowFn();
        return this.entries.map(e => ({
            keySuffix: e.key.slice(-4),
            secondsRemaining: Math.max(0, (e.availableAtMs - now) / 1000)
        }));
    }

    private loadState(): void {
        if (!this.stateFilePath || !fs.existsSync(this.stateFilePath)) {
            return;
        }
        try {
            const raw = JSON.parse(fs.readFileSync(this.stateFilePath, 'utf8'));
            const cooldowns = raw?.cooldowns;
            if (!cooldowns || typeof cooldowns !== 'object') {
                return;
            }
            const now = this.nowFn();
            for (const entry of this.entries) {
                const until = Number(cooldowns[entry.hash]);
                if (Number.isFinite(until) && until > now) {
                    entry.availableAtMs = until;
                }
            }
        } catch {
            // Corrupt state file is ignored; pool starts fresh.
        }
    }

    private saveState(): void {
        if (!this.stateFilePath) {
            return;
        }
        try {
            const now = this.nowFn();
            const cooldowns: Record<string, number> = {};
            for (const entry of this.entries) {
                if (entry.availableAtMs > now) {
                    cooldowns[entry.hash] = entry.availableAtMs;
                }
            }
            fs.mkdirSync(path.dirname(this.stateFilePath), { recursive: true });
            fs.writeFileSync(this.stateFilePath, JSON.stringify({ version: 1, cooldowns }, null, 2), 'utf8');
        } catch {
            // Best-effort persistence.
        }
    }
}
```

In `D:/FYP/vulsdetector-extension/vulsdetector/src/llmProviders.ts`, re-export `ApiKeyPool`:
```typescript
export { ApiKeyPool } from './keyPool';
```

- [ ] **Step 4: Run test to verify it passes**

Run: `rtk npm run compile-tests && node scripts/key_pool_test.cjs`
Expected: PASS (`key_pool_test: ALL PASSED`)

- [ ] **Step 5: Commit**

```bash
git add src/keyPool.ts src/llmProviders.ts scripts/key_pool_test.cjs
git commit -m "feat(llm): add hashed multi-key rotation and 429 cooldown pool"
```

---

### Task 9: Update `RELATED_WORK_LLM_STATIC.md` & Wire Suite into `package.json`

**Files:**
- Modify: `D:/FYP/RELATED_WORK_LLM_STATIC.md`
- Modify: `D:/FYP/vulsdetector-extension/vulsdetector/package.json`

- [ ] **Step 1: Add the `VulnHunterX` comparative analysis to `D:/FYP/RELATED_WORK_LLM_STATIC.md`**

Append the following section to `D:/FYP/RELATED_WORK_LLM_STATIC.md`:

```markdown
## VulnHunterX (VinSOC Cyber, 2026) — The Convergent Counterpart

`vinsoc-cyber/VulnHunterX` operationalizes CyberArk's **Vulnhalla** methodology across 8 languages (CodeQL + Semgrep + OpenGrep -> multi-turn LLM verification with 394 guided-question templates).

1. **Independent proof that unconstrained LLM judges fail:** In issues `#118`, `#119`, `#122`, and `P2a/P2b/P3c`, VulnHunterX's authors encountered the exact failure modes VulsDetector documented in Phases 1–2:
   - The LLM dismissed real vulnerabilities when SARIF line numbers drifted from the snippet (`#118`).
   - The LLM treated "no sanitizer visible" on `sizeof(ptr)` (`CWE-467`) and `TOCTOU` (`CWE-367`) as sufficient to confirm false alarms (`#119`).
   - Duplicate observations received contradictory verdicts across LLM calls (`#122`).
2. **Where VulnHunterX stops vs. where VulsDetector goes:** VulnHunterX responded by adding declarative `FamilyPolicy` YAML files (`closure.py`, `support.py`), but **still relies on the LLM to populate `fact_slots` in JSON**. VulsDetector resolves those slots deterministically from the C/C++ AST and workspace symbol index (`src/evidenceContract.ts`, `src/pointerSizeofProof.ts`, `src/sinkAnchor.ts`, `src/evidenceAdmissibility.ts`), backed by 137 mutation-audit cells at **0 unsafe refutations** and multi-gate compiler-verified patch synthesis (`src/patchVerify.ts`).
```

- [ ] **Step 2: Register the new test suites in `D:/FYP/vulsdetector-extension/vulsdetector/package.json`**

Add `"vulnhunterx-port:test"` to `scripts` in `D:/FYP/vulsdetector-extension/vulsdetector/package.json`:

```json
    "vulnhunterx-port:test": "npm run compile-tests && node scripts/sink_anchor_test.cjs && node scripts/verification_case_test.cjs && node scripts/evidence_admissibility_test.cjs && node scripts/pointer_sizeof_proof_test.cjs && node scripts/pack_applicability_test.cjs && node scripts/free_and_field_index_test.cjs && node scripts/key_pool_test.cjs",
```

- [ ] **Step 3: Run `vulnhunterx-port:test` and `accuracy:gate`**

Run: `rtk npm run vulnhunterx-port:test && rtk npm run accuracy:gate`
Expected: PASS on all 7 new test suites, `abstention guard: ok`, `1.00 / 1.00` reviewed precision, `0` unsafe refutations in `soundness_audit.cjs`.

- [ ] **Step 4: Commit**

```bash
git add D:/FYP/RELATED_WORK_LLM_STATIC.md package.json
git commit -m "docs(related-work): position VulnHunterX and wire vulnhunterx-port:test suite"
```
