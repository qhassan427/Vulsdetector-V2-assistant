# CodeQL Path Coverage Spike Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Answer a feasibility question — of the alerts the current pipeline already leaves undecided (`evidenceContract.outcome === 'unresolved'`), how many would gain a ≥2-node CodeQL analyzer path (the kind [Option 1](2026-08-27-codeql-path-report-card.md) now displays on the report card) if CodeQL actually ran against their source? This is a measurement spike per superpowers:brainstorming, not a shipped feature: its deliverable is a number and a report file, not product code. The scripts it produces are throwaway measurement tooling — they stay in `scripts/` for reproducibility but are never wired into `accuracy:gate` or any other CI-facing check.

**Architecture:** A standalone Node driver (`scripts/codeql_path_coverage_spike.cjs`) reads the 206 alerts already recorded as `unresolved` in `evaluation/results/juliet-static-tools.json` (an existing semgrep+cppcheck run against the Juliet C/C++ 1.3 corpus at `.vulsdetector-tmp/juliet-cpp-1.3`, which is real, on-disk, compilable source — unlike PrimeVul/DiverseVul/SecVulEval's single-function snippets, which pull in undeclared types and won't compile standalone). The driver groups those alerts' files into CodeQL-buildable compile units (Juliet's split-flow variants, e.g. `..._22a.c`/`..._22b.c`, need both halves in one database; everything else is single-file), builds one CodeQL database per unit with the exact `<compiler> -c <file> -o <obj>` shape `src/extension.ts`'s own `ensureCodeQLDatabase`/`createAutoRepoCodeQLBuildCommand` already use in production, analyzes each with the extension's default query suite, and matches each undecided alert's file+line against the resulting SARIF's `codeFlows`. Two pieces of this — SARIF path extraction and testcase grouping — are genuinely reusable, easy to get subtly wrong (wrong file matched, wrong path chosen), and get real unit tests. The orchestration driver that spawns `codeql` and `gcc` does not get a unit test, matching this repo's existing convention for `scripts/evaluate_*.cjs` entry points (verified instead by a small `--limit` run before the full sweep).

**Tech Stack:** Node `.cjs` (this repo's convention for `scripts/`, no TypeScript compile step needed — these modules are plain JS), the CodeQL CLI (confirmed on `PATH` in this environment, `codeql --version` → 2.25.6), `gcc` (confirmed on `PATH`, MSYS2 gcc 16.1.0), the existing Juliet corpus at `.vulsdetector-tmp/juliet-cpp-1.3`, and `evaluation/results/juliet-static-tools.json` as the labeled-undecided-alert source.

**Spec:** None. This is a bounded measurement spike (superpowers:brainstorming's spike path), scoped directly in this Goal/Architecture section rather than a separate design doc. The build mechanism below was hand-verified against one real Juliet testcase (single-file + `testcasesupport/io.c`, `&&`-joined `--command`, absolute Windows paths, `codeql/cpp-queries:codeql-suites/cpp-security-extended.qls`) before this plan was written: `codeql database create` succeeded and `codeql database analyze` produced a SARIF result with a real multi-node `codeFlows` entry in 46s.

## Global Constraints

- Never conflate "CodeQL ran and found nothing" with "the build/analyze step failed." Every alert's outcome must be one of `path-found`, `result-found-no-path`, `no-codeql-result`, `build-failed`, or `analyze-failed` — never silently dropped or defaulted.
- Every one of the 206 undecided alerts in `evaluation/results/juliet-static-tools.json` must appear exactly once in the final report's `alerts` array.
- Use the extension's default "standard" profile query suite verbatim: `codeql/cpp-queries:codeql-suites/cpp-security-extended.qls`. The project's custom query pack (`getCustomCodeQLPackPath()` in `src/extension.ts`) is deliberately out of scope for this spike — it resolves against `extensionContext.extensionPath`, a VS Code-extension-host-only value not available to a headless script — so this measurement is a lower bound on what a real in-editor scan would find, not an exact replica of it. State this bound in the final report, don't paper over it.
- This is throwaway spike tooling (superpowers:brainstorming's spike classification): no changes to `src/`, no new entry in `accuracy:gate`. The two lib modules get unit tests because the logic they contain is easy to get subtly wrong in a way that would corrupt the measurement, not because this is production code.
- All CodeQL scratch state (databases, SARIF, build objects) goes under `.vulsdetector-tmp/codeql-path-coverage-spike/`, which is already covered by this repo's `.gitignore` (`.vulsdetector-tmp/`) — never write scratch state anywhere else.
- Use absolute paths (via `path.resolve`) everywhere a path crosses into a `codeql`/`gcc` `--command` string. The hand-verification above failed with forward-slash-relative paths (`cc1.exe: fatal error: ... No such file or directory`) because `codeql database create` executes `--command` with its own working directory (the `--source-root`), not the script's; absolute paths sidestep that class of bug entirely.

---

### Task 1: SARIF path extraction and alert matching

**Files:**
- Create: `scripts/lib/codeqlPathCoverage.cjs`
- Test: `scripts/codeql_path_coverage_test.cjs`
- Modify: `package.json` (add `codeql-path-coverage:test` script)

**Interfaces:**
- Produces: `sarifUriToPath(rootPath: string, uri: string): string`, `extractPathFromResult(rootPath: string, result: object): Array<{file: string, startLine: number, endLine: number, message?: string}> | undefined`, `matchesAlert(alertFile: string, alertLine: number, resultFile: string, resultLine: number, toleranceLines: number): boolean`. Task 3 imports all three from `./lib/codeqlPathCoverage.cjs`.

- [ ] **Step 1: Write the failing test**

Create `scripts/codeql_path_coverage_test.cjs`:

```js
'use strict';
const assert = require('assert');
const path = require('path');
const { sarifUriToPath, extractPathFromResult, matchesAlert } = require('./lib/codeqlPathCoverage.cjs');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

console.log('sarifUriToPath');
check('joins a plain relative uri against rootPath', () => {
    const result = sarifUriToPath('C:\\corpus', 'testcases\\a.c');
    assert.strictEqual(result, path.normalize('C:\\corpus\\testcases\\a.c'));
});
check('converts a WSL-style file:// uri to a Windows path', () => {
    const result = sarifUriToPath('C:\\corpus', 'file:///mnt/d/foo/bar.c');
    assert.strictEqual(result, path.normalize('D:\\foo\\bar.c'));
});
check('strips a leading slash from an absolute drive-letter uri', () => {
    const result = sarifUriToPath('C:\\corpus', '/D:/foo/bar.c');
    assert.strictEqual(result, path.normalize('D:\\foo\\bar.c'));
});
check('leaves an already-absolute path untouched', () => {
    const result = sarifUriToPath('C:\\corpus', 'D:\\foo\\bar.c');
    assert.strictEqual(result, path.normalize('D:\\foo\\bar.c'));
});

console.log('extractPathFromResult');
check('returns undefined when the result has no codeFlows', () => {
    assert.strictEqual(extractPathFromResult('C:\\corpus', {}), undefined);
});
check('returns undefined for a single-node threadFlow (below the path threshold)', () => {
    const result = {
        codeFlows: [{ threadFlows: [{ locations: [
            { location: { physicalLocation: { artifactLocation: { uri: 'a.c' }, region: { startLine: 5 } } } }
        ] }] }]
    };
    assert.strictEqual(extractPathFromResult('C:\\corpus', result), undefined);
});
check('extracts a multi-node path with resolved file paths', () => {
    const result = {
        codeFlows: [{ threadFlows: [{ locations: [
            { location: { physicalLocation: { artifactLocation: { uri: 'a.c' }, region: { startLine: 5 }, message: undefined } } },
            { location: { physicalLocation: { artifactLocation: { uri: 'b.c' }, region: { startLine: 9 } }, message: { text: '  reaches sink  ' } } }
        ] }] }]
    };
    const nodes = extractPathFromResult('C:\\corpus', result);
    assert.strictEqual(nodes.length, 2);
    assert.strictEqual(nodes[0].file, path.normalize('C:\\corpus\\a.c'));
    assert.strictEqual(nodes[1].file, path.normalize('C:\\corpus\\b.c'));
    assert.strictEqual(nodes[1].startLine, 9);
    assert.strictEqual(nodes[1].message, 'reaches sink');
});
check('picks the longest candidate threadFlow when several exist', () => {
    const twoNode = [
        { location: { physicalLocation: { artifactLocation: { uri: 'a.c' }, region: { startLine: 1 } } } },
        { location: { physicalLocation: { artifactLocation: { uri: 'a.c' }, region: { startLine: 2 } } } }
    ];
    const threeNode = [
        { location: { physicalLocation: { artifactLocation: { uri: 'a.c' }, region: { startLine: 1 } } } },
        { location: { physicalLocation: { artifactLocation: { uri: 'a.c' }, region: { startLine: 2 } } } },
        { location: { physicalLocation: { artifactLocation: { uri: 'a.c' }, region: { startLine: 3 } } } }
    ];
    const result = { codeFlows: [{ threadFlows: [{ locations: twoNode }, { locations: threeNode }] }] };
    const nodes = extractPathFromResult('C:\\corpus', result);
    assert.strictEqual(nodes.length, 3);
});

console.log('matchesAlert');
check('matches the same file with the line exactly equal', () => {
    assert.strictEqual(matchesAlert('C:\\corpus\\a.c', 10, 'C:\\corpus\\a.c', 10, 3), true);
});
check('matches within the given line tolerance', () => {
    assert.strictEqual(matchesAlert('C:\\corpus\\a.c', 10, 'C:\\corpus\\a.c', 13, 3), true);
});
check('rejects a line outside the tolerance', () => {
    assert.strictEqual(matchesAlert('C:\\corpus\\a.c', 10, 'C:\\corpus\\a.c', 14, 3), false);
});
check('rejects a different file even at the same line', () => {
    assert.strictEqual(matchesAlert('C:\\corpus\\a.c', 10, 'C:\\corpus\\b.c', 10, 3), false);
});
check('matches the same file across case and slash-direction differences', () => {
    assert.strictEqual(matchesAlert('C:\\corpus\\A.C', 10, 'c:/corpus/a.c', 10, 3), true);
});

console.log(`\n${passed} passed`);
```

- [ ] **Step 2: Run test to verify it fails**

Run: `node scripts/codeql_path_coverage_test.cjs`
Expected: FAIL with `Cannot find module './lib/codeqlPathCoverage.cjs'`

- [ ] **Step 3: Write minimal implementation**

Create `scripts/lib/codeqlPathCoverage.cjs`:

```js
'use strict';
const path = require('path');

/**
 * Converts a SARIF artifactLocation.uri into a filesystem path anchored at
 * rootPath. Mirrors src/extension.ts's sarifUriToPath: this module cannot
 * import that file directly (it pulls in the `vscode` module, which only
 * exists inside the extension host — every other headless eval script in
 * this repo re-implements what it needs rather than requiring extension.js).
 */
function sarifUriToPath(rootPath, uri) {
    let decoded = uri || '';
    try {
        decoded = decodeURIComponent(decoded);
    } catch {
        // Malformed percent-escape: keep the original URI.
    }

    let withoutFileScheme = decoded.replace(/^file:\/\//i, '');
    const wslPath = withoutFileScheme.match(/^\/?mnt\/([a-z])\/(.*)$/i);
    if (wslPath) {
        return path.normalize(`${wslPath[1].toUpperCase()}:\\${wslPath[2].replace(/\//g, '\\')}`);
    }
    if (/^\/[a-z]:[\\/]/i.test(withoutFileScheme)) {
        withoutFileScheme = withoutFileScheme.slice(1);
    }
    if (/^[a-z]:[\\/]/i.test(withoutFileScheme) || path.isAbsolute(withoutFileScheme)) {
        return path.normalize(withoutFileScheme);
    }
    return path.normalize(path.join(rootPath, withoutFileScheme));
}

function cleanText(value) {
    return (value || '').replace(/\s+/g, ' ').trim();
}

/**
 * Pulls the longest >=2-node threadFlow out of a SARIF result's codeFlows,
 * or undefined if every threadFlow on this result has fewer than 2 nodes.
 * Mirrors src/extension.ts's extractCodeQLPathEvidence (same >=2-node
 * threshold Option 1 uses to decide whether a finding gets an analyzer-path
 * section on the report card), minus the file-path dedup extension.ts does
 * for consecutive identical nodes — not needed here since this spike only
 * cares about node count and the first/last node's location.
 */
function extractPathFromResult(rootPath, result) {
    const candidatePaths = [];
    for (const codeFlow of result.codeFlows || []) {
        for (const threadFlow of codeFlow.threadFlows || []) {
            const nodes = [];
            for (const threadLocation of threadFlow.locations || []) {
                const location = threadLocation.location || threadLocation;
                const physical = location.physicalLocation;
                if (!physical) { continue; }
                const region = physical.region || {};
                nodes.push({
                    file: sarifUriToPath(rootPath, physical.artifactLocation?.uri || ''),
                    startLine: region.startLine || 1,
                    endLine: region.endLine || region.startLine || 1,
                    message: cleanText(location.message?.text || threadLocation.message?.text || '') || undefined
                });
            }
            if (nodes.length >= 2) { candidatePaths.push(nodes); }
        }
    }
    if (!candidatePaths.length) { return undefined; }
    candidatePaths.sort((left, right) => right.length - left.length);
    return candidatePaths[0];
}

/**
 * True when a SARIF result at (resultFile, resultLine) is plausibly the
 * same alert site as an undecided alert at (alertFile, alertLine): the
 * same file (path-normalized, case-insensitive) and within toleranceLines
 * of each other. The tolerance absorbs SARIF vs. semgrep line-anchoring
 * differences on the same statement (e.g. a macro expansion, or a
 * multi-line call CodeQL anchors at the open paren but semgrep anchors at
 * the argument).
 */
function matchesAlert(alertFile, alertLine, resultFile, resultLine, toleranceLines) {
    const a = path.normalize(alertFile).toLowerCase();
    const r = path.normalize(resultFile).toLowerCase();
    if (a !== r) { return false; }
    return Math.abs(alertLine - resultLine) <= toleranceLines;
}

module.exports = { sarifUriToPath, extractPathFromResult, matchesAlert, cleanText };
```

- [ ] **Step 4: Run test to verify it passes**

Run: `node scripts/codeql_path_coverage_test.cjs`
Expected: PASS, `13 passed`

- [ ] **Step 5: Add the npm alias**

In `package.json`, add this line next to the other ungrouped `*_test.cjs` aliases (e.g. beside `"codeql-query:test": "node scripts/codeql_query_test.cjs",`):

```json
    "codeql-path-coverage:test": "node scripts/codeql_path_coverage_test.cjs",
```

- [ ] **Step 6: Commit**

```bash
git add scripts/lib/codeqlPathCoverage.cjs scripts/codeql_path_coverage_test.cjs package.json
git commit -m "spike: add SARIF path-extraction and alert-matching helpers"
```

---

### Task 2: Undecided-alert loading and testcase grouping

**Files:**
- Create: `scripts/lib/julietTestcaseGroups.cjs`
- Test: `scripts/juliet_testcase_groups_test.cjs`
- Create fixtures: `scripts/fixtures/juliet-coverage-spike/evidence.json`, `scripts/fixtures/juliet-coverage-spike/testcasesupport/io.c`, `scripts/fixtures/juliet-coverage-spike/testcases/CWE121_Stack_Based_Buffer_Overflow/s03/CWE121_Stack_Based_Buffer_Overflow__CWE805_char_alloca_ncpy_12.c`, `scripts/fixtures/juliet-coverage-spike/testcases/CWE134_Uncontrolled_Format_String/s01/CWE134_Uncontrolled_Format_String__char_connect_socket_fprintf_22a.c`, `scripts/fixtures/juliet-coverage-spike/testcases/CWE134_Uncontrolled_Format_String/s01/CWE134_Uncontrolled_Format_String__char_connect_socket_fprintf_22b.c`
- Modify: `package.json` (add `juliet-testcase-groups:test` script)

**Interfaces:**
- Consumes: nothing from Task 1.
- Produces: `loadUndecidedAlerts(evidenceJsonPath: string): Array<{family, file, function, line, cwe, ruleId, engine}>`, `groupIntoTestcases(alerts: Array<...>, corpusRoot: string): Array<{id: string, sourceFiles: string[], alerts: Array<{...alert, absFile: string}>}>`. Task 3 imports both from `./lib/julietTestcaseGroups.cjs`.

- [ ] **Step 1: Create the fixtures**

Create `scripts/fixtures/juliet-coverage-spike/testcasesupport/io.c`:

```c
/* Fixture stand-in for testcasesupport/io.c — grouping logic only needs
 * this file to exist on disk, never compiles it. */
void printLine(const char *line) { (void)line; }
```

Create `scripts/fixtures/juliet-coverage-spike/testcases/CWE121_Stack_Based_Buffer_Overflow/s03/CWE121_Stack_Based_Buffer_Overflow__CWE805_char_alloca_ncpy_12.c`:

```c
/* Fixture stand-in for a single-file Juliet testcase. */
void CWE121_Stack_Based_Buffer_Overflow__CWE805_char_alloca_ncpy_12_bad(void) {}
```

Create `scripts/fixtures/juliet-coverage-spike/testcases/CWE134_Uncontrolled_Format_String/s01/CWE134_Uncontrolled_Format_String__char_connect_socket_fprintf_22a.c`:

```c
/* Fixture stand-in for half "a" of a split-flow Juliet testcase. */
void CWE134_Uncontrolled_Format_String__char_connect_socket_fprintf_22_bad_sink(char *data) {}
```

Create `scripts/fixtures/juliet-coverage-spike/testcases/CWE134_Uncontrolled_Format_String/s01/CWE134_Uncontrolled_Format_String__char_connect_socket_fprintf_22b.c`:

```c
/* Fixture stand-in for half "b" of a split-flow Juliet testcase. */
void CWE134_Uncontrolled_Format_String__char_connect_socket_fprintf_22_bad_source(void) {}
```

Create `scripts/fixtures/juliet-coverage-spike/evidence.json` (shaped like `evaluation/results/juliet-static-tools.json`'s `evidenceRows`, with one resolved row mixed in to prove the outcome filter):

```json
{
  "evidenceRows": [
    {
      "family": "CWE121_Stack_Based_Buffer_Overflow",
      "file": "testcases/CWE121_Stack_Based_Buffer_Overflow/s03/CWE121_Stack_Based_Buffer_Overflow__CWE805_char_alloca_ncpy_12.c",
      "function": "CWE121_Stack_Based_Buffer_Overflow__CWE805_char_alloca_ncpy_12_bad",
      "line": 43,
      "cwe": "CWE-787",
      "ruleId": "rules.cwe-787-memset-overflow",
      "engine": "semgrep",
      "evidenceOutcome": "unresolved"
    },
    {
      "family": "CWE134_Uncontrolled_Format_String",
      "file": "testcases/CWE134_Uncontrolled_Format_String/s01/CWE134_Uncontrolled_Format_String__char_connect_socket_fprintf_22a.c",
      "function": "CWE134_Uncontrolled_Format_String__char_connect_socket_fprintf_22_bad_sink",
      "line": 30,
      "cwe": "CWE-134",
      "ruleId": "rules.cwe-134-format-string",
      "engine": "semgrep",
      "evidenceOutcome": "unresolved"
    },
    {
      "family": "CWE134_Uncontrolled_Format_String",
      "file": "testcases/CWE134_Uncontrolled_Format_String/s01/CWE134_Uncontrolled_Format_String__char_connect_socket_fprintf_22b.c",
      "function": "CWE134_Uncontrolled_Format_String__char_connect_socket_fprintf_22_bad_source",
      "line": 12,
      "cwe": "CWE-134",
      "ruleId": "rules.cwe-134-format-string",
      "engine": "semgrep",
      "evidenceOutcome": "unresolved"
    },
    {
      "family": "CWE121_Stack_Based_Buffer_Overflow",
      "file": "testcases/CWE121_Stack_Based_Buffer_Overflow/s03/CWE121_Stack_Based_Buffer_Overflow__CWE805_char_alloca_ncpy_12.c",
      "function": "CWE121_Stack_Based_Buffer_Overflow__CWE805_char_alloca_ncpy_12_bad",
      "line": 43,
      "cwe": "CWE-787",
      "ruleId": "rules.cwe-787-memset-overflow-resolved",
      "engine": "semgrep",
      "evidenceOutcome": "violation-supported"
    }
  ]
}
```

- [ ] **Step 2: Write the failing test**

Create `scripts/juliet_testcase_groups_test.cjs`:

```js
'use strict';
const assert = require('assert');
const path = require('path');
const { loadUndecidedAlerts, groupIntoTestcases } = require('./lib/julietTestcaseGroups.cjs');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

const fixtureRoot = path.join(__dirname, 'fixtures', 'juliet-coverage-spike');
const evidencePath = path.join(fixtureRoot, 'evidence.json');

console.log('loadUndecidedAlerts');
check('keeps only unresolved rows', () => {
    const alerts = loadUndecidedAlerts(evidencePath);
    assert.strictEqual(alerts.length, 3);
    assert.ok(alerts.every(a => a.ruleId !== 'rules.cwe-787-memset-overflow-resolved'));
});
check('maps the fields grouping and matching need', () => {
    const alerts = loadUndecidedAlerts(evidencePath);
    const first = alerts[0];
    assert.strictEqual(first.family, 'CWE121_Stack_Based_Buffer_Overflow');
    assert.strictEqual(first.line, 43);
    assert.strictEqual(first.cwe, 'CWE-787');
});

console.log('groupIntoTestcases');
check('collapses a split-flow a/b pair into one group with both files plus io.c', () => {
    const alerts = loadUndecidedAlerts(evidencePath);
    const groups = groupIntoTestcases(alerts, fixtureRoot);
    const splitGroup = groups.find(g => g.alerts.some(a => a.file.endsWith('_22a.c')));
    assert.ok(splitGroup, 'expected a group containing the _22a.c alert');
    assert.strictEqual(splitGroup.alerts.length, 2);
    const baseNames = splitGroup.sourceFiles.map(f => path.basename(f)).sort();
    assert.deepStrictEqual(baseNames, [
        'CWE134_Uncontrolled_Format_String__char_connect_socket_fprintf_22a.c',
        'CWE134_Uncontrolled_Format_String__char_connect_socket_fprintf_22b.c',
        'io.c'
    ]);
});
check('does not include a nonexistent sibling like _22c.c', () => {
    const alerts = loadUndecidedAlerts(evidencePath);
    const groups = groupIntoTestcases(alerts, fixtureRoot);
    const splitGroup = groups.find(g => g.alerts.some(a => a.file.endsWith('_22a.c')));
    assert.ok(!splitGroup.sourceFiles.some(f => f.endsWith('_22c.c')));
});
check('gives a single-file testcase its own group with the flaw file plus io.c', () => {
    const alerts = loadUndecidedAlerts(evidencePath);
    const groups = groupIntoTestcases(alerts, fixtureRoot);
    const soloGroup = groups.find(g => g.alerts.some(a => a.file.endsWith('ncpy_12.c')));
    assert.ok(soloGroup);
    assert.strictEqual(soloGroup.alerts.length, 1);
    const baseNames = soloGroup.sourceFiles.map(f => path.basename(f)).sort();
    assert.deepStrictEqual(baseNames, [
        'CWE121_Stack_Based_Buffer_Overflow__CWE805_char_alloca_ncpy_12.c',
        'io.c'
    ]);
});
check('produces exactly one group per distinct testcase', () => {
    const alerts = loadUndecidedAlerts(evidencePath);
    const groups = groupIntoTestcases(alerts, fixtureRoot);
    assert.strictEqual(groups.length, 2);
});
check('every alert carries an absolute absFile path', () => {
    const alerts = loadUndecidedAlerts(evidencePath);
    const groups = groupIntoTestcases(alerts, fixtureRoot);
    for (const group of groups) {
        for (const alert of group.alerts) {
            assert.ok(path.isAbsolute(alert.absFile), `expected absolute path, got ${alert.absFile}`);
        }
    }
});

console.log(`\n${passed} passed`);
```

- [ ] **Step 3: Run test to verify it fails**

Run: `node scripts/juliet_testcase_groups_test.cjs`
Expected: FAIL with `Cannot find module './lib/julietTestcaseGroups.cjs'`

- [ ] **Step 4: Write minimal implementation**

Create `scripts/lib/julietTestcaseGroups.cjs`:

```js
'use strict';
const fs = require('fs');
const path = require('path');

/** Loads the alerts recorded as undecided ('unresolved') in a juliet-static-tools-shaped evaluation JSON's evidenceRows. */
function loadUndecidedAlerts(evidenceJsonPath) {
    const data = JSON.parse(fs.readFileSync(evidenceJsonPath, 'utf8'));
    const rows = data.evidenceRows || [];
    return rows
        .filter(row => row.evidenceOutcome === 'unresolved')
        .map(row => ({
            family: row.family,
            file: row.file,
            function: row.function,
            line: row.line,
            cwe: row.cwe,
            ruleId: row.ruleId,
            engine: row.engine
        }));
}

const SPLIT_FILE_SUFFIX = /^(.*_\d+)[a-d](\.c)$/i;

/**
 * Groups alert files into CodeQL-buildable compile units. Juliet's
 * split-flow variants (..._22a.c / ..._22b.c / ...) put the source and
 * sink in different files that must be compiled into the same database to
 * see a cross-file taint path; every other file is its own single-file
 * testcase. Every group also gets testcasesupport/io.c, which every Juliet
 * testcase needs at link time for printLine (compiling with -c never
 * links, but CodeQL's extractor still needs the file present to resolve
 * the #include in std_testcase.h's callers).
 */
function groupIntoTestcases(alerts, corpusRoot) {
    const supportFile = path.join(corpusRoot, 'testcasesupport', 'io.c');
    const groups = new Map();

    for (const alert of alerts) {
        const absFile = path.join(corpusRoot, alert.file);
        const dir = path.dirname(absFile);
        const base = path.basename(absFile);
        const splitMatch = base.match(SPLIT_FILE_SUFFIX);
        const groupKey = splitMatch ? path.join(dir, `${splitMatch[1]}*${splitMatch[2]}`) : absFile;

        let group = groups.get(groupKey);
        if (!group) {
            let sourceFiles;
            if (splitMatch) {
                sourceFiles = ['a', 'b', 'c', 'd']
                    .map(letter => path.join(dir, `${splitMatch[1]}${letter}${splitMatch[2]}`))
                    .filter(candidate => fs.existsSync(candidate));
            } else {
                sourceFiles = [absFile];
            }
            group = { id: groupKey, sourceFiles: [...sourceFiles, supportFile], alerts: [] };
            groups.set(groupKey, group);
        }
        group.alerts.push({ ...alert, absFile });
    }

    return [...groups.values()];
}

module.exports = { loadUndecidedAlerts, groupIntoTestcases };
```

- [ ] **Step 5: Run test to verify it passes**

Run: `node scripts/juliet_testcase_groups_test.cjs`
Expected: PASS, `7 passed`

- [ ] **Step 6: Add the npm alias**

In `package.json`, add next to `codeql-path-coverage:test`:

```json
    "juliet-testcase-groups:test": "node scripts/juliet_testcase_groups_test.cjs",
```

- [ ] **Step 7: Commit**

```bash
git add scripts/lib/julietTestcaseGroups.cjs scripts/juliet_testcase_groups_test.cjs scripts/fixtures/juliet-coverage-spike package.json
git commit -m "spike: add undecided-alert loading and testcase grouping"
```

---

### Task 3: The measurement driver

**Files:**
- Create: `scripts/codeql_path_coverage_spike.cjs`

**Interfaces:**
- Consumes: `sarifUriToPath`, `extractPathFromResult`, `matchesAlert` from `./lib/codeqlPathCoverage.cjs` (Task 1); `loadUndecidedAlerts`, `groupIntoTestcases` from `./lib/julietTestcaseGroups.cjs` (Task 2).
- Produces: two files, `evaluation/results/<outStem>.json` and `evaluation/results/<outStem>.md` (default `outStem` = `codeql-path-coverage-spike`), plus stdout progress lines. No functions this plan's later tasks import — Task 4 runs this file as a CLI, it doesn't call into it.

- [ ] **Step 1: Write the driver**

Create `scripts/codeql_path_coverage_spike.cjs`:

```js
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawnSync } = require('child_process');
const { sarifUriToPath, extractPathFromResult, matchesAlert } = require('./lib/codeqlPathCoverage.cjs');
const { loadUndecidedAlerts, groupIntoTestcases } = require('./lib/julietTestcaseGroups.cjs');

const projectRoot = path.resolve(__dirname, '..');

function argValue(flag, fallback) {
    const prefix = `--${flag}=`;
    const found = process.argv.find(a => a.startsWith(prefix));
    return found ? found.slice(prefix.length) : fallback;
}

const evidencePath = path.resolve(projectRoot, argValue('evidence', path.join('evaluation', 'results', 'juliet-static-tools.json')));
const corpusRoot = path.resolve(projectRoot, argValue('corpus', path.join('.vulsdetector-tmp', 'juliet-cpp-1.3')));
const outStem = argValue('out', 'codeql-path-coverage-spike');
const limitArg = argValue('limit', '');
const limit = limitArg ? Number(limitArg) : Infinity;

const CODEQL_COMMAND = process.env.VULSDETECTOR_CODEQL_COMMAND || 'codeql';
const GCC_COMMAND = process.env.VULSDETECTOR_CC_COMMAND || 'gcc';
// Matches the "standard" profile's primary suite from
// resolveCodeQLQuerySelection in src/extension.ts. The project's custom
// query pack is intentionally excluded — see Global Constraints.
const QUERY_SUITE = 'codeql/cpp-queries:codeql-suites/cpp-security-extended.qls';
const LINE_TOLERANCE = 3;
const DB_CREATE_TIMEOUT_MS = 180000;
const DB_ANALYZE_TIMEOUT_MS = 300000;

const scratchRoot = path.join(projectRoot, '.vulsdetector-tmp', 'codeql-path-coverage-spike');
fs.mkdirSync(scratchRoot, { recursive: true });

function slugForGroup(group) {
    const baseSource = group.sourceFiles.find(f => !f.endsWith(path.join('testcasesupport', 'io.c'))) || group.sourceFiles[0];
    const base = path.basename(baseSource, '.c').replace(/[^a-z0-9_-]/gi, '_').slice(0, 60);
    const hash = crypto.createHash('sha1').update(group.id).digest('hex').slice(0, 10);
    return `${base}-${hash}`;
}

function buildDatabase(group, slug) {
    const scratchDir = path.join(scratchRoot, slug);
    fs.mkdirSync(scratchDir, { recursive: true });
    const dbPath = path.join(scratchDir, 'db');

    const includeDirs = [...new Set(group.sourceFiles.map(f => path.dirname(f)))];
    const includeArgs = includeDirs.map(d => `-I "${d}"`).join(' ');
    const compileParts = group.sourceFiles.map((file, i) => {
        const obj = path.join(scratchDir, `obj-${i}.o`);
        return `"${GCC_COMMAND}" -std=c11 ${includeArgs} -c "${file}" -o "${obj}"`;
    });
    const buildCommand = compileParts.join(' && ');

    const args = [
        'database', 'create', dbPath,
        '--language=cpp',
        `--command=${buildCommand}`,
        `--source-root=${corpusRoot}`,
        '--overwrite'
    ];
    const result = spawnSync(CODEQL_COMMAND, args, {
        encoding: 'utf8',
        timeout: DB_CREATE_TIMEOUT_MS,
        maxBuffer: 20 * 1024 * 1024,
        windowsHide: true
    });
    if (result.status !== 0 || !fs.existsSync(dbPath)) {
        return { ok: false, dbPath, reason: (result.stderr || result.error?.message || 'unknown build failure').slice(0, 500) };
    }
    return { ok: true, dbPath };
}

function analyzeDatabase(dbPath, slug) {
    const sarifPath = path.join(scratchRoot, slug, 'results.sarif');
    const args = ['database', 'analyze', dbPath, '--format=sarif-latest', `--output=${sarifPath}`, QUERY_SUITE];
    const result = spawnSync(CODEQL_COMMAND, args, {
        encoding: 'utf8',
        timeout: DB_ANALYZE_TIMEOUT_MS,
        maxBuffer: 20 * 1024 * 1024,
        windowsHide: true
    });
    if (result.status !== 0 || !fs.existsSync(sarifPath)) {
        return { ok: false, reason: (result.stderr || result.error?.message || 'unknown analyze failure').slice(0, 500) };
    }
    try {
        const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'));
        const results = [];
        for (const run of sarif.runs || []) {
            for (const sarifResult of run.results || []) {
                results.push(sarifResult);
            }
        }
        return { ok: true, results };
    } catch (e) {
        return { ok: false, reason: `SARIF parse failed: ${e.message}` };
    }
}

function resultPrimaryLocation(result) {
    const loc = result.locations?.[0]?.physicalLocation;
    if (!loc) { return undefined; }
    return {
        file: sarifUriToPath(corpusRoot, loc.artifactLocation?.uri || ''),
        line: loc.region?.startLine || 1
    };
}

function classifyAlert(alert, sarifResults) {
    let outcome = 'no-codeql-result';
    let pathLength = null;
    for (const result of sarifResults) {
        const loc = resultPrimaryLocation(result);
        if (!loc || !matchesAlert(alert.absFile, alert.line, loc.file, loc.line, LINE_TOLERANCE)) { continue; }
        const nodePath = extractPathFromResult(corpusRoot, result);
        if (nodePath) {
            outcome = 'path-found';
            pathLength = nodePath.length;
            break;
        }
        outcome = 'result-found-no-path';
    }
    return { outcome, pathLength };
}

function main() {
    const alerts = loadUndecidedAlerts(evidencePath);
    const groups = groupIntoTestcases(alerts, corpusRoot);
    const groupsToRun = Number.isFinite(limit) ? groups.slice(0, limit) : groups;

    const records = [];
    const failures = [];

    groupsToRun.forEach((group, index) => {
        const slug = slugForGroup(group);
        process.stdout.write(`[${index + 1}/${groupsToRun.length}] ${slug} (${group.alerts.length} alert(s))... `);

        const build = buildDatabase(group, slug);
        if (!build.ok) {
            console.log('build-failed');
            failures.push({ slug, stage: 'build', reason: build.reason });
            for (const alert of group.alerts) {
                records.push({ ...alert, outcome: 'build-failed', pathLength: null });
            }
            return;
        }

        const analysis = analyzeDatabase(build.dbPath, slug);
        if (!analysis.ok) {
            console.log('analyze-failed');
            failures.push({ slug, stage: 'analyze', reason: analysis.reason });
            for (const alert of group.alerts) {
                records.push({ ...alert, outcome: 'analyze-failed', pathLength: null });
            }
            return;
        }

        let pathFoundCount = 0;
        for (const alert of group.alerts) {
            const { outcome, pathLength } = classifyAlert(alert, analysis.results);
            if (outcome === 'path-found') { pathFoundCount++; }
            records.push({ ...alert, outcome, pathLength });
        }
        console.log(`ok (${pathFoundCount}/${group.alerts.length} path-found)`);
    });

    const processedAlertIds = new Set(records.map(r => `${r.file}:${r.line}:${r.ruleId}`));
    const skippedGroups = groups.slice(groupsToRun.length);
    for (const group of skippedGroups) {
        for (const alert of group.alerts) {
            const id = `${alert.file}:${alert.line}:${alert.ruleId}`;
            if (!processedAlertIds.has(id)) {
                records.push({ ...alert, outcome: 'not-run-limit', pathLength: null });
            }
        }
    }

    const counts = {};
    for (const record of records) {
        counts[record.outcome] = (counts[record.outcome] || 0) + 1;
    }
    const byFamily = {};
    for (const record of records) {
        byFamily[record.family] = byFamily[record.family] || { total: 0, pathFound: 0 };
        byFamily[record.family].total++;
        if (record.outcome === 'path-found') { byFamily[record.family].pathFound++; }
    }

    const report = {
        schemaVersion: 1,
        generatedAt: new Date().toISOString(),
        evidenceSource: path.relative(projectRoot, evidencePath),
        corpusRoot: path.relative(projectRoot, corpusRoot),
        querySuite: QUERY_SUITE,
        lineTolerance: LINE_TOLERANCE,
        groupsTotal: groups.length,
        groupsProcessed: groupsToRun.length,
        alertsTotal: alerts.length,
        counts,
        byFamily,
        failures,
        alerts: records
    };

    fs.mkdirSync(path.join(projectRoot, 'evaluation', 'results'), { recursive: true });
    const jsonPath = path.join(projectRoot, 'evaluation', 'results', `${outStem}.json`);
    fs.writeFileSync(jsonPath, JSON.stringify(report, null, 2), 'utf8');

    const pathFound = counts['path-found'] || 0;
    const pct = alerts.length ? ((pathFound / alerts.length) * 100).toFixed(1) : '0.0';
    const mdLines = [
        `# CodeQL Path Coverage Spike`,
        ``,
        `${pathFound} of ${alerts.length} currently-undecided Juliet alerts (${pct}%) carry a >=2-node CodeQL analyzer path under ${QUERY_SUITE}.`,
        ``,
        `Generated: ${report.generatedAt}`,
        `Groups processed: ${groupsToRun.length} of ${groups.length}`,
        ``,
        `## Outcome counts`,
        ``,
        `| Outcome | Count |`,
        `| --- | --- |`,
        ...Object.entries(counts).map(([k, v]) => `| ${k} | ${v} |`),
        ``,
        `## By CWE family`,
        ``,
        `| Family | Path found | Total |`,
        `| --- | --- | --- |`,
        ...Object.entries(byFamily).map(([family, v]) => `| ${family} | ${v.pathFound} | ${v.total} |`),
        ``,
        `## Build/analyze failures`,
        ``,
        failures.length ? `| Slug | Stage | Reason |` : '_none_',
        ...(failures.length ? [`| --- | --- | --- |`, ...failures.map(f => `| ${f.slug} | ${f.stage} | ${f.reason.replace(/\|/g, '\\|').slice(0, 200)} |`)] : [])
    ];
    const mdPath = path.join(projectRoot, 'evaluation', 'results', `${outStem}.md`);
    fs.writeFileSync(mdPath, mdLines.join('\n') + '\n', 'utf8');

    console.log(`\n${pathFound} of ${alerts.length} undecided alerts (${pct}%) carry a path. Report: ${jsonPath}`);
}

main();
```

- [ ] **Step 2: Run a small-scale sanity check**

Run: `node scripts/codeql_path_coverage_spike.cjs --limit=3`
Expected: completes in a few minutes, prints one `[N/3] ... ok (...)` or `build-failed`/`analyze-failed` line per group, and ends with a summary line like `X of Y undecided alerts (Z%) carry a path.` Read the written `evaluation/results/codeql-path-coverage-spike.json` and confirm: `alerts.length` covers every alert from the 3 processed groups plus a `not-run-limit` entry for every alert in the remaining groups; no alert is missing.

- [ ] **Step 3: Commit**

```bash
git add scripts/codeql_path_coverage_spike.cjs
git commit -m "spike: add the CodeQL path coverage measurement driver"
```

---

### Task 4: Full run and findings

**Files:**
- No new files under version control from this task's execution beyond what Task 3 already committed; the run produces `evaluation/results/codeql-path-coverage-spike.json` and `evaluation/results/codeql-path-coverage-spike.md`, and, if the finding is worth carrying forward, a new memory file (outside the repo, per this project's existing memory convention — see `vulsdetector-repo-layout.md` and neighboring files under the memory directory).

**Interfaces:**
- Consumes: `scripts/codeql_path_coverage_spike.cjs` (Task 3), run with no `--limit` so it covers all 206 alerts.

- [ ] **Step 1: Run the full sweep**

> **Superseded during execution — read before following.** A single
> unchunked run does not survive this environment: backgrounded sweeps were
> killed three times at the ~45-70min mark. The sweep was instead run as five
> shorter passes of the same unmodified driver over disjoint evidence subsets,
> then merged. To reproduce, run the five chunks and then
> `node scripts/merge_coverage_chunks.cjs`, which writes the canonical
> `evaluation/results/codeql-path-coverage-spike.json` / `.md` with the
> provenance and caveats the raw driver output does not carry.
>
> Note also that the driver no longer defaults `--out` to the canonical stem —
> that default was removed precisely so a bare re-run cannot overwrite the
> caveated artifact. The bare command below now writes
> `codeql-path-coverage-spike-run.json`, so Step 2 as literally written would
> read a *different*, possibly stale file. Pass `--out` explicitly, or use the
> merge. See the ledger at
> `.superpowers/sdd/2026-08-27-codeql-path-coverage-spike/progress.md`.

Run (in the background — 84 groups at the ~46s-per-analyze the hand-verification measured is on the order of an hour):

```bash
node scripts/codeql_path_coverage_spike.cjs
```

Expected: it runs to completion (or is interrupted and resumed with `--limit` raised — the script always writes whatever it has, so a partial run's JSON is still inspectable), and reports `evaluation/results/codeql-path-coverage-spike.json` / `.md` covering all `groupsTotal` groups.

- [ ] **Step 2: Read the report and confirm it accounts for every alert**

```bash
node -e "const r = require('./evaluation/results/codeql-path-coverage-spike.json'); console.log(r.alertsTotal, r.alerts.length, r.counts);"
```

Expected: `r.alertsTotal === r.alerts.length === 206`, and `r.counts` sums to 206 across `path-found` / `result-found-no-path` / `no-codeql-result` / `build-failed` / `analyze-failed` (no `not-run-limit` entries, since this run has no `--limit`).

- [ ] **Step 3: Commit the report**

```bash
git add evaluation/results/codeql-path-coverage-spike.json evaluation/results/codeql-path-coverage-spike.md
git commit -m "spike: record CodeQL path coverage over undecided Juliet alerts"
```

- [ ] **Step 4: Record the finding as a memory**

Write a new memory file following this project's existing convention (frontmatter `name`/`description`/`metadata.type: project`, body with **Why:**/**How to apply:**, indexed in `MEMORY.md`) stating the headline number from `evaluation/results/codeql-path-coverage-spike.md`, the query-suite caveat (custom pack excluded — this is a lower bound), and whether the hit rate is high enough to justify a decisive judge rule keyed on CodeQL path evidence (the question this spike exists to answer) or not. Link it to the existing `vulsdetector-related-work-llm-static.md` and the Option 1 plan (`2026-08-27-codeql-path-report-card.md`) memories if either becomes relevant.
