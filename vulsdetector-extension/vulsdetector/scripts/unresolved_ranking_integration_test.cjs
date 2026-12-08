'use strict';
/**
 * Integration test for the presentation sort in `rankFindings`
 * (src/extension.ts), which wires `compareUnresolved` / `RankableUnresolved`
 * (src/unresolvedRanking.ts) into the `unresolved` bucket of the ordering.
 *
 * This loads the real compiled `dist/extension.js` bundle into a Node `vm`
 * context with a mocked `vscode` module (the same pattern used by
 * `scripts/integration_test.cjs`'s `loadExtensionTestApi()`), and calls the
 * real `rankFindings(findings, context)` directly with synthetic `Finding[]`
 * objects. `rankFindings` recomputes each finding's `evidenceContract`,
 * `likelihoodTier`, and `priorityScore` from scratch via `adjudicateAlert`
 * and `buildVulnerabilityEvidenceContract` (mirroring how the real scan
 * pipeline calls it), so the synthetic findings below carry raw `file`/
 * `cwe`/`ruleId`/`code`/`findingCode` fields rather than pre-set
 * `evidenceContract`/`priorityScore` values — those are overwritten by the
 * function under test, exactly as they would be in the real extension.
 *
 * Run: npm run compile && node scripts/unresolved_ranking_integration_test.cjs
 */
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const root = path.resolve(__dirname, '..');
const bundle = path.join(root, 'dist', 'extension.js');

if (!fs.existsSync(bundle)) {
    console.error(`Missing ${bundle} - run "npm run compile" first.`);
    process.exit(1);
}

// Minimal mock of the `vscode` module surface `dist/extension.js` touches at
// load time / inside `rankFindings`'s call graph. Scoped down from the full
// mock in scripts/integration_test.cjs since this test only exercises
// `rankFindings`, not scanning, webviews, or file I/O.
const vscodeMock = {
    workspace: {
        workspaceFolders: [],
        getConfiguration() {
            return { get: (_key, fallback) => fallback, update: () => Promise.resolve() };
        },
        onDidSaveTextDocument() { return { dispose() {} }; },
        onDidChangeTextDocument() { return { dispose() {} }; },
        findFiles: async () => []
    },
    window: {
        activeTextEditor: undefined,
        setStatusBarMessage: () => ({ dispose() {} }),
        showInformationMessage: async () => undefined,
        showWarningMessage: async () => undefined,
        showErrorMessage: async () => undefined,
        createWebviewPanel: () => ({ webview: { html: '', onDidReceiveMessage() {}, postMessage: async () => true } })
    },
    languages: {
        createDiagnosticCollection: () => ({ clear() {}, set() {}, get: () => [], delete() {}, dispose() {} }),
        registerCodeActionsProvider: () => ({ dispose() {} })
    },
    commands: { registerCommand: () => ({ dispose() {} }) },
    Uri: class Uri { constructor(fsPath) { this.fsPath = fsPath; } static file(fsPath) { return new Uri(fsPath); } },
    RelativePattern: class RelativePattern {},
    Range: class Range {
        constructor(start, startCharacter, end, endCharacter) {
            this.start = { line: start, character: startCharacter };
            this.end = { line: end, character: endCharacter };
        }
    },
    Diagnostic: class Diagnostic {
        constructor(range, message, severity) { this.range = range; this.message = message; this.severity = severity; }
    },
    DiagnosticSeverity: { Error: 0, Warning: 1 },
    CodeAction: class CodeAction {},
    CodeActionKind: { QuickFix: 'quickfix' },
    WorkspaceEdit: class WorkspaceEdit { constructor() { this.replacements = []; } replace() {} },
    ProgressLocation: { Notification: 1 },
    ViewColumn: { Beside: 2 },
    ConfigurationTarget: { Workspace: 1 }
};

function loadExtensionTestApi() {
    const code = fs.readFileSync(bundle, 'utf8') + `
module.exports.__test = { rankFindings };`;
    const context = {
        module: { exports: {} },
        exports: {},
        require: id => (id === 'vscode' ? vscodeMock : require(id)),
        console,
        process,
        Buffer,
        AbortController,
        setTimeout,
        clearTimeout,
        URL,
        fetch,
        __dirname: path.dirname(bundle),
        __filename: bundle
    };
    vm.runInNewContext(code, context, { filename: bundle });
    return context.module.exports.__test;
}

const { rankFindings } = loadExtensionTestApi();

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

function finding(overrides) {
    return {
        file: 'fixture.cpp',
        startLine: 2,
        endLine: 2,
        engine: 'semgrep',
        confidence: 'HIGH',
        ...overrides
    };
}

console.log('rankFindings: real compareUnresolved wiring (dist/extension.js)');

// ---------------------------------------------------------------------------
// Assertion 1 (original ordering assertion, now against the real function):
// a finding whose judge derived the single premise that would settle the
// alert (evidenceContract.condition.ifTrue === 'violation-supported') sorts
// before an otherwise-identical unresolved finding with no such condition,
// even when priorityScore ties exactly.
//
// The condition only surfaces when a cross-file capacity resolver is
// available (`resolveDestinationCapacity` needs a `resolution` provider), so
// a minimal `WorkspaceContext`-shaped mock is supplied as the second
// argument to `rankFindings`, exactly as `buildWorkspaceContext()` would be
// in the real extension.
check('a finding whose judge derived the violation condition sorts first, even at an equal priorityScore', () => {
    const strongCondition = finding({
        cwe: 'CWE-119',
        ruleId: 'cwe-119-memcpy-no-bounds',
        findingCode: 'memcpy(dst, src, len);',
        code: 'void copyStrong(char *dst, const char *src, size_t len) {\n  if (len <= 64) {\n    memcpy(dst, src, len);\n  }\n}'
    });
    const noCondition = finding({
        cwe: 'CWE-119',
        ruleId: 'cwe-119-memcpy-no-bounds',
        findingCode: 'memcpy(buf, src, len);',
        code: 'void copyWeak(char *buf, const char *src, size_t len) {\n  memcpy(buf, src, len);\n}'
    });
    const context = {
        isReady: true,
        // 'dst' resolves to a known 8-byte capacity (as if declared at a call
        // site elsewhere in the workspace); 'buf' resolves to nothing, so
        // copyWeak's alert has no premise to offer.
        resolveCapacity: expression => (expression === 'dst'
            ? { found: true, capacity: 8, symbol: 'dst', macroChain: [], evidence: 'caller.c:1', closedWorld: true }
            : { found: false, macroChain: [] }),
        capacityFactsForSink: () => [],
        memberType: () => undefined
    };

    const ranked = rankFindings([noCondition, strongCondition], context);

    assert.strictEqual(ranked[0].evidenceContract.outcome, 'unresolved');
    assert.strictEqual(ranked[1].evidenceContract.outcome, 'unresolved');
    assert.strictEqual(ranked[0].evidenceContract.condition?.ifTrue, 'violation-supported',
        'the condition-bearing finding must be the one that sorted first');
    assert.strictEqual(ranked[1].evidenceContract.condition, undefined,
        'the no-condition finding must be the one that sorted second');
    assert.strictEqual(ranked[0].priorityScore, ranked[1].priorityScore,
        'priorityScore is tied, so only the condition rung of the ladder can explain the order');
});

// ---------------------------------------------------------------------------
// Assertion 2 (Finding 2, bullet 1 - bucket separation): a finding whose
// outcome is 'violation-supported' must sort before ALL 'unresolved'
// findings, regardless of ladder/priorityScore values. The unresolved
// finding here is deliberately engineered (extra corroborating engines and
// a 'new' baseline boost) to end up with a HIGHER real priorityScore than
// the violation-supported one, so this only passes if bucket order is
// applied before priorityScore - a pure priority sort would get this wrong.
check('violation-supported always sorts before unresolved, even when the unresolved finding has the higher priorityScore', () => {
    const decidedViolation = finding({
        cwe: 'CWE-119',
        ruleId: 'cwe-119-memcpy-no-bounds',
        findingCode: 'memcpy(dst, src, 16);',
        startLine: 3,
        code: 'void copy(const char *src) {\n  char dst[8];\n  memcpy(dst, src, 16);\n}'
    });
    const highPriorityUnresolved = finding({
        cwe: 'CWE-119',
        ruleId: 'cwe-119-memcpy-no-bounds',
        findingCode: 'memcpy(dst, src, len);',
        startLine: 4,
        code: 'void copy(const char *src, size_t len) {\n  char dst[8];\n  if (len <= 64) {\n    memcpy(dst, src, len);\n  }\n}',
        corroboratingEngines: ['semgrep', 'cppcheck', 'codeql'],
        baselineState: 'new'
    });

    const ranked = rankFindings([highPriorityUnresolved, decidedViolation]);

    assert.strictEqual(ranked[0].evidenceContract.outcome, 'violation-supported');
    assert.strictEqual(ranked[1].evidenceContract.outcome, 'unresolved');
    assert.ok(ranked[1].priorityScore > ranked[0].priorityScore,
        `expected the unresolved finding's priorityScore (${ranked[1].priorityScore}) to exceed the ` +
        `violation-supported finding's (${ranked[0].priorityScore}), so bucket order is the only thing that can explain the result`);
});

// ---------------------------------------------------------------------------
// Assertion 3 (Finding 2, bullet 2 - ladder falls through to priorityScore):
// two unresolved findings with identical likelihoodTier, no condition, tied
// established facts, and identical missingEvidence, but different
// priorityScore, must sort by priorityScore descending - exactly as before
// this task's change. The only difference between the two findings below is
// `baselineState`, which affects only priorityScore (via the ranking
// evidence ledger's baseline boost) and never feeds into adjudicateAlert or
// buildVulnerabilityEvidenceContract, so every ladder rung above
// priorityScore ties.
check('two unresolved findings with a fully-tied ladder sort by priorityScore descending', () => {
    const newFinding = finding({
        cwe: 'CWE-119',
        ruleId: 'cwe-119-memcpy-no-bounds',
        findingCode: 'memcpy(dst, src, len);',
        code: 'void copy(char *dst, const char *src, size_t len) {\n  memcpy(dst, src, len);\n}',
        baselineState: 'new'
    });
    const existingFinding = finding({
        cwe: 'CWE-119',
        ruleId: 'cwe-119-memcpy-no-bounds',
        findingCode: 'memcpy(dst, src, len);',
        code: 'void copy(char *dst, const char *src, size_t len) {\n  memcpy(dst, src, len);\n}'
    });

    const ranked = rankFindings([existingFinding, newFinding]);

    assert.strictEqual(ranked[0].evidenceContract.outcome, 'unresolved');
    assert.strictEqual(ranked[1].evidenceContract.outcome, 'unresolved');
    assert.strictEqual(ranked[0].likelihoodTier, ranked[1].likelihoodTier);
    assert.strictEqual(ranked[0].evidenceContract.condition, undefined);
    assert.strictEqual(ranked[1].evidenceContract.condition, undefined);
    assert.strictEqual(ranked[0].evidenceContract.facts.length, ranked[1].evidenceContract.facts.length,
        'established fact count must tie for this assertion to isolate priorityScore');
    assert.deepStrictEqual(ranked[0].evidenceContract.missingEvidence, ranked[1].evidenceContract.missingEvidence);
    assert.ok(ranked[0].priorityScore > ranked[1].priorityScore,
        'the higher-priorityScore finding (baselineState "new") must sort first once the ladder above it ties');
    assert.strictEqual(ranked[0].baselineState, 'new');
});

console.log(`\n${passed} checks passed`);
