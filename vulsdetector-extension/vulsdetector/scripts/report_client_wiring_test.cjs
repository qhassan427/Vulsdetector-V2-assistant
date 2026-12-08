'use strict';
// Regression guard for the whole-branch review finding that the client shipped
// with zero click handlers: every module had its own isolated test, but nothing
// verified the pieces were actually wired together in the *compiled bundle*
// that ships to the webview. This intentionally does not re-test module-level
// behavior (filter.ts, worklist.ts, etc. already have their own tests) — it
// only asserts that the wiring survives into dist/reportClient.js.
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

const bundle = fs.readFileSync(path.join(__dirname, '..', 'dist', 'reportClient.js'), 'utf8');

console.log('client wiring');
check('bundle can request alert detail from the host', () => {
    assert.match(bundle, /report\/detail/, 'client bundle must be able to request alert detail');
});
check('bundle registers a click handler', () => {
    assert.match(bundle, /addEventListener\(.click./, 'client bundle must register a click handler');
});
check('bundle can render layer 2/3 detail', () => {
    assert.match(bundle, /data-layer/, 'client bundle must be able to render layer 2/3 detail');
});
check('bundle wires up scroll-driven virtualization', () => {
    assert.match(bundle, /addEventListener\(.scroll./, 'client bundle must register a scroll handler');
});
check('bundle applies spacer heights via the CSSOM (CSP-safe)', () => {
    assert.match(bundle, /data-h/, 'client bundle must read the CSP-safe data-h spacer markers');
});
check('bundle wires up back-to-overview navigation click', () => {
    assert.match(bundle, /back-to-overview/, 'client bundle must handle back-to-overview action');
    assert.match(bundle, /setView\(["']overview["']\)/, 'client bundle must transition view to overview');
});
check('clicking back-to-overview button dispatches view navigation to overview and resets scroll', () => {
    const messages = [];
    const rootListeners = {};
    const windowListeners = {};
    let rootHtml = '';
    let scrollPos = 0;
    let webviewState;
    const mockRoot = {
        get clientHeight() { return 800; },
        get scrollTop() { return scrollPos; },
        set scrollTop(val) { scrollPos = val; },
        set innerHTML(val) { rootHtml = val; },
        get innerHTML() { return rootHtml; },
        addEventListener: (event, handler) => { rootListeners[event] = handler; },
        querySelectorAll: () => [],
        querySelector: () => null
    };
    const sandbox = {
        console,
        // Browser bundles use Element for focus checks; this fixture has no active element.
        Element: class Element {},
        Set,
        Map,
        Date,
        Math,
        Number,
        acquireVsCodeApi: () => ({
            postMessage: (msg) => messages.push(msg),
            getState: () => webviewState,
            setState: (value) => { webviewState = value; }
        }),
        document: {
            getElementById: (id) => id === 'root' ? mockRoot : null
        },
        window: {
            addEventListener: (event, handler) => { windowListeners[event] = handler; }
        }
    };
    vm.createContext(sandbox);
    vm.runInContext(bundle, sandbox);

    const sampleModel = {
        title: 'Test',
        summary: { scannedFiles: 1, semgrepCount: 1, cppcheckStatus: 'ok', codeqlStatus: 'ok' },
        coverage: { fullyRead: true, files: [] },
        rows: [{
            id: 'r1', file: 'test.c', startLine: 1, endLine: 1, functionName: 'test',
            cwe: 'CWE-787', ruleId: 'r', engine: 'semgrep', status: 'undecided',
            headline: 'test finding', priorityScore: 10, inChangedLines: false
        }]
    };
    windowListeners['message']({ data: { type: 'report/model', model: sampleModel } });
    assert.ok(mockRoot.innerHTML.includes('overview'), 'initial render should show overview');
    assert.match(mockRoot.innerHTML, /data-action="export"/);
    assert.match(mockRoot.innerHTML, /Export SARIF 2\.1\.0/);
    assert.match(mockRoot.innerHTML, /data-action="importSarif"/);
    for (const action of ['export', 'exportSarif', 'importSarif']) {
        const button = {
            closest: (sel) => sel === '.btn-action[data-action]' ? button : null,
            dataset: { action },
            setAttribute() {}
        };
        rootListeners.click({ target: button });
    }
    assert.ok(messages.some(message => message.action === 'export'));
    assert.ok(messages.some(message => message.action === 'exportSarif'));
    assert.ok(messages.some(message => message.action === 'importSarif'));

    // Click door to enter worklist
    const fakeDoor = {
        closest: (sel) => sel === '.door[data-filter]' ? fakeDoor : null,
        dataset: { filter: 'all' }
    };
    rootListeners['click']({ target: fakeDoor });
    assert.ok(mockRoot.innerHTML.includes('worklist'), 'door click should transition to worklist');
    assert.ok(mockRoot.innerHTML.includes('back-to-overview'), 'worklist should include back-to-overview button');

    // Simulate non-zero scroll position inside worklist
    mockRoot.scrollTop = 500;
    assert.strictEqual(mockRoot.scrollTop, 500, 'scroll position should be 500 before navigating back');

    // Click back-to-overview button
    const fakeBackBtn = {
        closest: (sel) => sel === '[data-action="back-to-overview"]' ? fakeBackBtn : null,
        dataset: { action: 'back-to-overview' }
    };
    rootListeners['click']({ target: fakeBackBtn });
    assert.ok(mockRoot.innerHTML.includes('overview'), 'clicking back-to-overview should navigate back to overview');
    assert.strictEqual(mockRoot.scrollTop, 0, 'navigating back to overview must reset scroll position to 0');

    // Simulate non-zero scroll position inside overview and navigate to worklist
    mockRoot.scrollTop = 250;
    rootListeners['click']({ target: fakeDoor });
    assert.ok(mockRoot.innerHTML.includes('worklist'), 'door click should transition back to worklist');
    assert.strictEqual(mockRoot.scrollTop, 0, 'navigating to worklist must reset scroll position to 0');

    // Return to overview
    rootListeners['click']({ target: fakeBackBtn });
    assert.ok(mockRoot.innerHTML.includes('overview'), 'clicking back-to-overview should navigate back to overview');

    // Click CWE tag to enter worklist filtered by CWE
    mockRoot.scrollTop = 150;
    const fakeCweTag = {
        closest: (sel) => sel === '.cwe-tag[data-cwe]' ? fakeCweTag : null,
        dataset: { cwe: 'CWE-787' }
    };
    rootListeners['click']({ target: fakeCweTag });
    assert.ok(mockRoot.innerHTML.includes('worklist'), 'cwe tag click should transition to worklist');
    assert.strictEqual(mockRoot.scrollTop, 0, 'cwe tag click must reset scroll position to 0');

    // Return to overview
    rootListeners['click']({ target: fakeBackBtn });
    assert.ok(mockRoot.innerHTML.includes('overview'), 'clicking back-to-overview should navigate back to overview');

    // Click Engine pill to enter worklist filtered by Engine
    mockRoot.scrollTop = 200;
    const fakeEnginePill = {
        closest: (sel) => sel === '.engine-pill[data-engine]' ? fakeEnginePill : null,
        dataset: { engine: 'semgrep' }
    };
    rootListeners['click']({ target: fakeEnginePill });
    assert.ok(mockRoot.innerHTML.includes('worklist'), 'engine pill click should transition to worklist');
    assert.strictEqual(mockRoot.scrollTop, 0, 'engine pill click must reset scroll position to 0');
});

console.log('\n' + passed + ' passed');
