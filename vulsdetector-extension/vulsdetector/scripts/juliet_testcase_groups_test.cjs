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
