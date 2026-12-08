'use strict';

const assert = require('node:assert/strict');
const {
    buildFindingsTreeNodes
} = require('../out/ui/findingsTreeProvider.js');
const { projectEngineHealth } = require('../out/ui/engineHealthProvider.js');

function flattenFindings(nodes) {
    return nodes.flatMap(node => node.kind === 'finding' ? [node.finding] : flattenFindings(node.children || []));
}

const findings = [
    { file: '/repo/src/a.c', startLine: 4, endLine: 4, cwe: 'CWE-120', ruleId: 'r1', engine: 'semgrep', fingerprint: 'violation', evidenceContract: { outcome: 'violation-supported' } },
    { file: '/repo/src/a.c', startLine: 8, endLine: 8, cwe: 'CWE-787', ruleId: 'r2', engine: 'cppcheck', fingerprint: 'witnessed', witnessStatus: 'witnessed' },
    { file: '/repo/src/b.c', startLine: 3, endLine: 3, cwe: 'CWE-120', ruleId: 'r3', engine: 'codeql', fingerprint: 'bounded', evidenceContract: { outcome: 'bounded-safety-evidenced' } },
    { file: '/repo/src/b.c', startLine: 12, endLine: 12, cwe: 'CWE-787', ruleId: 'r4', engine: 'imported-sarif', fingerprint: 'triaged', teamTriageStatus: 'false-positive' }
];

for (const grouping of ['verdict', 'file']) {
    const nodes = buildFindingsTreeNodes(findings, { unanalyzed: [] }, { grouping });
    const visible = flattenFindings(nodes);
    assert.equal(visible.length, findings.length, `${grouping} grouping keeps every finding`);
    assert.deepEqual(new Set(visible.map(item => item.fingerprint)), new Set(findings.map(item => item.fingerprint)));
}
const verdictNodes = buildFindingsTreeNodes(findings, { unanalyzed: [] }, { grouping: 'verdict' });
assert.ok(verdictNodes.some(node => node.label === 'Violation Supported'));
assert.ok(verdictNodes.some(node => node.label === 'Witnessed'));
assert.ok(verdictNodes.some(node => node.label === 'Bounded Safe'));
const falsePositiveNode = flattenFindings(verdictNodes).find(item => item.fingerprint === 'triaged');
assert.equal(falsePositiveNode.teamTriageStatus, 'false-positive', 'manual false-positive triage remains visible as a finding');
const partialNodes = buildFindingsTreeNodes(findings, { unanalyzed: [{ file: '/repo/src/missing.c' }] });
assert.equal(partialNodes[0].kind, 'warning');
assert.match(partialNodes[0].label, /coverage is incomplete/i);
assert.equal(buildFindingsTreeNodes([], { unanalyzed: [] })[0].kind, 'empty');
assert.equal(buildFindingsTreeNodes([], { unanalyzed: [{ file: 'partial.c' }] })[0].kind, 'warning');
assert.match(buildFindingsTreeNodes([])[0].label, /No scan results yet/);

const health = projectEngineHealth({
    semgrep: { enabled: true, available: true, version: '1.2.3' },
    cppcheck: { enabled: false, available: false },
    codeql: { enabled: true, available: false },
    'gcc-analyzer': { enabled: true, available: true },
    'witness-compiler': { enabled: true, available: false },
    z3: { enabled: true, available: true },
    'ai-provider': { enabled: true, available: false, state: 'unavailable' },
    'mcp-server': { enabled: false, available: false }
});
assert.equal(health.length, 8);
assert.equal(health.find(row => row.id === 'semgrep').status, 'Ready · 1.2.3');
assert.equal(health.find(row => row.id === 'cppcheck').state, 'opt-in-disabled');
assert.equal(health.find(row => row.id === 'codeql').state, 'missing');
assert.equal(health.find(row => row.id === 'gcc-analyzer').state, 'ready');
assert.equal(health.find(row => row.id === 'witness-compiler').state, 'missing');
assert.equal(health.find(row => row.id === 'z3').state, 'ready');
assert.equal(health.find(row => row.id === 'ai-provider').state, 'unavailable');
assert.equal(health.find(row => row.id === 'mcp-server').state, 'opt-in-disabled');
