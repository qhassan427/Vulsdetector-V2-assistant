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
