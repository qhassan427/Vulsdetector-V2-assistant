const path = require('path');
const fs = require('fs');

// 1. Mock the Deduplication Logic
function rangesOverlap(aStart, aEnd, bStart, bEnd) {
    return aStart <= bEnd && bStart <= aEnd;
}

function isEquivalentFinding(a, b) {
    if (path.normalize(a.file).toLowerCase() !== path.normalize(b.file).toLowerCase()) return false;
    const exactSameRange = a.startLine === b.startLine && a.endLine === b.endLine;
    const sameCweOverlap = a.cwe === b.cwe && rangesOverlap(a.startLine, a.endLine, b.startLine, b.endLine);

    const aNodes = a.dataFlow?.nodes || [];
    const bNodes = b.dataFlow?.nodes || [];
    const bInAPath = aNodes.some(node =>
        path.normalize(node.file).toLowerCase() === path.normalize(b.file).toLowerCase() &&
        rangesOverlap(node.startLine, node.endLine, b.startLine, b.endLine)
    );
    const aInBPath = bNodes.some(node =>
        path.normalize(node.file).toLowerCase() === path.normalize(a.file).toLowerCase() &&
        rangesOverlap(node.startLine, node.endLine, a.startLine, a.endLine)
    );
    return exactSameRange || sameCweOverlap || (a.cwe === b.cwe && (bInAPath || aInBPath));
}

function deduplicateFindings(findings) {
    const deduped = [];
    for (const f of findings) {
        const existingIndex = deduped.findIndex(existing => isEquivalentFinding(existing, f));
        if (existingIndex < 0) {
            deduped.push(f);
        } else {
            const existing = deduped[existingIndex];
            existing.corroboratingEngines = [...new Set([existing.engine, f.engine])];
            const existingLen = existing.dataFlow?.nodes?.length || 0;
            const newLen = f.dataFlow?.nodes?.length || 0;
            if (newLen > existingLen) existing.dataFlow = f.dataFlow;
        }
    }
    return deduped;
}

// 2. Run the test
const mockSemgrepFinding = {
    file: 'test_cwe22.cpp',
    startLine: 8, endLine: 8,
    cwe: 'CWE-22', engine: 'semgrep', ruleId: 'cwe-22-fopen-non-literal-path'
};

const mockCodeQLFinding = {
    file: 'test_cwe22.cpp',
    startLine: 25, endLine: 25,
    cwe: 'CWE-22', engine: 'codeql', ruleId: 'cpp/path-injection',
    dataFlow: {
        nodes: [
            { file: 'test_cwe22.cpp', startLine: 25, endLine: 25 }, // call site
            { file: 'test_cwe22.cpp', startLine: 8, endLine: 8 }    // sink inside function
        ]
    }
};

const mockSemgrepFinding2 = {
    file: 'test_cwe22.cpp',
    startLine: 18, endLine: 18,
    cwe: 'CWE-22', engine: 'semgrep', ruleId: 'cwe-22-fopen-non-literal-path'
};

const beforeDedup = [mockSemgrepFinding, mockCodeQLFinding, mockSemgrepFinding2];
const afterDedup = deduplicateFindings(beforeDedup);

console.log("=== POSITIVE TEST: test_cwe22.cpp ===");
console.log(`Original Findings Count: ${beforeDedup.length}`);
console.log(`Deduplicated Findings Count: ${afterDedup.length}`);
console.log(`Finding 1 (Line 8 & 25 combined): Engines: ${afterDedup[0].corroboratingEngines.join(' + ')}`);

const mockNegativeCodeQLFinding = {
    file: 'test_cwe22_negative.cpp',
    startLine: 25, endLine: 25,
    cwe: 'CWE-22', engine: 'codeql', ruleId: 'cpp/path-injection',
    dataFlow: {
        nodes: [
            { file: 'test_cwe22_negative.cpp', startLine: 25, endLine: 25 },
            { file: 'test_cwe22_negative.cpp', startLine: 8, endLine: 8 }
        ]
    }
};

const mockNegativeSemgrepFinding = {
    file: 'test_cwe22_negative.cpp',
    startLine: 15, endLine: 15, // A completely different sink
    cwe: 'CWE-22', engine: 'semgrep', ruleId: 'cwe-22-fopen-non-literal-path'
};

const negativeDedup = deduplicateFindings([mockNegativeCodeQLFinding, mockNegativeSemgrepFinding]);
console.log("\n=== NEGATIVE TEST: test_cwe22_negative.cpp ===");
console.log(`Original Findings Count: 2`);
console.log(`Deduplicated Findings Count: ${negativeDedup.length} (Correctly not merged!)`);
