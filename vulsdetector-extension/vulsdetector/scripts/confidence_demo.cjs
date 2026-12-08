const { adjudicateAlert } = require('../out/adjudication.js');

const combinedFinding = {
    file: 'test_cwe22.cpp',
    startLine: 25, endLine: 25,
    cwe: 'CWE-22', engine: 'codeql', ruleId: 'cpp/path-injection',
    corroboratingEngines: ['codeql', 'semgrep'], // Merged via deduplication
    code: `
void read_config(const char* filename) {
    FILE *f = fopen(filename, "r");
    if (!f) return;
    fclose(f);
}
int main(int argc, char** argv) {
    read_config(argv[1]);
    return 0;
}`,
    findingCode: `read_config(argv[1]);`,
    dataFlow: {
        nodes: [
            { file: 'test_cwe22.cpp', startLine: 9, endLine: 9 }, // call site
            { file: 'test_cwe22.cpp', startLine: 3, endLine: 3 }  // sink (fopen)
        ]
    }
};

const soloFinding = {
    ...combinedFinding,
    corroboratingEngines: [],
    engine: 'codeql',
    dataFlow: { nodes: [] } // simulate missing taint path causing 50% score
};

console.log("\n=== CONFIDENCE SCORE TEST ===");

// We'll mock the alert input for the adjudicator since it accepts AlertInput
const soloResult = adjudicateAlert({
    file: soloFinding.file, startLine: soloFinding.startLine, endLine: soloFinding.endLine,
    cwe: soloFinding.cwe, ruleId: soloFinding.ruleId, engine: soloFinding.engine,
    code: soloFinding.code, findingCode: soloFinding.findingCode,
    pathNodes: soloFinding.dataFlow.nodes, corroboratingEngines: soloFinding.corroboratingEngines
});

const combinedResult = adjudicateAlert({
    file: combinedFinding.file, startLine: combinedFinding.startLine, endLine: combinedFinding.endLine,
    cwe: combinedFinding.cwe, ruleId: combinedFinding.ruleId, engine: combinedFinding.engine,
    code: combinedFinding.code, findingCode: combinedFinding.findingCode,
    pathNodes: combinedFinding.dataFlow.nodes, corroboratingEngines: combinedFinding.corroboratingEngines
});

console.log(`Before Fix (Missing sink slice + solo engine): Score = ${(soloResult.score * 100).toFixed(0)}%, Tier = ${soloResult.tier}`);
console.log(`After Fix (Sink slice + corroborating engines): Score = ${(combinedResult.score * 100).toFixed(0)}%, Tier = ${combinedResult.tier}`);
