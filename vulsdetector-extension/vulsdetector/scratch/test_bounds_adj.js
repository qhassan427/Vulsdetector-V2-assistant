const { adjudicateAlert, maskCppLexicalText } = require('../out/adjudication.js');

function testAdjudication(code, name, line) {
  const alertInput = {
    file: 'test.cpp',
    startLine: line,
    endLine: line,
    cwe: 'CWE-787',
    ruleId: 'unbounded-indexed-write',
    engine: 'semgrep',
    code,
    findingCode: code.split('\n')[line - 1]
  };
  const res = adjudicateAlert(alertInput);
  console.log(`=== ${name} ===`);
  console.log('Tier:', res.tier, 'Score:', res.score.toFixed(4));
  console.log('Rationale:', res.rationale[0]);
  const sem = res.packet.semanticEvidence.find(e => e.verdict !== 'inconclusive');
  if (sem) {
    console.log('Semantic:', sem.validator, sem.verdict, sem.reason);
  }
}

const codeVulnInc = `void vulnerable_indexed_write(std::size_t index) {
    int values[8] = {};
    values[index++] = 1;
}`;

const codeSafeInc = `void safe_bounded_indexed_write(std::size_t index) {
    int values[8] = {};
    if (index < 8) {
        values[index++] = 1;
    }
}`;

const codeStaleInc = `void deceptive_stale_bounds_write(std::size_t index) {
    int values[8] = {};
    if (index < 8) {
        index = static_cast<std::size_t>(read_index());
        values[index++] = 1;
    }
}`;

const codeVulnDirect = `void vulnerable_indexed_write_direct(std::size_t index) {
    int values[8] = {};
    values[index] = 1;
}`;

const codeSafeDirect = `void safe_bounded_indexed_write_direct(std::size_t index) {
    int values[8] = {};
    if (index < 8) {
        values[index] = 1;
    }
}`;

const codeStaleDirect = `void deceptive_stale_bounds_write_direct(std::size_t index) {
    int values[8] = {};
    if (index < 8) {
        index = static_cast<std::size_t>(read_index());
        values[index] = 1;
    }
}`;

testAdjudication(codeVulnInc, 'Vuln Incrementing', 3);
testAdjudication(codeSafeInc, 'Safe Incrementing', 4);
testAdjudication(codeStaleInc, 'Stale Incrementing', 5);
testAdjudication(codeVulnDirect, 'Vuln Non-Incrementing', 3);
testAdjudication(codeSafeDirect, 'Safe Non-Incrementing', 4);
testAdjudication(codeStaleDirect, 'Stale Non-Incrementing', 5);
