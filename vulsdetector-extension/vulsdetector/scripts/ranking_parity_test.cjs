'use strict';
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

console.log('Running ranking parity tests...');

// Check: bare Node import of findingRanking does NOT load vscode
assert.strictEqual(typeof global.vscode, 'undefined', 'global.vscode should not exist before import');
const {
  extractFindingRankingFeatures,
  rankFindingsPure,
  securitySeverityForFinding,
  priorityScoreForFinding,
  isHighConfidenceFinding
} = require('../out/findingRanking.js');
const { compareUnresolved, unresolvedRankKey } = require('../out/unresolvedRanking.js');
assert.strictEqual(typeof global.vscode, 'undefined', 'global.vscode must not be loaded by findingRanking');
console.log('  ok   bare Node import does not load vscode');

// Fixture 1: Different severity classes with same adjudication score
{
  const highSevFinding = { cwe: 'CWE-787', ruleId: 'rule-a', engine: 'semgrep' };
  const medSevFinding = { cwe: 'CWE-476', ruleId: 'rule-b', engine: 'semgrep' };
  const lowSevFinding = { cwe: 'CWE-999', ruleId: 'rule-c', engine: 'semgrep' };

  const adjudication = { tier: 'likely', score: 0.5 };
  const contract = { outcome: 'unresolved' };

  const featHigh = extractFindingRankingFeatures(highSevFinding, adjudication, contract);
  const featMed = extractFindingRankingFeatures(medSevFinding, adjudication, contract);
  const featLow = extractFindingRankingFeatures(lowSevFinding, adjudication, contract);

  assert.strictEqual(featHigh.securitySeverity, 'high');
  assert.strictEqual(featMed.securitySeverity, 'medium');
  assert.strictEqual(featLow.securitySeverity, 'low');

  assert.ok(featHigh.priorityScore > featMed.priorityScore, 'High severity score must exceed medium');
  assert.ok(featMed.priorityScore > featLow.priorityScore, 'Medium severity score must exceed low');
  console.log('  ok   different severity classes with same adjudication score');
}

// Fixture 2: A new versus existing finding where that signal is available
{
  const findingNew = { cwe: 'CWE-787', ruleId: 'rule-a', engine: 'semgrep', baselineState: 'new' };
  const findingExisting = { cwe: 'CWE-787', ruleId: 'rule-a', engine: 'semgrep', baselineState: 'existing' };
  const findingChanged = { cwe: 'CWE-787', ruleId: 'rule-a', engine: 'semgrep', baselineState: 'changed' };

  const adjudication = { tier: 'likely', score: 0.5 };
  const contract = { outcome: 'unresolved' };

  const featNew = extractFindingRankingFeatures(findingNew, adjudication, contract);
  const featExisting = extractFindingRankingFeatures(findingExisting, adjudication, contract);
  const featChanged = extractFindingRankingFeatures(findingChanged, adjudication, contract);

  assert.ok(featNew.priorityScore > featChanged.priorityScore, 'new finding gets higher score than changed');
  assert.ok(featChanged.priorityScore > featExisting.priorityScore, 'changed finding gets higher score than existing');
  console.log('  ok   new versus existing finding signals');
}

// Fixture 3: Broad syntax lead receiving runtime policy penalty
{
  const broadLead = { cwe: 'CWE-787', ruleId: 'cwe-787-memset-overflow', engine: 'semgrep' };
  const propertyLead = { cwe: 'CWE-787', ruleId: 'property-specific-rule', engine: 'semgrep' };

  const adjudication = { tier: 'uncertain', score: 0.5 };
  const contract = { outcome: 'unresolved' };

  const featBroad = extractFindingRankingFeatures(broadLead, adjudication, contract);
  const featProp = extractFindingRankingFeatures(propertyLead, adjudication, contract);

  assert.strictEqual(featBroad.leadKind, 'broad-syntax-lead');
  assert.strictEqual(featProp.leadKind, 'property-specific');
  assert.ok(featBroad.priorityScore < featProp.priorityScore, 'broad syntax lead priority reduced by penalty');
  console.log('  ok   broad syntax lead receiving runtime policy penalty');
}

// Fixture 4: Corroborating versus single-engine evidence
{
  const singleEngine = { cwe: 'CWE-787', ruleId: 'rule-a', engine: 'semgrep', corroboratingEngines: ['semgrep'] };
  const multiEngine = { cwe: 'CWE-787', ruleId: 'rule-a', engine: 'semgrep', corroboratingEngines: ['semgrep', 'codeql'] };

  const adjSingle = { tier: 'likely', score: 0.5, packet: { engineAgreement: 1 } };
  const adjMulti = { tier: 'likely', score: 0.5, packet: { engineAgreement: 2 } };
  const contract = { outcome: 'unresolved' };

  const featSingle = extractFindingRankingFeatures(singleEngine, adjSingle, contract);
  const featMulti = extractFindingRankingFeatures(multiEngine, adjMulti, contract);

  assert.strictEqual(featSingle.engineAgreement, 1);
  assert.strictEqual(featMulti.engineAgreement, 2);
  assert.ok(compareUnresolved(featMulti.rankableUnresolved, featSingle.rankableUnresolved) < 0, 'multi-engine outranks single-engine');
  console.log('  ok   corroborating versus single-engine evidence');
}

// Fixture 5: Conditional unresolved findings in both directions
{
  const condViolation = {
    cwe: 'CWE-787', ruleId: 'rule-a', engine: 'semgrep',
    adjudication: { tier: 'uncertain', score: 0.35 },
    contract: { outcome: 'unresolved', condition: { ifTrue: 'violation-supported' } }
  };
  const condSafety = {
    cwe: 'CWE-787', ruleId: 'rule-a', engine: 'semgrep',
    adjudication: { tier: 'uncertain', score: 0.35 },
    contract: { outcome: 'unresolved', condition: { ifTrue: 'bounded-safety-evidenced' } }
  };

  const featViol = extractFindingRankingFeatures(condViolation, condViolation.adjudication, condViolation.contract);
  const featSafe = extractFindingRankingFeatures(condSafety, condSafety.adjudication, condSafety.contract);

  assert.strictEqual(featViol.reviewQueue, 'conditional');
  assert.strictEqual(featSafe.reviewQueue, 'conditional');
  assert.ok(compareUnresolved(featViol.rankableUnresolved, featSafe.rankableUnresolved) < 0, 'violation condition ranks above safety condition');
  console.log('  ok   conditional unresolved findings in both directions');
}

// Fixture 6: Exact ties and original input ordering
{
  const a = {
    file: 'a.cpp', startLine: 1, endLine: 1, cwe: 'CWE-787', ruleId: 'rule-a', engine: 'semgrep',
    message: '', code: 'void f() {}', findingCode: 'f()'
  };
  const b = {
    file: 'b.cpp', startLine: 1, endLine: 1, cwe: 'CWE-787', ruleId: 'rule-a', engine: 'semgrep',
    message: '', code: 'void f() {}', findingCode: 'f()'
  };

  const findings = [a, b];
  const ranked = rankFindingsPure(findings, undefined, { configuredDataModel: () => 'unknown' });
  assert.strictEqual(ranked[0], a, 'First input item stays first on exact tie');
  assert.strictEqual(ranked[1], b, 'Second input item stays second on exact tie');
  console.log('  ok   exact ties preserve original input ordering');
}

// Fixture 7: Mixed evidence-outcome buckets
{
  const makeFinding = (id, cwe, ruleId, code, findingCode) => ({
    id, file: 'test.cpp', startLine: 1, endLine: 1, cwe, ruleId, engine: 'semgrep',
    message: '', code, findingCode
  });

  const fSupported = makeFinding('supported', 'CWE-787', 'cwe-787-memset-overflow', 'void f() { char b[4]; memset(b, 0, 32); }', 'memset(b, 0, 32);');
  const fSafe = makeFinding('safe', 'CWE-787', 'cwe-787-memset-overflow', 'void f() { char b[32]; memset(b, 0, 8); }', 'memset(b, 0, 8);');
  const fUnresolved = makeFinding('unresolved', 'CWE-476', 'rule-unresolved', 'void f(int* p) { *p = 1; }', '*p = 1;');

  const ranked = rankFindingsPure([fSafe, fUnresolved, fSupported], undefined, { configuredDataModel: () => 'unknown' });
  const outcomes = ranked.map(f => f.evidenceContract?.outcome);

  assert.strictEqual(outcomes[0], 'violation-supported', 'violation-supported sorts first');
  assert.strictEqual(outcomes[1], 'unresolved', 'unresolved sorts second');
  assert.strictEqual(outcomes[2], 'bounded-safety-evidenced', 'bounded-safety-evidenced sorts last');
  console.log('  ok   mixed evidence-outcome buckets ordered correctly');
}

// Fixture 8: End-to-end parity with datasetAudit.adjudicateCorpus on real code
{
  const audit = require('./lib/datasetAudit.cjs');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'parity-test-'));
  try {
    const code = [
      '#include <stdlib.h>',
      'void test_func(int *p, int n) {',
      '    for (int i = 0; i < n; i++) {',
      '        *p = 42;',
      '    }',
      '}'
    ].join('\n');
    const filePath = path.join(tmp, 'sample.c');
    fs.writeFileSync(filePath, code, 'utf8');

    const unit = { file: filePath, label: 'vulnerable', index: 0, record: { cwe: 'CWE-476' } };
    const byFile = new Map([[path.resolve(filePath), unit]]);
    const finding = {
      engine: 'semgrep',
      ruleId: 'cwe-476-null-pointer',
      cwe: 'CWE-476',
      file: filePath,
      startLine: 4,
      endLine: 4,
      message: 'Possible null pointer dereference'
    };

    // 1. Run through datasetAudit
    const auditRes = audit.adjudicateCorpus([finding], byFile, { metaOf: u => u.record });
    assert.strictEqual(auditRes.alerts.length, 1);
    const auditAlert = auditRes.alerts[0];

    // 2. Run through rankFindingsPure
    const runtimeFinding = {
      file: filePath,
      startLine: 4,
      endLine: 4,
      cwe: 'CWE-476',
      ruleId: 'cwe-476-null-pointer',
      engine: 'semgrep',
      message: 'Possible null pointer dereference',
      code,
      findingCode: '*p = 42;'
    };
    const ranked = rankFindingsPure([runtimeFinding], undefined, { configuredDataModel: () => 'unknown' });
    assert.strictEqual(ranked.length, 1);
    const rf = ranked[0];

    // Assert parity
    assert.strictEqual(rf.priorityScore, auditAlert.priorityScore, 'priorityScore parity between runtime and audit');
    assert.strictEqual(rf.likelihoodTier, auditAlert.likelihoodTier, 'likelihoodTier parity between runtime and audit');
    assert.strictEqual(rf.evidenceContract.outcome, auditAlert.soundOutcome, 'evidenceContract outcome parity');

    // Both should generate matching unresolved keys
    const auditRankable = {
      conditionIfTrue: auditAlert.conditionIfTrue,
      tier: auditAlert.likelihoodTier,
      establishedFactCount: auditAlert.establishedFactCount,
      missingEvidence: auditAlert.missingEvidence,
      priorityScore: auditAlert.priorityScore,
      engineAgreement: auditAlert.engineAgreement
    };
    const runtimeRankable = rf.rankingFeatures.rankableUnresolved;
    assert.strictEqual(compareUnresolved(auditRankable, runtimeRankable), 0, 'compareUnresolved between audit and runtime is an exact tie (0)');
    console.log('  ok   end-to-end parity with datasetAudit.adjudicateCorpus');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

// Fixture 9: Edge cases & boundary values in feature extraction
{
  const missingCwe = { ruleId: 'rule-x', engine: 'semgrep' }; // missing cwe
  const adj = { tier: 'uncertain', score: 0.5 };
  const contract = { outcome: 'unresolved' };
  const feat = extractFindingRankingFeatures(missingCwe, adj, contract);
  assert.strictEqual(feat.securitySeverity, 'low', 'missing CWE safely defaults to low severity');
  assert.ok(typeof feat.priorityScore === 'number' && !isNaN(feat.priorityScore), 'priorityScore is a valid number');

  // Undefined packet falls back to corroboratingEngines.length or 1
  const noPacket = { cwe: 'CWE-787', ruleId: 'rule-a', engine: 'semgrep', corroboratingEngines: ['semgrep', 'cppcheck'] };
  const featNoPacket = extractFindingRankingFeatures(noPacket, { tier: 'likely', score: 0.5 }, contract);
  assert.strictEqual(featNoPacket.engineAgreement, 2, 'engineAgreement uses corroboratingEngines when packet is missing');

  // Empty corroboratingEngines falls back to 1
  const emptyEngines = { cwe: 'CWE-787', ruleId: 'rule-a', engine: 'semgrep', corroboratingEngines: [] };
  const featEmptyEngines = extractFindingRankingFeatures(emptyEngines, { tier: 'likely', score: 0.5 }, contract);
  assert.strictEqual(featEmptyEngines.engineAgreement, 1, 'engineAgreement falls back to 1');
  console.log('  ok   edge cases & boundary conditions handled gracefully');
}

// Fixture 10: Multi-item ladder ordering parity between rankFindingsPure and orderAlerts
{
  const { orderAlerts } = require('./evaluate_unresolved_ranking.cjs');
  const makeFinding = (id, cwe, ruleId, code, findingCode, engines = ['semgrep']) => ({
    id,
    file: `test_${id}.cpp`,
    startLine: 2,
    endLine: 2,
    cwe,
    ruleId,
    engine: engines[0],
    corroboratingEngines: engines,
    code,
    findingCode
  });

  const f1 = makeFinding('f1_high_unresolved', 'CWE-787', 'cwe-787-direct-indexed-write', 'void f(int *buf, int i) { buf[i] = 1; }', 'buf[i] = 1;', ['semgrep', 'cppcheck']);
  const f2 = makeFinding('f2_null_unresolved', 'CWE-476', 'cwe-476-null-dereference', 'void f(int *p) { *p = 10; }', '*p = 10;', ['semgrep']);
  const f3 = makeFinding('f3_format_unresolved', 'CWE-134', 'cwe-134-printf-non-literal-format', 'void f(const char *msg) { printf(msg); }', 'printf(msg);', ['semgrep']);

  // Rank using rankFindingsPure
  const ranked = rankFindingsPure([f3, f2, f1], undefined, { configuredDataModel: () => 'unknown' });
  const runtimeIds = ranked.map(f => f.id);

  // Map each ranked finding to an alert using its computed features
  const alerts = ranked.map(f => ({
    alertId: f.id,
    soundOutcome: f.evidenceContract.outcome,
    conditionIfTrue: f.evidenceContract.condition?.ifTrue,
    likelihoodTier: f.likelihoodTier,
    establishedFactCount: f.evidenceContract.facts?.length ?? 0,
    missingEvidence: f.evidenceContract.missingEvidence,
    priorityScore: f.priorityScore,
    engineAgreement: f.evidencePacket?.engineAgreement ?? (f.corroboratingEngines?.length || 1)
  }));

  const ladderOrdered = orderAlerts(alerts, 'ladder');
  const ladderIds = ladderOrdered.map(a => a.alertId);

  assert.deepStrictEqual(runtimeIds, ladderIds, 'rankFindingsPure and evaluate_unresolved_ranking produce identical order');
  console.log('  ok   multi-item ladder ordering parity between rankFindingsPure and orderAlerts');
}

// Fixture 11: Non-finite scores (NaN, Infinity, undefined) robustness in ranking and scoring
{
  const f = { cwe: 'CWE-787', ruleId: 'cwe-787-direct-indexed-write', engine: 'semgrep' };
  
  // priorityScoreForFinding with NaN, Infinity, -Infinity
  const nanScore = priorityScoreForFinding(f, NaN, false);
  assert.ok(Number.isFinite(nanScore), 'priorityScore with NaN likelihoodScore must be a finite number');
  assert.ok(nanScore >= 0 && nanScore <= 1, 'priorityScore must be in [0, 1]');

  const infScore = priorityScoreForFinding(f, Infinity, false);
  assert.ok(Number.isFinite(infScore), 'priorityScore with Infinity must be finite');

  // extractFindingRankingFeatures with non-finite score
  const feat = extractFindingRankingFeatures(f, { tier: 'uncertain', score: NaN }, { outcome: 'unresolved' });
  assert.ok(Number.isFinite(feat.priorityScore), 'feature priorityScore must be finite');
  assert.ok(Number.isFinite(feat.rankableUnresolved.priorityScore), 'rankableUnresolved priorityScore must be finite');

  // Sorting robustness with NaN and Infinity priority scores
  const fNormal = { id: 'normal', file: 'a.cpp', startLine: 1, endLine: 1, cwe: 'CWE-787', ruleId: 'r1', engine: 'semgrep', priorityScore: 0.5 };
  const fNaN = { id: 'nan', file: 'b.cpp', startLine: 1, endLine: 1, cwe: 'CWE-787', ruleId: 'r2', engine: 'semgrep', priorityScore: NaN };
  const fInf = { id: 'inf', file: 'c.cpp', startLine: 1, endLine: 1, cwe: 'CWE-787', ruleId: 'r3', engine: 'semgrep', priorityScore: Infinity };

  // Pure sort without crashing or NaN comparator
  const findings = [fNaN, fNormal, fInf];
  const ranked = rankFindingsPure(findings, undefined, { configuredDataModel: () => 'unknown' });
  assert.strictEqual(ranked.length, 3);
  assert.ok(ranked.every(item => item !== undefined), 'no items lost during sort with NaN/Infinity');
  console.log('  ok   non-finite scores (NaN, Infinity, undefined) robustness in ranking and scoring');
}

console.log('\nAll 12 ranking parity checks passed.');
