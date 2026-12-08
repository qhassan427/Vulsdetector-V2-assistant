#!/usr/bin/env node
'use strict';

const assert = require('assert');
const {
  LeakageError,
  DuplicateAlertError,
  SplitOverlapError,
  clopperPearsonInterval,
  oneSidedUpperBound95,
  computeCohensKappa,
  scorePanelEvaluation
} = require('./score_panel_evaluation.cjs');

// Helper: verify no NaN or Infinity leaks into serialized output.
function assertNoNaNOrInfinity(obj, pathLabel = 'root') {
  const json = JSON.stringify(obj);
  assert.ok(!json.includes('NaN'), `Found NaN in ${pathLabel}`);
  assert.ok(!json.includes('Infinity'), `Found Infinity in ${pathLabel}`);
  const walk = (v, p) => {
    if (typeof v === 'number') {
      assert.ok(Number.isFinite(v), `Non-finite number at ${p}: ${v}`);
    } else if (Array.isArray(v)) {
      v.forEach((item, idx) => walk(item, `${p}[${idx}]`));
    } else if (v && typeof v === 'object') {
      for (const [k, val] of Object.entries(v)) walk(val, `${p}.${k}`);
    }
  };
  walk(obj, pathLabel);
}

// 1. Clopper-Pearson & statistics sanity checks.
{
  const ciZero = clopperPearsonInterval(0, 10);
  assert.strictEqual(ciZero.rate, 0);
  assert.strictEqual(ciZero.lower95, 0);
  assert.ok(ciZero.upper95 > 0.25 && ciZero.upper95 < 0.35, `unexpected 0/10 CI upper: ${ciZero.upper95}`);

  const ciAll = clopperPearsonInterval(10, 10);
  assert.strictEqual(ciAll.rate, 1);
  assert.strictEqual(ciAll.upper95, 1);
  assert.ok(ciAll.lower95 > 0.65 && ciAll.lower95 < 0.75, `unexpected 10/10 CI lower: ${ciAll.lower95}`);

  const ubZero = oneSidedUpperBound95(0, 10);
  // 1 - 0.05^(1/10) ≈ 0.2589
  assert.ok(Math.abs(ubZero - (1 - Math.pow(0.05, 1 / 10))) < 1e-6, `unexpected 0/10 1-sided UB: ${ubZero}`);

  const ciEmpty = clopperPearsonInterval(0, 0);
  assert.strictEqual(ciEmpty.rate, null);
  assert.strictEqual(ciEmpty.lower95, null);
  assert.strictEqual(ciEmpty.upper95, null);
  assert.strictEqual(oneSidedUpperBound95(0, 0), null);
  assert.strictEqual(computeCohensKappa([['true_alert', 'true_alert']], ['true_alert', 'false_alarm']), null);
}

// Synthetic workspace fixtures clearly marked as simulated test data (not real-code coverage).
const SIM_HEADER_H = [
  '#ifndef SIM_BUF_H',
  '#define SIM_BUF_H',
  'struct SimPacket {',
  '  char dst[64];',
  '  char small[8];',
  '};',
  '#endif'
].join('\n');

const SIM_C_SOURCE = [
  '#include "sim_buf.h"',
  '#include <string.h>',
  '#include <stdio.h>',
  'void copy_bounded_from_header(struct SimPacket *pkt, const char *src) {',
  '  if (!pkt) return;',
  '  memcpy(pkt->dst, src, 16);',
  '}',
  'void copy_overflow_literal(char *src) {',
  '  char small_local[8];',
  '  memset(small_local, 0, 32);',
  '}',
  'void log_user_fmt(const char *user_fmt) {',
  '  printf(user_fmt);',
  '}',
  'void copy_ambiguous(char *out, const char *in, size_t n) {',
  '  memcpy(out, in, n);',
  '}'
].join('\n');

const SIM_CPP_SOURCE = [
  '#include <cstdlib>',
  'int deref_unchecked(int *arg) {',
  '  int *p = (int *)malloc(sizeof(int));',
  '  *p = *arg;',
  '  return *p;',
  '}',
  'int deref_checked(void) {',
  '  int *p = (int *)malloc(sizeof(int));',
  '  if (!p) return -1;',
  '  *p = 42;',
  '  return *p;',
  '}'
].join('\n');

const simulatedAlerts = [
  {
    id: 'SIM-01',
    split: 'calibration_pilot',
    repository: 'sim-org/sim-c',
    file: 'src/sim.c',
    startLine: 6,
    endLine: 6,
    engine: 'semgrep',
    ruleId: 'rules.cwe-119-memcpy-no-bounds',
    cwe: 'CWE-119',
    severity: 'WARNING',
    message: 'Unbounded memcpy into local buffer',
    enclosingFunction: 'copy_bounded_from_header',
    corroboratingEngines: ['semgrep']
  },
  {
    id: 'SIM-02',
    split: 'calibration_pilot',
    repository: 'sim-org/sim-c',
    file: 'src/sim.c',
    startLine: 10,
    endLine: 10,
    engine: 'semgrep',
    ruleId: 'rules.cwe-787-memset-overflow',
    cwe: 'CWE-787',
    severity: 'ERROR',
    message: 'memset overflows destination buffer',
    enclosingFunction: 'copy_overflow_literal',
    corroboratingEngines: ['semgrep', 'cppcheck']
  },
  {
    id: 'SIM-03',
    split: 'calibration_pilot',
    repository: 'sim-org/sim-c',
    file: 'src/sim.c',
    startLine: 13,
    endLine: 13,
    engine: 'semgrep',
    ruleId: 'rules.cwe-134-printf-non-literal-format',
    cwe: 'CWE-134',
    severity: 'ERROR',
    message: 'Non-literal printf format string',
    enclosingFunction: 'log_user_fmt',
    corroboratingEngines: ['semgrep']
  },
  {
    id: 'SIM-04',
    split: 'calibration_pilot',
    repository: 'sim-org/sim-c',
    file: 'src/sim.c',
    startLine: 16,
    endLine: 16,
    engine: 'semgrep',
    ruleId: 'rules.cwe-119-memcpy-no-bounds',
    cwe: 'CWE-119',
    severity: 'WARNING',
    message: 'Potentially unbounded memcpy',
    enclosingFunction: 'copy_ambiguous',
    corroboratingEngines: ['semgrep']
  },
  {
    id: 'SIM-05',
    split: 'calibration_pilot',
    repository: 'sim-org/sim-cpp',
    file: 'src/mem.cpp',
    startLine: 4,
    endLine: 4,
    engine: 'cppcheck',
    ruleId: 'nullPointerOutOfMemory',
    cwe: 'CWE-476',
    severity: 'warning',
    message: 'Dereference of possible null pointer p',
    enclosingFunction: 'deref_unchecked',
    corroboratingEngines: ['cppcheck']
  },
  {
    id: 'SIM-06',
    split: 'calibration_pilot',
    repository: 'sim-org/sim-cpp',
    file: 'src/mem.cpp',
    startLine: 10,
    endLine: 10,
    engine: 'cppcheck',
    ruleId: 'nullPointerOutOfMemory',
    cwe: 'CWE-476',
    severity: 'warning',
    message: 'Dereference of p',
    enclosingFunction: 'deref_checked',
    corroboratingEngines: ['cppcheck']
  }
];

const simulatedLabels = [
  { id: 'SIM-01', label: 'false_alarm', reviewerA: 'false_alarm', reviewerB: 'false_alarm', adjudicated: false },
  { id: 'SIM-02', label: 'true_alert', reviewerA: 'true_alert', reviewerB: 'true_alert', adjudicated: false },
  { id: 'SIM-03', label: 'true_alert', reviewerA: 'true_alert', reviewerB: 'insufficient_evidence', adjudicated: true, adjudicatorRationale: 'Synthetic adjudication.' },
  { id: 'SIM-04', label: 'insufficient_evidence', reviewerA: 'insufficient_evidence', reviewerB: 'insufficient_evidence', adjudicated: false },
  { id: 'SIM-05', label: 'true_alert', reviewerA: 'true_alert', reviewerB: 'true_alert', adjudicated: false },
  { id: 'SIM-06', label: 'false_alarm', reviewerA: 'false_alarm', reviewerB: 'false_alarm', adjudicated: false }
];

const workspaceSourcesByRepo = {
  'sim-org/sim-c': {
    'include/sim_buf.h': SIM_HEADER_H,
    'src/sim.c': SIM_C_SOURCE
  },
  'sim-org/sim-cpp': {
    'src/mem.cpp': SIM_CPP_SOURCE
  }
};

const splitsMap = {
  calibration_pilot: ['sim-org/sim-c', 'sim-org/sim-cpp'],
  held_out_final: ['sim-org/sim-heldout']
};

// 2. Full simulated smoke test + recall separation verification.
{
  const report = scorePanelEvaluation({
    alerts: simulatedAlerts,
    labels: simulatedLabels,
    splitsMap,
    workspaceSourcesByRepo,
    recallRecords: [
      {
        caseRecord: {
          id: 'SIM-PAIR-1-VULN',
          project: 'sim-org/sim-c',
          revision: 'sim-rev-1',
          sourceSha256: 'sim-hash-1',
          file: 'src/sim.c',
          label: 'vulnerable',
          cwe: 'CWE-787',
          originRegions: [{ startLine: 10, endLine: 10 }],
          functionRegions: [{ startLine: 8, endLine: 11 }]
        },
        baselineObservations: [],
        candidateObservations: [{
          file: 'src/sim.c', startLine: 10, endLine: 10, cwe: 'CWE-787',
          engine: 'semgrep', ruleId: 'rules.cwe-787-memset-overflow', configurationId: 'default', provenance: 'raw'
        }]
      }
    ],
    split: 'calibration_pilot',
    simulated: true
  });

  assert.strictEqual(report.simulated, true);
  assert.strictEqual(report.humanReviewCompleted, false);
  assertNoNaNOrInfinity(report, 'simulated_smoke');

  // Verify identical input count across all 3 arms.
  for (const armName of ['raw_scanner_priority', 'context_off_ablation', 'current_vulsdetector']) {
    const arm = report.arms[armName];
    assert.strictEqual(arm.counts.totalAlerts, 6);
    assert.strictEqual(arm.counts.determinateHumanLabels, 5);
    assert.strictEqual(arm.counts.humanTrueAlerts, 3);
    assert.strictEqual(arm.counts.humanFalseAlarms, 2);
    assert.strictEqual(arm.counts.humanInsufficientEvidence, 1);
    assert.strictEqual(arm.topKByAlert.atK.k_5.observedK, 5);
    assert.strictEqual(arm.topKByAlert.atK.k_25.observedK, 6);
    assert.strictEqual(arm.topKByAlert.atK.k_50.observedK, 6);
  }

  // Raw arm makes zero safety refutations and flags zero violation contracts.
  assert.strictEqual(report.arms.raw_scanner_priority.counts.decisiveAlerts, 0);
  assert.strictEqual(report.arms.raw_scanner_priority.rates.precisionAmongDecisive, null);
  assert.strictEqual(report.arms.raw_scanner_priority.counts.unsafeRefutations, 0);

  // Current VulsDetector detects SIM-02 literal overflow and checks SIM-01 safety cleanly with zero unsafe refutations.
  const cur = report.arms.current_vulsdetector;
  assert.ok(cur.counts.violationTP >= 1, `expected >=1 violation TP, got ${cur.counts.violationTP}`);
  assert.strictEqual(cur.counts.unsafeRefutations, 0);

  // Inter-reviewer agreement checks (5/6 raw agreement, 1 adjudicated disagreement).
  assert.strictEqual(report.labelSummary.reviewerAgreement.disagreements, 1);
  assert.strictEqual(report.labelSummary.reviewerAgreement.adjudicatedDisagreements, 1);
  assert.ok(Math.abs(report.labelSummary.reviewerAgreement.rawAgreement - 5 / 6) < 1e-6);

  // Separate recall module verified without mixing into alert triage.
  assert.strictEqual(report.detectionRecall.evaluated, true);
  assert.strictEqual(report.detectionRecall.comparison.baselineOriginRecall, 0);
  assert.strictEqual(report.detectionRecall.comparison.candidateOriginRecall, 1);
}

// 3. No label leakage test (top-level and nested leaked metadata).
{
  const leakedTop = [{ ...simulatedAlerts[0], cve: 'CVE-2026-0001' }];
  assert.throws(
    () => scorePanelEvaluation({ alerts: leakedTop, labels: [simulatedLabels[0]], simulated: true }),
    LeakageError
  );

  const leakedNested = [{ ...simulatedAlerts[0], metadata: { priorDecision: 'ok', verdict: 'true_alert' } }];
  assert.throws(
    () => scorePanelEvaluation({ alerts: leakedNested, labels: [simulatedLabels[0]], simulated: true }),
    LeakageError
  );

  const leakedToolScore = [{ ...simulatedAlerts[0], evidenceOutcome: 'violation-supported' }];
  assert.throws(
    () => scorePanelEvaluation({ alerts: leakedToolScore, labels: [simulatedLabels[0]], simulated: true }),
    LeakageError
  );
}

// 4. Duplicate rejection test (id, site tuple, and contentFingerprint).
{
  const dupId = [simulatedAlerts[0], { ...simulatedAlerts[1], id: 'SIM-01' }];
  assert.throws(
    () => scorePanelEvaluation({ alerts: dupId, labels: simulatedLabels.slice(0, 1), simulated: true }),
    DuplicateAlertError
  );

  const dupSite = [simulatedAlerts[0], { ...simulatedAlerts[0], id: 'SIM-DUP-SITE' }];
  assert.throws(
    () => scorePanelEvaluation({ alerts: dupSite, labels: simulatedLabels.slice(0, 1), simulated: true }),
    DuplicateAlertError
  );

  const dupFp = [
    { ...simulatedAlerts[0], contentFingerprint: 'abc123' },
    { ...simulatedAlerts[1], contentFingerprint: 'abc123' }
  ];
  assert.throws(
    () => scorePanelEvaluation({ alerts: dupFp, labels: simulatedLabels.slice(0, 2), simulated: true }),
    DuplicateAlertError
  );
}

// 5. Empty denominator test (0 alerts, all insufficient_evidence, 0 decisive judgments -> all nulls, zero NaN).
{
  const emptyReport = scorePanelEvaluation({
    alerts: [],
    labels: [],
    splitsMap,
    simulated: true
  });
  assertNoNaNOrInfinity(emptyReport, 'empty_report');
  assert.strictEqual(emptyReport.arms.current_vulsdetector.rates.decisiveCoverage, null);
  assert.strictEqual(emptyReport.arms.current_vulsdetector.rates.precisionAmongDecisive, null);
  assert.strictEqual(emptyReport.arms.current_vulsdetector.topKByAlert.atK.k_5.precisionAtK, null);

  const allIndetReport = scorePanelEvaluation({
    alerts: simulatedAlerts.slice(0, 2),
    labels: [
      { id: 'SIM-01', label: 'insufficient_evidence' },
      { id: 'SIM-02', label: 'insufficient_evidence' }
    ],
    splitsMap,
    workspaceSourcesByRepo,
    simulated: true
  });
  assertNoNaNOrInfinity(allIndetReport, 'all_indeterminate_report');
  assert.strictEqual(allIndetReport.arms.current_vulsdetector.rates.precisionAmongDecisive, null);
  assert.strictEqual(allIndetReport.arms.current_vulsdetector.rates.unsafeRefutationUpper95Bound, null);
  assert.strictEqual(allIndetReport.arms.current_vulsdetector.topKByAlert.firstTrueAlertRank, null);
}

// 6. Split and repository overlap rejection test (case/URL normalization).
{
  assert.throws(
    () => scorePanelEvaluation({
      alerts: simulatedAlerts,
      labels: simulatedLabels,
      splitsMap: {
        calibration_pilot: ['https://github.com/SIM-ORG/sim-c.git'],
        held_out_final: ['sim-org/sim-c']
      },
      simulated: true
    }),
    SplitOverlapError
  );

  const crossSplitAlerts = [
    { ...simulatedAlerts[0], split: 'calibration_pilot' },
    { ...simulatedAlerts[1], split: 'held_out_final' } // same repo sim-org/sim-c!
  ];
  assert.throws(
    () => scorePanelEvaluation({
      alerts: crossSplitAlerts,
      labels: simulatedLabels.slice(0, 2),
      simulated: true
    }),
    SplitOverlapError
  );
}

// 7. Verify committed 25-alert Calibration Pilot packet integrity (anti-leakage, disjoint splits, blank forms, rubric parity, stable hashes).
{
  const crypto = require('crypto');
  const fs = require('fs');
  const path = require('path');
  const {
    assertNoLeakedFields,
    assertNoDuplicates,
    assertDisjointSplits
  } = require('./score_panel_evaluation.cjs');

  const sha256 = text => crypto.createHash('sha256').update(String(text), 'utf8').digest('hex');
  const panelDir = path.join(__dirname, '..', 'evaluation', 'panel-evaluation');
  const pktDir = path.join(panelDir, 'calibration-packet');
  const protocol = JSON.parse(fs.readFileSync(path.join(panelDir, 'study-protocol.json'), 'utf8'));
  const packetRaw = fs.readFileSync(path.join(pktDir, 'packet.json'), 'utf8');
  const packetMdRaw = fs.readFileSync(path.join(pktDir, 'PACKET.md'), 'utf8');
  const rubricRaw = fs.readFileSync(path.join(pktDir, 'RUBRIC_AND_ADJUDICATION_PROTOCOL.md'), 'utf8');
  const receipt = JSON.parse(fs.readFileSync(path.join(pktDir, 'verification-receipt.json'), 'utf8'));
  const packet = JSON.parse(packetRaw);

  assert.strictEqual(packet.totalAlerts, 25);
  assert.strictEqual(packet.alerts.length, 25);
  assert.deepStrictEqual(
    packet.alerts.map(a => a.id),
    Array.from({ length: 25 }, (_, i) => `CAL-${String(i + 1).padStart(2, '0')}`)
  );

  // Immutable baseline packet.json and PACKET.md hashes + rubric v1.1 parity.
  assert.strictEqual(
    sha256(packetRaw),
    'e4813ffe6946b7479585114937fb854557133ea13f4b046ed3ef01259b8d442f',
    'Calibration packet.json must remain byte-for-byte stable across rubric clarification'
  );
  assert.strictEqual(
    sha256(packetMdRaw),
    'c84fd9a9e57dc4dd3e16276523e7caec6fdb6fb14e7bd0f4c66b60d0b613c935',
    'Calibration PACKET.md source cards must remain byte-for-byte stable across rubric clarification'
  );
  assert.strictEqual(receipt.packetJsonSha256, sha256(packetRaw));
  assert.strictEqual(receipt.packetMdSha256, sha256(packetMdRaw));
  assert.strictEqual(receipt.rubricVersion, 'panel-calibration-rubric-v1.1');
  assert.strictEqual(receipt.rubricSha256, sha256(rubricRaw));
  assert.ok(rubricRaw.includes('panel-calibration-rubric-v1.1'));
  assert.ok(rubricRaw.includes('may return `NULL`'));
  assert.ok(rubricRaw.includes('has no source buffer'));

  // Verify every card's canonical cardSha256 and fileSha256 matches the receipt.
  const expectedCardHashes = new Map();
  for (const a of packet.alerts) {
    const cardSha = sha256(JSON.stringify({
      id: a.id,
      repository: a.repository,
      revision: a.revision,
      file: a.file,
      startLine: a.startLine,
      endLine: a.endLine,
      ruleId: a.ruleId,
      cwe: a.cwe,
      findingCode: a.findingCode,
      code: a.code,
      codeStartLine: a.codeStartLine,
      codeEndLine: a.codeEndLine,
      sourceSha256: a.sourceSha256
    }));
    assert.strictEqual(receipt.cardSourceHashes[a.id]?.fileSha256, a.sourceSha256);
    assert.strictEqual(receipt.cardSourceHashes[a.id]?.cardSha256, cardSha);
    expectedCardHashes.set(a.id, cardSha);
  }

  // Strip nothing: the committed packet itself must pass anti-leak, dedup, and split-disjointness directly.
  assertNoLeakedFields(packet.alerts);
  assertNoDuplicates(packet.alerts);
  assertDisjointSplits({
    calibration_pilot: protocol.studyTarget.calibrationPilot.repositories,
    held_out_final: protocol.studyTarget.heldOutFinal.repositories,
    reserve_comparator: protocol.studyTarget.reserveAndComparator.externalComparatorOverlap
  }, packet.alerts);

  // Check unique (repo, file, enclosingFunction, propertyPack) family count === 25.
  const uniqueFamilies = new Set(packet.alerts.map(a => a.familyKey));
  assert.strictEqual(uniqueFamilies.size, 25);

  // Verify blank review forms have identical bytes, rubric_version, source_card_sha256, and blank reviewer columns.
  const formARaw = fs.readFileSync(path.join(pktDir, 'reviewer_a_form.csv'), 'utf8');
  const formBRaw = fs.readFileSync(path.join(pktDir, 'reviewer_b_form.csv'), 'utf8');
  assert.strictEqual(formARaw, formBRaw, 'reviewer_a_form.csv and reviewer_b_form.csv must match byte-for-byte');
  assert.strictEqual(receipt.checksPassed.identicalRubricVersionAcrossBlankForms, true);

  for (const csvName of ['reviewer_a_form.csv', 'reviewer_b_form.csv', 'adjudication_form.csv']) {
    const lines = fs.readFileSync(path.join(pktDir, csvName), 'utf8').trim().split(/\r?\n/);
    assert.strictEqual(lines.length, 26, `${csvName} must have 1 header + 25 blank rows`);
    const headers = lines[0].split(',');
    const rubricColIdx = headers.indexOf('rubric_version');
    const cardHashColIdx = headers.indexOf('source_card_sha256');
    assert.ok(rubricColIdx >= 0, `${csvName} missing rubric_version column`);
    assert.ok(cardHashColIdx >= 0, `${csvName} missing source_card_sha256 column`);
    for (let i = 1; i < lines.length; i++) {
      const id = `CAL-${String(i).padStart(2, '0')}`;
      assert.ok(lines[i].startsWith(`${id},`), `${csvName} row ${i} order mismatch`);
      assert.ok(lines[i].endsWith(',,,,,'), `${csvName} row ${i} must have blank verdict/rationale columns`);
      const cols = lines[i].split(',');
      assert.strictEqual(cols[rubricColIdx], 'panel-calibration-rubric-v1.1', `${csvName} row ${i} rubric_version mismatch`);
      assert.strictEqual(cols[cardHashColIdx], expectedCardHashes.get(id), `${csvName} row ${i} card hash mismatch`);
    }
  }

  // 8. Provisional held-out materials invariants (NEVER invoke scorePanelEvaluation on held-out alerts)
  const heldOutDir = path.join(panelDir, 'held-out-provisional');
  const heldOutManifest = JSON.parse(fs.readFileSync(path.join(heldOutDir, 'manifest.json'), 'utf8'));
  const heldOutInventory = JSON.parse(fs.readFileSync(path.join(heldOutDir, 'per-repo-inventory.json'), 'utf8'));
  const heldOutReceipt = JSON.parse(fs.readFileSync(path.join(heldOutDir, 'verification-receipt.json'), 'utf8'));
  const heldOutAddendum = JSON.parse(fs.readFileSync(path.join(panelDir, 'study-protocol.heldout-v1.1.json'), 'utf8'));

  assert.strictEqual(heldOutManifest.status, 'PROVISIONAL_PRE_CALIBRATION');
  assert.strictEqual(heldOutManifest.realizedAlerts, 163);
  assert.strictEqual(heldOutManifest.totalShortfall, 22);
  assert.strictEqual(heldOutManifest.alerts.length, 163);
  assert.strictEqual(heldOutManifest.totalUniqueFamilyKeys, 163);
  assert.strictEqual(heldOutInventory.summaryCounts.plannedAlerts, 185);
  assert.strictEqual(heldOutInventory.summaryCounts.realizedAlerts, 163);
  assert.strictEqual(heldOutInventory.summaryCounts.totalShortfall, 22);
  assert.strictEqual(heldOutAddendum.realizedProvisionalAllocation.realizedTotal, 163);
  assert.strictEqual(heldOutReceipt.checksPassed.noVulsDetectorVerdictOrRankingModulesInvoked, true);
  assert.strictEqual(heldOutReceipt.checksPassed.noLeakedFields, true);
  assert.strictEqual(heldOutReceipt.checksPassed.identicalBlankReviewerForms, true);
  assert.strictEqual(heldOutReceipt.checksPassed.disjointFromCalibrationAndReservesAndPriorCohorts, true);
  assert.strictEqual(heldOutReceipt.checksPassed.explicitInsufficientEvidencePreserved, true);

  assertNoLeakedFields(heldOutManifest.alerts);
  assertNoDuplicates(heldOutManifest.alerts);
  assertDisjointSplits({
    calibration_pilot: protocol.studyTarget.calibrationPilot.repositories,
    held_out_final: protocol.studyTarget.heldOutFinal.repositories,
    reserve_comparator: protocol.studyTarget.reserveAndComparator.externalComparatorOverlap
  }, [...packet.alerts, ...heldOutManifest.alerts]);

  const heldOutFamilies = new Set();
  const heldOutCardHashes = new Map();
  let sumRepoQuota = 0;
  let sumRepoRealized = 0;
  let sumRepoShortfall = 0;

  for (const [repoSlug, repoInfo] of Object.entries(heldOutInventory.repositories)) {
    sumRepoQuota += repoInfo.plannedQuota;
    sumRepoRealized += repoInfo.realizedSelected;
    sumRepoShortfall += repoInfo.quotaShortfall;
    assert.strictEqual(repoInfo.plannedQuota - repoInfo.realizedSelected, repoInfo.quotaShortfall, `${repoSlug} shortfall math mismatch`);
    assert.strictEqual(repoInfo.crossSplitAndUpstreamAudit.exactOverlap.corpus, false, `${repoSlug} corpus overlap`);
    assert.strictEqual(repoInfo.crossSplitAndUpstreamAudit.exactOverlap.reviewed100, false, `${repoSlug} reviewed100 overlap`);
    assert.strictEqual(repoInfo.crossSplitAndUpstreamAudit.exactOverlap.historicalIdentities405, false, `${repoSlug} historical405 overlap`);
    assert.strictEqual(repoInfo.crossSplitAndUpstreamAudit.exactOverlap.calibrationPilot, false, `${repoSlug} calibration overlap`);
    assert.strictEqual(repoInfo.crossSplitAndUpstreamAudit.calibrationSourceFileHashOverlap, 0, `${repoSlug} cal file hash overlap`);
    assert.strictEqual(repoInfo.crossSplitAndUpstreamAudit.corpusLineSnippetOverlap, 0, `${repoSlug} corpus snippet overlap`);
  }
  assert.strictEqual(sumRepoQuota, 185);
  assert.strictEqual(sumRepoRealized, 163);
  assert.strictEqual(sumRepoShortfall, 22);

  for (let i = 0; i < heldOutManifest.alerts.length; i++) {
    const a = heldOutManifest.alerts[i];
    const expectedId = `HLD-${String(i + 1).padStart(3, '0')}`;
    assert.strictEqual(a.id, expectedId);
    assert.strictEqual(a.provisionalStatus, 'PROVISIONAL_PRE_CALIBRATION');
    assert.ok(a.enclosingFunction && !a.enclosingFunction.startsWith('(scope:') && a.enclosingFunction !== 'GT', `${a.id} bad enclosingFunction=${a.enclosingFunction}`);
    assert.ok(a.codeStartLine >= 1 && a.codeStartLine <= a.startLine && a.startLine <= a.endLine && a.endLine <= a.codeEndLine, `${a.id} invalid context bounds`);
    assert.ok(String(a.findingCode || '').length > 0, `${a.id} empty findingCode`);
    assert.ok(String(a.buildLimitation || '').length > 0, `${a.id} missing buildLimitation`);
    assert.strictEqual(heldOutFamilies.has(a.familyKey), false, `Duplicate held-out familyKey ${a.familyKey}`);
    heldOutFamilies.add(a.familyKey);
    heldOutCardHashes.set(a.id, a.cardSha256);
    assert.strictEqual(heldOutReceipt.cardSourceHashes[a.id]?.fileSha256, a.sourceSha256, `${a.id} receipt fileSha256 mismatch`);
    assert.strictEqual(heldOutReceipt.cardSourceHashes[a.id]?.cardSha256, a.cardSha256, `${a.id} receipt cardSha256 mismatch`);
  }

  const masterFormA = fs.readFileSync(path.join(heldOutDir, 'reviewer_a_form.csv'), 'utf8');
  const masterFormB = fs.readFileSync(path.join(heldOutDir, 'reviewer_b_form.csv'), 'utf8');
  assert.strictEqual(masterFormA, masterFormB, 'held-out reviewer_a_form.csv and reviewer_b_form.csv must match byte-for-byte');
  for (const csvName of ['reviewer_a_form.csv', 'reviewer_b_form.csv', 'adjudication_form.csv']) {
    const lines = fs.readFileSync(path.join(heldOutDir, csvName), 'utf8').trim().split(/\r?\n/);
    assert.strictEqual(lines.length, 164, `${csvName} must have header + 163 blank rows`);
    const headers = lines[0].split(',');
    const statusCol = headers.indexOf('rubric_status');
    const hashCol = headers.indexOf('source_card_sha256');
    assert.ok(statusCol >= 0 && hashCol >= 0, `${csvName} missing status or hash column`);
    for (let i = 1; i < lines.length; i++) {
      const id = `HLD-${String(i).padStart(3, '0')}`;
      assert.ok(lines[i].startsWith(`${id},`), `${csvName} row ${i} order mismatch`);
      assert.ok(lines[i].endsWith(',,,,,'), `${csvName} row ${i} must leave review fields blank`);
      const cols = lines[i].split(',');
      assert.strictEqual(cols[statusCol], 'PROVISIONAL_PRE_CALIBRATION', `${csvName} row ${i} status mismatch`);
      assert.strictEqual(cols[hashCol], heldOutCardHashes.get(id), `${csvName} row ${i} card hash mismatch`);
    }
  }

  const heldReadme = fs.readFileSync(path.join(heldOutDir, 'README.md'), 'utf8');
  assert.ok(heldReadme.includes('insufficient_evidence'), 'held-out README must preserve insufficient_evidence');
  assert.ok(heldReadme.includes('PROVISIONAL'), 'held-out README must preserve provisional gate banner');

  assert.strictEqual(heldOutManifest.batches.length, 8);
  for (const batchMeta of heldOutManifest.batches) {
    const bDir = path.join(heldOutDir, batchMeta.batchDir);
    const bPkt = fs.readFileSync(path.join(bDir, 'PACKET.md'), 'utf8');
    const bFormA = fs.readFileSync(path.join(bDir, 'reviewer_a_batch.csv'), 'utf8');
    const bFormB = fs.readFileSync(path.join(bDir, 'reviewer_b_batch.csv'), 'utf8');
    const bAdj = fs.readFileSync(path.join(bDir, 'adjudication_batch.csv'), 'utf8');
    assert.strictEqual(bFormA, bFormB, `${batchMeta.batchId} reviewer_a_batch and reviewer_b_batch must be byte-identical`);
    assert.strictEqual(bFormA.trim().split(/\r?\n/).length, 1 + batchMeta.count, `${batchMeta.batchId} row count mismatch`);
    assert.strictEqual(bAdj.trim().split(/\r?\n/).length, 1 + batchMeta.count, `${batchMeta.batchId} adj row count mismatch`);
    assert.ok(bPkt.includes('insufficient_evidence'), `${batchMeta.batchId} PACKET.md must state insufficient_evidence option`);
    const bAlerts = heldOutManifest.alerts.filter(a => a.batchId === batchMeta.batchId);
    assert.strictEqual(bAlerts.length, batchMeta.count);
    for (const a of bAlerts) {
      assert.ok(new RegExp(`^>\\s*${a.startLine}\\s*\\|`, 'm').test(bPkt), `${batchMeta.batchId} missing flagged line marker for ${a.id}`);
    }
  }
}

// 10. Verify reproducible comparator crosswalk artifact and disjointness guarantees.
{
  const fs = require('fs');
  const os = require('os');
  const path = require('path');
  const { execFileSync } = require('child_process');

  const panelDir = path.join(__dirname, '..', 'evaluation', 'panel-evaluation');
  const crosswalkPath = path.join(panelDir, 'comparator-crosswalk.json');
  const crosswalkRaw = fs.readFileSync(crosswalkPath, 'utf8');
  const crosswalk = JSON.parse(crosswalkRaw);

  assert.strictEqual(crosswalk.crosswalkId, 'panel-comparator-crosswalk-v1');
  assert.strictEqual(crosswalk.vulsDetectorStudyBoundaries.calibrationPilot.alerts, 25);
  assert.strictEqual(crosswalk.vulsDetectorStudyBoundaries.heldOutFinalProvisional.alerts, 163);
  assert.strictEqual(crosswalk.vulsDetectorStudyBoundaries.heldOutFinalProvisional.status, 'PROVISIONAL_PRE_CALIBRATION');
  assert.strictEqual(crosswalk.vulsDetectorStudyBoundaries.comparatorReserve.zeroSelectedInCalibrationOrHeldOut, true);

  const sn = crosswalk.comparators.primary;
  assert.deepStrictEqual(sn.sampleOverlapCheck.overlapWithCalibrationPilot, []);
  assert.deepStrictEqual(sn.sampleOverlapCheck.overlapWithHeldOutFinal, []);
  assert.deepStrictEqual(sn.sampleOverlapCheck.overlapWithReserve, undefined);
  assert.deepStrictEqual(sn.sampleOverlapCheck.overlapWithComparatorReserve, ['libical']);
  assert.strictEqual(sn.locallyReproducedFacts.cweScopeAlignmentOn24EnumeratedRq3Cwes.inVulsDetectorSixPacks.length, 2);
  assert.strictEqual(sn.locallyReproducedFacts.cweScopeAlignmentOn24EnumeratedRq3Cwes.outOfVulsDetectorSixPacks.length, 22);
  assert.strictEqual(sn.locallyReproducedFacts.disjointReserveLibicalDefensiveScan.protocolScopedTotal, 315);
  assert.strictEqual(sn.locallyReproducedFacts.disjointReserveLibicalDefensiveScan.protocolScopedSupported, 136);
  assert.strictEqual(sn.locallyReproducedFacts.disjointReserveLibicalDefensiveScan.protocolScopedUnsupported, 179);

  const lasaa = crosswalk.comparators.nextFeasibleOpenSource;
  assert.deepStrictEqual(lasaa.sampleOverlapCheck.overlapWithCalibrationPilot, []);
  assert.deepStrictEqual(lasaa.sampleOverlapCheck.overlapWithHeldOutFinal, []);
  assert.strictEqual(lasaa.locallyReproducedFacts.tinykvGroundTruthCrosswalk.totalAlerts, 33);
  assert.strictEqual(lasaa.locallyReproducedFacts.tinykvGroundTruthCrosswalk.vulsDetectorScopeSplit.supportedAlerts, 20);
  assert.strictEqual(lasaa.locallyReproducedFacts.tinykvGroundTruthCrosswalk.vulsDetectorScopeSplit.unsupportedAlerts, 13);

  assert.ok(fs.existsSync(path.join(panelDir, 'COMPARATOR_CROSSWALK_AND_METHODS.md')));

  const tmpOut = path.join(os.tmpdir(), `panel-crosswalk-${process.pid}.json`);
  try {
    execFileSync('node', [path.join(__dirname, 'prepare_panel_comparator_crosswalk.cjs'), `--out=${tmpOut}`], {
      cwd: path.join(__dirname, '..'),
      encoding: 'utf8'
    });
    const regenRaw = fs.readFileSync(tmpOut, 'utf8');
    assert.strictEqual(regenRaw, crosswalkRaw, 'comparator-crosswalk.json regeneration must be byte-for-byte deterministic');
    const regen = JSON.parse(regenRaw);
    assert.deepStrictEqual(regen.inputsSha256, crosswalk.inputsSha256);
    assert.deepStrictEqual(regen.vulsDetectorStudyBoundaries, crosswalk.vulsDetectorStudyBoundaries);
    assert.deepStrictEqual(regen.comparators.primary.locallyReproducedFacts.cweScopeAlignmentOn24EnumeratedRq3Cwes,
      crosswalk.comparators.primary.locallyReproducedFacts.cweScopeAlignmentOn24EnumeratedRq3Cwes);
    assert.deepStrictEqual(regen.comparators.primary.locallyReproducedFacts.disjointReserveLibicalDefensiveScan,
      crosswalk.comparators.primary.locallyReproducedFacts.disjointReserveLibicalDefensiveScan);
    assert.deepStrictEqual(regen.comparators.nextFeasibleOpenSource.locallyReproducedFacts,
      crosswalk.comparators.nextFeasibleOpenSource.locallyReproducedFacts);
  } finally {
    if (fs.existsSync(tmpOut)) fs.unlinkSync(tmpOut);
  }
}

console.log('panel_evaluation_test: all assertions passed');
