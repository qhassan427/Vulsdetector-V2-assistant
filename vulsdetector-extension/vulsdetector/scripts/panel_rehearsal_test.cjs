'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { writeRehearsalInputs } = require('./fixtures/panel_rehearsal_inputs.cjs');
const { sha256 } = require('./lib/panelFreeze.cjs');

const retain = process.env.VULS_PANEL_REHEARSAL_EVIDENCE;
const temp = fs.mkdtempSync(path.join(retain ? path.resolve(retain) : os.tmpdir(), 'vuls-panel-rehearsal-'));
const scorer = path.join(__dirname, 'score_panel_evaluation.cjs');
const comparator = path.join(__dirname, 'compare_panel_versions.cjs');
const history = process.env.VULS_PANEL_HISTORICAL_WORKTREE;
const final = path.join(temp, 'simulated-final');
const dev = path.join(temp, 'development');
const load = file => JSON.parse(fs.readFileSync(file, 'utf8'));
const flag = (name, file) => `--${name}=${file}`;
const fileFlag = (dir, name, file = name + '.json') => flag(name, path.join(dir, file));

function run(name, args, status = 0, script = scorer) {
  const result = spawnSync(process.execPath, [script, ...args], { encoding: 'utf8' });
  fs.writeFileSync(path.join(temp, name + '.log'), `exit ${result.status}\n${result.stdout}${result.stderr}`);
  assert.equal(result.status, status, name + '\n' + result.stderr);
  return result;
}

function cohort(dir, split) {
  return ['--simulated', flag('split', split), fileFlag(dir, 'alerts'), fileFlag(dir, 'splits')];
}

function forms(dir, adj = 'adjudication.csv') {
  return ['--ingest-reviews', fileFlag(dir, 'reviewer-a', 'reviewer_a.csv'), fileFlag(dir, 'reviewer-b', 'reviewer_b.csv'),
    fileFlag(dir, 'adjudication', adj), fileFlag(dir, 'out', 'labels.json')];
}

function data(dir, labels = 'labels.json') {
  return [fileFlag(dir, 'labels', labels), fileFlag(dir, 'workspace'), fileFlag(dir, 'scanner-settings')];
}

try {
  writeRehearsalInputs(final);
  writeRehearsalInputs(dev, 'development');
  const finalCohort = cohort(final, 'held_out_final');
  const devCohort = cohort(dev, 'development');

  assert.match(run('synthetic-attestation', [...finalCohort, ...forms(final), '--attest-independent-human-review'], 1).stderr,
    /Synthetic forms cannot carry/);
  assert.equal(fs.existsSync(path.join(final, 'labels.json')), false);
  run('pending-ingestion', [...finalCohort, ...forms(final, 'adjudication_pending.csv')]);
  const pending = load(path.join(final, 'labels.json'));
  assert.equal(pending.pendingReviews, 1);
  assert.equal(pending.labels.find(entry => entry.id === 'SIM-C').label, null);
  const pendingFreeze = path.join(final, 'pending-freeze.json');
  assert.match(run('incomplete-final', [...finalCohort, ...data(final), '--create-freeze', flag('out', pendingFreeze)], 1).stderr,
    /pending review.*SIM-C/);
  assert.equal(fs.existsSync(pendingFreeze), false);
  fs.copyFileSync(path.join(final, 'labels.json'), path.join(final, 'pending-labels.json'));

  run('pending-development', [...devCohort, ...forms(dev, 'adjudication_pending.csv')]);
  const pendingReport = loadAfter('pending-report', [...devCohort, fileFlag(dev, 'labels')], path.join(dev, 'pending-report.json'));
  assert.equal(pendingReport.labelSummary.reviewerAgreement.unresolvedDisagreements, 1);
  assert.equal(pendingReport.arms.raw_scanner_priority.counts.humanUnreviewed, 1);
  assert.equal(pendingReport.arms.raw_scanner_priority.counts.humanInsufficientEvidence, 1);
  assert.equal(pendingReport.arms.raw_scanner_priority.topKByAlert.atK.k_5.pendingInSlice, 1);

  const conflict = path.join(final, 'adjudication-conflict.csv');
  fs.writeFileSync(conflict, fs.readFileSync(path.join(final, 'adjudication.csv'), 'utf8')
    .replace('"true","false_alarm","true","Synthetic disagreement', '"false","false_alarm","true","Synthetic disagreement'));
  assert.match(run('conflicting-adjudication', [...finalCohort, ...forms(final, 'adjudication-conflict.csv')], 1).stderr, /conflicts with the independent judgments/);
  assert.deepEqual(load(path.join(final, 'labels.json')), pending);
  const duplicate = path.join(final, 'adjudication-duplicate.csv');
  const adjudicationRows = fs.readFileSync(path.join(final, 'adjudication.csv'), 'utf8').trimEnd().split('\r\n');
  fs.writeFileSync(duplicate, [...adjudicationRows, adjudicationRows[1]].join('\r\n'));
  assert.match(run('duplicate-form-id', [...finalCohort, ...forms(final, 'adjudication-duplicate.csv')], 1).stderr, /duplicate ID SIM-A/);
  assert.deepEqual(load(path.join(final, 'labels.json')), pending);

  run('final-ingestion', [...finalCohort, ...forms(final)]);
  const reviewed = load(path.join(final, 'labels.json'));
  assert.equal(reviewed.simulated, true);
  assert.equal(reviewed.completedReviews, 5);
  assert.equal(reviewed.pendingReviews, 0);
  assert.equal(reviewed.formSha256.reviewerA, sha256(fs.readFileSync(path.join(final, 'reviewer_a.csv'))));
  assert.match(reviewed.labels[0].reviewerRecords.a.rationale, /"quoted"\.\nSimulated/);
  const finalArgs = [...finalCohort, ...data(final)];
  run('create-freeze', [...finalArgs, '--create-freeze', fileFlag(final, 'out', 'freeze.json')]);
  const frozen = [...finalArgs, fileFlag(final, 'freeze-manifest', 'freeze.json')];
  const verified = loadAfter('verify-freeze', [...frozen, '--verify-freeze'], path.join(final, 'freeze-verification.json'));
  assert.equal(verified.status, 'freeze_verified');
  const report = loadAfter('score', frozen, path.join(final, 'report.json'));
  assert.equal(report.simulated, true);
  assert.equal(report.humanReviewCompleted, false);
  assert.equal(report.labelSummary.completedReviews, 5);
  assert.equal(report.labelSummary.pendingReviews, 0);

  // A marginals 3/1/1, B marginals 2/2/1, observed agreement 4/5 and expected 9/25.
  // Determinate pairs agree 3/4 with expected agreement 1/2.
  const agreement = report.labelSummary.reviewerAgreement;
  assert.equal(agreement.rawAgreement, 4 / 5);
  assert.ok(Math.abs(agreement.cohensKappa3Class - 0.6875) < 1e-12);
  assert.equal(agreement.cohensKappaDeterminate, 0.5);
  assert.equal(agreement.adjudicatedDisagreements, 1);
  assert.equal(agreement.unresolvedDisagreements, 0);
  assert.equal(agreement.adjudicatedIndeterminateCount, 1);

  // B is the one correct violation. C is the correct safety decision. A's
  // counterfactual label tests one unsafe refutation. D and E are unresolved.
  const { raw_scanner_priority: raw, context_off_ablation: off, current_vulsdetector: current } = report.arms;
  assert.equal(current.rates.decisiveCoverage, 3 / 5);
  assert.equal(current.rates.precisionAmongDecisive, 2 / 3);
  assert.equal(current.rates.precisionAmongDecisiveCI95.total, 3);
  assert.equal(current.counts.unsafeRefutations, 1);
  assert.equal(current.rates.unsafeRefutationRate, 1 / 2);
  assert.equal(current.counts.unresolvedTotal, 2);
  assert.equal(current.counts.humanInsufficientEvidence, 1);
  assert.equal(off.rates.decisiveCoverage, 2 / 5);
  assert.equal(off.counts.unresolvedTotal, 3);
  assert.equal(raw.rates.precisionAmongDecisive, null);
  assert.equal(raw.rates.unsafeRefutationUpper95Bound, null);

  // Raw A and B tie at the k=2 boundary and arrive B-before-A. The scorer
  // uses ID order, then counts their shared family only once.
  assert.deepEqual(raw.rankedIds, ['SIM-C', 'SIM-A', 'SIM-B', 'SIM-D', 'SIM-E']);
  assert.equal(raw.topKByAlert.atK.k_1.reviewYieldTrueAlerts, 0);
  assert.equal(current.topKByAlert.atK.k_1.reviewYieldTrueAlerts, 1);
  assert.equal(current.topKByAlert.atK.k_2.reviewYieldTrueAlerts, 1);
  assert.equal(current.topKByAlert.atK.k_5.reviewYieldTrueAlerts, 2);
  assert.equal(current.topKByAlert.atK.k_5.indeterminateInSlice, 1);
  assert.equal(current.topKByDeduplicatedFamily.atK.k_5.observedK, 4);
  assert.equal(current.topKByDeduplicatedFamily.atK.k_5.reviewYieldTrueAlerts, 1);
  assert.equal(current.topKByDeduplicatedFamily.atK.k_5.unsafeRefutationsInSlice, 1);
  assert.equal(current.topKByDeduplicatedFamily.atK.k_1.recallAtK, 1);

  const packet = path.join(__dirname, '../evaluation/panel-evaluation/calibration-packet');
  run('blank-form-schema', ['--ingest-reviews', '--simulated', '--split=calibration_pilot',
    fileFlag(packet, 'alerts', 'packet.json'), fileFlag(packet, 'reviewer-a', 'reviewer_a_form.csv'),
    fileFlag(packet, 'reviewer-b', 'reviewer_b_form.csv'), fileFlag(packet, 'adjudication', 'adjudication_form.csv'),
    fileFlag(temp, 'out', 'blank-form-check.json')]);
  const blank = load(path.join(temp, 'blank-form-check.json'));
  assert.equal(blank.completedReviews, 0);
  assert.equal(blank.pendingReviews, 25);

  if (history) {
    run('development-ingestion', [...devCohort, ...forms(dev)]);
    const comparisonFile = path.join(dev, 'version-comparison.json');
    run('actual-version-comparison', [flag('historical-worktree', history), fileFlag(dev, 'alerts'),
      fileFlag(dev, 'splits'), ...data(dev), flag('out', comparisonFile)], 0, comparator);
    const comparison = load(comparisonFile);
    assert.equal(comparison.status, 'development_comparison_completed');
    assert.equal(comparison.simulated, true);
    assert.equal(comparison.matched.length, 4);
    assert.equal(comparison.excluded[0].id, 'SIM-E');
    assert.equal(comparison.versions.historical.implementationSha, '51ab3ff2eee740420eb5e36d25c4cba4703e7329');
    assert.notEqual(comparison.versions.historical.executableSha256, comparison.versions.current.executableSha256);
    assert.deepEqual(comparison.versions.current.metrics.rankedIds, comparison.versions.historical.metrics.rankedIds);
    assert.equal(comparison.versions.historical.metrics.rates.precisionAmongDecisive, 2 / 3);
    assert.equal(comparison.versions.current.metrics.rates.precisionAmongDecisive, 2 / 3);
  }

  console.log('panel reviewer-to-report CLI rehearsal passed' + (history ? ' with two native product builds' : ''));
  if (retain) console.log('Synthetic evidence: ' + temp);
} finally {
  if (!retain) fs.rmSync(temp, { recursive: true, force: true });
}

function loadAfter(name, args, output) {
  run(name, [...args, flag('out', output)]);
  return load(output);
}
