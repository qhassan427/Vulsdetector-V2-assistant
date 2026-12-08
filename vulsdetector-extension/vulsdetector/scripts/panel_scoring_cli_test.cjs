'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { sha256 } = require('./lib/panelFreeze.cjs');

const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'vuls-panel-cli-'));
const scorer = path.join(__dirname, 'score_panel_evaluation.cjs');
const source = 'int main(void) { return 0; }\n';
const alert = {
  id: 'SIM-01', split: 'held_out_final', repository: 'synthetic/final',
  file: 'src/a.c', startLine: 1, ruleId: 'synthetic', cwe: 'CWE-476',
  revision: 'a'.repeat(40), sourceSha256: sha256(source)
};
const metadata = { labelsFrozen: true, labelProvenance: 'independent_human_review' };
const label = {
  id: alert.id, label: 'insufficient_evidence', reviewerA: 'insufficient_evidence',
  reviewerB: 'insufficient_evidence', adjudicated: false
};
const splits = {
  schemaVersion: 1,
  splits: { held_out_final: { repositories: [alert.repository], alertIds: [alert.id] } }
};
const workspace = {
  schemaVersion: 1,
  repositories: {
    [alert.repository]: { revision: alert.revision, availability: 'partial',
      files: { [alert.file]: { source, sha256: alert.sourceSha256 } } }
  }
};
const settings = {
  schemaVersion: 1,
  rulesSha256: sha256(fs.readFileSync(path.join(__dirname, '../rules/vulsdetector-semgrep-rules-v2.yaml'), 'utf8').replace(/\r\n?/g, '\n')),
  engines: { semgrep: { version: 'synthetic only', args: ['--json'] } },
  targetDataModel: 'LP64', kCutoffs: [1, 5]
};
const file = name => path.join(temp, name + '.json');
const write = (name, payload, ending = '') => {
  fs.writeFileSync(file(name), JSON.stringify(payload) + ending);
  return file(name);
};
const output = file('report');
const freeze = file('freeze');
const call = args => spawnSync(process.execPath, [scorer, ...args], { encoding: 'utf8' });
const ok = result => assert.equal(result.status, 0, result.stderr);

function inputs({ alerts = [alert], labels = [label], cohort = splits, workspaceData = workspace,
  scanner = settings, simulated = true, alertsEnding = '' } = {}) {
  return [
    '--split=held_out_final',
    '--alerts=' + write('alerts', { alerts }, alertsEnding),
    '--labels=' + write('labels', { ...(simulated ? { simulated: true } : metadata), labels }),
    ...(cohort ? ['--splits=' + write('splits', cohort)] : []),
    '--workspace=' + write('workspace', workspaceData),
    '--scanner-settings=' + write('settings', scanner),
    ...(simulated ? ['--simulated'] : [])
  ];
}

function reject(args, pattern, previous = null) {
  const result = call(args);
  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stderr, pattern);
  if (previous) assert.deepEqual(fs.readFileSync(output), previous);
  else assert.equal(fs.existsSync(output), false);
}

const score = ['--freeze-manifest=' + freeze, '--out=' + output];
try {
  const desktop = inputs({ alerts: [{ ...alert, split: 'calibration_pilot' }], labels: [], cohort: null, simulated: false });
  write('freeze', { implementationFrozen: true, datasetFrozen: true, implementationLockSha256: 'legacy' });
  reject([...desktop, ...score], /belongs to calibration_pilot/);
  const relabeled = 'simdjson/simdjson';
  reject([...inputs({ alerts: [{ ...alert, repository: relabeled }], simulated: false,
    cohort: { schemaVersion: 1, splits: { held_out_final: { repositories: [relabeled], alertIds: [alert.id] } } } }), ...score],
  /outside the approved held-out study cohort/);
  reject([...inputs({ labels: [] }), ...score], /pending review/);
  reject([...inputs({ labels: [{ ...label, reviewerA: 'true_alert', adjudicated: false }] }), ...score], /pending review/);
  reject([...inputs({ labels: [label, { ...label, id: 'unexpected' }] }), ...score], /Unexpected label ID/);
  reject([...inputs({ labels: [label, label] }), ...score], /Duplicate label id/);
  reject([...inputs({ alerts: [] }), ...score], /Missing: SIM-01/);
  reject([...inputs({ alerts: [alert, alert] }), ...score], /Duplicate alert id/);
  reject([...inputs({ alerts: [{ ...alert, id: 'SIM-OTHER' }] }), ...score], /Unexpected: SIM-OTHER/);
  const other = structuredClone(workspace);
  other.repositories[alert.repository].revision = 'b'.repeat(40);
  reject([...inputs({ workspaceData: other }), '--create-freeze'], /Stale or missing workspace source/);
  const corrupt = structuredClone(workspace);
  corrupt.repositories[alert.repository].files[alert.file].source += ' ';
  reject([...inputs({ workspaceData: corrupt }), '--create-freeze'], /Workspace source digest/);

  fs.unlinkSync(freeze);
  ok(call([...inputs(), '--create-freeze', '--out=' + freeze]));
  const acceptedFreeze = fs.readFileSync(freeze);
  const verified = call([...inputs(), '--freeze-manifest=' + freeze, '--verify-freeze']);
  ok(verified);
  assert.equal(JSON.parse(verified.stdout).status, 'freeze_verified');

  ok(call([...inputs(), ...score]));
  const previous = fs.readFileSync(output);
  const report = JSON.parse(previous);
  assert.equal(report.reviewStatus, 'simulated');
  assert.equal(report.humanReviewCompleted, false);
  assert.equal(report.labelSummary.completedReviews, 1);
  assert.equal(report.labelSummary.pendingReviews, 0);
  assert.equal(report.freeze.freezeManifestSha256, sha256(acceptedFreeze));
  assert.equal(report.freeze.executableSha256, JSON.parse(acceptedFreeze).executableSha256);
  assert.equal(report.arms.current_vulsdetector.topKByAlert.atK.k_1.precisionAtK, null);

  reject([...inputs({ alertsEnding: '\r\n' }), ...score], /alerts bytes/, previous);
  reject([...inputs({ labels: [{ ...label, note: 'changed bytes' }] }), ...score], /humanLabelsSha256/, previous);
  reject([...inputs({ cohort: { ...splits, other: 'metadata changed' } }), ...score], /splits bytes/, previous);
  reject([...inputs({ scanner: { ...settings, targetDataModel: 'LLP64' } }), ...score], /scannerSettings bytes/, previous);
  reject([...inputs({ workspaceData: other }), ...score], /workspace bytes/, previous);
  write('freeze', { ...JSON.parse(acceptedFreeze), executableSha256: '0'.repeat(64) });
  reject([...inputs(), ...score], /Implementation lock mismatch for executableSha256/, previous);
  fs.writeFileSync(freeze, acceptedFreeze);
  const withoutSimulation = inputs().filter(arg => arg !== '--simulated');
  reject([...withoutSimulation, ...score], /simulated inputs require/, previous);
  console.log('panel scorer CLI cohort, review and freeze verification regressions passed');
} finally {
  fs.rmSync(temp, { recursive: true, force: true });
}
