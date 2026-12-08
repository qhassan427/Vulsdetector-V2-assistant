'use strict';

const assert = require('node:assert/strict');
const { execFileSync, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { summarize } = require('./score_published_benchmark.cjs');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'published-benchmark-'));
const cli = path.join(__dirname, 'score_published_benchmark.cjs');
const git = (...args) => execFileSync('git', args, { cwd: dir, encoding: 'utf8' }).trim();
const save = (name, value) => fs.writeFileSync(path.join(dir, name), JSON.stringify(value));
const read = name => JSON.parse(fs.readFileSync(path.join(dir, name)));
const call = (command, file = 'report.json', freeze = 'frozen.json') => spawnSync(process.execPath, [
  cli, command, '--repo=.', '--labels=labels.json', '--config=config.json', `--freeze=${freeze}`,
  ...(command === 'score' ? [`--out=${file}`] : [])
], { cwd: dir, encoding: 'utf8' });
const succeeds = result => assert.equal(result.status, 0, result.stderr);
const rejects = (result, message) => {
  assert.equal(result.status, 1, result.stdout);
  assert.match(result.stderr, message);
};

const verdicts = new Map(Object.entries({ T1: 'true', T2: 'true', F1: 'false', F2: 'false', D1: 'dependent' }));
const outcomes = {
  T1: 'violation-supported', T2: 'bounded-safety-evidenced', F1: 'bounded-safety-evidenced',
  F2: 'unresolved', D1: 'unresolved'
};
const arm = order => summarize(order.map(id => ({
  id, familyKey: id, evidenceOutcome: outcomes[id]
})), verdicts, [2, 5]);
const raw = arm(['F1', 'T1', 'F2', 'T2', 'D1']);
const current = arm(['T1', 'T2', 'F1', 'F2', 'D1']);
assert.deepEqual(current.binary.decisiveCoverage, { numerator: 3, denominator: 4, rate: 0.75 });
assert.equal(current.binary.judgedDecisivePrecision.numerator, 2);
assert.equal(current.binary.judgedDecisivePrecision.denominator, 3);
assert.equal(current.binary.unsafeRefutations, 1);
assert.equal(current.binary.unresolved, 1);
assert.equal(raw.topK.k_2.trueAlertsSurfaced, 1);
assert.equal(current.topK.k_2.trueAlertsSurfaced, 2);
assert.equal(current.topK.k_5.dependent, 1);
assert.equal(arm([]).binary.decisiveCoverage.rate, null);

try {
  git('init', '--quiet');
  git('config', 'core.autocrlf', 'false');
  fs.writeFileSync(path.join(dir, 'demo.c'), 'int value(void) { return 7; }\nint other(void) { return 2; }\n');
  git('add', 'demo.c');
  git('-c', 'user.name=Test', '-c', 'user.email=fixture@example.test', 'commit', '-qm', 'Fixture');
  const config = {
    schemaVersion: 1, benchmark: 'fixture', publisher: 'Example', revision: git('rev-parse', 'HEAD'),
    sourcePrefix: '', ruleMap: { cppcheck: { pointer: 'CWE-476' } }, dataModel: 'LP64', kCutoffs: [2, 5]
  };
  const labels = [
    ['P1', 'true', 'pointer', 1], ['P2', 'false', 'pointer', 1],
    ['P3', 'dependent', 'pointer', 2], ['P4', 'true', 'unmapped', 1],
    ['P5', 'false', 'pointer', 80]
  ].map(([Alert_ID, Verdict, RuleID, Line]) => ({
    Alert_ID, Verdict, RuleID, Line, File: 'demo.c', Tool: 'cppcheck', Explanation: 'Publisher-only marker'
  }));
  save('config.json', config);
  save('labels.json', labels);
  succeeds(call('freeze'));
  succeeds(call('score'));
  const original = fs.readFileSync(path.join(dir, 'report.json'));
  const report = read('report.json');
  assert.equal(report.humanReviewCompleted, false);
  assert.equal(report.labelProvenance, 'published_labels');
  assert.deepEqual(report.counts.published, { total: 5, true: 2, false: 2, dependent: 1 });
  assert.deepEqual(report.counts.byDisposition, { eligible: 3, unsupported: 1, invalid_location: 1 });
  assert.equal(report.arms.rawScannerPriority.status, 'unavailable');
  assert.deepEqual([...report.arms.current.rankedIds].sort(), ['P1', 'P2', 'P3']);
  assert.equal(report.arms.current.binary.eligible, 2);
  assert.equal(report.arms.current.dependent, 1);
  assert.ok(!original.includes('Publisher-only marker'));
  succeeds(call('score'));
  assert.deepEqual(fs.readFileSync(path.join(dir, 'report.json')), original);

  save('labels.json', labels.map(row => ({
    ...row, Verdict: row.Verdict === 'dependent' ? 'dependent' : row.Verdict === 'true' ? 'false' : 'true',
    Explanation: 'Different wording'
  })));
  rejects(call('score'), /freeze mismatch/i);
  assert.deepEqual(fs.readFileSync(path.join(dir, 'report.json')), original);
  succeeds(call('freeze', 'unused', 'flipped.json'));
  succeeds(call('score', 'flipped-report.json', 'flipped.json'));
  assert.deepEqual(read('flipped-report.json').predictionSha256, report.predictionSha256);

  save('labels.json', [...labels, labels[0]]);
  rejects(call('freeze', 'unused', 'bad.json'), /duplicate.*P1/i);
  save('labels.json', []);
  rejects(call('freeze', 'unused', 'bad.json'), /nonempty/i);
  save('labels.json', [{ ...labels[0], Verdict: 'invented' }]);
  rejects(call('freeze', 'unused', 'bad.json'), /invalid.*label/i);
  save('labels.json', labels);
  rejects(call('score', 'labels.json'), /output path/i);
  save('config.json', { ...config, revision: '0'.repeat(40) });
  rejects(call('score'), /revision/i);
  assert.deepEqual(fs.readFileSync(path.join(dir, 'report.json')), original);
  console.log('Published benchmark CLI fixture, isolation, drift and receipt checks passed');
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
