'use strict';

// Synthetic data only. SIM-A is deliberately counterfactual to exercise unsafe refutations.
const fs = require('node:fs');
const path = require('node:path');
const { sha256 } = require('../lib/panelFreeze.cjs');
const { writeJsonAtomic } = require('../lib/probeRecord.cjs');

const reviewerHeader = 'alert_id,repository,language,file,start_line,rule_id,cwe,property_pack,verdict,confidence,evidence_lines,rationale,notes';
const adjudicationHeader = 'alert_id,repository,file,start_line,cwe,reviewer_a_verdict,reviewer_b_verdict,disagreement,final_verdict,adjudicated_by_third_reviewer,adjudicator_rationale';

function writeRehearsalInputs(directory, split = 'held_out_final') {
  const source = [
    '#include "example.h"',
    '#include <string.h>',
    'void local_copy(void) {',
    '  char local[8];',
    '  memset(local, 0, 4);',
    '  memset(local, 0, 32);',
    '}',
    'void from_header(struct Demo *p) {',
    '  memset(p->dst, 0, 16);',
    '}',
    'void ambiguous(char *out, const char *in, size_t n) {',
    '  memcpy(out, in, n);',
    '}',
    'void checked_int(void) {',
    '  int *p = 0;',
    '  if (!p) return;',
    '  *p = 1;',
    '}',
    ''
  ].join('\n');
  const header = 'struct Demo { char dst[64]; };\n';
  const repo = 'synthetic/panel-rehearsal';
  const revision = '1'.repeat(40);
  const file = 'src/example.c';
  const memset = 'rules.cwe-787-memset-overflow';
  const definitions = [
    ['A', 5, 'semgrep', memset, 'CWE-787', 'WARNING', 'local_copy', 'extent-range'],
    ['B', 6, 'semgrep', memset, 'CWE-787', 'WARNING', 'local_copy', 'extent-range'],
    ['C', 9, 'semgrep', memset, 'CWE-787', 'ERROR', 'from_header', 'extent-range'],
    ['D', 12, 'semgrep', 'rules.cwe-119-memcpy-no-bounds', 'CWE-119', 'WARNING', 'ambiguous', 'extent-range'],
    ['E', 17, 'cppcheck', 'nullPointer', 'CWE-476', 'WARNING', 'checked_int', 'null-dereference']
  ];
  const alerts = definitions.map(([suffix, startLine, engine, ruleId, cwe, severity, enclosingFunction, propertyPack]) => ({
    id: 'SIM-' + suffix, split, repository: repo, revision, file, startLine, endLine: startLine,
    engine, ruleId, cwe, severity, enclosingFunction, propertyPack, language: 'c',
    sourceSha256: sha256(source), corroboratingEngines: [engine],
    familyKey: [repo, file, enclosingFunction, propertyPack].join('|')
  }));
  const tp = 'true_alert', fp = 'false_alarm', indeterminate = 'insufficient_evidence';
  const labels = [tp, tp, fp, indeterminate, fp].map((label, index) => ({
    id: alerts[index].id, label, reviewerA: index === 2 ? tp : label, reviewerB: label, adjudicated: index === 2,
    ...(index === 2 ? { adjudicatorRationale: 'Synthetic disagreement resolved using the header declaration.' } : {})
  }));
  const rules = fs.readFileSync(path.join(__dirname, '../../rules/vulsdetector-semgrep-rules-v2.yaml'), 'utf8').replace(/\r\n?/g, '\n');
  fs.mkdirSync(directory, { recursive: true });
  const save = (name, payload) => writeJsonAtomic(path.join(directory, name + '.json'), payload);
  save('alerts', { schemaVersion: 1, simulated: true, alerts: [...alerts].reverse() });
  save('labels-fixture', { schemaVersion: 1, simulated: true, labelProvenance: 'synthetic_rehearsal', labels });
  save('splits', { schemaVersion: 1, splits: { [split]: { repositories: [repo], alertIds: alerts.map(alert => alert.id) } } });
  save('workspace', { schemaVersion: 1, repositories: { [repo]: { revision, availability: 'partial', files: {
    [file]: { source, sha256: sha256(source) }, 'include/example.h': { source: header, sha256: sha256(header) }
  } } } });
  save('scanner-settings', { schemaVersion: 1, rulesSha256: sha256(rules), targetDataModel: 'LP64', kCutoffs: [1, 2, 5],
    engines: { semgrep: { version: '1.168.0', args: ['--json'] }, cppcheck: { version: '2.20.0', args: ['--inconclusive'] } } });
  const quote = value => '"' + String(value).replace(/"/g, '""') + '"';
  const csv = (name, heading, rows) => fs.writeFileSync(path.join(directory, name + '.csv'),
    '\uFEFF' + heading + '\r\n' + rows.map(row => row.map(quote).join(',')).join('\r\n') + '\r\n');
  const reviewerRow = (alert, judgment) => [alert.id, repo, alert.language, file, alert.startLine, alert.ruleId, alert.cwe,
    alert.propertyPack, judgment, 'medium', `${file}:${alert.startLine}`, 'Synthetic reviewer statement, "quoted".\nSimulated evidence only.', ''];
  csv('reviewer_a', reviewerHeader, alerts.map((alert, index) => reviewerRow(alert, labels[index].reviewerA)));
  csv('reviewer_b', reviewerHeader, alerts.map((alert, index) => reviewerRow(alert, labels[index].reviewerB)));
  const adjudicationRows = pending => alerts.map((alert, index) => {
    const entry = labels[index];
    return [alert.id, repo, file, alert.startLine, alert.cwe, entry.reviewerA, entry.reviewerB, entry.adjudicated,
      pending && entry.adjudicated ? '' : entry.label, pending && entry.adjudicated ? '' : entry.adjudicated,
      pending ? '' : entry.adjudicatorRationale || ''];
  });
  csv('adjudication_pending', adjudicationHeader, adjudicationRows(true));
  csv('adjudication', adjudicationHeader, adjudicationRows(false));
}

if (require.main === module) {
  if (!process.argv[2]) throw new Error('Pass the synthetic output directory and optionally the scoring split.');
  writeRehearsalInputs(path.resolve(process.argv[2]), process.argv[3]);
}

module.exports = { writeRehearsalInputs };
