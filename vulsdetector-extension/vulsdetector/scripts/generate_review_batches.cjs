/*
 * Creates blind, repository-diverse review packets. Selection signals allocate
 * review work only; they are never labels. The reviewer receives no proposed
 * TP/FP label in the output.
 */
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const sourceRoot = process.env.VULSDETECTOR_DATA_ROOT || 'D:\\FYP';
const outputDir = path.join(root, 'evaluation', 'review-batches');
const semgrepSource = path.join(sourceRoot, 'alert_dataset_counterexample_expansion_1000', 'needs_review.jsonl');
const cppcheckSource = path.join(sourceRoot, 'fixed_cppcheck_review_pool_v1', 'review_queue.jsonl');

function readJsonl(file) {
  if (!fs.existsSync(file)) throw new Error(`Missing source file: ${file}`);
  return fs.readFileSync(file, 'utf8').split(/\r?\n/).filter(Boolean).map(JSON.parse);
}

function group(record) {
  return record.provenance?.group_id || record.repo_name || record.provenance?.repo_name || 'unknown';
}

function sourcePath(record) {
  return record.provenance?.source_path || record.file_path || '';
}

function code(record) {
  return record.model_input?.context || record.review?.vulnerable_context || record.expanded_context || record.code || '';
}

function packet(record, sequence) {
  return {
    review_id: `blind-${String(sequence).padStart(3, '0')}`,
    engine: record.engine,
    rule_id: record.rule_id,
    reported_cwes: record.reported_cwes || record.scanner_cwes || [],
    severity: record.severity || '',
    message: record.message || '',
    repository_group: group(record),
    source_path: sourcePath(record),
    start_line: record.provenance?.start_line || record.start_line || null,
    flagged_code: record.model_input?.flagged_line || record.matched_code || '',
    code: code(record),
    patch: record.review?.patch || record.patch || '',
    reviewer_decision: null,
    reviewer_confidence: null,
    reviewer_rationale: null,
    second_reviewer_decision: null,
    second_reviewer_rationale: null
  };
}

function diversify(records, target, limit) {
  const chosen = [];
  const usedGroups = new Set();
  const usedRules = new Set();
  const ordered = [...records].sort((a, b) => {
    const aScore = Number(Boolean(a.signals?.cwe_match)) + Number(Boolean(a.signals?.patch_overlap)) + Number(Boolean(a.signals?.rule_disappears_after_fix));
    const bScore = Number(Boolean(b.signals?.cwe_match)) + Number(Boolean(b.signals?.patch_overlap)) + Number(Boolean(b.signals?.rule_disappears_after_fix));
    return bScore - aScore || group(a).localeCompare(group(b)) || a.rule_id.localeCompare(b.rule_id);
  });
  for (const record of ordered) {
    if (chosen.length >= limit) break;
    const key = group(record);
    const rule = record.rule_id || 'unknown';
    if (usedGroups.has(key) || usedRules.has(rule)) continue;
    chosen.push(record); usedGroups.add(key); usedRules.add(rule);
  }
  for (const record of ordered) {
    if (chosen.length >= limit) break;
    if (chosen.includes(record)) continue;
    const key = group(record);
    if ([...chosen].filter(item => group(item) === key).length >= 2) continue;
    chosen.push(record);
  }
  if (chosen.length < limit) throw new Error(`${target}: only selected ${chosen.length}/${limit} candidates`);
  return chosen;
}

const semgrep = readJsonl(semgrepSource).filter(record =>
  record.engine === 'semgrep' && record.revision === 'vulnerable' && !record.scanner_parse_warning && record.code
);
const cppcheck = readJsonl(cppcheckSource).filter(record =>
  record.engine === 'cppcheck' && record.candidate_label === 'needs_review' && code(record)
);
const batches = [
  ['semgrep-tp-blind.jsonl', diversify(semgrep, 'Semgrep TP', 15)],
  ['cppcheck-fp-blind.jsonl', diversify(cppcheck, 'Cppcheck FP', 25)]
];
fs.mkdirSync(outputDir, { recursive: true });
for (const [name, records] of batches) {
  fs.writeFileSync(path.join(outputDir, name), records.map((record, index) => JSON.stringify(packet(record, index + 1))).join('\n') + '\n');
}
const manifest = {
  generatedAt: new Date().toISOString(),
  selectionOnlyNotLabels: true,
  semgrepTp: { source: semgrepSource, selected: 15, groups: new Set(batches[0][1].map(group)).size, rules: new Set(batches[0][1].map(r => r.rule_id)).size },
  cppcheckFp: { source: cppcheckSource, selected: 25, groups: new Set(batches[1][1].map(group)).size, rules: new Set(batches[1][1].map(r => r.rule_id)).size }
};
fs.writeFileSync(path.join(outputDir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
console.log(JSON.stringify(manifest, null, 2));
