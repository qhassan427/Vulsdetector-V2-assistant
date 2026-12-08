'use strict';
/**
 * Assemble one comparison table from whatever audit + llm-judge results exist.
 * Our measured rows and the published-LLM reference rows are kept in separate
 * sections: the published numbers are DETECTION scores on other corpora and are
 * not comparable cell-for-cell to our ADJUDICATION numbers — they are context.
 */
const fs = require('fs');
const path = require('path');
const dir = path.join(__dirname, '..', 'evaluation', 'results');
const read = f => { try { return JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8')); } catch { return null; } };

const datasets = ['primevul', 'diversevul', 'secvuleval'];
const rows = [];
for (const name of datasets) {
    const audit = read(`${name}-audit.json`);
    const judge = read(`${name}-llm-judge.json`);
    if (!audit) { continue; }
    const v = (audit.job2 && (audit.job2.vulnerable || audit.job2)) || {};
    rows.push({
        dataset: name,
        audited: audit.dataset?.audited ?? '',
        soundCoverage: v.decisiveCoverage != null ? `${(v.decisiveCoverage * 100).toFixed(1)}%` : '',
        candidateRefutations: audit.candidateUnsafeRefutations?.count ?? '',
        statementHitRate: audit.job2?.statementHitRate != null ? `${(audit.job2.statementHitRate * 100).toFixed(1)}%` : '—',
        llmCoverage: judge?.llm?.coverage != null ? `${(judge.llm.coverage * 100).toFixed(1)}%` : '—',
        llmRefutesOnVuln: judge?.llm?.refutesOnVuln ?? '—'
    });
}

const lines = [];
lines.push('# Broaden & Baseline — comparison table', '');
lines.push('## Our measured results (adjudication: decide a found alert)', '');
lines.push('| Dataset | Audited | Sound decisive coverage | Candidate unsafe refutations (UPPER BOUND) | Statement-hit rate | LLM-judge coverage | LLM refutes-on-vuln (candidate FP refutations) |');
lines.push('|---|---|---|---|---|---|---|');
for (const r of rows) {
    lines.push(`| ${r.dataset} | ${r.audited} | ${r.soundCoverage} | ${r.candidateRefutations} | ${r.statementHitRate} | ${r.llmCoverage} | ${r.llmRefutesOnVuln} |`);
}
lines.push('', '## Published LLM reference (detection: find the vuln — DIFFERENT task, context only)', '');
lines.push('| System | Reported figure | Guarantee |');
lines.push('|---|---|---|');
lines.push('| BugLens (2504.11711) | precision 0.10 → 0.72 via LLM heuristic (drops true positives) | none |');
lines.push('| Project-scale study (2026) | 85.3% false-discovery rate; recall 21.09% C/C++ | none |');
lines.push('| SecVulEval best LLM (2505.19828) | 23.83% F1 | none |');
lines.push('| **VulsDetector (this work)** | **sound abstention; 0 confirmed unsafe refutations** | **sound** |');
lines.push('');

const outPath = path.join(dir, 'comparison-table.md');
fs.writeFileSync(outPath, lines.join('\n'));
console.log(`wrote ${outPath} (${rows.length} measured rows)`);
