'use strict';
const assert = require('assert');
const { buildReportModel, buildDetailModel } = require('../out/report/reportViewModel.js');
const { describeBand, describeFacet } = require('../out/report/evidenceVocabulary.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

const summary = {
    semgrepCount: 2, cppcheckStatus: 'none', cppcheckCount: 0, cppcheckAdditionalCount: 0,
    codeqlStatus: 'skipped', codeqlCount: 0, codeqlAdditionalCount: 0,
    rankingLabel: 'test', explainerLabel: 'test', scannedFiles: 3,
    unanalyzed: [{ file: 'x.c', severity: 'total', reason: 'could not parse' }]
};
const findings = [
    { file: 'a.c', startLine: 10, endLine: 10, cwe: 'CWE-787', ruleId: 'r1', engine: 'semgrep',
      priorityScore: 9, evidenceContract: { outcome: 'violation-supported', missingEvidence: [] } },
    { file: 'b.c', startLine: 20, endLine: 20, cwe: 'CWE-125', ruleId: 'r2', engine: 'semgrep',
      priorityScore: 3, evidenceContract: { outcome: 'unresolved', missingEvidence: ['a write-length bound'] } }
];

console.log('buildReportModel');
check('carries the opaque scan generation into the client model', () => {
    const m = buildReportModel(findings, summary, 'test', undefined, 'scan-generation-7');
    assert.strictEqual(m.scanId, 'scan-generation-7');
    assert.notStrictEqual(m.scanId, m.title);
});
check('counts rows by status', () => {
    const m = buildReportModel(findings, summary, 'test');
    assert.strictEqual(m.counts['proved-unsafe'], 1);
    assert.strictEqual(m.counts['undecided'], 1);
    assert.strictEqual(m.rows.length, 2);
});
check('carries coverage through', () => {
    const m = buildReportModel(findings, summary, 'test');
    assert.strictEqual(m.coverage.notParsedAtAll, 1);
    assert.strictEqual(m.coverage.fullyRead, false);
});
check('row ids are unique and stable across two builds', () => {
    const a = buildReportModel(findings, summary, 'test').rows.map(r => r.id);
    const b = buildReportModel(findings, summary, 'test').rows.map(r => r.id);
    assert.deepStrictEqual(a, b);
    assert.strictEqual(new Set(a).size, a.length);
});

const findings2 = [
    { file: 'a.c', startLine: 1, endLine: 1, cwe: 'CWE-787', ruleId: 'r', engine: 'semgrep',
      evidenceContract: { outcome: 'unresolved', missingEvidence: ["base object 'TT' is not declared"],
        abstentions: [{ band: 'not-read', detail: "base object '…' is not declared", subject: 'TT' }] } },
    { file: 'b.c', startLine: 2, endLine: 2, cwe: 'CWE-119', ruleId: 'r', engine: 'semgrep',
      evidenceContract: { outcome: 'unresolved', missingEvidence: ["base object 'options_list' is not declared"],
        abstentions: [{ band: 'not-read', detail: "base object '…' is not declared", subject: 'options_list' }] } },
    { file: 'c.c', startLine: 3, endLine: 3, cwe: 'CWE-119', ruleId: 'r', engine: 'semgrep',
      evidenceContract: { outcome: 'unresolved',
        missingEvidence: ["'p' is a pointer, so it has no intrinsic capacity"],
        abstentions: [{ band: 'no-static-bound', detail: "'…' is a pointer, so it has no intrinsic capacity", subject: 'p' }],
        condition: { premise: 'x', ifTrue: 'violation-supported' } } }
];
check('condition-carrying unbounded alert lands in the question facet', () => {
    const m = buildReportModel(findings2, summary, 't');
    assert.strictEqual(m.rows[2].facet, 'question');
    assert.strictEqual(m.facetCounts['question'], 1);
});
check('an undecided row carries a plain-language reason, never blank', () => {
    const m = buildReportModel(findings2, summary, 't');
    assert.strictEqual(m.rows[0].undecidedReason, describeBand('not-read').gloss);
});
check('a condition-carrying row explains the pending question, not its leftover band', () => {
    const m = buildReportModel(findings2, summary, 't');
    assert.strictEqual(m.rows[2].facet, 'question');
    assert.strictEqual(m.rows[2].undecidedReason, describeFacet('question').gloss);
    assert.notStrictEqual(m.rows[2].undecidedReason, describeBand('no-static-bound').gloss);
});
check('a collapsed-facet row keeps its specific band wording, not the merged door gloss', () => {
    const collapsed = [{ file: 'z.c', startLine: 9, endLine: 9, cwe: 'CWE-476', ruleId: 'r', engine: 'semgrep',
        evidenceContract: { outcome: 'unresolved', missingEvidence: [],
            abstentions: [{ band: 'out-of-scope', detail: 'no property pack covers this' }] } }];
    const m = buildReportModel(collapsed, summary, 't');
    assert.strictEqual(m.rows[0].facet, 'collapsed');
    assert.strictEqual(m.rows[0].undecidedReason, describeBand('out-of-scope').gloss);
    assert.notStrictEqual(m.rows[0].undecidedReason, describeFacet('collapsed').gloss);
});
check('a proved row carries no undecided reason', () => {
    const m = buildReportModel(findings, summary, 'test');
    assert.strictEqual(m.rows[0].status, 'proved-unsafe');
    assert.strictEqual(m.rows[0].undecidedReason, undefined);
});
check('gap groups key on detail+subject so different subjects land in separate groups', () => {
    const m = buildReportModel(findings2, summary, 't');
    const gaps = m.gapGroups.filter(g => g.detail === "base object '…' is not declared");
    assert.strictEqual(gaps.length, 2);
    const tt = gaps.find(g => g.subject === 'TT');
    const opts = gaps.find(g => g.subject === 'options_list');
    assert.ok(tt, 'expected a group for subject TT');
    assert.ok(opts, 'expected a group for subject options_list');
    assert.strictEqual(tt.count, 1);
    assert.strictEqual(opts.count, 1);
});
check('gap groups merge alerts sharing band+detail+subject into one group', () => {
    const findingsSameSubject = [
        findings2[0],
        { file: 'e.c', startLine: 5, endLine: 5, cwe: 'CWE-787', ruleId: 'r', engine: 'semgrep',
          evidenceContract: { outcome: 'unresolved', missingEvidence: ["base object 'TT' is not declared"],
            abstentions: [{ band: 'not-read', detail: "base object '…' is not declared", subject: 'TT' }] } }
    ];
    const m = buildReportModel(findingsSameSubject, summary, 't');
    const gaps = m.gapGroups.filter(g => g.detail === "base object '…' is not declared" && g.subject === 'TT');
    assert.strictEqual(gaps.length, 1);
    assert.strictEqual(gaps[0].count, 2);
});
check('row facet picks the most-reviewable of its own multiple abstentions, not index 0', () => {
    const multiAbstention = [{ file: 'f.c', startLine: 6, endLine: 6, cwe: 'CWE-119', ruleId: 'r', engine: 'semgrep',
        evidenceContract: { outcome: 'unresolved', missingEvidence: ['x'],
            abstentions: [
                { band: 'nothing-established', detail: 'no resolver produced a fact', subject: 'irrelevant' },
                { band: 'not-read', detail: "base object '…' is not declared", subject: 'winner' }
            ] } }];
    const m = buildReportModel(multiAbstention, summary, 't');
    assert.strictEqual(m.rows[0].facet, 'not-read');
    assert.strictEqual(m.rows[0].abstentionBand, 'not-read');
    const gap = m.gapGroups.find(g => g.subject === 'winner');
    assert.ok(gap, 'expected a gap group for the winning abstention');
    assert.strictEqual(gap.detail, "base object '…' is not declared");
    assert.strictEqual(m.rows[0].gapKey, gap.gapKey);
    const sep = '\u0000';
    assert.strictEqual(m.rows[0].gapKey, `not-read${sep}base object '…' is not declared${sep}winner`);
});
check('no-band undecided rows still get a facet', () => {
    const legacy = [{ file: 'd.c', startLine: 4, endLine: 4, cwe: 'CWE-125', ruleId: 'r', engine: 'semgrep',
        evidenceContract: { outcome: 'unresolved', missingEvidence: ['x'] } }];
    const m = buildReportModel(legacy, summary, 't');
    assert.strictEqual(m.rows[0].facet, 'nothing-established');
});

console.log('buildDetailModel');
check('technical layer preserves the raw outcome verbatim', () => {
    const d = buildDetailModel(findings[0]);
    const outcome = d.technical.find(t => t.key === 'outcome');
    assert.strictEqual(outcome.value, 'violation-supported');
});
check('buildDetailModel carries evidence metadata and keeps legacy text entries', () => {
    const d = buildDetailModel({
        file: 'a.c', startLine: 1, endLine: 1, cwe: 'CWE-787', ruleId: 'r', engine: 'semgrep',
        evidenceLedger: [
            { text: 'legacy evidence', file: 'old.c', line: 6 },
            { text: 'validator result', file: 'a.c', line: 8, source: 'semantic', effect: 'inconclusive', strength: 0.35, validator: 'buffer' }
        ]
    });
    assert.deepStrictEqual(d.evidence.map(e => e.text), ['legacy evidence', 'validator result']);
    assert.strictEqual(d.evidence[0].file, 'old.c');
    assert.strictEqual(d.evidence[0].line, 6);
    assert.strictEqual(d.evidence[0].source, undefined);
    assert.deepStrictEqual(
        { source: d.evidence[1].source, effect: d.evidence[1].effect, strength: d.evidence[1].strength, validator: d.evidence[1].validator },
        { source: 'semantic', effect: 'inconclusive', strength: 0.35, validator: 'buffer' }
    );
});
console.log('analyzer path');
const pathFinding = {
    file: 'io.c', startLine: 70, endLine: 70, cwe: 'CWE-134', ruleId: 'r', engine: 'codeql',
    evidenceContract: { outcome: 'unresolved' },
    dataFlow: { engine: 'codeql', source: 'sarif-codeflow', nodes: [
        { file: 'main.c', startLine: 40, endLine: 40, message: 'user data enters at recv()' },
        { file: 'main.c', startLine: 55, endLine: 55, message: 'flows through parse()' },
        { file: 'io.c', startLine: 70, endLine: 70, message: 'reaches printf' }
    ] }
};
check('buildDetailModel surfaces the path with source/step/sink roles', () => {
    const d = buildDetailModel(pathFinding);
    assert.ok(d.analyzerPath, 'expected an analyzerPath');
    assert.strictEqual(d.analyzerPath.engine, 'codeql');
    assert.strictEqual(d.analyzerPath.steps.length, 3);
    assert.strictEqual(d.analyzerPath.steps[0].role, 'source');
    assert.strictEqual(d.analyzerPath.steps[1].role, 'step');
    assert.strictEqual(d.analyzerPath.steps[2].role, 'sink');
    assert.strictEqual(d.analyzerPath.steps[2].file, 'io.c');
    assert.strictEqual(d.analyzerPath.steps[0].message, 'user data enters at recv()');
});
check('a single-node dataFlow is not a path', () => {
    const d = buildDetailModel({ ...pathFinding,
        dataFlow: { engine: 'codeql', nodes: [pathFinding.dataFlow.nodes[0]] } });
    assert.strictEqual(d.analyzerPath, undefined);
});
check('a finding with no dataFlow has no analyzer path', () => {
    const d = buildDetailModel({ file: 'a.c', startLine: 1, endLine: 1, cwe: 'CWE-787',
        ruleId: 'r', engine: 'semgrep' });
    assert.strictEqual(d.analyzerPath, undefined);
});
check('dataFlow changes no row, count, or facet in the report model (display-only)', () => {
    const base = [
        { file: 'a.c', startLine: 10, endLine: 10, cwe: 'CWE-787', ruleId: 'r1', engine: 'semgrep',
          priorityScore: 9, evidenceContract: { outcome: 'violation-supported', missingEvidence: [] } }
    ];
    const withPath = base.map(f => ({ ...f, dataFlow: { engine: 'codeql', nodes: [
        { file: 'a.c', startLine: 4, endLine: 4 }, { file: 'a.c', startLine: 10, endLine: 10 }
    ] } }));
    const a = buildReportModel(base, summary, 't');
    const b = buildReportModel(withPath, summary, 't');
    assert.deepStrictEqual(a.counts, b.counts);
    assert.deepStrictEqual(a.facetCounts, b.facetCounts);
    assert.deepStrictEqual(a.rows.map(r => r.facet), b.rows.map(r => r.facet));
    assert.deepStrictEqual(a.rows.map(r => r.status), b.rows.map(r => r.status));
});

check('buildDetailModel maps ExplainerOutput explanation and fix_suggestion to summary and remediation', () => {
    const findingWithExplainer = {
        file: 'test.c', startLine: 1, endLine: 1, cwe: 'CWE-415', ruleId: 'r', engine: 'semgrep',
        explanation: {
            cwe: 'CWE-415',
            explanation: 'Double free on items pointer.',
            taint_flow: { source: 'items', propagator: 'free', sink: 'free(items)' },
            fix_suggestion: 'free(items); items = NULL;',
            explainedBy: 'Groq / openai/gpt-oss-120b',
            fix_verification: {
                status: 'passed',
                syntaxStatus: 'passed',
                scannerStatus: 'passed',
                certificate: { certificateSha256: '76f81ef6df7e1234' },
                warnings: []
            }
        },
        patchId: 'patch-1',
        explainerError: 'Verifying suggested fix...'
    };
    const d = buildDetailModel(findingWithExplainer);
    assert.strictEqual(d.explanation.summary, 'Double free on items pointer.');
    assert.strictEqual(d.explanation.remediation, 'free(items); items = NULL;');
    assert.strictEqual(d.explanation.explainedBy, 'Groq / openai/gpt-oss-120b');
    assert.strictEqual(d.explanation.error, undefined);
    assert.strictEqual(d.explanation.canApply, true);
    assert.strictEqual(d.explanation.certificateDigest, '76f81ef6df7e1234');
});
check('CodeQL suggestion is verifiable but not applicable before certification', () => {
    const finding = { file: 'u.cpp', startLine: 4, endLine: 4, cwe: 'CWE-416',
        ruleId: 'ql/uaf', engine: 'codeql', explanation: {
            explanation: 'Use after free', fix_suggestion: 'return 42;',
            fix_verification: { status: 'warning', warnings: ['Verification has not run.'] }
        } };
    const d = buildDetailModel(finding);
    assert.strictEqual(d.explanation.canVerify, true);
    assert.strictEqual(d.explanation.canApply, false);
    assert.strictEqual(d.explanation.applyDisabledReason, 'Verification has not run.');
    const pending = buildDetailModel({ ...finding, explainerError: 'Verifying suggested fix with CodeQL...' });
    assert.strictEqual(pending.explanation.verificationPending, true);
    assert.strictEqual(pending.explanation.canVerify, false);
    assert.match(pending.explanation.error, /Verifying suggested fix/);

    const failed = buildDetailModel({ ...finding, explanation: {
        ...finding.explanation,
        fix_verification: { status: 'warning', scannerStatus: 'failed',
            scannerMessage: 'CodeQL still reports the original alert in the patched function.',
            warnings: ['The patched project introduced an unmatched alert.'] }
    } });
    assert.strictEqual(failed.explanation.canVerify, true, 'failed verification remains retryable');
    assert.strictEqual(failed.explanation.canApply, false, 'failed verification never enables Apply');
    assert.strictEqual(failed.explanation.canRegenerateSuggestion, true, 'completed failure allows explicit suggestion regeneration');
    assert.match(failed.explanation.verificationMessage, /CodeQL still reports the original alert/);

    const passed = buildDetailModel({ ...finding, patchId: 'patch-1', explanation: {
        ...finding.explanation,
        fix_verification: { status: 'passed', syntaxStatus: 'passed', scannerStatus: 'passed',
            certificate: { certificateSha256: 'cert-hash' } }
    } });
    assert.strictEqual(passed.explanation.canApply, true, 'Apply requires the certified patch');
    assert.strictEqual(passed.explanation.canRegenerateSuggestion, false, 'passed proof hides regeneration');
    assert.match(passed.explanation.verificationMessage, /Fix verification passed/);
    assert.doesNotMatch(passed.explanation.verificationMessage, /CodeQL/);

    const notRun = buildDetailModel({ ...finding, explanation: {
        ...finding.explanation,
        fix_verification: { status: 'warning', warnings: ['Verification has not run.'] }
    } });
    assert.match(notRun.explanation.verificationMessage, /Verification has not run/);
    assert.doesNotMatch(notRun.explanation.verificationMessage, /passed|failed/i);
    assert.strictEqual(notRun.explanation.canRegenerateSuggestion, false, 'not-run warnings do not offer regeneration');

    const pendingVerify = buildDetailModel({ ...finding, explainerError: 'Verifying suggested fix with CodeQL...' });
    assert.strictEqual(pendingVerify.explanation.canRegenerateSuggestion, false, 'verification in progress hides regeneration');
    const pendingRegeneration = buildDetailModel({ ...failed, explainerError: 'Generating explanation...' });
    assert.strictEqual(pendingRegeneration.explanation.canRegenerateSuggestion, false);
    assert.strictEqual(pendingRegeneration.explanation.canVerify, false, 'verification waits for the regenerated suggestion');
});

check('buildDetailModel populates condition from evidenceContract', () => {
    const findingWithCondition = {
        file: 'test.c', startLine: 10, endLine: 10, cwe: 'CWE-120', ruleId: 'r', engine: 'semgrep',
        evidenceContract: {
            outcome: 'unresolved',
            condition: {
                premise: 'Buffer size >= 64',
                ifTrue: 'bounded-safety-evidenced',
                observed: 'Buffer declared with size 32'
            }
        }
    };
    const d = buildDetailModel(findingWithCondition);
    assert.ok(d.condition, 'expected condition');
    assert.strictEqual(d.condition.premise, 'Buffer size >= 64');
    assert.strictEqual(d.condition.ifTrue, 'bounded-safety-evidenced');
    assert.strictEqual(d.condition.observed, 'Buffer declared with size 32');
});
check('buildDetailModel populates deepAnalyze for eligible unresolved findings', () => {
    const unresolvedEligible = {
        file: 'test.c', startLine: 10, endLine: 10, cwe: 'CWE-119', ruleId: 'r', engine: 'semgrep',
        evidenceContract: { outcome: 'unresolved' }
    };
    const d = buildDetailModel(unresolvedEligible);
    assert.ok(d.deepAnalyze, 'expected deepAnalyze');
    assert.strictEqual(d.deepAnalyze.eligible, true);
    assert.strictEqual(d.deepAnalyze.status, undefined);
    assert.strictEqual(d.deepAnalyze.disabledReason, undefined);

    const withDeepStatus = {
        ...unresolvedEligible,
        deepEvidence: { status: 'running', detail: 'Scanning with CodeQL...' }
    };
    const dRunning = buildDetailModel(withDeepStatus);
    assert.strictEqual(dRunning.deepAnalyze.status, 'running');
    assert.strictEqual(dRunning.deepAnalyze.detail, 'Scanning with CodeQL...');
});
check('buildDetailModel marks deepAnalyze not eligible for proved or unsupported CWE findings', () => {
    const provedFinding = {
        file: 'test.c', startLine: 10, endLine: 10, cwe: 'CWE-119', ruleId: 'r', engine: 'semgrep',
        evidenceContract: { outcome: 'violation-supported' }
    };
    const dProved = buildDetailModel(provedFinding);
    assert.strictEqual(dProved.deepAnalyze, undefined);

    const nonEligibleCwe = {
        file: 'test.c', startLine: 10, endLine: 10, cwe: 'CWE-89', ruleId: 'r', engine: 'semgrep',
        evidenceContract: { outcome: 'unresolved' }
    };
    const dIneligible = buildDetailModel(nonEligibleCwe);
    assert.ok(dIneligible.deepAnalyze);
    assert.strictEqual(dIneligible.deepAnalyze.eligible, false);
});

check('maps V2 model assessment separately and leaves deterministic status unchanged', () => {
    const safeAssessment = {
        file: 'safe.c', startLine: 8, endLine: 8, cwe: 'CWE-416', ruleId: 'r-safe', engine: 'semgrep',
        evidenceContract: { outcome: 'violation-supported' },
        explanation: {
            schema_version: 2,
            verdict: 'false_positive',
            explanation: 'The reported pointer is refreshed before the later release.',
            fix_suggestion: 'forged replacement',
            evidence: [{ file: 'safe.c', startLine: 2, endLine: 4, claim: 'A fresh allocation replaces the pointer.' }],
            missing_context: ['caller lifetime'],
            no_fix_reason: 'The model considers the alert safe.',
            validation_warnings: [],
            fix_verification: {
                status: 'passed', syntaxStatus: 'passed', scannerStatus: 'passed',
                certificate: { certificateSha256: 'stale-certificate' }
            }
        },
        patchId: 'stale-patch', verificationState: 'passed'
    };
    const detail = buildDetailModel(safeAssessment);
    assert.strictEqual(detail.explanation.assessmentLabel, 'Model considers this alert safe');
    assert.strictEqual(detail.explanation.noFixReason, 'The model considers the alert safe.');
    assert.deepStrictEqual(detail.explanation.missingContext, ['caller lifetime']);
    assert.deepStrictEqual(detail.explanation.assessmentEvidence, [
        { file: 'safe.c', startLine: 2, endLine: 4, claim: 'A fresh allocation replaces the pointer.' }
    ]);
    assert.deepStrictEqual(detail.explanation.assessmentWarnings, []);
    assert.strictEqual(detail.explanation.repairEligible, false);
    assert.strictEqual(detail.explanation.remediation, undefined);
    assert.strictEqual(detail.explanation.patchId, undefined);
    assert.strictEqual(detail.explanation.canApply, false);
    assert.strictEqual(detail.explanation.canVerify, false);
    assert.strictEqual(detail.explanation.certificateDigest, undefined);
    assert.strictEqual(detail.explanation.verificationMessage, undefined);
    assert.strictEqual(detail.explanation.applyDisabledReason, undefined);
    assert.match(detail.explanation.assessmentDisagreement, /deterministic.*violation/i);

    const report = buildReportModel([safeAssessment], summary, 't');
    assert.strictEqual(report.rows[0].status, 'proved-unsafe');
    assert.strictEqual(report.counts['proved-unsafe'], 1);
});

check('V2 repair eligibility requires a supported verdict, a patch, and no warnings', () => {
    const base = {
        file: 'v2.c', startLine: 1, endLine: 1, cwe: 'CWE-416', ruleId: 'r-v2', engine: 'semgrep',
        explanation: { schema_version: 2, verdict: 'supported', fix_suggestion: 'return safe_value();', validation_warnings: [] }
    };
    const eligible = buildDetailModel(base).explanation;
    assert.strictEqual(eligible.repairEligible, true);
    assert.strictEqual(eligible.remediation, 'return safe_value();');
    assert.strictEqual(eligible.canVerify, true);

    const noPatch = buildDetailModel({ ...base, explanation: { ...base.explanation, fix_suggestion: '', no_fix_reason: 'No local repair is available.' } }).explanation;
    assert.strictEqual(noPatch.assessmentLabel, 'Model supports this finding');
    assert.strictEqual(noPatch.repairEligible, false);
    assert.strictEqual(noPatch.canVerify, false);
    assert.strictEqual(noPatch.applyDisabledReason, undefined);

    const warning = buildDetailModel({ ...base, explanation: { ...base.explanation, validation_warnings: ['The replacement was not checked.'] } }).explanation;
    assert.strictEqual(warning.repairEligible, false);
    assert.deepStrictEqual(warning.assessmentWarnings, ['The replacement was not checked.']);
    assert.strictEqual(warning.remediation, undefined);

    const uncertain = buildDetailModel({ ...base, explanation: { ...base.explanation, verdict: 'uncertain', missing_context: ['callee body'] } }).explanation;
    assert.strictEqual(uncertain.assessmentLabel, 'Model is uncertain');
    assert.strictEqual(uncertain.repairEligible, false);
    assert.strictEqual(uncertain.canVerify, false);
    assert.deepStrictEqual(uncertain.missingContext, ['callee body']);
});

check('notes disagreement when the model supports a finding classified safe by deterministic evidence', () => {
    const finding = {
        file: 'bounded.c', startLine: 12, endLine: 12, cwe: 'CWE-125', ruleId: 'r-safe', engine: 'semgrep',
        evidenceContract: { outcome: 'bounded-safety-evidenced' },
        explanation: { schema_version: 2, verdict: 'supported', evidence: [], missing_context: [], validation_warnings: [] }
    };
    const detail = buildDetailModel(finding);
    assert.strictEqual(detail.explanation.assessmentLabel, 'Model supports this finding');
    assert.match(detail.explanation.assessmentDisagreement, /deterministic.*safety/i);
    assert.strictEqual(buildReportModel([finding], summary, 't').rows[0].status, 'proved-safe');
});

check('copies proof state and marks a validated V2 certificate', () => {
    const crypto = require('crypto');
    const body = { version: 2, repairPolicyVersion: 1, cwe: 'CWE-787', ruleId: 'r1', engine: 'semgrep' };
    const certificateSha256 = crypto.createHash('sha256').update(JSON.stringify(body)).digest('hex');
    const finding = {
        file: 'a.c', startLine: 4, endLine: 4, cwe: 'CWE-787', ruleId: 'r1', engine: 'semgrep',
        witnessStatus: 'witnessed', teamTriageStatus: 'needs-review',
        evidenceContract: { outcome: 'violation-supported', condition: { premise: 'write exceeds the buffer', ifTrue: 'violation-supported' } },
        explanation: { fix_verification: { status: 'passed', syntaxStatus: 'passed', scannerStatus: 'passed', certificate: { ...body, certificateSha256 } } }
    };
    const labelledOnly = {
        ...finding,
        explanation: { fix_verification: { status: 'passed', syntaxStatus: 'passed', scannerStatus: 'passed', certificate: { id: 'label', certificateSha256 } } }
    };
    const scoped = buildReportModel([finding], summary, 't', new Set(['a.c:4']));
    const row = scoped.rows[0];
    assert.strictEqual(scoped.diffScopeActive, true);
    assert.strictEqual(row.diffScopeActive, true);
    assert.strictEqual(row.inChangedLines, true);
    assert.strictEqual(row.witnessStatus, 'witnessed');
    assert.strictEqual(row.teamTriageStatus, 'needs-review');
    assert.strictEqual(row.violationSupported, true);
    assert.strictEqual(row.hasV2Certificate, true);
    const unscoped = buildReportModel([labelledOnly], summary, 't');
    assert.strictEqual(unscoped.diffScopeActive, false);
    assert.strictEqual(unscoped.rows[0].hasV2Certificate, false);
    assert.strictEqual(unscoped.rows[0].diffScopeActive, false);
});

console.log(`\n${passed} passed`);
