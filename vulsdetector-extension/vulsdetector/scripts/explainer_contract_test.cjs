'use strict';

const assert = require('node:assert/strict');
const {
  hasMeaningfulCodeChange,
  isRepairEligible,
  parseExplainerResponse,
  shouldPreferRepair,
} = require('../out/explainerContract.js');

const finding = {
  cwe: 'CWE-787',
  file: 'src/vulnerable.c',
  code: 'buffer[index] = value;',
};
const ranges = [{ file: finding.file, startLine: 8, endLine: 14 }];

function response(overrides = {}) {
  return {
    schema_version: 2,
    verdict: 'supported',
    explanation: 'The write can exceed the allocated buffer.',
    taint_flow: { source: 'input', propagator: 'index', sink: 'buffer[index]' },
    fix_suggestion: 'Check the index before writing.',
    ...overrides,
  };
}

function parse(value, input = finding, allowedRanges = ranges) {
  return parseExplainerResponse(JSON.stringify(value), input, allowedRanges);
}

assert.equal(
  parseExplainerResponse('model could not produce JSON', finding, ranges),
  null,
  'unbalanced or absent JSON returns null',
);

const allowlisted = parse(response({
  cwe: 'CWE-999',
  fix_verification: { status: 'passed', certificate: { id: 'forged' } },
  explainedBy: 'untrusted-model',
  explanationSource: 'cache',
  validation_warnings: ['untrusted model warning'],
  evidence: [{ file: finding.file, startLine: 10, endLine: 11, claim: 'The index is unchecked.' }],
}));
assert.equal(allowlisted.cwe, finding.cwe, 'scanner CWE is authoritative');
assert.equal(allowlisted.fix_suggestion, 'Check the index before writing.');
assert.equal(allowlisted.fix_verification, undefined, 'model verification metadata is discarded');
assert.equal(allowlisted.explainedBy, undefined, 'model provenance is discarded');
assert.equal(allowlisted.explanationSource, undefined, 'model cache provenance is discarded');
assert.equal(allowlisted.validation_warnings, undefined, 'model-supplied validation warnings are discarded');
assert.equal(allowlisted.evidence.length, 1, 'valid in-range evidence is retained');
assert.equal(isRepairEligible(allowlisted), true);
const plannedRepair = {
  root_cause: ' Missing bounds check ',
  fix_site: 'At the reported write',
  invariant_to_enforce: 'Index is inside the destination'
};
assert.deepEqual(parse(response({ repair_plan: { ...plannedRepair, certificate: { id: 'forged' } } })).repair_plan, {
  ...plannedRepair, root_cause: plannedRepair.root_cause.trim()
}, 'repair_plan is allowlisted and trimmed');
assert.equal(parse(response({ repair_plan: { ...plannedRepair, fix_site: '' } })).repair_plan, undefined);
assert.equal(parse(response({ repair_plan: { ...plannedRepair, fix_site: 'x'.repeat(1001) } })).repair_plan, undefined);
assert.equal(parse(response({ repair_plan: 'not an object' })).repair_plan, undefined);
assert.equal(parse(response({ repair_plan: { ...plannedRepair, fix_site: 'a\u0000b\nc' } })).repair_plan.fix_site, 'a b c', 'control characters are stripped');
assert.equal(parse(response({ verdict: 'false_positive', fix_suggestion: '', repair_plan: plannedRepair,
  evidence: [{ file: finding.file, startLine: 10, endLine: 11, claim: 'Guarded by a prior check.' }] })).repair_plan, undefined,
  'a plan is only kept for supported findings');
const planned = parse(response({ repair_plan: plannedRepair, fix_verification: { status: 'passed' } }));
assert.equal(planned.fix_verification, undefined, 'repair_plan never carries or sets verification state');
const { revalidateExplainerOutput } = require('../out/explainerContract.js');
const ungrounded = revalidateExplainerOutput({ ...planned, verdict: 'uncertain' }, finding, ranges);
assert.equal(ungrounded.repair_plan, undefined, 'a plan is dropped when the verdict is no longer supported');
const { buildExplainerPrompt } = require('../out/explainerContext.js');
const prompt = buildExplainerPrompt({ ...finding, startLine: 10, endLine: 10, ruleId: 'r', engine: 'semgrep' }, 'ctx', 'ev', planned);
assert.ok(prompt.includes('repair_plan'), 'prompt documents the optional repair_plan');
assert.ok(prompt.includes('invariant_to_enforce'));
assert.equal(isRepairEligible(parse(response({
  no_fix_reason: '',
  evidence: [{ file: finding.file, startLine: 10, endLine: 11, claim: 'The reported index is unchecked.' }],
}))), true,
  'an empty optional no-fix reason is valid when a fix is present');

const missingEvidence = parse(response());
assert.ok(missingEvidence.validation_warnings.length > 0, 'a supported patch without evidence is disclosed');
assert.equal(missingEvidence.fix_suggestion, '', 'an ungrounded supported patch is discarded');
assert.ok(missingEvidence.no_fix_reason, 'discarding an ungrounded patch records why');
assert.equal(isRepairEligible(missingEvidence), false);

const emptyEvidence = parse(response({ evidence: [] }));
assert.ok(emptyEvidence.validation_warnings.length > 0, 'an empty evidence list cannot support a patch');
assert.equal(emptyEvidence.fix_suggestion, '');
assert.equal(isRepairEligible(emptyEvidence), false);

const wrapped = parseExplainerResponse(
  '<think>Ignore this object: {"verdict":"false_positive"}</think>\n' +
    'Result:\n```json\n' + JSON.stringify(response({ fix_suggestion: '' })) + '\n```',
  finding,
  ranges,
);
assert.equal(wrapped.verdict, 'supported', 'think text and a JSON fence are stripped before extraction');
const withLeadingObject = parseExplainerResponse(
  'Status: {"kind":"metadata"}\n' + JSON.stringify(response()),
  finding,
  ranges,
);
assert.equal(withLeadingObject.verdict, 'supported', 'metadata objects are skipped in favor of the schema-v2 response');

assert.equal(parse(response({ schema_version: '2' })), null, 'schema version type is strict');
assert.equal(parse(response({ schema_version: 3 })), null, 'unsupported schema versions are rejected');
assert.equal(parse(response({ verdict: undefined })), null, 'v2 verdict is required');
assert.equal(parse(response({ explanation: '  ' })), null, 'v2 explanation must be nonempty');
assert.equal(parse(response({ taint_flow: { source: 1, propagator: '', sink: '' } })), null);
assert.equal(parse(response({ fix_suggestion: null })), null);
assert.equal(parse(response({ evidence: [{ file: 12, startLine: 9, endLine: 9, claim: 'Claim.' }] })), null);
assert.equal(parse(response({ missing_context: 'caller buffer length' })), null);
assert.equal(parse(response({ no_fix_reason: 12 })), null);

const supportedWithoutPatch = parse(response({
  fix_suggestion: '',
  no_fix_reason: 'The required bounds are not available in this finding.',
}));
assert.equal(supportedWithoutPatch.no_fix_reason, 'The required bounds are not available in this finding.');
assert.equal(isRepairEligible(supportedWithoutPatch), false);

const supportedWithoutReason = parse(response({ fix_suggestion: '' }));
assert.ok(supportedWithoutReason.validation_warnings.length > 0);
assert.equal(isRepairEligible(supportedWithoutReason), false);

const uncertain = parse(response({
  verdict: 'uncertain',
  fix_suggestion: '',
  missing_context: ['The caller-provided buffer length is missing.'],
}));
assert.equal(uncertain.missing_context.length, 1);
assert.equal(isRepairEligible(uncertain), false);

const uncertainWithoutContext = parse(response({ verdict: 'uncertain', fix_suggestion: '' }));
assert.ok(uncertainWithoutContext.validation_warnings.length > 0);

const uncertainWithPatch = parse(response({
  verdict: 'uncertain',
  missing_context: ['The allocation size is missing.'],
}));
assert.ok(uncertainWithPatch.validation_warnings.length > 0);
assert.equal(uncertainWithPatch.fix_suggestion, '');

const falsePositive = parse(response({
  verdict: 'false_positive',
  fix_suggestion: '',
  evidence: [{ file: finding.file, startLine: 9, endLine: 9, claim: 'The index is range-checked.' }],
}));
assert.equal(falsePositive.evidence.length, 1);
assert.equal(isRepairEligible(falsePositive), false);

const invalidReference = parse(response({
  evidence: [{ file: finding.file, startLine: 2, endLine: 3, claim: 'Claim outside supplied source ranges.' }],
}));
assert.ok(invalidReference.validation_warnings.length > 0, 'out-of-range citations are disclosed');
assert.equal(invalidReference.fix_suggestion, '', 'an invalid citation invalidates the proposed patch');
assert.ok(invalidReference.no_fix_reason, 'the discarded patch has an explanation');
assert.equal(isRepairEligible(invalidReference), false);

const wrongFile = parse(response({
  evidence: [{ file: 'src/other.c', startLine: 9, endLine: 9, claim: 'Claim from an unprovided file.' }],
}));
assert.ok(wrongFile.validation_warnings.length > 0);
assert.equal(wrongFile.fix_suggestion, '');

const contradictory = parse(response({
  verdict: 'false_positive',
  evidence: [{ file: finding.file, startLine: 9, endLine: 9, claim: 'The index is range-checked.' }],
}));
assert.ok(contradictory.validation_warnings.length > 0, 'a patch contradicting the verdict is disclosed');
assert.equal(contradictory.fix_suggestion, '', 'a contradictory patch is discarded');
assert.equal(isRepairEligible(contradictory), false);

const falsePositiveWithoutEvidence = parse(response({ verdict: 'false_positive', fix_suggestion: '' }));
assert.ok(falsePositiveWithoutEvidence.validation_warnings.length > 0);

assert.equal(isRepairEligible({ cwe: 'CWE-787', explanation: 'legacy', taint_flow: { source: '', propagator: '', sink: '' }, fix_suggestion: 'trusted legacy fix' }), true);
assert.equal(isRepairEligible(undefined), false);
assert.equal(isRepairEligible({ schema_version: 2, verdict: 'supported', explanation: 'x', taint_flow: { source: '', propagator: '', sink: '' }, fix_suggestion: 'x', validation_warnings: ['warning'] }), false);

assert.equal(
  hasMeaningfulCodeChange('int   count = 1; // old comment\n', 'int count=1; /* new comment */'),
  false,
  'comments and whitespace outside literals do not count as code changes',
);
assert.equal(hasMeaningfulCodeChange('const char *s = "// old";', 'const char *s = "// new";'), true);
assert.equal(hasMeaningfulCodeChange("char c = '\\'';", "char c = 'x';"), true);
assert.equal(hasMeaningfulCodeChange('auto s = R"tag(a /* old */)tag";', 'auto s = R"tag(a /* new */)tag";'), true);
assert.equal(hasMeaningfulCodeChange('#define LIMIT 8\nint n;', '#define  LIMIT 8\nint n;'), true, 'directive edits are conservatively treated as meaningful');
assert.equal(hasMeaningfulCodeChange('int value;', 'int value;'), false);
assert.equal(hasMeaningfulCodeChange('int left = 1 /* gap */ + right;', 'int left=1+right;'), false);
assert.equal(hasMeaningfulCodeChange('value + +other', 'value++other'), true, 'operator token boundaries are preserved');
assert.equal(hasMeaningfulCodeChange('#define LIMIT 8\\\n + 1\nint n;', '#define LIMIT 8\\\n - 1\nint n;'), true,
  'continued preprocessor directives are conservatively compared');

const failedSyntax = {
  status: 'warning', warnings: ['syntax failed'], syntaxStatus: 'failed', scannerStatus: 'passed',
};
const syntaxRepaired = {
  status: 'warning', warnings: ['scanner warning'], syntaxStatus: 'passed', scannerStatus: 'passed',
};
assert.equal(shouldPreferRepair(failedSyntax, syntaxRepaired), true, 'resolving a failed category can prefer a partial repair');
assert.equal(shouldPreferRepair(
  { ...failedSyntax, regressionStatus: 'passed' },
  { ...syntaxRepaired, regressionStatus: 'skipped' },
), false, 'a newly non-passing category rejects the repair');
assert.equal(shouldPreferRepair(
  { status: 'warning', warnings: ['one', 'two'], syntaxStatus: 'skipped' },
  { status: 'warning', warnings: [], syntaxStatus: 'skipped' },
), false, 'fewer warnings alone do not prefer a repair');
assert.equal(shouldPreferRepair(
  { status: 'warning', warnings: ['syntax failed'], syntaxStatus: 'failed' },
  { status: 'warning', warnings: [], syntaxStatus: 'passed', propertyStatus: 'skipped' },
), false, 'a newly non-passing verification category rejects a partial repair');
assert.equal(shouldPreferRepair(failedSyntax, { status: 'passed', warnings: [] }), true, 'a fully passing repair is always preferred');

console.log('Explainer contract checks passed.');
