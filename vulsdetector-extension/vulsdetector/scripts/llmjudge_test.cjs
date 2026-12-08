'use strict';
const assert = require('assert');
const j = require('./lib/llmJudge.cjs');

const alert = {
    alertId: 'vulnerable_0:r@3', cwe: 'CWE-787', ruleId: 'r', engine: 'semgrep',
    message: 'overflow', findingCode: 'strcpy(dst, "....")', focusedCode: 'void f(){char dst[8];strcpy(dst,"................");}',
    contractEvidence: ['E1: dst has capacity 8 (f.c:2)'], soundOutcome: 'unresolved', summary: '', pendingCondition: undefined
};

const prompts = j.buildLlmJudgePrompt(alert);
assert.ok(/true positive/i.test(prompts.system + prompts.user), 'prompt asks for a true-positive decision');
assert.ok(prompts.user.includes('E1'), 'prompt carries the evidence ids');

// judgeVerdict maps a canned decisive reply.
const reply = JSON.stringify({ verdict: 'refutes', confidence: 'high', rationale: 'guarded', evidence: ['E1'] });
const decision = j.judgeVerdict({ content: reply, provider: 'mock' }, alert);
assert.strictEqual(decision.verdict, 'refutes');
console.log('llmJudge: OK');
