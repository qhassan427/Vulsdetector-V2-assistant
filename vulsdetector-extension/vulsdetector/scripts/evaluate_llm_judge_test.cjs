'use strict';
const assert = require('assert');
const { scoreAlerts } = require('./evaluate_llm_judge.cjs');

const alerts = require('./fixtures/alerts-mini.json').alerts;
// Mock request: always says "supports" (true positive).
const mock = async () => ({ content: JSON.stringify({ verdict: 'supports', confidence: 'high', rationale: 'x', evidence: ['E1'] }), provider: 'mock' });
scoreAlerts(alerts, mock).then(r => {
    assert.strictEqual(r.total, 2);
    assert.strictEqual(r.sound.decisive, 1);            // one violation-supported, one unresolved
    assert.strictEqual(r.llm.decisive, 2);              // mock decides both
    assert.strictEqual(r.guarantee.sound, true);
    assert.strictEqual(r.guarantee.llm, false);
    assert.ok(r.agreement.bothDecisive >= 1);
    console.log('evaluate_llm_judge: OK');
}).catch(e => { console.error(e); process.exit(1); });
