'use strict';
const assert = require('assert');
const { handleClientMessage } = require('../out/report/host/reportPanel.js');

let passed = 0;
async function check(name, fn) {
    await fn();
    console.log('  ok  ', name);
    passed++;
}

async function runTests() {
    console.log('report_action_bridge_test');

    const f1 = {
        file: 'src/vuln.c',
        startLine: 10,
        endLine: 12,
        cwe: 'CWE-120',
        ruleId: 'buffer-overflow',
        engine: 'semgrep',
        fingerprint: 'fp-1',
        code: 'strcpy(buf, src);'
    };
    const f2 = {
        file: 'src/other.c',
        startLine: 40,
        endLine: 42,
        cwe: 'CWE-476',
        ruleId: 'null-deref',
        engine: 'cppcheck',
        fingerprint: 'fp-2',
        code: '*p = 1;'
    };

    // 1. Finding resolution by stable ID (not array index)
    await check('resolves target finding by stable ID rather than array index', async () => {
        let calledFinding = null;
        const ctx = {
            findings: [f1, f2],
            model: { rows: [{ id: 'fp-1' }, { id: 'fp-2' }] },
            actionHandlers: {
                onExplain: async (f) => { calledFinding = f; }
            }
        };

        const res = await handleClientMessage({
            type: 'report/action',
            action: 'explain',
            id: 'fp-2',
            requestId: 'req-1'
        }, ctx);

        assert.strictEqual(res.success, true);
        assert.strictEqual(calledFinding, f2);
        assert.strictEqual(calledFinding.fingerprint, 'fp-2');
    });

    await check('verify dispatches to the selected finding and rejects a stale scan', async () => {
        let verified = null;
        const ctx = { findings: [f1], model: { rows: [{ id: 'fp-1' }] }, scanId: 'scan-current',
            actionHandlers: { onVerify: async f => { verified = f; } } };
        const stale = await handleClientMessage({ type: 'report/action', action: 'verify',
            id: 'fp-1', requestId: 'verify-stale', scanId: 'scan-old' }, ctx);
        assert.strictEqual(stale.success, false);
        assert.strictEqual(verified, null);
        const current = await handleClientMessage({ type: 'report/action', action: 'verify',
            id: 'fp-1', requestId: 'verify-current', scanId: 'scan-current' }, ctx);
        assert.strictEqual(current.success, true);
        assert.strictEqual(verified, f1);
    });

    // 2. Stale scan rejection
    await check('rejects stale action request when scanId does not match host scanId', async () => {
        const ctx = {
            findings: [f1],
            model: { rows: [{ id: 'fp-1' }] },
            scanId: 'scan-rev-2',
            actionHandlers: {
                onExplain: async () => {}
            }
        };

        const res = await handleClientMessage({
            type: 'report/action',
            action: 'explain',
            id: 'fp-1',
            requestId: 'req-stale',
            scanId: 'scan-rev-1'
        }, ctx);

        assert.strictEqual(res.type, 'report/actionResult');
        assert.strictEqual(res.success, false);
        assert.match(res.error, /Stale action request rejected/);
    });

    await check('rejects an action that omits the required scanId', async () => {
        const ctx = {
            findings: [f1],
            model: { rows: [{ id: 'fp-1' }] },
            scanId: 'scan-current',
            actionHandlers: { onExplain: async () => { throw new Error('must not run'); } }
        };
        const res = await handleClientMessage({
            type: 'report/action', action: 'explain', id: 'fp-1', requestId: 'req-no-scan'
        }, ctx);
        assert.strictEqual(res.success, false);
        assert.match(res.error, /Stale action request rejected/);
    });

    // 3. Duplicate in-progress request rejection
    await check('rejects duplicate in-progress request with the same requestId', async () => {
        let resolveAction;
        const slowPromise = new Promise(resolve => { resolveAction = resolve; });
        const ctx = {
            findings: [f1],
            model: { rows: [{ id: 'fp-1' }] },
            actionHandlers: {
                onExplain: async () => { await slowPromise; }
            }
        };

        const p1 = handleClientMessage({
            type: 'report/action',
            action: 'explain',
            id: 'fp-1',
            requestId: 'req-dup-1'
        }, ctx);

        const res2 = await handleClientMessage({
            type: 'report/action',
            action: 'explain',
            id: 'fp-1',
            requestId: 'req-dup-1'
        }, ctx);

        assert.strictEqual(res2.success, false);
        assert.strictEqual(res2.error, 'Duplicate request in progress');

        resolveAction();
        const res1 = await p1;
        assert.strictEqual(res1.success, true);
    });

    // 4. Unknown / ambiguous ID error
    await check('returns error for unknown finding ID', async () => {
        const ctx = {
            findings: [f1],
            model: { rows: [{ id: 'fp-1' }] },
            actionHandlers: { onExplain: async () => {} }
        };

        const res = await handleClientMessage({
            type: 'report/action',
            action: 'explain',
            id: 'non-existent-id',
            requestId: 'req-unk'
        }, ctx);

        assert.strictEqual(res.success, false);
        assert.strictEqual(res.error, 'Unknown finding ID: non-existent-id');
    });

    await check('returns error for ambiguous finding ID', async () => {
        const dupF = { ...f1 };
        const ctx = {
            findings: [f1, dupF],
            model: { rows: [{ id: 'fp-1' }] },
            actionHandlers: { onExplain: async () => {} }
        };

        const res = await handleClientMessage({
            type: 'report/action',
            action: 'explain',
            id: 'fp-1',
            requestId: 'req-amb'
        }, ctx);

        assert.strictEqual(res.success, false);
        assert.strictEqual(res.error, 'Ambiguous finding ID: fp-1');
    });

    await check('returns error when action requires finding ID but none provided', async () => {
        const ctx = {
            findings: [f1],
            model: { rows: [{ id: 'fp-1' }] },
            actionHandlers: { onExplain: async () => {} }
        };

        const res = await handleClientMessage({
            type: 'report/action',
            action: 'explain',
            requestId: 'req-noid'
        }, ctx);

        assert.strictEqual(res.success, false);
        assert.strictEqual(res.error, 'Missing finding ID for action');
    });

    // 5. Action dispatch: explain, apply (success and failure/rollback), preview, deepAnalyze, export
    await check('dispatches explain action successfully', async () => {
        let target = null;
        const ctx = {
            findings: [f1],
            model: { rows: [{ id: 'fp-1' }] },
            actionHandlers: { onExplain: async (f) => { target = f; } }
        };

        const res = await handleClientMessage({
            type: 'report/action',
            action: 'explain',
            id: 'fp-1',
            requestId: 'req-exp'
        }, ctx);

        assert.strictEqual(res.success, true);
        assert.strictEqual(res.id, 'fp-1');
        assert.strictEqual(target, f1);
    });

    await check('dispatches apply action with success result', async () => {
        const ctx = {
            findings: [f1],
            model: { rows: [{ id: 'fp-1' }] },
            actionHandlers: { onApply: async (f) => ({ ok: true, message: 'Patch applied cleanly' }) }
        };

        const res = await handleClientMessage({
            type: 'report/action',
            action: 'apply',
            id: 'fp-1',
            requestId: 'req-app-ok'
        }, ctx);

        assert.strictEqual(res.success, true);
        assert.strictEqual(res.id, 'fp-1');
        assert.strictEqual(res.message, 'Patch applied cleanly');
    });

    await check('dispatches apply action with rollback/failure result', async () => {
        const ctx = {
            findings: [f1],
            model: { rows: [{ id: 'fp-1' }] },
            actionHandlers: { onApply: async (f) => ({ ok: false, message: 'Syntax error detected; rolled back' }) }
        };

        const res = await handleClientMessage({
            type: 'report/action',
            action: 'apply',
            id: 'fp-1',
            requestId: 'req-app-fail'
        }, ctx);

        assert.strictEqual(res.success, false);
        assert.strictEqual(res.id, 'fp-1');
        assert.strictEqual(res.message, 'Syntax error detected; rolled back');
    });

    await check('dispatches preview action successfully', async () => {
        let target = null;
        const ctx = {
            findings: [f1],
            model: { rows: [{ id: 'fp-1' }] },
            actionHandlers: { onPreview: async (f) => { target = f; } }
        };

        const res = await handleClientMessage({
            type: 'report/action',
            action: 'preview',
            id: 'fp-1',
            requestId: 'req-prev'
        }, ctx);

        assert.strictEqual(res.success, true);
        assert.strictEqual(res.id, 'fp-1');
        assert.strictEqual(target, f1);
    });

    await check('dispatches preview action with specific file and line', async () => {
        let target = null;
        let targetFile = null;
        let targetLine = null;
        const ctx = {
            findings: [f1],
            model: { rows: [{ id: 'fp-1' }] },
            actionHandlers: { onPreview: async (f, file, line) => { target = f; targetFile = file; targetLine = line; } }
        };

        const res = await handleClientMessage({
            type: 'report/action',
            action: 'preview',
            id: 'fp-1',
            file: 'src/main.c',
            line: 42,
            requestId: 'req-prev-loc'
        }, ctx);

        assert.strictEqual(res.success, true);
        assert.strictEqual(res.id, 'fp-1');
        assert.strictEqual(target, f1);
        assert.strictEqual(targetFile, 'src/main.c');
        assert.strictEqual(targetLine, 42);
    });

    await check('dispatches deepAnalyze action successfully', async () => {
        let target = null;
        const ctx = {
            findings: [f1],
            model: { rows: [{ id: 'fp-1' }] },
            actionHandlers: { onDeepAnalyze: async (f) => { target = f; } }
        };

        const res = await handleClientMessage({
            type: 'report/action',
            action: 'deepAnalyze',
            id: 'fp-1',
            requestId: 'req-deep'
        }, ctx);

        assert.strictEqual(res.success, true);
        assert.strictEqual(res.id, 'fp-1');
        assert.strictEqual(target, f1);
    });

    await check('dispatches export action without finding ID', async () => {
        let exported = false;
        const ctx = {
            findings: [f1],
            model: { rows: [{ id: 'fp-1' }] },
            actionHandlers: { onExport: async () => { exported = true; } }
        };

        const res = await handleClientMessage({
            type: 'report/action',
            action: 'export',
            requestId: 'req-exp-all'
        }, ctx);

        assert.strictEqual(res.success, true);
        assert.strictEqual(exported, true);
    });

    await check('handles exception thrown by action handler gracefully', async () => {
        const ctx = {
            findings: [f1],
            model: { rows: [{ id: 'fp-1' }] },
            actionHandlers: {
                onExplain: async () => { throw new Error('API quota exceeded'); }
            }
        };

        const res = await handleClientMessage({
            type: 'report/action',
            action: 'explain',
            id: 'fp-1',
            requestId: 'req-err'
        }, ctx);

        assert.strictEqual(res.success, false);
        assert.strictEqual(res.error, 'API quota exceeded');

        // Verify activeRequests was cleaned up after exception, allowing retry
        const retryRes = await handleClientMessage({
            type: 'report/action',
            action: 'explain',
            id: 'fp-1',
            requestId: 'req-err' // same requestId can now be processed or rejected cleanly without hanging
        }, ctx);
        assert.strictEqual(retryRes.success, false);
        assert.strictEqual(retryRes.error, 'API quota exceeded');
    });

    await check('rejects apply when no patch candidate or certificate is present', async () => {
        const ctx = {
            findings: [f1],
            model: { rows: [{ id: 'fp-1' }] },
            actionHandlers: {
                onApply: async () => ({ ok: false, message: 'No patch candidate available to apply; certificate missing' })
            }
        };

        const res = await handleClientMessage({
            type: 'report/action',
            action: 'apply',
            id: 'fp-1',
            requestId: 'req-no-cert'
        }, ctx);

        assert.strictEqual(res.success, false);
        assert.strictEqual(res.message, 'No patch candidate available to apply; certificate missing');
    });

    await check('handles missing actionHandlers gracefully for all action types', async () => {
        const ctx = {
            findings: [f1],
            model: { rows: [{ id: 'fp-1' }] }
            // actionHandlers intentionally omitted
        };

        const actions = ['explain', 'apply', 'preview', 'deepAnalyze'];
        for (const action of actions) {
            const res = await handleClientMessage({
                type: 'report/action',
                action,
                id: 'fp-1',
                requestId: `req-missing-${action}`
            }, ctx);
            assert.strictEqual(res.success, false, `action ${action} should fail when handler missing`);
            assert.match(res.error, /not supported/i);
        }

        const expRes = await handleClientMessage({
            type: 'report/action',
            action: 'export',
            requestId: 'req-missing-exp'
        }, ctx);
        assert.strictEqual(expRes.success, false);
        assert.match(expRes.error, /not supported/i);
    });

    await check('rejects unknown action type', async () => {
        const ctx = {
            findings: [f1],
            model: { rows: [{ id: 'fp-1' }] },
            actionHandlers: {}
        };

        const res = await handleClientMessage({
            type: 'report/action',
            action: 'nonExistentAction',
            id: 'fp-1',
            requestId: 'req-unk-act'
        }, ctx);

        assert.strictEqual(res.success, false);
        assert.match(res.error, /Unknown action/);
    });

    await check('dynamic scanId update on host rejects actions from older scan', async () => {
        const ctx = {
            findings: [f1],
            model: { rows: [{ id: 'fp-1' }] },
            scanId: 'scan-alpha',
            actionHandlers: { onExplain: async () => {} }
        };

        // Old action matching initial scanId passes
        const okRes = await handleClientMessage({
            type: 'report/action',
            action: 'explain',
            id: 'fp-1',
            requestId: 'req-s1',
            scanId: 'scan-alpha'
        }, ctx);
        assert.strictEqual(okRes.success, true);

        // Host scanId updates (e.g. user ran another scan)
        ctx.scanId = 'scan-beta';

        // Action with obsolete scanId is rejected
        const staleRes = await handleClientMessage({
            type: 'report/action',
            action: 'explain',
            id: 'fp-1',
            requestId: 'req-s2',
            scanId: 'scan-alpha'
        }, ctx);
        assert.strictEqual(staleRes.success, false);
        assert.match(staleRes.error, /Stale action request rejected/);
    });

    // 6. Hide/reshow retains latest model on second report/ready
    await check('hide/reshow retains latest model on subsequent report/ready', () => {
        const initialModel = { rows: [{ id: 'fp-1' }], version: 1 };
        const updatedModel = { rows: [{ id: 'fp-1' }, { id: 'fp-2' }], version: 2 };

        const ctx = {
            findings: [f1],
            model: initialModel
        };

        const reply1 = handleClientMessage({ type: 'report/ready' }, ctx);
        assert.strictEqual(reply1.model.version, 1);
        assert.strictEqual(reply1.model.rows.length, 1);

        // Model updated in host context
        ctx.model = updatedModel;
        ctx.findings = [f1, f2];

        const reply2 = handleClientMessage({ type: 'report/ready' }, ctx);
        assert.strictEqual(reply2.model.version, 2);
        assert.strictEqual(reply2.model.rows.length, 2);
    });

    // 7. Malformed RPC payload resilience
    await check('handles null, undefined, primitive, and malformed messages gracefully without throwing', async () => {
        const ctx = {
            findings: [f1],
            model: { rows: [{ id: 'fp-1' }] }
        };

        assert.strictEqual(handleClientMessage(null, ctx), undefined);
        assert.strictEqual(handleClientMessage(undefined, ctx), undefined);
        assert.strictEqual(handleClientMessage('some-string', ctx), undefined);
        assert.strictEqual(handleClientMessage(12345, ctx), undefined);
        assert.strictEqual(handleClientMessage(true, ctx), undefined);
        assert.strictEqual(handleClientMessage({ type: 'unknown/type' }, ctx), undefined);
        assert.strictEqual(handleClientMessage({ type: 'report/ready' }, null), undefined);

        // Action with non-string requestId generates a valid unique requestId and processes
        let explainCalled = false;
        const actionCtx = {
            findings: [f1],
            model: { rows: [{ id: 'fp-1' }] },
            actionHandlers: { onExplain: async () => { explainCalled = true; } }
        };
        const resNonStr = await handleClientMessage({
            type: 'report/action',
            action: 'explain',
            id: 'fp-1',
            requestId: 99999 // non-string
        }, actionCtx);
        assert.strictEqual(resNonStr.success, true);
        assert.ok(resNonStr.requestId.startsWith('req-'), 'Fallback requestId generated');
        assert.strictEqual(explainCalled, true);
    });

    // 8. Action dispatch when findings are missing from host context
    await check('returns error when action dispatched on context without findings array', async () => {
        const emptyCtx = {
            findings: null,
            model: { rows: [] },
            actionHandlers: { onExplain: async () => {} }
        };

        const res = await handleClientMessage({
            type: 'report/action',
            action: 'explain',
            id: 'fp-1',
            requestId: 'req-nofindings'
        }, emptyCtx);

        assert.strictEqual(res.success, false);
        assert.match(res.error, /Findings not loaded/);
    });

    // 9. Provider failure during verification surfaces as action error
    await check('provider failure during verification returns typed action failure', async () => {
        const errorCtx = {
            findings: [f1],
            model: { rows: [{ id: 'fp-1' }] },
            scanId: 'scan-1',
            actionHandlers: {
                onVerify: async () => {
                    throw new Error('CodeQL executable not found on PATH');
                }
            }
        };

        const res = await handleClientMessage({
            type: 'report/action',
            action: 'verify',
            id: 'fp-1',
            requestId: 'req-verify-fail',
            scanId: 'scan-1'
        }, errorCtx);

        assert.strictEqual(res.type, 'report/actionResult');
        assert.strictEqual(res.success, false);
        assert.strictEqual(res.error, 'CodeQL executable not found on PATH');
    });

    // 10. Scan refresh during verification: stale scanId rejected
    await check('scan refresh during verification causes subsequent actions on old scan to be rejected', async () => {
        const ctx = {
            findings: [f1],
            model: { rows: [{ id: 'fp-1' }] },
            scanId: 'scan-new',
            actionHandlers: { onVerify: async () => {} }
        };

        const staleRes = await handleClientMessage({
            type: 'report/action',
            action: 'verify',
            id: 'fp-1',
            requestId: 'req-stale-verify',
            scanId: 'scan-old'
        }, ctx);

        assert.strictEqual(staleRes.success, false);
        assert.match(staleRes.error, /Stale action request rejected/);
    });

    // 11. Report reopen: report/ready re-serves the current model
    await check('report/ready re-serves the current model upon panel reopen', async () => {
        const currentModel = { rows: [{ id: 'fp-1' }], counts: { 'proved-unsafe': 1 } };
        const ctx = {
            findings: [f1],
            model: currentModel,
            scanId: 'scan-1'
        };

        const reply = handleClientMessage({ type: 'report/ready' }, ctx);
        assert.strictEqual(reply.type, 'report/model');
        assert.strictEqual(reply.model, currentModel);
    });

    console.log(`\n${passed} passed`);
}

runTests().catch(err => {
    console.error(err);
    process.exit(1);
});
