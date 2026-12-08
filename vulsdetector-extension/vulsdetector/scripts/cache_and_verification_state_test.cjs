'use strict';
const assert = require('assert');
const path = require('path');
const fs = require('fs');

let passed = 0;
function check(name, fn) {
    fn();
    console.log('  ok  ', name);
    passed++;
}

console.log('Task 1: Cache and verification state explicit tests');

// We need out/llmProviders.js, out/report/reportViewModel.js, out/report/client/findingCard.js
const {
    markExplanationFromCache,
    normalizeCachedExplainerOutput,
    stripCachedMarker
} = require('../out/llmProviders.js');
const { buildDetailModel } = require('../out/report/reportViewModel.js');
const { renderCardLayers23 } = require('../out/report/client/findingCard.js');

check('stripCachedMarker strips trailing cached markers cleanly', () => {
    assert.strictEqual(stripCachedMarker('Groq (llama-3.3-70b-versatile) (cached)'), 'Groq (llama-3.3-70b-versatile)');
    assert.strictEqual(stripCachedMarker('Ollama (cached) (cached)'), 'Ollama');
    assert.strictEqual(stripCachedMarker('Gemini'), 'Gemini');
});

check('markExplanationFromCache labels explanationSource as cache and strips certificate', () => {
    const rawOutput = {
        cwe: 'CWE-416',
        explanation: 'Dangling pointer used after free.',
        taint_flow: { source: 'ptr', propagator: 'free(ptr)', sink: 'ptr->val' },
        fix_suggestion: 'ptr = NULL;',
        explainedBy: 'Groq (llama-3.3-70b-versatile) (cached)',
        fix_verification: {
            status: 'passed',
            syntaxStatus: 'passed',
            scannerStatus: 'passed',
            warnings: [],
            certificate: {
                version: 2,
                id: 'cert-123',
                issuedAt: '2026-09-27T00:00:00Z',
                certificateSha256: 'deadbeef12345678'
            }
        }
    };

    const cached = markExplanationFromCache(rawOutput);
    assert.strictEqual(cached.explanationSource, 'cache', 'must explicitly set explanationSource: cache');
    assert.strictEqual(cached.explainedBy, 'Groq (llama-3.3-70b-versatile)', 'must preserve provider without (cached) suffix');
    assert.strictEqual(cached.fix_verification?.certificate, undefined, 'cache hit must yield no current certificate');
    assert.notStrictEqual(cached.fix_verification?.status, 'passed', 'cached fix cannot have passed status without reverification');
});

check('loading a cached explanation displays its provider and a visible Cached explanation label, but yields no certificate or apply', () => {
    const finding = {
        file: 'test/uaf.cpp',
        startLine: 10,
        endLine: 15,
        cwe: 'CWE-416',
        ruleId: 'cpp/use-after-free',
        engine: 'codeql',
        explanation: {
            cwe: 'CWE-416',
            explanation: 'Use after free in buffer processing.',
            taint_flow: { source: 'buf', propagator: 'free', sink: 'buf[0]' },
            fix_suggestion: 'std::vector<int> buf; ...',
            explainedBy: 'Groq (llama-3.3-70b-versatile)',
            explanationSource: 'cache',
            fix_verification: {
                status: 'warning',
                warnings: ['Cached suggestion requires fresh verification.']
            }
        }
    };

    const detail = buildDetailModel(finding);
    assert.strictEqual(detail.explanation.explanationSource, 'cache');
    assert.strictEqual(detail.explanation.canApply, false, 'cached explanation must not enable Apply');
    assert.strictEqual(detail.explanation.certificateDigest, undefined, 'no certificate digest from cache');
    assert.strictEqual(detail.explanation.canVerify, true, 'CodeQL suggestion from cache must be verifiable');

    const html = renderCardLayers23(detail);
    assert.match(html, /Explained by: Groq \(llama-3\.3-70b-versatile\)/, 'must display provider');
    assert.match(html, /Cached explanation/, 'must display visible "Cached explanation" label');
    assert.match(html, /Fix not ready to apply/, 'apply button must be disabled');
    assert.doesNotMatch(html, /Cert: <code>/, 'must not display certificate');
});

check('a cached suggestion whose source or configuration changed requires fresh verification and never restores patchId', () => {
    const finding = {
        file: 'test/uaf.cpp',
        startLine: 10,
        endLine: 15,
        cwe: 'CWE-416',
        ruleId: 'cpp/use-after-free',
        engine: 'codeql',
        patchId: 'stale-patch-id', // Stale patch ID should be invalidated if verificationState is stale or not-run
        verificationState: 'stale',
        explanation: {
            cwe: 'CWE-416',
            explanation: 'Dangling pointer.',
            taint_flow: { source: 'p', propagator: 'free', sink: 'p->x' },
            fix_suggestion: 'p = nullptr;',
            explainedBy: 'Groq (llama-3.3-70b-versatile)',
            explanationSource: 'cache'
        }
    };

    const detail = buildDetailModel(finding);
    assert.strictEqual(detail.explanation.canApply, false);
    assert.strictEqual(detail.explanation.patchId, undefined, 'stale proof must not restore applicable patchId');
    assert.strictEqual(detail.explanation.verificationState, 'stale');
    assert.match(detail.explanation.applyDisabledReason || '', /verification|stale/i);
});

check('fresh verification can certify cached explanation text without losing cache provenance', () => {
    const finding = {
        file: 'test/uaf.cpp', startLine: 10, endLine: 15,
        cwe: 'CWE-416', ruleId: 'cpp/use-after-free', engine: 'codeql',
        patchId: 'current-patch', verificationState: 'passed',
        explanationSource: 'cache',
        explanation: {
            cwe: 'CWE-416', explanation: 'Dangling pointer.',
            taint_flow: { source: 'p', propagator: 'free', sink: 'p->x' },
            fix_suggestion: 'int safe() { return 0; }',
            explainedBy: 'Groq', explanationSource: 'cache',
            fix_verification: {
                status: 'passed', syntaxStatus: 'passed', scannerStatus: 'passed',
                warnings: [], certificate: { certificateSha256: 'fresh-cert' }
            }
        }
    };
    const detail = buildDetailModel(finding);
    assert.strictEqual(detail.explanation.explanationSource, 'cache');
    assert.strictEqual(detail.explanation.canApply, true, 'fresh certificate must enable Apply even when explanation text came from cache');
    assert.strictEqual(detail.explanation.patchId, 'current-patch');
});

check('running verification takes precedence over an old not-run warning', () => {
    const detail = buildDetailModel({
        file: 'test/uaf.cpp', startLine: 10, endLine: 15,
        cwe: 'CWE-416', ruleId: 'cpp/use-after-free', engine: 'codeql',
        verificationState: 'running', explanationSource: 'cache',
        explanation: {
            cwe: 'CWE-416', explanation: 'Dangling pointer.',
            taint_flow: { source: 'p', propagator: 'free', sink: 'p->x' },
            fix_suggestion: 'int safe() { return 0; }', explanationSource: 'cache',
            fix_verification: { status: 'warning', warnings: ['Verification has not run.'] }
        }
    });
    assert.strictEqual(detail.explanation.canApply, false);
    assert.match(detail.explanation.applyDisabledReason || '', /in progress/i);
});

console.log(`\n${passed} passed`);
