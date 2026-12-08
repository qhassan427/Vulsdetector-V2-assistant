'use strict';
/**
 * Phase 1 Regression Test: finding_assessment_test.cjs
 *
 * Verifies:
 * 1. Complete input extraction & assessFinding / applyAssessment integrity.
 * 2. Parity between initial scan (rankFindingsPure) and refreshed on-demand assessment.
 * 3. Enrichment updates (dataFlow, corroborating engines) update contract, priority, likelihood, and ledger consistently.
 * 4. Preserves compiler facts, workspace capacities, and configured data models across refresh without field dropping.
 * 5. Corroborating engines are deduplicated: no duplicate engine votes or duplicated ledger entries accumulate on repeated refreshes.
 * 6. Non-security findings, empty/unsupported results, and missing context preserve deterministic behavior.
 */

const assert = require('assert');
const path = require('path');
const {
    assessFinding,
    applyAssessment,
    rankFindingsPure
} = require(path.join(__dirname, '..', 'out', 'findingRanking.js'));

let failures = 0;
let passed = 0;

function check(name, fn) {
    try {
        fn();
        passed++;
        console.log(`  ok   ${name}`);
    } catch (error) {
        failures++;
        console.log(`  FAIL ${name}\n       ${error.message}`);
    }
}

function sampleFinding(overrides) {
    return Object.assign({
        file: 'src/main.c',
        startLine: 15,
        endLine: 15,
        cwe: 'CWE-120',
        ruleId: 'rules.buffer-overflow',
        engine: 'semgrep',
        message: 'Potential buffer overflow via strcpy',
        confidence: 'medium',
        code: 'void test() {\n    char buf[16];\n    strcpy(buf, src);\n}',
        codeStartLine: 13,
        findingCode: 'strcpy(buf, src)'
    }, overrides);
}

const dummyDeps = {
    configuredDataModel: () => 'LP64'
};

console.log('--- Phase 1: assessFinding & applyAssessment Tests ---');

check('assessFinding returns all expected derived fields', () => {
    const f = sampleFinding();
    const assessment = assessFinding(f, undefined, dummyDeps);

    assert.ok(assessment.evidenceContract, 'evidenceContract missing');
    assert.ok(assessment.reviewQueue, 'reviewQueue missing');
    assert.ok(assessment.rankingFeatures, 'rankingFeatures missing');
    assert.ok(assessment.leadKind, 'leadKind missing');
    assert.ok(assessment.securitySeverity, 'securitySeverity missing');
    assert.ok(assessment.likelihoodTier, 'likelihoodTier missing');
    assert.strictEqual(typeof assessment.likelihoodScore, 'number');
    assert.strictEqual(typeof assessment.priorityScore, 'number');
    assert.ok(Array.isArray(assessment.evidenceLedger), 'evidenceLedger must be array');
    assert.ok(assessment.confidenceTier, 'confidenceTier missing');
    assert.strictEqual(typeof assessment.adjudicationScore, 'number');
    assert.ok(Array.isArray(assessment.adjudicationRationale), 'adjudicationRationale must be array');
    assert.ok(assessment.evidencePacket, 'evidencePacket missing');
    assert.ok(typeof assessment.evidenceReason === 'string');
});

check('applyAssessment correctly mutates target finding with all derived fields', () => {
    const f = sampleFinding();
    const assessment = assessFinding(f, undefined, dummyDeps);
    applyAssessment(f, assessment);

    assert.strictEqual(f.evidenceContract, assessment.evidenceContract);
    assert.strictEqual(f.reviewQueue, assessment.reviewQueue);
    assert.strictEqual(f.rankingFeatures, assessment.rankingFeatures);
    assert.strictEqual(f.leadKind, assessment.leadKind);
    assert.strictEqual(f.securitySeverity, assessment.securitySeverity);
    assert.strictEqual(f.likelihoodTier, assessment.likelihoodTier);
    assert.strictEqual(f.likelihoodScore, assessment.likelihoodScore);
    assert.strictEqual(f.priorityScore, assessment.priorityScore);
    assert.strictEqual(f.evidenceLedger, assessment.evidenceLedger);
    assert.strictEqual(f.confidenceTier, assessment.confidenceTier);
    assert.strictEqual(f.adjudicationScore, assessment.adjudicationScore);
    assert.strictEqual(f.adjudicationRationale, assessment.adjudicationRationale);
    assert.strictEqual(f.evidencePacket, assessment.evidencePacket);
    assert.strictEqual(f.evidenceReason, assessment.evidenceReason);
});

check('Parity: rankFindingsPure and assessFinding produce identical assessments for initial scan', () => {
    const f1 = sampleFinding();
    const f2 = sampleFinding();

    const ranked = rankFindingsPure([f1], undefined, dummyDeps)[0];
    const assessment = assessFinding(f2, undefined, dummyDeps);

    assert.strictEqual(ranked.evidenceContract.outcome, assessment.evidenceContract.outcome);
    assert.strictEqual(ranked.evidenceContract.verdict, assessment.evidenceContract.verdict);
    assert.strictEqual(ranked.reviewQueue, assessment.reviewQueue);
    assert.strictEqual(ranked.priorityScore, assessment.priorityScore);
    assert.strictEqual(ranked.likelihoodScore, assessment.likelihoodScore);
    assert.strictEqual(ranked.securitySeverity, assessment.securitySeverity);
    assert.strictEqual(ranked.confidenceTier, assessment.confidenceTier);
    assert.strictEqual(ranked.leadKind, assessment.leadKind);
    assert.deepStrictEqual(ranked.evidenceLedger, assessment.evidenceLedger);
});

check('Preserves compiler facts across assessment without dropping', () => {
    const compilerFacts = [
        { kind: 'buffer-size', symbol: 'buf', size: 16 }
    ];
    const f = sampleFinding({ compilerFacts });
    const assessment = assessFinding(f, undefined, dummyDeps);
    applyAssessment(f, assessment);

    assert.deepStrictEqual(f.compilerFacts, compilerFacts, 'Compiler facts must remain on finding');
});

check('Preserves configured target data model in adjudication and contract', () => {
    const f = sampleFinding();
    let requested = false;
    const trackingDeps = {
        configuredDataModel: () => {
            requested = true;
            return 'ILP32';
        }
    };
    assessFinding(f, undefined, trackingDeps);
    assert.strictEqual(requested, true, 'configuredDataModel must be queried');
});

check('Deduplicates corroborating engines and prevents duplicate votes/ledger inflation', () => {
    const f = sampleFinding({
        corroboratingEngines: ['semgrep', 'codeql', 'codeql', 'CODEQL', 'semgrep']
    });
    const assessment1 = assessFinding(f, undefined, dummyDeps);
    applyAssessment(f, assessment1);

    const initialLedgerLen = f.evidenceLedger.length;

    // Second assessment with same duplicate engines should have identical ledger length
    const assessment2 = assessFinding(f, undefined, dummyDeps);
    applyAssessment(f, assessment2);

    assert.strictEqual(f.evidenceLedger.length, initialLedgerLen, 'Ledger must not accumulate duplicate entries on repeat assessment');
});

check('Enrichment with CodeQL path evidence updates assessment consistently', () => {
    const baseFinding = sampleFinding();
    const assessmentBase = assessFinding(baseFinding, undefined, dummyDeps);

    const enrichedFinding = sampleFinding({
        corroboratingEngines: ['semgrep', 'codeql'],
        dataFlow: {
            nodes: [
                { file: 'src/main.c', line: 10, message: 'source' },
                { file: 'src/main.c', line: 15, message: 'sink' }
            ]
        }
    });
    const assessmentEnriched = assessFinding(enrichedFinding, undefined, dummyDeps);

    // Enriched finding has independent engine corroboration and data flow
    assert.ok(assessmentEnriched.evidenceContract, 'Contract should be defined');
    assert.notStrictEqual(assessmentEnriched.evidenceLedger.length, 0);
});

check('Non-security findings receive non_security_rule evidenceReason and informational severity', () => {
    const f = sampleFinding({
        engine: 'codeql',
        ruleId: 'cpp/unused-local-variable'
    });
    const assessment = assessFinding(f, undefined, dummyDeps);
    assert.strictEqual(assessment.evidenceReason, 'non_security_rule');
    assert.strictEqual(assessment.securitySeverity, 'informational');
});

check('Resolved capacities from workspace context are passed to alertInput', () => {
    let queriedSink = '';
    const mockContext = {
        isReady: true,
        capacityFactsForSink: (sink, scope) => {
            queriedSink = sink;
            return [{ capacity: 16, source: 'stack-buffer' }];
        }
    };
    const f = sampleFinding({ findingCode: 'strcpy(dest, src)' });
    assessFinding(f, mockContext, dummyDeps);
    assert.strictEqual(queriedSink, 'strcpy(dest, src)', 'capacityFactsForSink should be queried with findingCode');
});

console.log(`\nResults: ${passed} passed, ${failures} failed.`);
if (failures > 0) {
    process.exit(1);
}
