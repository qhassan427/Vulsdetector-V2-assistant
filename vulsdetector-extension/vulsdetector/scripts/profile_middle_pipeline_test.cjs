'use strict';
/**
 * scripts/profile_middle_pipeline_test.cjs
 *
 * Unit and integration tests for scripts/profile_middle_pipeline.cjs.
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const {
    parseArgs,
    normalizePremise,
    facetOf,
    facetRank,
    classifyRecoverability,
    identifyConsumer,
    profileReport
} = require('./profile_middle_pipeline.cjs');

let passed = 0;
let failures = 0;

function check(name, fn) {
    try {
        fn();
        passed++;
        console.log(`  ok   ${name}`);
    } catch (e) {
        failures++;
        console.log(`  FAIL ${name}\n       ${e.message}`);
    }
}

console.log('--- profile_middle_pipeline_test ---');

check('parseArgs extracts --input and --out flags', () => {
    const args = parseArgs(['node', 'script.js', '--input=foo.json', '--out=bar.json']);
    assert.ok(args.input.endsWith('foo.json'));
    assert.ok(args.out.endsWith('bar.json'));
});

check('normalizePremise collapses symbols and byte counts', () => {
    const raw = "'options_list[count].len' plus 4 bytes stays within the extent of 'options_list[count].val'";
    const norm = normalizePremise(raw);
    assert.strictEqual(norm, "'<symbol>' plus <N> bytes stays within the extent of '<symbol>'");
});

check('facetOf and facetRank adhere to dual taxonomy', () => {
    // With condition -> question
    assert.strictEqual(facetOf(true, 'not-read'), 'question');
    assert.strictEqual(facetOf(true, 'no-static-bound'), 'question');
    assert.strictEqual(facetOf(true, 'nothing-established'), 'question');

    // Without condition -> mapped by band
    assert.strictEqual(facetOf(false, 'not-read'), 'not-read');
    assert.strictEqual(facetOf(false, 'no-static-bound'), 'collapsed');
    assert.strictEqual(facetOf(false, 'out-of-scope'), 'collapsed');
    assert.strictEqual(facetOf(false, 'nothing-established'), 'nothing-established');

    // Facet rank order: question (0) < not-read (1) < nothing-established (2) < collapsed (3)
    assert.ok(facetRank('question') < facetRank('not-read'));
    assert.ok(facetRank('not-read') < facetRank('nothing-established'));
    assert.ok(facetRank('nothing-established') < facetRank('collapsed'));
});

check('profileReport throws on invalid schema envelope', () => {
    assert.throws(() => profileReport(null, 'null.json'), /Invalid input/);
    assert.throws(() => profileReport({}, 'empty.json'), /missing repositories/);
});

check('profileReport correctly counts findings, bands, facets, and distinct sites', () => {
    const fixture = {
        repositories: [
            {
                name: 'test_repo',
                findings: [
                    {
                        file: 'main.c',
                        startLine: 10,
                        endLine: 10,
                        cwe: 'CWE-120',
                        propertyPack: 'extent-range',
                        evidenceOutcome: 'unresolved',
                        abstentions: [
                            { band: 'not-read', detail: 'preprocessor branch' }
                        ]
                    },
                    {
                        file: 'main.c',
                        startLine: 10,
                        endLine: 10,
                        cwe: 'CWE-120',
                        propertyPack: 'extent-range',
                        evidenceOutcome: 'unresolved',
                        abstentions: [
                            { band: 'not-read', detail: 'preprocessor branch' }
                        ]
                    },
                    {
                        file: 'util.c',
                        startLine: 25,
                        endLine: 25,
                        cwe: 'CWE-476',
                        propertyPack: 'null-dereference',
                        evidenceOutcome: 'unresolved',
                        condition: { premise: "'ptr' is non-null" },
                        abstentions: [
                            { band: 'no-static-bound', detail: 'unbounded value' }
                        ]
                    },
                    {
                        file: 'safe.c',
                        startLine: 5,
                        endLine: 5,
                        cwe: 'CWE-120',
                        propertyPack: 'extent-range',
                        evidenceOutcome: 'bounded-safety-evidenced'
                    }
                ]
            }
        ]
    };

    const res = profileReport(fixture, 'fixture.json');
    assert.strictEqual(res.totalFindings, 4);
    assert.strictEqual(res.unresolvedFindings, 3);
    assert.strictEqual(res.distinctSitesCount, 2, 'Two duplicates at line 10 in main.c should count as 1 site');
    assert.strictEqual(res.propertyPacks['extent-range'], 2);
    assert.strictEqual(res.propertyPacks['null-dereference'], 1);
    assert.strictEqual(res.presentationFacets['not-read'], 2);
    assert.strictEqual(res.presentationFacets['question'], 1);
    assert.strictEqual(res.conditionDistribution.withCondition, 1);
    assert.strictEqual(res.conditionDistribution.withoutCondition, 2);
    assert.strictEqual(res.typedAbstentionBands.distinctFindingsByBand['not-read'], 2);
    assert.strictEqual(res.typedAbstentionBands.distinctFindingsByBand['no-static-bound'], 1);
});

console.log(`\nResults: ${passed} passed, ${failures} failed.`);
if (failures > 0) process.exit(1);
