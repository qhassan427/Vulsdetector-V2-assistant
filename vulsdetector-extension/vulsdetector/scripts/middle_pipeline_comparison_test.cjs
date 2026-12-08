'use strict';
/**
 * scripts/middle_pipeline_comparison_test.cjs
 *
 * Phase 4: Test suite for matched ranking comparison (compare_middle_pipeline.cjs).
 * Verifies:
 * 1. Schema rejection for invalid/incomplete snapshots.
 * 2. Matched finding and group membership between R0 and R1.
 * 3. Cluster contiguity: groups occupy unbroken contiguous runs.
 * 4. Placement rules: decisive/mixed groups remain in their exact R0 positions; only all-unresolved groups are reordered by the ladder.
 * 5. Unknown/missing labels are reported safely as 'unlabelled' rather than inflating precision or dropping groups.
 */

const assert = require('assert');
const path = require('path');
const {
    compareSnapshots,
    runR0,
    runR1,
    computeMetrics
} = require('./compare_middle_pipeline.cjs');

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

console.log('--- Phase 4: Matched Ranking Comparison Tests ---');

check('Rejects invalid or empty snapshots', () => {
    assert.throws(() => compareSnapshots({}), /Invalid baseline snapshot schema/);
    assert.throws(() => compareSnapshots({ findings: [] }), /zero findings/);
});

check('Labels snapshots without clusterId as non-reproducible', () => {
    const fixture = {
        findings: [
            { fingerprint: 'f1', file: 'a.c', startLine: 1, ruleId: 'r1', evidenceOutcome: 'unresolved' }
        ]
    };
    const res = compareSnapshots(fixture);
    assert.strictEqual(res.status, 'non-reproducible');
    assert.match(res.reproducibility.reason, /lack 'clusterId'/);
});

check('Preserves identical finding and group counts between R0 and R1', () => {
    const fixture = {
        findings: [
            {
                fingerprint: 'f1',
                file: 'a.c',
                startLine: 10,
                ruleId: 'r1',
                cwe: 'CWE-120',
                clusterId: 'cluster_1',
                evidenceOutcome: 'unresolved',
                priorityScore: 0.8,
                priorityTier: 'likely'
            },
            {
                fingerprint: 'f2',
                file: 'a.c',
                startLine: 12,
                ruleId: 'r2',
                cwe: 'CWE-120',
                clusterId: 'cluster_1',
                evidenceOutcome: 'unresolved',
                priorityScore: 0.7,
                priorityTier: 'uncertain'
            },
            {
                fingerprint: 'f3',
                file: 'b.c',
                startLine: 50,
                ruleId: 'r3',
                cwe: 'CWE-787',
                clusterId: 'cluster_2',
                evidenceOutcome: 'violation-supported',
                priorityScore: 0.95,
                priorityTier: 'proven'
            },
            {
                fingerprint: 'f4',
                file: 'c.c',
                startLine: 30,
                ruleId: 'r4',
                cwe: 'CWE-119',
                clusterId: 'cluster_3',
                evidenceOutcome: 'unresolved',
                priorityScore: 0.4,
                priorityTier: 'high',
                condition: { ifTrue: 'violation-supported', premise: 'offset bound' }
            }
        ]
    };

    const result = compareSnapshots(fixture);
    assert.strictEqual(result.totalFindings, 4);
    assert.strictEqual(result.totalGroups, 3);
    assert.strictEqual(result.eligibleUnresolvedGroups, 2);
});

check('Decisive groups remain fixed in position; ladder reorders only all-unresolved groups', () => {
    const fixture = {
        findings: [
            // Group A (all unresolved, high priority score 0.85, but weak tier 'uncertain', no condition)
            {
                fingerprint: 'f_A',
                file: 'a.c',
                startLine: 10,
                ruleId: 'r1',
                clusterId: 'grp_A',
                evidenceOutcome: 'unresolved',
                priorityScore: 0.85,
                priorityTier: 'uncertain'
            },
            // Group D (decisive proved-unsafe, priority score 0.90)
            {
                fingerprint: 'f_D',
                file: 'd.c',
                startLine: 40,
                ruleId: 'r_decisive',
                clusterId: 'grp_D',
                evidenceOutcome: 'violation-supported',
                priorityScore: 0.90
            },
            // Group B (all unresolved, lower priority score 0.50, but STRONG ladder: conditionIfTrue='violation-supported')
            {
                fingerprint: 'f_B',
                file: 'b.c',
                startLine: 20,
                ruleId: 'r2',
                clusterId: 'grp_B',
                evidenceOutcome: 'unresolved',
                priorityScore: 0.50,
                priorityTier: 'likely',
                condition: { ifTrue: 'violation-supported', premise: 'buf capacity' }
            }
        ]
    };

    const res = compareSnapshots(fixture);

    // In R0: Order by priorityScore:
    // Rank 1: grp_D (0.90)
    // Rank 2: grp_A (0.85)
    // Rank 3: grp_B (0.50)
    assert.strictEqual(res.r0Top20Groups[0].groupKey, 'grp_D');
    assert.strictEqual(res.r0Top20Groups[1].groupKey, 'grp_A');
    assert.strictEqual(res.r0Top20Groups[2].groupKey, 'grp_B');

    // In R1: grp_D is decisive (mixed/decisive), so slot 0 stays grp_D.
    // The eligible slots (1 and 2) are filled by sorting {grp_A, grp_B} using the ladder.
    // grp_B has conditionIfTrue='violation-supported', so it beats grp_A on the ladder!
    // Therefore:
    // Rank 1: grp_D (fixed)
    // Rank 2: grp_B (promoted by ladder into first unresolved slot)
    // Rank 3: grp_A
    assert.strictEqual(res.r1Top20Groups[0].groupKey, 'grp_D', 'Decisive group must stay in its original R0 slot');
    assert.strictEqual(res.r1Top20Groups[1].groupKey, 'grp_B', 'grp_B promoted to first eligible slot by ladder');
    assert.strictEqual(res.r1Top20Groups[2].groupKey, 'grp_A', 'grp_A demoted by ladder');
});

check('Preserves group adjacency: all members of a cluster remain contiguous', () => {
    const rows = [
        { id: '1', clusterId: 'C1', status: 'undecided', priorityScore: 0.8, rankable: {} },
        { id: '2', clusterId: 'C1', status: 'undecided', priorityScore: 0.6, rankable: {} },
        { id: '3', clusterId: 'C2', status: 'undecided', priorityScore: 0.7, rankable: {} }
    ];
    const r0 = runR0(rows);
    assert.strictEqual(r0.groups.length, 2);
    assert.strictEqual(r0.groups[0].rows.length, 2);

    const r1 = runR1(r0.groups);
    assert.strictEqual(r1.groups.length, 2);
    assert.strictEqual(r1.groups[0].rows.length, 2);
    // Rows list is contiguous
    assert.strictEqual(r1.rows[0].clusterId, r1.rows[1].clusterId);
});

check('Handles missing or unknown labels gracefully without NaN or throwing', () => {
    const fixture = {
        findings: [
            { fingerprint: 'f1', file: 'a.c', startLine: 1, clusterId: 'c1', evidenceOutcome: 'unresolved' }
        ]
    };
    const withoutLabels = compareSnapshots(fixture, null);
    assert.strictEqual(withoutLabels.metrics.top_5.r0PrecisionAtK, 'unlabelled');
    assert.strictEqual(withoutLabels.metrics.top_5.r1PrecisionAtK, 'unlabelled');

    const withEmptyLabels = compareSnapshots(fixture, {});
    assert.strictEqual(withEmptyLabels.metrics.top_5.r0PrecisionAtK, 'unlabelled');
});

console.log(`\nResults: ${passed} passed, ${failures} failed.`);
if (failures > 0) process.exit(1);
