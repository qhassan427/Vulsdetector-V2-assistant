'use strict';
/**
 * scripts/compare_middle_pipeline.cjs
 *
 * Phase 4: Matched Ranking Comparison CLI.
 * Compares:
 * - Arm R0/E0: Actual current UI risk/cluster policy via production report adapters.
 * - Arm R1/E0: Unresolved-group ladder within baseline positions.
 *
 * Production Adapters Used:
 * - buildReportModel (src/report/reportViewModel.ts)
 * - applyTriage (src/report/client/filter.ts)
 * - groupByCluster (src/report/client/worklist.ts)
 *
 * If historical records cannot supply the inputs needed (e.g. clusterId) to reproduce
 * current risk scores and clusters, the comparison is labeled non-reproducible instead
 * of manufacturing synthetic defaults.
 *
 * CLI: node scripts/compare_middle_pipeline.cjs --baseline=<path> [--enriched=<path>] [--labels=<path>] --out=<path>
 */

const fs = require('fs');
const path = require('path');
const { compareUnresolved, unresolvedRankKey } = require('../out/unresolvedRanking.js');
const { buildReportModel, buildDetailModel } = require('../out/report/reportViewModel.js');
const { applyTriage } = require('../out/report/client/filter.js');
const { groupByCluster } = require('../out/report/client/worklist.js');

function parseArgs(argv) {
    const args = {};
    for (let i = 2; i < argv.length; i++) {
        const arg = argv[i];
        if (arg.startsWith('--baseline=')) {
            args.baseline = path.resolve(arg.slice('--baseline='.length));
        } else if (arg.startsWith('--enriched=')) {
            args.enriched = path.resolve(arg.slice('--enriched='.length));
        } else if (arg.startsWith('--labels=')) {
            args.labels = path.resolve(arg.slice('--labels='.length));
        } else if (arg.startsWith('--out=')) {
            args.out = path.resolve(arg.slice('--out='.length));
        }
    }
    return args;
}

function checkReproducibility(findings) {
    if (!Array.isArray(findings) || findings.length === 0) {
        return {
            reproducible: false,
            reason: 'Findings collection is empty or invalid.'
        };
    }
    // Production report adapters (applyTriage and groupByCluster) require genuine clusterId
    // to reproduce cluster whole behavior. Historical datasets without clusterId cannot reproduce this.
    const missingClusterIdCount = findings.filter(f => !f.clusterId).length;
    if (missingClusterIdCount > 0) {
        return {
            reproducible: false,
            reason: `Historical records lack 'clusterId' on ${missingClusterIdCount} findings. Production report adapters (buildReportModel, applyTriage, groupByCluster) cannot reproduce current cluster-based risk ranking without manufacturing defaults.`
        };
    }
    return { reproducible: true };
}

function toRankable(row) {
    const cond = row.condition || row.detail?.condition;
    const tier = row.priorityTier || (row.priorityScore >= 0.8 ? 'likely' : (row.priorityScore >= 0.4 ? 'uncertain' : 'likely_false_positive'));
    return {
        conditionIfTrue: cond?.ifTrue,
        tier,
        establishedFactCount: row.establishedFactCount ?? 0,
        missingEvidence: row.evidenceSummary ? [row.evidenceSummary] : [],
        priorityScore: row.priorityScore ?? 0,
        engineAgreement: row.engineAgreement ?? 1
    };
}

function runR0(rows) {
    // Production R0 sort order via applyTriage with sort: 'priority'
    const sortedRows = applyTriage(rows, { filter: 'all', sort: 'priority' });
    const groups = groupByCluster(sortedRows).map((g, idx) => {
        const allUnresolved = g.rows.every(r => r.status === 'undecided');
        const hasDecisive = g.rows.some(r => r.status === 'proved-unsafe' || r.status === 'proved-safe');
        return {
            key: g.clusterId || `singleton-${idx}-${g.rows[0]?.id || idx}`,
            clusterId: g.clusterId,
            rows: g.rows,
            allUnresolved,
            hasDecisive
        };
    });
    return { rows: sortedRows, groups };
}

function runR1(r0Groups) {
    const groups = r0Groups.map(g => ({
        key: g.key,
        clusterId: g.clusterId,
        rows: [...g.rows],
        allUnresolved: g.allUnresolved,
        hasDecisive: g.hasDecisive
    }));

    const eligibleIndices = [];
    const eligibleKeys = [];

    for (let i = 0; i < groups.length; i++) {
        const group = groups[i];
        if (group.allUnresolved) {
            eligibleIndices.push(i);
            const rankables = group.rows.map(toRankable);
            const bestRankable = rankables.reduce((best, cur) => {
                if (!best) return cur;
                return compareUnresolved(cur, best) < 0 ? cur : best;
            }, null);
            eligibleKeys.push({ group, rankable: bestRankable, origIndex: i });
        }
    }

    eligibleKeys.sort((a, b) => {
        const cmp = compareUnresolved(a.rankable, b.rankable);
        if (cmp !== 0) return cmp;
        return a.origIndex - b.origIndex;
    });

    for (let k = 0; k < eligibleIndices.length; k++) {
        groups[eligibleIndices[k]] = eligibleKeys[k].group;
    }

    const rows = [];
    for (const g of groups) {
        for (const r of g.rows) {
            rows.push(r);
        }
    }

    return {
        rows,
        groups,
        eligibleGroupCount: eligibleIndices.length
    };
}

function computeMetrics(r0Groups, r1Groups, labels, cutoffs = [5, 10, 20]) {
    const metrics = {};
    for (const k of cutoffs) {
        const r0Slice = r0Groups.slice(0, k);
        const r1Slice = r1Groups.slice(0, k);

        const r0Keys = new Set(r0Slice.map(g => g.key));
        const r1Keys = new Set(r1Slice.map(g => g.key));

        let overlap = 0;
        for (const key of r0Keys) {
            if (r1Keys.has(key)) overlap++;
        }

        const overlapPercent = k > 0 ? Math.round((overlap / k) * 100) : 0;
        const r0DistinctSites = new Set(r0Slice.flatMap(g => g.rows.map(r => `${r.file}:${r.startLine}`))).size;
        const r1DistinctSites = new Set(r1Slice.flatMap(g => g.rows.map(r => `${r.file}:${r.startLine}`))).size;

        metrics[`top_${k}`] = {
            k,
            overlap,
            overlapPercent,
            r0DistinctSites,
            r1DistinctSites,
            r0PrecisionAtK: 'unlabelled',
            r1PrecisionAtK: 'unlabelled'
        };
    }
    return metrics;
}

function formatGroupSummary(g, rank) {
    const lead = g.rows[0];
    return {
        rank: rank + 1,
        groupKey: g.key,
        clusterId: g.clusterId,
        rowCount: g.rows.length,
        leadFinding: {
            id: lead.id,
            file: lead.file,
            startLine: lead.startLine,
            cwe: lead.cwe,
            status: lead.status,
            priorityScore: lead.priorityScore
        },
        allUnresolved: g.allUnresolved,
        hasDecisive: g.hasDecisive
    };
}

function compareSnapshots(baselineData, labels) {
    let allFindings = [];
    if (Array.isArray(baselineData)) {
        allFindings = baselineData;
    } else if (Array.isArray(baselineData.findings)) {
        allFindings = baselineData.findings;
    } else if (Array.isArray(baselineData.repositories)) {
        for (const repo of baselineData.repositories) {
            if (Array.isArray(repo.findings)) {
                allFindings.push(...repo.findings);
            }
        }
    } else {
        throw new Error('Invalid baseline snapshot schema: expected findings array or repositories array');
    }

    if (allFindings.length === 0) {
        throw new Error('Invalid baseline snapshot schema: contains zero findings');
    }

    // Step 1: Check reproducibility
    const repCheck = checkReproducibility(allFindings);
    if (!repCheck.reproducible) {
        return {
            timestamp: new Date().toISOString(),
            status: 'non-reproducible',
            totalFindings: allFindings.length,
            reproducibility: repCheck,
            comparisonSummary: {
                orderingDisagreement: null,
                note: `Comparison labeled non-reproducible: ${repCheck.reason}`
            }
        };
    }

    // Step 2: Build production ReportModel and rows
    const normalizedFindings = allFindings.map(f => {
        const hasContract = Boolean(f.evidenceContract);
        const outcome = f.evidenceContract?.outcome || f.evidenceOutcome || 'unresolved';
        const condition = f.evidenceContract?.condition || f.condition;
        return {
            ...f,
            priorityTier: f.priorityTier,
            evidenceContract: hasContract ? f.evidenceContract : {
                outcome,
                condition
            }
        };
    });

    const reportModel = buildReportModel(normalizedFindings, {}, 'Middle-Pipeline Comparison');
    const findingById = new Map();
    for (const f of normalizedFindings) {
        const id = f.fingerprint || `${f.file}:${f.startLine}:${f.ruleId}`;
        findingById.set(id, f);
    }
    const rows = reportModel.rows.map(row => {
        const f = findingById.get(row.id);
        const detail = f ? buildDetailModel(f) : undefined;
        return {
            ...row,
            detail,
            condition: detail?.condition,
            priorityTier: f?.priorityTier,
            evidenceSummary: detail?.evidence?.map(e => e.text).join('; ')
        };
    });

    const r0 = runR0(rows);
    const r1 = runR1(r0.groups);
    const metrics = computeMetrics(r0.groups, r1.groups, labels, [5, 10, 20]);

    return {
        timestamp: new Date().toISOString(),
        status: 'reproduced-production',
        totalFindings: rows.length,
        totalGroups: r0.groups.length,
        eligibleUnresolvedGroups: r1.eligibleGroupCount,
        reproducibility: repCheck,
        metrics,
        r0Top20Groups: r0.groups.slice(0, 20).map((g, i) => formatGroupSummary(g, i)),
        r1Top20Groups: r1.groups.slice(0, 20).map((g, i) => formatGroupSummary(g, i)),
        comparisonSummary: {
            orderingDisagreement: {
                top_5_overlapPercent: metrics.top_5.overlapPercent,
                top_10_overlapPercent: metrics.top_10.overlapPercent,
                top_20_overlapPercent: metrics.top_20.overlapPercent
            },
            note: 'In the absence of independent ground-truth exploitability labels, this comparison reports structural ordering divergence between severity-weighted risk ranking (R0) and proximity-ladder ranking (R1), without claiming superiority or classification accuracy.'
        }
    };
}

function run(argv) {
    const args = parseArgs(argv);
    if (!args.baseline || !args.out) {
        console.error('Usage: node scripts/compare_middle_pipeline.cjs --baseline=<path> [--labels=<path>] --out=<path>');
        process.exit(1);
    }
    if (args.baseline === args.out) {
        console.error('Error: --baseline and --out must not point to the same file');
        process.exit(1);
    }
    if (!fs.existsSync(args.baseline)) {
        console.error(`Error: baseline file not found: ${args.baseline}`);
        process.exit(1);
    }

    let labels = null;
    if (args.labels) {
        if (fs.existsSync(args.labels)) {
            try {
                labels = JSON.parse(fs.readFileSync(args.labels, 'utf8'));
            } catch (e) {
                console.warn(`Warning: failed to parse labels from ${args.labels}: ${e.message}`);
            }
        }
    }

    const baselineData = JSON.parse(fs.readFileSync(args.baseline, 'utf8'));
    const comparisonResult = compareSnapshots(baselineData, labels);

    let sharedData = {};
    if (fs.existsSync(args.out)) {
        try {
            sharedData = JSON.parse(fs.readFileSync(args.out, 'utf8'));
        } catch {
            sharedData = {};
        }
    }

    sharedData.rankingComparison = comparisonResult;
    sharedData.lastUpdated = new Date().toISOString();

    const tempFile = `${args.out}.tmp.${Date.now()}`;
    fs.mkdirSync(path.dirname(args.out), { recursive: true });
    fs.writeFileSync(tempFile, JSON.stringify(sharedData, null, 2), 'utf8');
    fs.renameSync(tempFile, args.out);

    console.log(`Matched ranking comparison written to ${args.out}`);
    console.log(`Status: ${comparisonResult.status}`);
    if (comparisonResult.status === 'non-reproducible') {
        console.log(`Reason: ${comparisonResult.reproducibility.reason}`);
    } else {
        console.log(`Total groups: ${comparisonResult.totalGroups}, Eligible unresolved groups: ${comparisonResult.eligibleUnresolvedGroups}`);
        console.log(`Top-20 group overlap: ${comparisonResult.metrics.top_20.overlapPercent}%`);
    }
}

if (require.main === module) {
    run(process.argv);
}

module.exports = {
    parseArgs,
    checkReproducibility,
    toRankable,
    runR0,
    runR1,
    computeMetrics,
    compareSnapshots
};
