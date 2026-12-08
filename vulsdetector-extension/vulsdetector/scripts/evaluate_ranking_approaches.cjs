'use strict';
/**
 * scripts/evaluate_ranking_approaches.cjs
 *
 * Systematic evaluation comparing:
 * 1. Current Risk Ranker (R0) vs Proximity-to-Proof Ladder (R1)
 * 2. Individual-alert ranking vs Cluster ordering
 *
 * Evaluated on the 30 real-world pilot alerts (20 development + 10 frozen validation)
 * with independent ground-truth labels.
 */

const fs = require('fs');
const path = require('path');
const { extractEnclosingFunctionSource } = require('../out/adjudication.js');
const { rankFindingsPure } = require('../out/findingRanking.js');
const { buildReportModel } = require('../out/report/reportViewModel.js');
const { applyTriage } = require('../out/report/client/filter.js');
const { compareUnresolved, unresolvedRankKey } = require('../out/unresolvedRanking.js');
const { clusterFingerprint } = require('../out/findingIdentity.js');

const root = path.resolve(__dirname, '..');
const reviewDir = path.join(root, 'evaluation', 'pilot', 'review');
const sampledDir = path.join(root, 'evaluation', 'pilot', 'sampled');
const projectsDir = path.join(root, '.vulsdetector-tmp', 'evaluation-projects');
const reviewPath = path.join(reviewDir, 'nonsealed-review.jsonl');
const frozenValidationPath = path.join(reviewDir, 'frozen-validation-labels.json');
const projects = ['assimp', 'memcached', 'libwebsockets'];

function readJson(file) {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function readJsonl(file) {
    return fs.readFileSync(file, 'utf8').split(/\r?\n/).filter(Boolean).map(JSON.parse);
}

function sourceLine(project, relativeFile, lineNumber) {
    const file = path.join(projectsDir, project, ...relativeFile.replace(/\\/g, '/').split('/'));
    const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/);
    return lines.slice(Math.max(0, lineNumber - 1), lineNumber).join('\n');
}

function functionSource(project, relativeFile, startLine, endLine) {
    const file = path.join(projectsDir, project, ...relativeFile.replace(/\\/g, '/').split('/'));
    return extractEnclosingFunctionSource(fs.readFileSync(file, 'utf8'), startLine, endLine);
}

function getGroundTruthLabels() {
    const primary = readJsonl(reviewPath)
        .filter(row => row.project === 'assimp' || row.project === 'memcached')
        .map(row => [row.anonymous_review_id, row.reviewer_decision]);
    const frozen = readJson(frozenValidationPath);
    if (frozen.status !== 'FROZEN' || frozen.project !== 'libwebsockets' || frozen.records !== 10) {
        throw new Error('Validation labels are not the expected frozen libwebsockets set.');
    }
    const validation = frozen.labels.map(row => [row.anonymous_review_id, row.ground_truth_label]);
    return new Map([...primary, ...validation]);
}

function labelToTruth(label) {
    if (label === 'true_positive') return true;
    if (label === 'false_positive' || label === 'benign') return false;
    return undefined;
}

function buildAlertDataset() {
    const truth = getGroundTruthLabels();
    const alerts = projects.flatMap(project => readJson(path.join(sampledDir, `${project}-sample.json`)).alerts);
    const runtimeFindings = alerts.map(alert => {
        const findingCode = sourceLine(alert.project, alert.file, alert.start_line);
        const enclosingCode = functionSource(alert.project, alert.file, alert.start_line, alert.end_line);
        const corroboratingEngines = alert.engines || [alert.engine];
        return {
            id: alert.anonymous_review_id,
            file: alert.file,
            startLine: alert.start_line,
            endLine: alert.end_line,
            cwe: alert.cwe,
            ruleId: alert.rule_id,
            engine: alert.engine,
            message: alert.message,
            findingCode,
            code: enclosingCode,
            corroboratingEngines,
            fingerprint: alert.anonymous_review_id
        };
    });
    const ranked = rankFindingsPure(runtimeFindings, undefined, { configuredDataModel: () => 'unknown' });
    const byId = new Map(ranked.map(f => [f.id, f]));
    const dataset = alerts.map(alert => {
        const label = truth.get(alert.anonymous_review_id);
        const assessed = byId.get(alert.anonymous_review_id);
        const features = assessed.rankingFeatures;
        const contract = assessed.evidenceContract;
        const findingCode = assessed.findingCode;
        const enclosingCode = assessed.code;
        const clusterId = clusterFingerprint({
            file: assessed.file,
            workspaceRoot: path.join(projectsDir, alert.project),
            cwe: assessed.cwe,
            ruleId: assessed.ruleId,
            engine: assessed.engine,
            startLine: assessed.startLine,
            endLine: assessed.endLine,
            findingCode,
            enclosingCode
        });
        
        assessed.clusterId = clusterId;
        const rankable = features.rankableUnresolved;
        return {
            id: assessed.id,
            project: alert.project,
            split: alert.project === 'libwebsockets' ? 'validation' : 'development',
            file: assessed.file,
            startLine: assessed.startLine,
            cwe: assessed.cwe,
            ruleId: assessed.ruleId,
            engine: assessed.engine,
            isTP: labelToTruth(label),
            label,
            score: Number(assessed.priorityScore.toFixed(4)),
            priorityScore: assessed.priorityScore,
            tier: assessed.likelihoodTier,
            contractOutcome: contract?.outcome || 'unresolved',
            condition: contract?.condition?.ifTrue || null,
            clusterId,
            rankable,
            ladderKey: unresolvedRankKey(rankable)
        };
    });
    return dataset;
}

function rankIndividualR0(alerts) {
    // Counterfactual individual ordering: production risk score without grouping.
    return [...alerts].sort((a, b) => b.priorityScore - a.priorityScore || a.id.localeCompare(b.id));
}

function rankGroupedR0(alerts) {
    const findings = alerts.map(a => ({ ...a, fingerprint: a.id, evidenceContract: { outcome: a.contractOutcome, condition: a.condition ? { ifTrue: a.condition } : undefined }, priorityScore: a.priorityScore, clusterId: a.clusterId }));
    const model = buildReportModel(findings, { unanalyzed: 0 }, 'ranking comparison');
    const rows = applyTriage(model.rows, { filter: 'all', sort: 'priority', search: '' });
    const byId = new Map(alerts.map(a => [a.id, a]));
    return rows.map(row => byId.get(row.id)).filter(Boolean);
}

function rankIndividualR1(alerts) {
    // Host ranking policy: rankFindingsPure compares the ladder first for unresolved findings.
    const queueOrder = { 'violation-supported': 4, unresolved: 3, 'analysis-unavailable': 2, 'bounded-safety-evidenced': 1 };
    return [...alerts].sort((a, b) => {
        const outcomeDelta = (queueOrder[b.contractOutcome] || 3) - (queueOrder[a.contractOutcome] || 3);
        if (outcomeDelta !== 0) return outcomeDelta;
        if ((a.contractOutcome || 'unresolved') === 'unresolved') {
            const ladder = compareUnresolved(a.rankable, b.rankable);
            if (ladder !== 0) return ladder;
        }
        return b.priorityScore - a.priorityScore;
    });
}

function rankClusterR0(alerts) {
    return rankClustersFromOrdered(rankGroupedR0(alerts), 'risk');
}

function rankClustersFromOrdered(ordered, policy) {
    const clusterMap = new Map();
    for (const a of ordered) {
        if (!clusterMap.has(a.clusterId)) {
            clusterMap.set(a.clusterId, []);
        }
        clusterMap.get(a.clusterId).push(a);
    }
    
    const clusters = Array.from(clusterMap.entries()).map(([clusterId, items]) => {
        const sortedItems = policy === 'risk' ? items : [...items].sort((a, b) => compareUnresolved(a.rankable, b.rankable) || b.priorityScore - a.priorityScore);
        return { clusterId, items: sortedItems, maxScore: Math.max(...items.map(i => i.priorityScore)), bestRankable: items[0].rankable };
    });
    // Input order already reflects the production policy and preserves cluster cohesion.
    return {
        clusters,
        flattened: clusters.flatMap(c => c.items)
    };
}

function rankClusterR1(alerts) {
    return rankClustersFromOrdered(rankIndividualR1(alerts), 'ladder');
}

function calculateMetrics(rankedList, totalTPs, isTP = item => item.isTP) {
    const cutoffs = [1, 3, 5, 10, 20];
    const metricsAtK = {};
    
    for (const k of cutoffs) {
        const slice = rankedList.slice(0, k);
        const labeled = slice.filter(item => isTP(item) !== undefined);
        const tpCount = labeled.filter(isTP).length;
        const observedK = labeled.length;
        metricsAtK[`k_${k}`] = {
            k,
            observedK,
            tpCount,
            precision: observedK > 0 ? Number((tpCount / observedK).toFixed(4)) : 0,
            recall: totalTPs > 0 ? Number((tpCount / totalTPs).toFixed(4)) : 0
        };
    }
    
    // First TP rank (1-indexed)
    const firstTPIndex = rankedList.findIndex(a => isTP(a) === true);
    const mrr = firstTPIndex >= 0 ? Number((1 / (firstTPIndex + 1)).toFixed(4)) : 0;
    
    // TP ranks
    const tpRanks = [];
    rankedList.forEach((a, idx) => {
        if (isTP(a)) tpRanks.push({ id: a.id || a.clusterId, project: a.project, cwe: a.cwe, rank: idx + 1 });
    });
    
    return {
        metricsAtK,
        mrr,
        firstTPRank: firstTPIndex >= 0 ? firstTPIndex + 1 : null,
        tpRanks
    };
}

function spearmanCorrelation(rankA, rankB) {
    const n = rankA.length;
    if (n <= 1) return 1;
    let d2Sum = 0;
    for (let i = 0; i < n; i++) {
        const d = rankA[i] - rankB[i];
        d2Sum += d * d;
    }
    return Number((1 - (6 * d2Sum) / (n * (n * n - 1))).toFixed(4));
}

function overlapPercent(listA, listB, k) {
    const observedK = Math.min(k, listA.length, listB.length);
    if (observedK === 0) return 0;
    const setA = new Set(listA.slice(0, observedK).map(x => x.id || x.clusterId));
    const setB = new Set(listB.slice(0, observedK).map(x => x.id || x.clusterId));
    let intersection = 0;
    for (const id of setA) {
        if (setB.has(id)) intersection++;
    }
    return Number(((intersection / observedK) * 100).toFixed(1));
}

function evaluate() {
    const dataset = buildAlertDataset();
    const totalAlerts = dataset.length;
    const labeled = dataset.filter(a => labelToTruth(a.label) !== undefined);
    const totalTPs = labeled.filter(a => a.isTP).length;
    const totalFPs = labeled.length - totalTPs;
    const unlabeled = totalAlerts - labeled.length;
    
    console.log(`Loaded ${totalAlerts} alerts (${totalTPs} TPs, ${totalFPs} FPs/benign).`);
    
    // Individual rankings
    const r0Indiv = rankIndividualR0(dataset);
    const r1Indiv = rankIndividualR1(dataset);
    
    // Cluster rankings
    const r0Clust = rankClusterR0(dataset);
    const r1Clust = rankClusterR1(dataset);
    
    // Correlations
    const r0IndivIndexMap = new Map(r0Indiv.map((a, i) => [a.id, i + 1]));
    const r1IndivIndexMap = new Map(r1Indiv.map((a, i) => [a.id, i + 1]));
    const r0IndivRanks = dataset.map(a => r0IndivIndexMap.get(a.id));
    const r1IndivRanks = dataset.map(a => r1IndivIndexMap.get(a.id));
    const indivSpearman = spearmanCorrelation(r0IndivRanks, r1IndivRanks);
    
    // Metrics
    const mR0Indiv = calculateMetrics(r0Indiv, totalTPs);
    const mR1Indiv = calculateMetrics(r1Indiv, totalTPs);
    const clusterTP = cluster => {
        if (!cluster.items.every(a => labelToTruth(a.label) !== undefined)) return undefined;
        return cluster.items.some(a => a.isTP);
    };
    const mR0Clust = calculateMetrics(r0Clust.clusters, r0Clust.clusters.filter(clusterTP).length, clusterTP);
    const mR1Clust = calculateMetrics(r1Clust.clusters, r1Clust.clusters.filter(clusterTP).length, clusterTP);
    
    // Split breakdowns: Development vs Validation
    const devAlerts = dataset.filter(a => a.split === 'development');
    const valAlerts = dataset.filter(a => a.split === 'validation');
    
    const devTPs = devAlerts.filter(a => a.isTP === true).length;
    const valTPs = valAlerts.filter(a => a.isTP === true).length;
    
    const mDevR0Indiv = calculateMetrics(rankIndividualR0(devAlerts), devTPs);
    const mDevR1Indiv = calculateMetrics(rankIndividualR1(devAlerts), devTPs);
    const mValR0Indiv = calculateMetrics(rankIndividualR0(valAlerts), valTPs);
    const mValR1Indiv = calculateMetrics(rankIndividualR1(valAlerts), valTPs);
    
    const summary = {
        generatedAt: new Date().toISOString(),
        dataset: {
            totalAlerts,
            totalTPs,
            totalFPs,
            unlabeled,
            splits: {
                development: { total: devAlerts.length, tps: devTPs },
                validation: { total: valAlerts.length, tps: valTPs }
            },
            totalClusters: r0Clust.clusters.length
        },
        comparisons: {
            groupedAlerts: {
                r0_ui_risk: calculateMetrics(r0Clust.flattened, totalTPs),
                r1_grouped_ladder: calculateMetrics(r1Clust.flattened, totalTPs)
            },
            individual: {
                r0_risk: mR0Indiv,
                r1_proximity_ladder: mR1Indiv,
                spearmanCorrelation: indivSpearman,
                overlapAtK: {
                    top_3: overlapPercent(r0Indiv, r1Indiv, 3),
                    top_5: overlapPercent(r0Indiv, r1Indiv, 5),
                    top_10: overlapPercent(r0Indiv, r1Indiv, 10),
                    top_20: overlapPercent(r0Indiv, r1Indiv, 20)
                }
            },
            cluster: {
                totalClusters: r0Clust.clusters.length,
                r0_cluster_risk: mR0Clust,
                r1_cluster_proximity: mR1Clust,
                overlapAtKClusters: {
                    top_3: overlapPercent(r0Clust.clusters, r1Clust.clusters, 3),
                    top_5: overlapPercent(r0Clust.clusters, r1Clust.clusters, 5),
                    top_10: overlapPercent(r0Clust.clusters, r1Clust.clusters, 10),
                    top_20: overlapPercent(r0Clust.clusters, r1Clust.clusters, 20)
                }
            },
            splitBreakdown: {
                development: {
                    r0_individual: mDevR0Indiv,
                    r1_individual: mDevR1Indiv
                },
                validation: {
                    r0_individual: mValR0Indiv,
                    r1_individual: mValR1Indiv
                }
            }
        },
        findingsComparison: dataset.map(a => ({
            id: a.id,
            project: a.project,
            split: a.split,
            cwe: a.cwe,
            isTP: a.isTP,
            score: a.score,
            r0_indiv_rank: r0IndivIndexMap.get(a.id),
            r1_indiv_rank: r1IndivIndexMap.get(a.id),
            rank_delta_r1_minus_r0: r1IndivIndexMap.get(a.id) - r0IndivIndexMap.get(a.id),
            ladderTier: a.rankable.tier,
            ladderKey: a.ladderKey
        }))
    };
    
    return summary;
}

function metricLine(label, metric) {
    const k = metric.metricsAtK.k_5;
    return `- ${label} Precision@5: ${k.precision} (${k.tpCount}/${k.observedK}), Recall@5: ${k.recall}`;
}

function generateMarkdownReport(results) {
    const ind = results.comparisons.individual;
    const cl = results.comparisons.cluster;
    const winner = ind.r0_risk.metricsAtK.k_5.precision > ind.r1_proximity_ladder.metricsAtK.k_5.precision ? 'R0' : ind.r0_risk.metricsAtK.k_5.precision < ind.r1_proximity_ladder.metricsAtK.k_5.precision ? 'R1' : 'tie';
    return `# Matched Ranking Comparison: UI Risk Policy vs Host Ladder

Generated: ${results.generatedAt || 'unknown'}

This comparison reuses production assessment/scoring. Individual R0 is a counterfactual descending priorityScore order with ID tie-breaking and no grouping. Grouped R0 uses the report UI priority policy (applyTriage). Individual R1 follows the host outcome buckets and ladder-first order for unresolved findings; grouped R1 keeps each cluster together at its first member's position. Cluster metrics count one labeled cluster at each cutoff. Unknown labels are excluded from precision denominators but retain their inspection positions. Cutoffs exceeding the population use available labeled items.

## Dataset

- Alerts: ${results.dataset.totalAlerts}; true positives: ${results.dataset.totalTPs}; false positives/benign: ${results.dataset.totalFPs}; unlabeled: ${results.dataset.unlabeled ?? 0}
- Development: ${results.dataset.splits.development.total} alerts (${results.dataset.splits.development.tps} TPs); validation: ${results.dataset.splits.validation.total} alerts (${results.dataset.splits.validation.tps} TPs)
- Clusters: ${results.dataset.totalClusters}

## Individual findings

${metricLine('R0 individual risk', ind.r0_risk)}
${metricLine('R1 host ladder', ind.r1_proximity_ladder)}
- MRR: R0 ${ind.r0_risk.mrr}; R1 ${ind.r1_proximity_ladder.mrr}; first TP rank: R0 ${ind.r0_risk.firstTPRank ?? 'none'}, R1 ${ind.r1_proximity_ladder.firstTPRank ?? 'none'}
- Spearman rank correlation: ${ind.spearmanCorrelation}; Top-5 overlap: ${ind.overlapAtK.top_5}%

## Grouped-alert ordering

${results.comparisons.groupedAlerts ? metricLine('R0 actual UI order', results.comparisons.groupedAlerts.r0_ui_risk) + '\n' + metricLine('R1 grouped host ladder', results.comparisons.groupedAlerts.r1_grouped_ladder) : 'Grouped-alert metrics unavailable.'}

## Cluster ordering

${metricLine('R0 UI risk clusters', cl.r0_cluster_risk)}
${metricLine('R1 host ladder clusters', cl.r1_cluster_proximity)}
- Top-5 cluster overlap: ${cl.overlapAtKClusters.top_5}%
- First TP cluster rank: R0 ${cl.r0_cluster_risk.firstTPRank ?? 'none'}, R1 ${cl.r1_cluster_proximity.firstTPRank ?? 'none'}; reciprocal rank: R0 ${cl.r0_cluster_risk.mrr}, R1 ${cl.r1_cluster_proximity.mrr}

## Split breakdown

${metricLine('Development R0', results.comparisons.splitBreakdown.development.r0_individual)}
${metricLine('Development R1', results.comparisons.splitBreakdown.development.r1_individual)}
${metricLine('Validation R0', results.comparisons.splitBreakdown.validation.r0_individual)}
${metricLine('Validation R1', results.comparisons.splitBreakdown.validation.r1_individual)}

## Decision

The UI default remains R0 risk ordering. On this dataset, the individual Precision@5 comparison favors ${winner}; this result is descriptive and does not authorize scaling the three-alert live pilot. Live pilot evidence must be produced through the approved VS Code SecretStorage flow.
`;
}

if (require.main === module) {
    const results = evaluate();
    const timestamp = new Date().toISOString().replace(/[-:TZ.]/g, '').slice(0, 14);
    const outDir = path.join(root, '..', '..', 'task-evidence', 'middle-pipeline', `ranking-comparison-${timestamp}`);
    fs.mkdirSync(outDir, { recursive: true });
    
    const jsonFile = path.join(outDir, 'ranking_comparison_results.json');
    fs.writeFileSync(jsonFile, JSON.stringify(results, null, 2), 'utf8');
    
    const mdFile = path.join(outDir, 'ranking_comparison_report.md');
    fs.writeFileSync(mdFile, generateMarkdownReport(results), 'utf8');
    
    console.log(`JSON written to ${jsonFile}`);
    console.log(`Markdown written to ${mdFile}`);
    
    console.log('\n=== Matched Ranking Comparison Summary ===');
    console.log(`Spearman rank correlation (individual): ${results.comparisons.individual.spearmanCorrelation}`);
    console.log(`Individual Top-5 Overlap: ${results.comparisons.individual.overlapAtK.top_5}%`);
    console.log(`Cluster Top-5 Overlap:    ${results.comparisons.cluster.overlapAtKClusters.top_5}%`);
    console.log(`\nPrecision@K Comparison (Combined N=${results.dataset.totalAlerts}, TPs=${results.dataset.totalTPs}):`);
    console.log(`  P@3:  R0(Risk)=${results.comparisons.individual.r0_risk.metricsAtK.k_3.precision} vs R1(Ladder)=${results.comparisons.individual.r1_proximity_ladder.metricsAtK.k_3.precision}`);
    console.log(`  P@5:  R0(Risk)=${results.comparisons.individual.r0_risk.metricsAtK.k_5.precision} vs R1(Ladder)=${results.comparisons.individual.r1_proximity_ladder.metricsAtK.k_5.precision}`);
    console.log(`  P@10: R0(Risk)=${results.comparisons.individual.r0_risk.metricsAtK.k_10.precision} vs R1(Ladder)=${results.comparisons.individual.r1_proximity_ladder.metricsAtK.k_10.precision}`);
    console.log(`  P@20: R0(Risk)=${results.comparisons.individual.r0_risk.metricsAtK.k_20.precision} vs R1(Ladder)=${results.comparisons.individual.r1_proximity_ladder.metricsAtK.k_20.precision}`);
    console.log(`  MRR:  R0(Risk)=${results.comparisons.individual.r0_risk.mrr} (first TP rank ${results.comparisons.individual.r0_risk.firstTPRank}) vs R1(Ladder)=${results.comparisons.individual.r1_proximity_ladder.mrr} (first TP rank ${results.comparisons.individual.r1_proximity_ladder.firstTPRank})`);
}

module.exports = {
    evaluate,
    buildAlertDataset,
    calculateMetrics,
    rankIndividualR0,
    rankGroupedR0,
    labelToTruth,
    rankIndividualR1,
    rankClusterR0,
    rankClusterR1,
    generateMarkdownReport
};
