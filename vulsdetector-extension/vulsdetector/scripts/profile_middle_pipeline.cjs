'use strict';
/**
 * scripts/profile_middle_pipeline.cjs
 *
 * Phase 2 empirical profiler for middle-pipeline unresolved alerts.
 * CLI: node scripts/profile_middle_pipeline.cjs --input=<path> --out=<path>
 */

const fs = require('fs');
const path = require('path');

function parseArgs(argv) {
    const args = {};
    for (let i = 2; i < argv.length; i++) {
        const arg = argv[i];
        if (arg.startsWith('--input=')) {
            args.input = path.resolve(arg.slice('--input='.length));
        } else if (arg.startsWith('--out=')) {
            args.out = path.resolve(arg.slice('--out='.length));
        }
    }
    return args;
}

function normalizePremise(premise) {
    if (!premise || typeof premise !== 'string') return 'empty';
    return premise
        .replace(/'[^']+'/g, "'<symbol>'")
        .replace(/\b\d+\s+bytes\b/g, '<N> bytes')
        .replace(/\b\d+\b/g, '<N>')
        .trim();
}

const FACET_ORDER = ['question', 'not-read', 'nothing-established', 'collapsed'];

function facetRank(f) {
    const i = FACET_ORDER.indexOf(f);
    return i === -1 ? FACET_ORDER.length : i;
}

function facetOf(hasCondition, band) {
    if (hasCondition) return 'question';
    switch (band) {
        case 'not-read': return 'not-read';
        case 'no-static-bound':
        case 'out-of-scope': return 'collapsed';
        default: return 'nothing-established';
    }
}

function classifyRecoverability(finding, abstentions) {
    const propertyPack = finding.propertyPack || 'unsupported';
    if (propertyPack === 'unsupported') {
        return 'unsupported_analysis';
    }

    const details = abstentions.map(a => a.detail || '');
    const bands = abstentions.map(a => a.band || '');

    if (bands.includes('out-of-scope')) {
        return 'unsupported_analysis';
    }

    if (details.some(d => d.includes('type') && d.includes('not defined in the indexed workspace') || d.includes('base object') && d.includes('not declared'))) {
        return 'unavailable_build_facts';
    }

    if (details.some(d => d.includes('pointer, so it has no intrinsic capacity') || d.includes('no array extent on the declaration') || d.includes('concrete counterexample'))) {
        return 'truly_unbounded_values';
    }

    if (details.some(d => d.includes('structured control-flow coverage') || d.includes('preprocessor-controlled path') || d.includes('non-structured control flow'))) {
        return 'unsupported_control_flow';
    }

    if (details.some(d => d.includes('decisive extent-range facts') || d.includes('decisive format-provenance facts'))) {
        return 'potentially_recoverable_from_source';
    }

    return 'unclassified';
}

function identifyConsumer(finding) {
    switch (finding.propertyPack) {
        case 'extent-range': return 'extentRangeProperty';
        case 'allocation-arithmetic': return 'allocationArithmeticProperty';
        case 'null-dereference': return 'nullDereferenceProperty';
        case 'format-provenance': return 'formatProvenanceProperty';
        case 'format-argument-type': return 'formatArgTypesProperty';
        case 'pointer-lifetime': return 'pointerLifetimeProperty';
        default: return 'unknownConsumer';
    }
}

function profileReport(inputData, inputPath) {
    if (!inputData || typeof inputData !== 'object') {
        throw new Error('Invalid input: root is not an object');
    }
    if (!Array.isArray(inputData.repositories)) {
        throw new Error('Invalid schema: missing repositories array');
    }

    let totalRepositories = inputData.repositories.length;
    let totalFindings = 0;
    let unresolvedFindings = 0;
    const distinctSites = new Set();

    const propertyPacks = {};
    const typedAbstentionBands = {
        'not-read': 0,
        'no-static-bound': 0,
        'nothing-established': 0,
        'out-of-scope': 0
    };
    const typedAbstentionReasonsTotal = {
        'not-read': 0,
        'no-static-bound': 0,
        'nothing-established': 0,
        'out-of-scope': 0
    };
    const presentationFacets = {
        question: 0,
        'not-read': 0,
        'nothing-established': 0,
        collapsed: 0
    };
    const conditionDistribution = {
        withCondition: 0,
        withoutCondition: 0
    };
    const normalizedPremises = {};
    const rawAbstentionReasons = {};
    const recoverabilityCounts = {
        missing_source: 0,
        unsupported_analysis: 0,
        unavailable_build_facts: 0,
        truly_unbounded_values: 0,
        unsupported_control_flow: 0,
        potentially_recoverable_from_source: 0,
        unclassified: 0
    };

    const candidateExamples = [];

    for (const repo of inputData.repositories) {
        const repoName = repo.name || repo.root || 'unknown_repo';
        if (!Array.isArray(repo.findings)) continue;

        for (const f of repo.findings) {
            totalFindings++;
            const outcome = f.evidenceOutcome || f.evidenceContract?.outcome;
            if (outcome !== 'unresolved') continue;
            unresolvedFindings++;

            const siteKey = `${repoName}:${f.file}:${f.startLine}:${f.endLine}:${f.cwe || f.ruleId}`;
            distinctSites.add(siteKey);

            // Property pack
            const pack = f.propertyPack || 'unsupported';
            propertyPacks[pack] = (propertyPacks[pack] || 0) + 1;

            // Condition & premise
            const hasCondition = Boolean(f.condition && (f.condition.premise || f.condition.ifTrue));
            if (hasCondition) {
                conditionDistribution.withCondition++;
                if (f.condition?.premise) {
                    const norm = normalizePremise(f.condition.premise);
                    normalizedPremises[norm] = (normalizedPremises[norm] || 0) + 1;
                }
            } else {
                conditionDistribution.withoutCondition++;
            }

            // Abstentions
            const abstentions = Array.isArray(f.abstentions) ? f.abstentions : [];
            const bandsOnFinding = new Set();
            for (const a of abstentions) {
                const band = a.band || 'nothing-established';
                if (typedAbstentionBands[band] !== undefined) {
                    bandsOnFinding.add(band);
                    typedAbstentionReasonsTotal[band]++;
                }
                const detail = a.detail || a.reason || 'unspecified';
                const key = `[${band}] ${detail}`;
                rawAbstentionReasons[key] = (rawAbstentionReasons[key] || 0) + 1;
            }
            for (const b of bandsOnFinding) {
                typedAbstentionBands[b]++;
            }

            // Presentation facet
            let bestFacet = 'nothing-established';
            let bestRank = Infinity;
            if (abstentions.length === 0) {
                bestFacet = facetOf(hasCondition, undefined);
            } else {
                for (const a of abstentions) {
                    const facet = facetOf(hasCondition, a.band);
                    const rank = facetRank(facet);
                    if (rank < bestRank) {
                        bestRank = rank;
                        bestFacet = facet;
                    }
                }
            }
            presentationFacets[bestFacet] = (presentationFacets[bestFacet] || 0) + 1;

            // Recoverability
            const recCategory = classifyRecoverability(f, abstentions);
            recoverabilityCounts[recCategory] = (recoverabilityCounts[recCategory] || 0) + 1;

            // Candidate examples (keep up to 15 representative ones)
            if (candidateExamples.length < 15 && recCategory === 'potentially_recoverable_from_source') {
                candidateExamples.push({
                    repo: repoName,
                    file: f.file,
                    startLine: f.startLine,
                    endLine: f.endLine,
                    functionName: f.functionName,
                    rootBuffer: f.rootBuffer,
                    cwe: f.cwe,
                    ruleId: f.ruleId,
                    propertyPack: pack,
                    putativeMissingFact: f.missingEvidence?.[0] || abstentions[0]?.detail || 'extent/range fact',
                    remainingBlockers: abstentions.slice(1).map(a => `[${a.band}] ${a.detail}`),
                    existingConsumer: identifyConsumer(f),
                    condition: f.condition ? { premise: f.condition.premise, ifTrue: f.condition.ifTrue } : undefined
                });
            }
        }
    }

    return {
        inputFile: inputPath,
        timestamp: new Date().toISOString(),
        totalRepositories,
        totalFindings,
        unresolvedFindings,
        distinctSitesCount: distinctSites.size,
        propertyPacks,
        typedAbstentionBands: {
            distinctFindingsByBand: typedAbstentionBands,
            totalReasonsByBand: typedAbstentionReasonsTotal
        },
        presentationFacets,
        conditionDistribution,
        topNormalizedPremises: Object.entries(normalizedPremises)
            .sort((a, b) => b[1] - a[1])
            .slice(0, 20)
            .map(([premise, count]) => ({ premise, count })),
        recoverabilityBreakdown: recoverabilityCounts,
        topRawAbstentionReasons: Object.entries(rawAbstentionReasons)
            .sort((a, b) => b[1] - a[1])
            .slice(0, 25)
            .map(([reason, count]) => ({ reason, count })),
        candidateExamples
    };
}

function run(argv) {
    const args = parseArgs(argv);
    if (!args.input || !args.out) {
        console.error('Usage: node scripts/profile_middle_pipeline.cjs --input=<input-path> --out=<comparison-path>');
        process.exit(1);
    }
    if (args.input === args.out) {
        console.error('Error: --input and --out must not point to the same file');
        process.exit(1);
    }
    if (!fs.existsSync(args.input)) {
        console.error(`Error: input file not found: ${args.input}`);
        process.exit(1);
    }

    let inputData;
    try {
        inputData = JSON.parse(fs.readFileSync(args.input, 'utf8'));
    } catch (e) {
        console.error(`Error parsing JSON from ${args.input}: ${e.message}`);
        process.exit(1);
    }

    const profilingResult = profileReport(inputData, args.input);

    let comparisonData = {};
    if (fs.existsSync(args.out)) {
        try {
            comparisonData = JSON.parse(fs.readFileSync(args.out, 'utf8'));
        } catch (e) {
            console.warn(`Warning: existing --out could not be parsed, initializing fresh object: ${e.message}`);
            comparisonData = {};
        }
    }

    // Update only profiling section, preserving existing sections
    comparisonData.profiling = profilingResult;
    if (!comparisonData.lastUpdated) {
        comparisonData.lastUpdated = new Date().toISOString();
    }

    // Atomic write
    const tempOut = `${args.out}.tmp.${Date.now()}`;
    fs.mkdirSync(path.dirname(args.out), { recursive: true });
    fs.writeFileSync(tempOut, JSON.stringify(comparisonData, null, 2), 'utf8');
    fs.renameSync(tempOut, args.out);

    console.log(`Profiling successfully written to ${args.out}`);
    console.log(`Unresolved alerts: ${profilingResult.unresolvedFindings} across ${profilingResult.distinctSitesCount} distinct sites.`);
}

if (require.main === module) {
    run(process.argv);
}

module.exports = {
    parseArgs,
    normalizePremise,
    facetOf,
    facetRank,
    classifyRecoverability,
    identifyConsumer,
    profileReport
};
