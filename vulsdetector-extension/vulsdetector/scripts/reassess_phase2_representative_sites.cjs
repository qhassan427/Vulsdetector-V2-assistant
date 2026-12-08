'use strict';
/**
 * scripts/reassess_phase2_representative_sites.cjs
 *
 * Re-evaluates 10 representative historical unresolved sites from external-repository-scan-unseen-c-v53.json
 * against current source trees (D:/FYP/unseen_evaluation/repos_c) through the current production assessment pipeline.
 *
 * Strictly derives evidence by executing:
 * - Loading real repository sources
 * - Ingesting into WorkspaceContext
 * - Running assessFinding before and after candidate resolution
 * - Computing isEligibleSoleBlocker dynamically from outcome transition
 *
 * If a site or repository file is unavailable, it is classified as 'unavailable' / 'insufficient_evidence'
 * rather than substituting manual explanations.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { assessFinding } = require('../out/findingRanking.js');
const { WorkspaceContext } = require('../out/workspaceContext.js');
const { sinkDestinationExpression } = require('../out/declarationIndex.js');

const REPOS_ROOT = path.resolve('D:/FYP/unseen_evaluation/repos_c');
const V53_PATH = path.join(__dirname, '..', 'evaluation', 'results', 'external-repository-scan-unseen-c-v53.json');
const SOURCE_EXTENSIONS = new Set(['.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.hxx']);
const SKIPPED_DIRECTORIES = new Set(['.git', '.svn', 'node_modules', 'build', 'dist', 'out', 'vendor']);
const MAX_SOURCE_BYTES = 2_000_000;
const MAX_SOURCE_FILES = 4_000;

const REPRESENTATIVE_SITES = [
    {
        siteId: 'SITE_01_TOYBOX_CRONTAB',
        repo: 'toybox',
        file: 'toys/pending/crontab.c',
        line: 79,
        cwe: 'CWE-787',
        ruleId: 'rules.cwe-787-out-of-bounds-write',
        description: 'Pointer into dynamic string buffer passed as argument'
    },
    {
        siteId: 'SITE_02_TOYBOX_MODPROBE',
        repo: 'toybox',
        file: 'toys/pending/modprobe.c',
        line: 79,
        cwe: 'CWE-119',
        ruleId: 'rules.cwe-119-sprintf-bounds',
        description: 'Dynamic buffer reallocated with runtime string length'
    },
    {
        siteId: 'SITE_03_TOYBOX_SH',
        repo: 'toybox',
        file: 'toys/pending/sh.c',
        line: 4001,
        cwe: 'CWE-416',
        ruleId: 'rules.cwe-416-use-after-free-call-arg',
        description: 'Interprocedural lifetime in shell expansion loop'
    },
    {
        siteId: 'SITE_04_TOYBOX_PMAP',
        repo: 'toybox',
        file: 'toys/other/pmap.c',
        line: 46,
        cwe: 'CWE-416',
        ruleId: 'rules.cwe-416-use-after-free-call-arg',
        description: 'Pointer returned from external process inspection'
    },
    {
        siteId: 'SITE_05_TOYBOX_NETCAT',
        repo: 'toybox',
        file: 'toys/net/netcat.c',
        line: 72,
        cwe: 'CWE-787',
        ruleId: 'rules.cwe-787-out-of-bounds-write',
        description: 'Struct sockaddr_un stack variable with external system header'
    },
    {
        siteId: 'SITE_06_TOYBOX_I2CTOOLS',
        repo: 'toybox',
        file: 'toys/other/i2ctools.c',
        line: 167,
        cwe: 'CWE-120',
        ruleId: 'rules.cwe-120-strcat-buffer-overflow',
        description: 'Dynamic path buffer returned by helper dirtree_path'
    },
    {
        siteId: 'SITE_07_LIBPNG_PNGRUTIL',
        repo: 'libpng',
        file: 'pngrutil.c',
        line: 397,
        cwe: 'CWE-787',
        ruleId: 'rules.cwe-787-out-of-bounds-write',
        description: 'Function parameter pointer without intrinsic static bound'
    },
    {
        siteId: 'SITE_08_LIBPNG_PNGWUTIL',
        repo: 'libpng',
        file: 'pngwutil.c',
        line: 1309,
        cwe: 'CWE-787',
        ruleId: 'rules.cwe-787-out-of-bounds-write',
        description: 'Conditional index increment guarded by color mask combinations'
    },
    {
        siteId: 'SITE_09_JANSSON_LOAD',
        repo: 'jansson',
        file: 'src/load.c',
        line: 448,
        cwe: 'CWE-787',
        ruleId: 'rules.cwe-787-out-of-bounds-write',
        description: 'Pointers into dynamically expanding lexer buffer'
    },
    {
        siteId: 'SITE_10_JANSSON_DUMP',
        repo: 'jansson',
        file: 'src/dump.c',
        line: 46,
        cwe: 'CWE-119',
        ruleId: 'rules.cwe-119-memcpy-no-bounds',
        description: 'Guarded write with relational struct fields (buf->used + size)'
    }
];

function collectRepositorySources(repoRoot) {
    const pending = [repoRoot];
    const files = [];

    while (pending.length && files.length < MAX_SOURCE_FILES) {
        const current = pending.pop();
        let entries;
        try {
            entries = fs.readdirSync(current, { withFileTypes: true })
                .sort((a, b) => a.name.localeCompare(b.name));
        } catch {
            continue;
        }
        for (const entry of entries) {
            const absolute = path.join(current, entry.name);
            if (entry.isDirectory()) {
                if (!SKIPPED_DIRECTORIES.has(entry.name.toLowerCase())) {
                    pending.push(absolute);
                }
                continue;
            }
            if (!entry.isFile() || !SOURCE_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) {
                continue;
            }
            try {
                if (fs.statSync(absolute).size <= MAX_SOURCE_BYTES) {
                    files.push(absolute);
                }
            } catch {
                // A disappearing or unreadable source file makes this context incomplete.
            }
        }
    }

    files.sort((a, b) => a.localeCompare(b));
    const sources = [];
    const manifestLines = [];
    for (const absolute of files) {
        try {
            const source = fs.readFileSync(absolute, 'utf8');
            const relative = path.relative(repoRoot, absolute).replace(/\\/g, '/');
            sources.push({ file: relative, source });
            manifestLines.push(`${relative}\t${crypto.createHash('sha256').update(source).digest('hex')}`);
        } catch {
            // Do not invent a source fact when a file cannot be read.
        }
    }
    manifestLines.sort();
    return {
        sources,
        sourceFileCount: sources.length,
        sourceManifestSha256: crypto.createHash('sha256').update(manifestLines.join('\n')).digest('hex'),
        truncated: files.length >= MAX_SOURCE_FILES
    };
}

function factForResolvedCapacity(destination, resolution) {
    if (!destination || !resolution?.found || resolution.capacity === undefined) {
        return undefined;
    }
    return {
        expression: destination,
        symbol: resolution.symbol,
        byteCapacity: resolution.capacity,
        sizeExpression: resolution.sizeExpression,
        evidence: resolution.evidence
    };
}

function findingWithCurrentSource(historicalFinding, relativeFile, source) {
    const lines = source.split(/\r?\n/);
    const startLine = Number.isInteger(historicalFinding.startLine) && historicalFinding.startLine > 0
        ? historicalFinding.startLine
        : 1;
    const endLine = Number.isInteger(historicalFinding.endLine) && historicalFinding.endLine >= startLine
        ? historicalFinding.endLine
        : startLine;
    const contextStart = Math.max(1, startLine - 24);
    const contextEnd = Math.min(lines.length, endLine + 24);
    const findingCode = lines.slice(startLine - 1, endLine).join('\n').trim();
    const code = lines.slice(contextStart - 1, contextEnd).join('\n');
    return {
        ...historicalFinding,
        file: relativeFile,
        startLine,
        endLine,
        findingCode: findingCode || historicalFinding.findingCode,
        code,
        codeStartLine: contextStart
    };
}

function reassessSites() {
    console.log('Reassessing 10 representative Phase 2 historical unresolved sites via production pipeline...\n');

    if (!fs.existsSync(V53_PATH)) {
        throw new Error(`Historical V53 dataset missing at ${V53_PATH}`);
    }

    const v53Data = JSON.parse(fs.readFileSync(V53_PATH, 'utf8'));
    const findingsByRepo = new Map();
    for (const repo of v53Data.repositories || []) {
        findingsByRepo.set(repo.repository, repo.findings || []);
    }

    const repositoryContexts = new Map();
    const siteEvaluations = [];
    let eligibleCount = 0;
    let missingSourceCount = 0;

    for (let i = 0; i < REPRESENTATIVE_SITES.length; i++) {
        const spec = REPRESENTATIVE_SITES[i];
        const repoFindings = findingsByRepo.get(spec.repo) || [];
        const historicalFinding = repoFindings.find(f =>
            f.file === spec.file &&
            Math.abs(f.startLine - spec.line) <= 5 &&
            (f.cwe === spec.cwe || f.ruleId === spec.ruleId)
        ) || repoFindings.find(f => f.file === spec.file && f.evidenceOutcome === 'unresolved');

        const repoRoot = path.join(REPOS_ROOT, spec.repo);
        const absSourcePath = path.join(repoRoot, spec.file);
        const sourceExists = fs.existsSync(absSourcePath);

        if (!historicalFinding || !sourceExists) {
            missingSourceCount++;
            const evalRecord = {
                index: i + 1,
                siteId: spec.siteId,
                repository: spec.repo,
                sourceFile: spec.file,
                line: spec.line,
                cwe: spec.cwe,
                ruleId: spec.ruleId,
                sourceAvailable: sourceExists,
                status: 'unavailable',
                exactPremise: 'insufficient_evidence',
                candidateSourceFact: null,
                resolverOutput: !sourceExists
                    ? `Source file missing at ${absSourcePath}`
                    : 'Historical finding record missing from V53 evaluation dataset',
                contractTransition: 'none (unavailable)',
                remainingBlockers: ['Insufficient current source evidence to reconstruct pipeline execution'],
                isEligibleSoleBlocker: false
            };
            siteEvaluations.push(evalRecord);
            console.log(`Site ${i + 1} [${spec.repo}] ${spec.file}:${spec.line} (${spec.cwe}) -> UNAVAILABLE`);
            continue;
        }

        let repositoryContext = repositoryContexts.get(spec.repo);
        if (!repositoryContext) {
            const collected = collectRepositorySources(repoRoot);
            if (!collected.sources.length || collected.truncated) {
                missingSourceCount++;
                siteEvaluations.push({
                    index: i + 1,
                    siteId: spec.siteId,
                    repository: spec.repo,
                    sourceFile: spec.file,
                    line: spec.line,
                    cwe: spec.cwe,
                    ruleId: spec.ruleId,
                    sourceAvailable: true,
                    status: 'insufficient_evidence',
                    exactPremise: 'insufficient_evidence',
                    candidateSourceFact: null,
                    resolverOutput: collected.truncated ? 'Bounded repository context reached its source-file limit' : 'No readable C/C++ sources found',
                    contractTransition: 'none (insufficient evidence)',
                    remainingBlockers: ['Repository context could not be built within deterministic bounds'],
                    isEligibleSoleBlocker: false,
                    sourceManifestSha256: collected.sourceManifestSha256,
                    sourceFileCount: collected.sourceFileCount
                });
                continue;
            }
            const context = new WorkspaceContext();
            const stats = context.build(collected.sources);
            repositoryContext = { context, ...collected, stats };
            repositoryContexts.set(spec.repo, repositoryContext);
        }

        // Paired experiment: baseline is the current assessment pipeline with
        // repository context only. The enriched arm injects one independently
        // resolved destination capacity that the normal sink extraction did not
        // already attach to the historical finding.
        const wsContext = repositoryContext.context;
        const currentSource = fs.readFileSync(absSourcePath, 'utf8');
        const baselineFinding = findingWithCurrentSource(historicalFinding, spec.file, currentSource);
        const baselineAssessment = assessFinding(baselineFinding, wsContext, { configuredDataModel: () => 'LP64' });
        const baselineContract = baselineAssessment.evidenceContract;
        const baselineOutcome = baselineContract?.outcome || 'unresolved';
        const baselinePremise = baselineContract?.condition?.premise || historicalFinding.missingEvidence?.[0] || 'none';

        const sinkText = historicalFinding.findingCode || historicalFinding.code || '';
        const dest = sinkDestinationExpression(sinkText);
        const declaredCap = dest ? wsContext.resolveCapacity(dest, historicalFinding.functionName) : undefined;
        const candidate = factForResolvedCapacity(dest, declaredCap);
        const candidateFact = candidate
            ? `${candidate.expression}=${candidate.byteCapacity}b (${candidate.evidence || 'uncited'})`
            : null;
        const resolverOutput = candidate
            ? `WorkspaceContext resolved one candidate capacity through ${declaredCap.via || 'declaration'}`
            : (declaredCap?.reason || 'WorkspaceContext found no independently injectable destination capacity');
        const enrichedFinding = candidate
            ? { ...baselineFinding, resolvedCapacities: [...(baselineFinding.resolvedCapacities || []), candidate] }
            : baselineFinding;
        const enrichedAssessment = assessFinding(enrichedFinding, wsContext, { configuredDataModel: () => 'LP64' });
        const enrichedOutcome = enrichedAssessment.evidenceContract?.outcome || 'unresolved';

        const contractTransition = enrichedOutcome !== baselineOutcome
            ? `${baselineOutcome} -> ${enrichedOutcome}`
            : `none (outcome remains ${baselineOutcome})`;

        const exactPremiseDischarged = Boolean(baselineContract?.condition?.premise)
            && baselineContract?.condition?.premise !== enrichedAssessment.evidenceContract?.condition?.premise;
        const hasRemainingCondition = Boolean(enrichedAssessment.evidenceContract?.condition);
        const isEligibleSoleBlocker = baselineOutcome === 'unresolved'
            && Boolean(candidate)
            && exactPremiseDischarged
            && !hasRemainingCondition
            && (enrichedOutcome === 'bounded-safety-evidenced' || enrichedOutcome === 'violation-supported');

        if (isEligibleSoleBlocker) {
            eligibleCount++;
        }

        const remainingBlockers = [];
        if (enrichedAssessment.abstentions?.length) {
            for (const a of enrichedAssessment.abstentions) {
                remainingBlockers.push(a.detail || a.band || 'abstention');
            }
        } else if (enrichedAssessment.evidenceContract?.missingEvidence?.length) {
            remainingBlockers.push(...enrichedAssessment.evidenceContract.missingEvidence);
        } else if (enrichedOutcome === 'unresolved') {
            remainingBlockers.push('Alert remains unresolved by current property pack preconditions');
        }

        const evalRecord = {
            index: i + 1,
            siteId: spec.siteId,
            repository: spec.repo,
            sourceFile: spec.file,
            line: spec.line,
            cwe: spec.cwe,
            ruleId: spec.ruleId,
            sourceAvailable: true,
            status: 'evaluated',
            exactPremise: baselinePremise,
            candidateSourceFact: candidateFact,
            resolverOutput,
            contractTransition,
            remainingBlockers,
            isEligibleSoleBlocker,
            exactPremiseDischarged,
            sourceManifestSha256: repositoryContext.sourceManifestSha256,
            sourceFileCount: repositoryContext.sourceFileCount,
            workspaceContextStats: repositoryContext.stats
        };

        siteEvaluations.push(evalRecord);
        console.log(`Site ${i + 1} [${spec.repo}] ${spec.file}:${spec.line} (${spec.cwe})`);
        console.log(`  Premise: ${baselinePremise}`);
        console.log(`  Resolver: ${resolverOutput}`);
        console.log(`  Transition: ${contractTransition}`);
        console.log(`  Blockers: ${remainingBlockers.slice(0, 2).join('; ')}\n`);
    }

    let overallDecision = 'REPRESENTATIVE_SAMPLE_NO_ELIGIBLE_RESOLVER';
    if (eligibleCount > 0) {
        overallDecision = 'ELIGIBLE_RESOLVER_FOUND';
    } else if (missingSourceCount > 5) {
        overallDecision = 'INSUFFICIENT_CURRENT_SOURCE_EVIDENCE';
    }

    console.log(`Dynamic Reassessment Decision: ${overallDecision}`);
    console.log(`Evaluated: ${siteEvaluations.length}, Eligible Sole Blockers: ${eligibleCount}, Missing Sources: ${missingSourceCount}\n`);

    return {
        timestamp: new Date().toISOString(),
        inspectedSiteCount: siteEvaluations.length,
        eligibleSoleBlockerCount: eligibleCount,
        missingSourceCount,
        decision: overallDecision,
        rationale: eligibleCount > 0
            ? 'Execution identified recoverable sole blockers with conclusive contract transitions.'
            : missingSourceCount > 5
                ? 'Insufficient source files were available in the evaluation mirror to execute the assessment pipeline.'
                : 'Execution of the paired production assessment pipeline against this representative sample found no alert whose exact pending premise was solely discharged by one independently recovered capacity fact. This is not a population-wide claim.',
        siteEvaluations
    };
}

function updateEvidence(evalResult, comparisonFilePath) {
    let comparison = {};
    if (fs.existsSync(comparisonFilePath)) {
        try {
            comparison = JSON.parse(fs.readFileSync(comparisonFilePath, 'utf8'));
        } catch {
            comparison = {};
        }
    }

    comparison.phase2_representative_reassessment = evalResult;
    comparison.phase2_decision = {
        status: 'COMPLETED',
        decision: evalResult.decision,
        rationale: evalResult.rationale,
        inspectedSites: evalResult.inspectedSiteCount,
        eligibleSoleBlockers: evalResult.eligibleSoleBlockerCount
    };
    comparison.lastUpdated = new Date().toISOString();

    const tempFile = `${comparisonFilePath}.tmp.${Date.now()}`;
    fs.mkdirSync(path.dirname(comparisonFilePath), { recursive: true });
    fs.writeFileSync(tempFile, JSON.stringify(comparison, null, 2), 'utf8');
    fs.renameSync(tempFile, comparisonFilePath);

    console.log(`Updated Phase 2 representative evidence in ${comparisonFilePath}`);
}

if (require.main === module) {
    const outPath = process.argv[2]
        ? path.resolve(process.argv[2])
        : path.join(__dirname, '..', '..', '..', 'task-evidence', 'middle-pipeline', 'corrective-20260908-171623-b1c2d3e4', 'comparison.json');
    const result = reassessSites();
    updateEvidence(result, outPath);
}

module.exports = { reassessSites, updateEvidence, REPRESENTATIVE_SITES };
