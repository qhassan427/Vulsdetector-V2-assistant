'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const root = path.resolve(__dirname, '..', '..');
const rulesPath = path.join(root, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
const adjudicationModule = require(path.join(root, 'out', 'adjudication.js'));
const evidenceContractModule = require(path.join(root, 'out', 'evidenceContract.js'));
const { lineRevision, validateSuppliedSinkAnchor } = require(path.join(root, 'out', 'sinkAnchor.js'));
const { WorkspaceContext, enclosingFunctionName } = require(path.join(root, 'out', 'workspaceContext.js'));
const { analyzeIntegerIntervals } = require(path.join(root, 'out', 'intervalAnalyzer.js'));
const { extractFindingRankingFeatures } = require(path.join(root, 'out', 'findingRanking.js'));
const { resolveResultPath } = require('./resultPaths.cjs');

const DECISIVE = new Set(['violation-supported', 'bounded-safety-evidenced']);

function writeUnits(records, workDir, { funcOf, labelOf }) {
    const units = [];
    records.forEach((record, index) => {
        const label = labelOf(record);
        const file = path.join(workDir, `${label}_${index}.c`);
        fs.writeFileSync(file, funcOf(record));
        units.push({ file: path.resolve(file), label, record, index });
    });
    return units;
}

function assertNonEmpty(findings, options = {}) {
    if (options.allowZeroFindings) {
        return;
    }
    if (!findings.length) {
        throw new Error('Job 1 produced no alerts across the corpus — the scan did not run correctly (check semgrep on the work directory).');
    }
}

function run(command, args, timeout = 240000) {
    return spawnSync(command, args, { encoding: 'utf8', timeout, maxBuffer: 256 * 1024 * 1024, shell: process.platform === 'win32' });
}

function parseSemgrepErrors(rawErrors) {
    if (!Array.isArray(rawErrors)) { return []; }
    return rawErrors.map(err => {
        const message = err.message || err.long_msg || String(err);
        const spans = err.spans || [];
        const isTotal = spans.length === 0 || /could not parse completely|fatal parse error|all rules skipped/i.test(message);
        return {
            level: err.level || 'error',
            type: err.type || 'syntax-error',
            message,
            severity: isTotal ? 'total' : 'partial',
            path: err.path || (spans[0] && spans[0].file),
            raw: err
        };
    });
}

function runJob1(workDir, units = [], options = {}) {
    const findings = [];
    const errors = [];
    const failures = [];

    const runner = options.customRunner || run;
    const result = runner('semgrep', ['--config', rulesPath, '--json', '--quiet', '--no-git-ignore', workDir], options.timeout || 240000);

    if (result.error) {
        const failure = {
            stage: 'scanner-execution',
            type: result.error.code === 'ETIMEDOUT' ? 'timeout' : 'spawn-failed',
            message: result.error.message,
            code: result.error.code
        };
        failures.push(failure);
        if (!options.allowFailure) {
            throw new Error(`Job 1 semgrep failed to run (${failure.type}): ${failure.message}`);
        }
        return { findings, errors, failures, scannerStatus: { exitCode: -1, ok: false, error: failure } };
    }

    if ((result.status !== 0 && result.status !== null) || result.signal) {
        const exitCode = result.status ?? -1;
        const failure = {
            stage: 'scanner-execution',
            type: 'exit-nonzero',
            message: result.stderr?.trim() || (result.signal ? `semgrep killed by signal ${result.signal}` : `semgrep exited with code ${exitCode}`),
            exitCode,
            signal: result.signal || undefined
        };
        failures.push(failure);
        if (!options.allowFailure) {
            if (!result.stdout || !result.stdout.trim()) {
                throw new Error(`Job 1 semgrep produced no output (exit ${exitCode}) — ${failure.message}`);
            } else {
                throw new Error(`Job 1 semgrep exited with non-zero code ${exitCode} (emitted parseable output) — ${failure.message}`);
            }
        }
        if (!result.stdout || !result.stdout.trim()) {
            return { findings, errors, failures, scannerStatus: { exitCode, ok: false, error: failure } };
        }
    }

    let parsed;
    try {
        parsed = JSON.parse(result.stdout || '');
    } catch (err) {
        const failure = {
            stage: 'scanner-parse',
            type: 'invalid-json',
            message: `JSON parse error: ${err.message}`,
            stdoutSnippet: (result.stdout || '').slice(0, 500)
        };
        failures.push(failure);
        if (!options.allowFailure) {
            throw new Error(`Job 1 semgrep produced no parseable output (exit ${result.status}) — ${err.message}`);
        }
        return { findings, errors, failures, scannerStatus: { exitCode: result.status, ok: false, error: failure } };
    }

    if (typeof parsed !== 'object' || parsed === null) {
        const failure = {
            stage: 'scanner-parse',
            type: 'invalid-schema',
            message: 'Parsed Semgrep output is not an object'
        };
        failures.push(failure);
        if (!options.allowFailure) {
            throw new Error(`Job 1 semgrep returned non-object JSON`);
        }
        return { findings, errors, failures, scannerStatus: { exitCode: result.status, ok: false, error: failure } };
    }

    if (!Array.isArray(parsed.results)) {
        const failure = {
            stage: 'scanner-parse',
            type: 'invalid-schema',
            message: 'Parsed Semgrep output is missing required "results" array'
        };
        failures.push(failure);
        if (!options.allowFailure) {
            throw new Error(`Job 1 semgrep output is missing required "results" array`);
        }
        return { findings, errors, failures, scannerStatus: { exitCode: result.status ?? 0, ok: false, error: failure } };
    }

    if (Array.isArray(parsed.errors) && parsed.errors.length > 0) {
        const parsedErrs = parseSemgrepErrors(parsed.errors);
        errors.push(...parsedErrs);
    }

    for (const item of parsed.results) {
        if (!item || typeof item !== 'object') {
            const failure = {
                stage: 'scanner-parse',
                type: 'malformed-finding',
                message: `Parsed Semgrep result finding is not an object (got ${item === null ? 'null' : typeof item})`
            };
            failures.push(failure);
            if (!options.allowFailure) {
                throw new Error(failure.message);
            }
            continue;
        }

        if (typeof item.check_id !== 'string' || !item.check_id.trim() ||
            typeof item.path !== 'string' || !item.path.trim() ||
            !item.start || !Number.isInteger(item.start.line) || item.start.line < 1 ||
            !item.end || !Number.isInteger(item.end.line) || item.end.line < item.start.line) {
            const failure = {
                stage: 'scanner-parse',
                type: 'malformed-finding',
                message: `Parsed Semgrep result finding is malformed or missing required keys (check_id, path, start.line, end.line)`
            };
            failures.push(failure);
            if (!options.allowFailure) {
                throw new Error(failure.message);
            }
            continue;
        }

        const startColumn = Number.isInteger(item.start?.col) && item.start.col >= 1 ? item.start.col : undefined;
        const endColumn = Number.isInteger(item.end?.col) && item.end.col >= 1 ? item.end.col : undefined;
        const rawLines = typeof item.extra?.lines === 'string' && !/^requires login$/i.test(item.extra.lines.trim()) && item.extra.lines.trim()
            ? item.extra.lines.replace(/\r\n?/g, '\n')
            : undefined;
        findings.push({
            engine: 'semgrep',
            ruleId: item.check_id,
            cwe: (item.extra?.metadata?.cwe && [].concat(item.extra.metadata.cwe)[0] || '').match(/CWE-\d+/)?.[0] || 'CWE-000',
            file: path.resolve(item.path),
            startLine: item.start.line,
            endLine: item.end.line,
            ...(startColumn !== undefined ? { startColumn, coordinateUnit: 'unicodeCodePoints' } : {}),
            ...(endColumn !== undefined ? { endColumn } : {}),
            ...(rawLines !== undefined ? { scannerSnippet: rawLines } : {}),
            message: item.extra?.message || '',
            raw: item
        });
    }

    for (const unit of units) {
        try {
            const content = fs.readFileSync(unit.file, 'utf8');
            for (const f of analyzeIntegerIntervals(unit.file, content)) {
                findings.push({ ...f, file: path.resolve(f.file || unit.file) });
            }
        } catch (err) {
            errors.push({
                level: 'warning',
                type: 'interval-analysis-error',
                message: err.message,
                path: unit.file
            });
        }
    }

    if (!options.allowZeroFindings && !options.allowFailure) {
        assertNonEmpty(findings, options);
    }

    return {
        findings,
        errors,
        failures,
        scannerStatus: { exitCode: result.status ?? 0, ok: failures.length === 0 }
    };
}

function renderEvidence(facts) {
    return (facts || []).map((f, i) => {
        const loc = f.range ? `${path.basename(f.range.file || '')}:${f.range.startLine ?? ''}` : '';
        return `E${i + 1}: ${f.statement}${loc ? ` (${loc})` : ''}`;
    });
}

function adjudicateCorpus(findings, byFile, options = {}) {
    const { metaOf = (u => u.record), statementHit = null, rankingFeatureExtractor } = options;
    const statsByLabel = {};
    const candidates = [];
    const alerts = [];
    const failures = [];
    const exclusions = [];

    const emittedFindings = findings.length;
    let analyzedFindings = 0;
    let failedFindings = 0;
    let excludedFindings = 0;

    for (const finding of findings) {
        const resolvedPath = path.resolve(finding.file);
        const unit = byFile.get(resolvedPath);
        if (!unit) {
            failedFindings++;
            failures.push({
                stage: 'unit-mapping',
                finding: {
                    engine: finding.engine,
                    ruleId: finding.ruleId,
                    cwe: finding.cwe,
                    file: finding.file,
                    startLine: finding.startLine,
                    endLine: finding.endLine
                },
                reason: `Finding file ${finding.file} could not be mapped to any known unit`
            });
            continue;
        }

        let source, lines, fc, findingCode;
        try {
            source = fs.readFileSync(unit.file, 'utf8');
            lines = source.split(/\r?\n/);
            fc = adjudicationModule.extractEnclosingFunctionContext(source, finding.startLine, finding.endLine);
            findingCode = lines.slice(Math.max(0, finding.startLine - 1), finding.endLine).join('\n');
        } catch (err) {
            failedFindings++;
            failures.push({
                stage: 'source-reading',
                finding: {
                    engine: finding.engine,
                    ruleId: finding.ruleId,
                    cwe: finding.cwe,
                    file: finding.file,
                    startLine: finding.startLine,
                    endLine: finding.endLine
                },
                unit: { file: unit.file, label: unit.label, index: unit.index },
                reason: `Failed reading source or extracting function context: ${err.message}`
            });
            continue;
        }

        const context = new WorkspaceContext();
        try {
            context.build([{ file: path.basename(unit.file), source }]);
        } catch { /* best-effort context build */ }

        const scope = enclosingFunctionName(fc.source);
        const resolvedCapacities = context.isReady ? context.capacityFactsForSink(findingCode, scope) : [];
        const rawRevision = lineRevision(findingCode);
        const baseAlert = {
            engine: finding.engine, ruleId: finding.ruleId, cwe: finding.cwe,
            file: unit.file, startLine: finding.startLine, endLine: finding.endLine,
            ...(finding.startColumn !== undefined ? { startColumn: finding.startColumn } : {}),
            ...(finding.endColumn !== undefined ? { endColumn: finding.endColumn } : {}),
            ...(finding.coordinateUnit ? { coordinateUnit: finding.coordinateUnit } : {}),
            ...(finding.scannerSnippet !== undefined ? { scannerSnippet: finding.scannerSnippet } : {}),
            sourceRevision: finding.sourceRevision || rawRevision,
            currentRevision: rawRevision,
            message: finding.message || '', code: fc.source, codeStartLine: fc.startLine,
            findingCode, resolvedCapacities
        };
        const sinkAnchor = validateSuppliedSinkAnchor(baseAlert);
        const alert = { ...baseAlert, sinkAnchor };

        let contract;
        try {
            contract = (options.buildContract || evidenceContractModule.buildVulnerabilityEvidenceContract)(alert, context.isReady ? context : undefined);
        } catch (err) {
            failedFindings++;
            failures.push({
                stage: 'contract-computation',
                finding: {
                    engine: finding.engine,
                    ruleId: finding.ruleId,
                    cwe: finding.cwe,
                    file: finding.file,
                    startLine: finding.startLine,
                    endLine: finding.endLine
                },
                unit: { file: unit.file, label: unit.label, index: unit.index },
                reason: `Contract computation threw: ${err.message}`
            });
            continue;
        }

        let adjudication;
        try {
            adjudication = (options.adjudicateAlert || adjudicationModule.adjudicateAlert)(alert);
        } catch (err) {
            failedFindings++;
            failures.push({
                stage: 'adjudication-computation',
                finding: {
                    engine: finding.engine,
                    ruleId: finding.ruleId,
                    cwe: finding.cwe,
                    file: finding.file,
                    startLine: finding.startLine,
                    endLine: finding.endLine
                },
                unit: { file: unit.file, label: unit.label, index: unit.index },
                reason: `Adjudication threw: ${err.message}`
            });
            continue;
        }

        analyzedFindings++;

        const bucket = statsByLabel[unit.label] || (statsByLabel[unit.label] = { alerts: 0, violation: 0, safety: 0, unresolved: 0 });
        bucket.alerts++;
        if (contract.outcome === 'violation-supported') { bucket.violation++; }
        else if (contract.outcome === 'bounded-safety-evidenced') { bucket.safety++; }
        else { bucket.unresolved++; }

        const meta = metaOf(unit);
        const labelledCwe = Array.isArray(meta.cwe) ? meta.cwe.join(',') : (meta.cwe || '');
        const hit = typeof statementHit === 'function' ? statementHit(finding, unit) : null;

        let rankingFeatures;
        let priorityScore = adjudication.score;
        let engineAgreement = adjudication.packet?.engineAgreement ?? (finding.corroboratingEngines?.length || 1);

        if (typeof extractFindingRankingFeatures === 'function') {
            try {
                rankingFeatures = extractFindingRankingFeatures({
                    cwe: finding.cwe,
                    ruleId: finding.ruleId,
                    engine: finding.engine,
                    findingCode,
                    code: fc.source,
                    file: unit.file,
                    startLine: finding.startLine,
                    endLine: finding.endLine,
                    corroboratingEngines: finding.corroboratingEngines
                }, adjudication, contract);
                priorityScore = rankingFeatures.priorityScore;
                engineAgreement = rankingFeatures.engineAgreement;
            } catch { /* fallback */ }
        }

        if (typeof rankingFeatureExtractor === 'function') {
            try {
                const custom = rankingFeatureExtractor(finding, contract, adjudication);
                if (custom && typeof custom.priorityScore === 'number') {
                    priorityScore = custom.priorityScore;
                }
                if (custom) {
                    rankingFeatures = Object.assign({}, rankingFeatures, custom);
                }
            } catch { /* fallback to default */ }
        }

        alerts.push({
            alertId: `${unit.label}_${unit.index}:${finding.ruleId}@${finding.startLine}`,
            label: unit.label, cwe: finding.cwe, labelledCwe,
            ruleId: finding.ruleId, engine: finding.engine, message: finding.message || '',
            startLine: finding.startLine, endLine: finding.endLine,
            findingCode, focusedCode: fc.source, soundOutcome: contract.outcome,
            summary: contract.summary, contractEvidence: renderEvidence(contract.facts),
            pendingCondition: contract.condition ? contract.condition.premise : undefined,
            project: meta.project, cve: meta.cve, commitUrl: meta.commit_url || meta.commitUrl,
            statementHit: hit,
            likelihoodTier: adjudication.tier,
            priorityScore,
            rankingFeatures,
            engineAgreement,
            conditionIfTrue: contract.condition ? contract.condition.ifTrue : undefined,
            establishedFactCount: Array.isArray(contract.facts) ? contract.facts.length : 0,
            missingEvidence: contract.missingEvidence || []
        });

        if (unit.label === 'vulnerable' && contract.outcome === 'bounded-safety-evidenced') {
            candidates.push({
                project: meta.project, cve: meta.cve, cwe: labelledCwe, alertCwe: finding.cwe,
                rule: finding.ruleId, line: finding.startLine,
                sink: (lines[finding.startLine - 1] || '').trim().slice(0, 120),
                summary: contract.summary, commitUrl: meta.commit_url || meta.commitUrl,
                commitId: meta.commit_id
            });
        }
    }

    if (emittedFindings !== (analyzedFindings + failedFindings + excludedFindings)) {
        throw new Error(`Accounting conservation violated: emitted (${emittedFindings}) != analyzed (${analyzedFindings}) + failed (${failedFindings}) + excluded (${excludedFindings})`);
    }

    const primaryMetricsValid = failedFindings === 0 && failures.length === 0;

    return {
        statsByLabel,
        candidates,
        alerts,
        failures,
        exclusions,
        accounting: {
            emittedFindings,
            analyzedFindings,
            failedFindings,
            excludedFindings
        },
        primaryMetricsValid
    };
}

module.exports = {
    writeUnits,
    assertNonEmpty,
    runJob1,
    adjudicateCorpus,
    parseSemgrepErrors,
    DECISIVE,
    rulesPath,
    mkWorkDir: () => fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-audit-'))
};
