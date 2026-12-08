'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawnSync } = require('child_process');
const { sarifUriToPath, extractPathFromResult, matchesAlert } = require('./lib/codeqlPathCoverage.cjs');
const { loadUndecidedAlerts, groupIntoTestcases } = require('./lib/julietTestcaseGroups.cjs');

const projectRoot = path.resolve(__dirname, '..');

function argValue(flag, fallback) {
    const prefix = `--${flag}=`;
    const found = process.argv.find(a => a.startsWith(prefix));
    return found ? found.slice(prefix.length) : fallback;
}

const evidencePath = path.resolve(projectRoot, argValue('evidence', path.join('evaluation', 'results', 'juliet-static-tools.json')));
const corpusRoot = path.resolve(projectRoot, argValue('corpus', path.join('.vulsdetector-tmp', 'juliet-cpp-1.3')));
// NOT 'codeql-path-coverage-spike': that stem belongs to the merged report,
// which carries provenance and caveats this driver does not produce. Defaulting
// here would let a bare re-run silently replace the caveated artifact with an
// uncaveated one that looks just as authoritative. Callers name their own stem;
// the merge owns the published name.
const outStem = argValue('out', 'codeql-path-coverage-spike-run');
const limitArg = argValue('limit', '');
const limit = limitArg ? Number(limitArg) : Infinity;

const CODEQL_COMMAND = process.env.VULSDETECTOR_CODEQL_COMMAND || 'codeql';
const GCC_COMMAND = process.env.VULSDETECTOR_CC_COMMAND || 'gcc';
// Matches the "standard" profile's primary suite from
// resolveCodeQLQuerySelection in src/extension.ts. The project's custom
// query pack is intentionally excluded — see Global Constraints.
// The standard suite alone is NOT what the product runs. resolveCodeQLQuerySelection
// in src/extension.ts pairs it with the custom pack's suite whenever
// enableCustomCodeQLQueries is on, which is the default. Measuring the standard
// suite by itself therefore measures less than the shipping configuration.
// --suite accepts a comma-separated list so a sweep can cover both.
const DEFAULT_QUERY_SUITE = 'codeql/cpp-queries:codeql-suites/cpp-security-extended.qls';
const QUERY_SUITES = argValue('suite', DEFAULT_QUERY_SUITE).split(',').map(s => s.trim()).filter(Boolean);
if (!QUERY_SUITES.length) { throw new Error('--suite was given but resolved to no suites'); }
// Kept for the report's single-valued querySuite field and prose.
const QUERY_SUITE = QUERY_SUITES.join(' + ');
const LINE_TOLERANCE = 3;
const DB_CREATE_TIMEOUT_MS = 180000;
const DB_ANALYZE_TIMEOUT_MS = 300000;

// Overridable because a second sweep (e.g. a different --suite) writes its
// SARIFs to the same slugs and would otherwise destroy the previous sweep's
// evidence in place — evidence that codeql_path_witnesses.cjs still needs.
const scratchRoot = path.resolve(projectRoot, argValue('scratch', path.join('.vulsdetector-tmp', 'codeql-path-coverage-spike')));
fs.mkdirSync(scratchRoot, { recursive: true });

function slugForGroup(group) {
    const baseSource = group.sourceFiles.find(f => !f.endsWith(path.join('testcasesupport', 'io.c'))) || group.sourceFiles[0];
    const base = path.basename(baseSource, '.c').replace(/[^a-z0-9_-]/gi, '_').slice(0, 60);
    const hash = crypto.createHash('sha1').update(group.id).digest('hex').slice(0, 10);
    return `${base}-${hash}`;
}

function buildDatabase(group, slug) {
    const scratchDir = path.join(scratchRoot, slug);
    fs.mkdirSync(scratchDir, { recursive: true });
    const dbPath = path.join(scratchDir, 'db');

    const includeDirs = [...new Set(group.sourceFiles.map(f => path.dirname(f)))];
    const includeArgs = includeDirs.map(d => `-I "${d}"`).join(' ');
    const compileParts = group.sourceFiles.map((file, i) => {
        const obj = path.join(scratchDir, `obj-${i}.o`);
        return `"${GCC_COMMAND}" -std=c11 ${includeArgs} -c "${file}" -o "${obj}"`;
    });
    const buildCommand = compileParts.join(' && ');

    const args = [
        'database', 'create', dbPath,
        '--language=cpp',
        `--command=${buildCommand}`,
        `--source-root=${corpusRoot}`,
        '--overwrite'
    ];
    const result = spawnSync(CODEQL_COMMAND, args, {
        encoding: 'utf8',
        timeout: DB_CREATE_TIMEOUT_MS,
        maxBuffer: 20 * 1024 * 1024,
        windowsHide: true
    });
    if (result.status !== 0 || !fs.existsSync(dbPath)) {
        return { ok: false, dbPath, reason: (result.stderr || result.error?.message || 'unknown build failure').slice(0, 500) };
    }
    return { ok: true, dbPath };
}

function analyzeDatabase(dbPath, slug) {
    const sarifPath = path.join(scratchRoot, slug, 'results.sarif');
    const args = ['database', 'analyze', dbPath, '--format=sarif-latest', `--output=${sarifPath}`, ...QUERY_SUITES];
    const result = spawnSync(CODEQL_COMMAND, args, {
        encoding: 'utf8',
        timeout: DB_ANALYZE_TIMEOUT_MS,
        maxBuffer: 20 * 1024 * 1024,
        windowsHide: true
    });
    if (result.status !== 0 || !fs.existsSync(sarifPath)) {
        return { ok: false, reason: (result.stderr || result.error?.message || 'unknown analyze failure').slice(0, 500) };
    }
    try {
        const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'));
        const results = [];
        for (const run of sarif.runs || []) {
            for (const sarifResult of run.results || []) {
                results.push(sarifResult);
            }
        }
        return { ok: true, results };
    } catch (e) {
        return { ok: false, reason: `SARIF parse failed: ${e.message}` };
    }
}

function resultPrimaryLocation(result) {
    const loc = result.locations?.[0]?.physicalLocation;
    if (!loc) { return undefined; }
    return {
        file: sarifUriToPath(corpusRoot, loc.artifactLocation?.uri || ''),
        line: loc.region?.startLine || 1
    };
}

function classifyAlert(alert, sarifResults) {
    let outcome = 'no-codeql-result';
    let pathLength = null;
    for (const result of sarifResults) {
        const loc = resultPrimaryLocation(result);
        if (!loc || !matchesAlert(alert.absFile, alert.line, loc.file, loc.line, LINE_TOLERANCE)) { continue; }
        const nodePath = extractPathFromResult(corpusRoot, result);
        if (nodePath) {
            outcome = 'path-found';
            pathLength = nodePath.length;
            break;
        }
        outcome = 'result-found-no-path';
    }
    return { outcome, pathLength };
}

function main() {
    const alerts = loadUndecidedAlerts(evidencePath);
    const groups = groupIntoTestcases(alerts, corpusRoot);
    const groupsToRun = Number.isFinite(limit) ? groups.slice(0, limit) : groups;

    const records = [];
    const failures = [];

    groupsToRun.forEach((group, index) => {
        const slug = slugForGroup(group);
        process.stdout.write(`[${index + 1}/${groupsToRun.length}] ${slug} (${group.alerts.length} alert(s))... `);

        const build = buildDatabase(group, slug);
        if (!build.ok) {
            console.log('build-failed');
            failures.push({ slug, stage: 'build', reason: build.reason });
            for (const alert of group.alerts) {
                records.push({ ...alert, outcome: 'build-failed', pathLength: null });
            }
            return;
        }

        const analysis = analyzeDatabase(build.dbPath, slug);
        if (!analysis.ok) {
            console.log('analyze-failed');
            failures.push({ slug, stage: 'analyze', reason: analysis.reason });
            for (const alert of group.alerts) {
                records.push({ ...alert, outcome: 'analyze-failed', pathLength: null });
            }
            return;
        }

        let pathFoundCount = 0;
        for (const alert of group.alerts) {
            const { outcome, pathLength } = classifyAlert(alert, analysis.results);
            if (outcome === 'path-found') { pathFoundCount++; }
            records.push({ ...alert, outcome, pathLength });
        }
        console.log(`ok (${pathFoundCount}/${group.alerts.length} path-found)`);
    });

    const processedAlertIds = new Set(records.map(r => `${r.file}:${r.line}:${r.ruleId}`));
    const skippedGroups = groups.slice(groupsToRun.length);
    for (const group of skippedGroups) {
        for (const alert of group.alerts) {
            const id = `${alert.file}:${alert.line}:${alert.ruleId}`;
            if (!processedAlertIds.has(id)) {
                records.push({ ...alert, outcome: 'not-run-limit', pathLength: null });
            }
        }
    }

    const counts = {};
    for (const record of records) {
        counts[record.outcome] = (counts[record.outcome] || 0) + 1;
    }
    const byFamily = {};
    for (const record of records) {
        byFamily[record.family] = byFamily[record.family] || { total: 0, pathFound: 0 };
        byFamily[record.family].total++;
        if (record.outcome === 'path-found') { byFamily[record.family].pathFound++; }
    }

    const report = {
        schemaVersion: 1,
        generatedAt: new Date().toISOString(),
        evidenceSource: path.relative(projectRoot, evidencePath),
        corpusRoot: path.relative(projectRoot, corpusRoot),
        querySuite: QUERY_SUITE,
        lineTolerance: LINE_TOLERANCE,
        groupsTotal: groups.length,
        groupsProcessed: groupsToRun.length,
        alertsTotal: alerts.length,
        counts,
        byFamily,
        failures,
        alerts: records
    };

    fs.mkdirSync(path.join(projectRoot, 'evaluation', 'results'), { recursive: true });
    const jsonPath = path.join(projectRoot, 'evaluation', 'results', `${outStem}.json`);
    fs.writeFileSync(jsonPath, JSON.stringify(report, null, 2), 'utf8');

    const pathFound = counts['path-found'] || 0;
    const pct = alerts.length ? ((pathFound / alerts.length) * 100).toFixed(1) : '0.0';
    const mdLines = [
        `# CodeQL Path Coverage Spike`,
        ``,
        `${pathFound} of ${alerts.length} currently-undecided Juliet alerts (${pct}%) carry a >=2-node CodeQL analyzer path under ${QUERY_SUITE}.`,
        ``,
        `Generated: ${report.generatedAt}`,
        `Groups processed: ${groupsToRun.length} of ${groups.length}`,
        ``,
        `## Outcome counts`,
        ``,
        `| Outcome | Count |`,
        `| --- | --- |`,
        ...Object.entries(counts).map(([k, v]) => `| ${k} | ${v} |`),
        ``,
        `## By CWE family`,
        ``,
        `| Family | Path found | Total |`,
        `| --- | --- | --- |`,
        ...Object.entries(byFamily).map(([family, v]) => `| ${family} | ${v.pathFound} | ${v.total} |`),
        ``,
        `## Build/analyze failures`,
        ``,
        failures.length ? `| Slug | Stage | Reason |` : '_none_',
        ...(failures.length ? [`| --- | --- | --- |`, ...failures.map(f => `| ${f.slug} | ${f.stage} | ${f.reason.replace(/\|/g, '\\|').slice(0, 200)} |`)] : [])
    ];
    const mdPath = path.join(projectRoot, 'evaluation', 'results', `${outStem}.md`);
    fs.writeFileSync(mdPath, mdLines.join('\n') + '\n', 'utf8');

    console.log(`\n${pathFound} of ${alerts.length} undecided alerts (${pct}%) carry a path. Report: ${jsonPath}`);
}

main();
