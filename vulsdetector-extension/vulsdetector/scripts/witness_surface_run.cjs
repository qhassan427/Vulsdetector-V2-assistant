'use strict';
/*
 * Cycle 12 — run the witness over the surface it is entitled to.
 *
 * Eligibility is decided by witnessEligibility.ts (real capacity + an extent
 * that could exceed it). Everything admitted is compiled and run against a
 * guard page. Only a fault counts: silence is recorded as `no-fault` and
 * changes nothing, because the stubs and synthesised inputs are approximations.
 *
 * Reports what happened at every stage, so a low witness count is attributable
 * rather than mysterious.
 */
const path = require('path');
const fs = require('fs');
const PROJ = path.resolve(__dirname, '..');
const { extractEnclosingFunctionContext } = require(path.join(PROJ, 'out', 'adjudication.js'));
const { WorkspaceContext, enclosingFunctionName } = require(path.join(PROJ, 'out', 'workspaceContext.js'));
const { rootBufferOf } = require(path.join(PROJ, 'out', 'findingClusters.js'));
const { assessWitnessEligibility } = require(path.join(PROJ, 'out', 'witnessEligibility.js'));
const { runWitness } = require(path.join(PROJ, 'out', 'witnessHarness.js'));

const scan = require(path.join(PROJ, 'evaluation/results/external-repository-scan-unseen-c-v49.json'));
const REPO_ROOT = process.env.VULSDETECTOR_UNSEEN_ROOT || 'D:/FYP/unseen_evaluation/repos_c';
const LIMIT = Number(process.argv.find(a => /^--limit=/.test(a))?.split('=')[1] || 0);
const DECISIVE = new Set(['violation-supported', 'bounded-safety-evidenced']);

const SOURCE_EXTENSIONS = new Set(['.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.hxx']);
const SKIPPED = new Set(['.git', 'node_modules', 'build', 'out', 'dist', 'third_party', 'thirdparty', 'vendor', 'external', 'deps', '.vscode-test']);
function shouldSkip(rel) {
    const parts = rel.replace(/\\/g, '/').split('/');
    if (parts.slice(0, -1).some(p => SKIPPED.has(p.toLowerCase()) || /^cmake-build/i.test(p) || /^\.vulsdetector-/i.test(p) || /^(?:test|tests|demo|example|examples|sample|samples)(?:[-_].*)?$/i.test(p))) return true;
    const b = parts.at(-1);
    return /(?:^|[-_.])(test|tests|demo|example|sample)(?:[-_.]|$)/i.test(b) || /tests?\.cpp$/i.test(b);
}
function collect(repo) {
    const files = [];
    const visit = dir => {
        for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
            const abs = path.join(dir, e.name), rel = path.relative(repo, abs);
            if (shouldSkip(rel)) continue;
            if (e.isDirectory()) visit(abs);
            else if (e.isFile() && SOURCE_EXTENSIONS.has(path.extname(e.name).toLowerCase())) files.push(abs);
            if (files.length >= 250) return;
        }
    };
    visit(repo);
    return files.sort((a, b) => a.localeCompare(b));
}

/** Parameters of the enclosing function, with a role for the harness. */
function parametersFor(functionSource, destination) {
    const brace = functionSource.indexOf('{');
    const head = functionSource.slice(0, brace < 0 ? undefined : brace);
    const close = head.lastIndexOf(')');
    if (close < 0) return undefined;
    let depth = 0, open = -1;
    for (let i = close; i >= 0; i--) {
        if (head[i] === ')') depth++;
        else if (head[i] === '(') { if (--depth === 0) { open = i; break; } }
    }
    if (open < 0) return undefined;
    const text = head.slice(open + 1, close).trim();
    if (!text || text === 'void') return [];
    return text.split(',').map(raw => {
        const t = raw.trim();
        const name = (t.match(/([A-Za-z_]\w*)\s*(?:\[\s*\d*\s*\])?$/) || [])[1] || '';
        const type = t.slice(0, t.length - name.length).trim() || t;
        let role = 'zero';
        if (name && name === destination) role = 'destination';
        else if (/char\s*\*/.test(type) || /\[\s*\]$/.test(t)) role = 'overflow-source';
        else if (/\b(?:int|long|size_t|ssize_t|unsigned|u?int\d+_t)\b/.test(type) && !type.includes('*')) role = 'overflow-length';
        return { name, type, role };
    });
}

(async () => {
    const stages = { unresolved: 0, noBuffer: 0, noCapacity: 0, ineligible: {}, eligible: 0, unavailable: {}, noFault: 0, witnessed: 0 };
    const witnesses = [], unavailableSamples = [];

    for (const repository of scan.repositories) {
        const repoDir = path.join(REPO_ROOT, repository.repository);
        if (!fs.existsSync(repoDir)) { console.log('missing repo', repoDir); continue; }
        const context = new WorkspaceContext();
        context.build(collect(repoDir).map(f => {
            try { return { file: path.relative(repoDir, f).replace(/\\/g, '/'), source: fs.readFileSync(f, 'utf8') }; } catch { return undefined; }
        }).filter(Boolean));
        if (!context.isReady) continue;

        for (const finding of repository.findings || []) {
            if (DECISIVE.has(finding.evidenceOutcome)) continue;
            stages.unresolved++;
            if (LIMIT && stages.eligible >= LIMIT) continue;
            let source; try { source = fs.readFileSync(path.join(repoDir, finding.file), 'utf8'); } catch { continue; }
            const fc = extractEnclosingFunctionContext(source, finding.startLine, finding.endLine);
            if (!fc || !fc.source) continue;
            const lines = source.split(/\r?\n/);
            const sinkText = lines.slice(Math.max(0, finding.startLine - 1), finding.endLine).join('\n').trim();
            const destination = rootBufferOf(sinkText);
            if (!destination) { stages.noBuffer++; continue; }
            const scope = enclosingFunctionName(fc.source);
            let capacity; try { capacity = context.resolveCapacity(destination, scope); } catch { capacity = undefined; }
            if (!capacity || !capacity.found || typeof capacity.capacity !== 'number') { stages.noCapacity++; continue; }

            const verdict = assessWitnessEligibility({ sinkText, capacity: capacity.capacity, capacityVia: capacity.via || 'declaration' });
            if (!verdict.eligible) { stages.ineligible[verdict.shape] = (stages.ineligible[verdict.shape] || 0) + 1; continue; }
            stages.eligible++;

            const parameters = parametersFor(fc.source, destination);
            if (!parameters) { stages.unavailable['no parameter list'] = (stages.unavailable['no parameter list'] || 0) + 1; continue; }
            const isParameter = parameters.some(p => p.role === 'destination');
            /* Carrying the file's own #include lines and -I paths was tried and
             * MEASURED WORSE: it takes the one case that compiled to zero,
             * because a project header pulls in a chain that fails on its own.
             * Left out deliberately; see CYCLE12_PLAN.md. */
            const result = await runWitness({
                functionSource: fc.source,
                functionName: scope,
                capacity: capacity.capacity,
                parameters,
                localDestination: isParameter ? undefined : destination
            }, { timeoutMs: 15000 });

            if (result.outcome === 'witnessed') {
                stages.witnessed++;
                witnesses.push({ repo: repository.repository, file: finding.file, line: finding.startLine, rule: finding.ruleId, scope, destination, capacity: capacity.capacity, via: capacity.via || 'declaration', sink: sinkText.slice(0, 70), input: result.input });
            } else if (result.outcome === 'no-fault') {
                stages.noFault++;
            } else {
                const key = /does not compile/.test(result.reason || '') ? 'does not compile standalone' : (result.reason || 'unavailable').slice(0, 60);
                stages.unavailable[key] = (stages.unavailable[key] || 0) + 1;
                if (unavailableSamples.length < 8 && /compile/.test(key)) unavailableSamples.push(`${repository.repository}/${path.basename(finding.file)}:${finding.startLine} ${result.reason.slice(0, 150)}`);
            }
        }
    }

    console.log('\n=== WITNESS RUN OVER THE UNSEEN SURFACE ===');
    console.log('unresolved findings            :', stages.unresolved);
    console.log('  no root buffer               :', stages.noBuffer);
    console.log('  no real capacity             :', stages.noCapacity);
    console.log('  ineligible by shape          :', Object.entries(stages.ineligible).map(([k, v]) => `${k}=${v}`).join(' ') || '(none)');
    console.log('  ELIGIBLE (compiled and run)  :', stages.eligible);
    console.log('     unavailable               :', Object.values(stages.unavailable).reduce((a, b) => a + b, 0));
    for (const [k, v] of Object.entries(stages.unavailable).sort((a, b) => b[1] - a[1]).slice(0, 6)) console.log(`         ${String(v).padStart(4)}  ${k}`);
    console.log('     ran, no fault (proves nothing) :', stages.noFault);
    console.log('     WITNESSED (violation)     :', stages.witnessed);

    if (unavailableSamples.length) {
        console.log('\nsample compile failures:');
        for (const s of unavailableSamples) console.log('  ' + s);
    }
    if (witnesses.length) {
        console.log('\n=== WITNESSED VIOLATIONS ===');
        for (const w of witnesses) console.log(`  ${w.repo}/${w.file}:${w.line} ${w.scope}  ${w.destination} cap=${w.capacity} via=${w.via}\n      ${w.sink}\n      ${w.input || ''}`);
    }
    const out = path.join(PROJ, 'evaluation/results/witness-surface-run.json');
    fs.writeFileSync(out, JSON.stringify({ generatedAt: new Date().toISOString(), stages, witnesses }, null, 2) + '\n');
    console.log('\nwrote', out);
})().catch(e => { console.error(e.stack || e); process.exit(1); });
