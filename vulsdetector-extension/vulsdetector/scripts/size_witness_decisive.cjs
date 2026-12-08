'use strict';
/*
 * Cycle 12, second probe — the DECISIVE witness surface.
 *
 * The first probe measured what a harness could RUN (428). This measures what a
 * witness could DECIDE: the alert's destination must have a capacity that is
 * real, not chosen by the harness. Only then is a guard-page fault a
 * program-level violation instead of a restatement of the condition the
 * contract already emits.
 *
 * Two legitimate sources of a real capacity, both reusing production code
 * (WorkspaceContext.resolveCapacity):
 *   A. declared in the enclosing function  -> the capacity is a fact of the code;
 *   B. via 'caller-argument'               -> the minimum any indexed caller
 *      passes. callerCapacity.ts's own rule: a violation needs ONE witness
 *      caller, so the minimum is sound for violations even open-world.
 *
 * Declared before running: under ~20 and this declines.
 */
const path = require('path');
const fs = require('fs');
const PROJ = 'D:/FYP/vulsdetector-extension/vulsdetector';
const { extractEnclosingFunctionContext } = require(path.join(PROJ, 'out', 'adjudication.js'));
const { WorkspaceContext, enclosingFunctionName } = require(path.join(PROJ, 'out', 'workspaceContext.js'));
const { rootBufferOf } = require(path.join(PROJ, 'out', 'findingClusters.js'));
const j = require(path.join(PROJ, 'evaluation/results/external-repository-scan-unseen-c-v49.json'));
const REPO_ROOT = 'D:/FYP/unseen_evaluation/repos_c';
const DECISIVE = new Set(['violation-supported', 'bounded-safety-evidenced']);

const SOURCE_EXTENSIONS = new Set(['.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.hxx']);
const SKIPPED = new Set(['.git', 'node_modules', 'build', 'out', 'dist', 'third_party', 'thirdparty', 'vendor', 'external', 'deps', '.vscode-test']);
const MAX_FILES = 250;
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
            if (files.length >= MAX_FILES) return;
        }
    };
    visit(repo);
    return files.sort((a, b) => a.localeCompare(b));
}

/* Same synthesisability test as probe 1, so the two numbers are comparable. */
const SCALAR = /^(?:unsigned|signed|const|volatile|register|static|inline)?\s*\b(?:void|char|short|int|long|float|double|_Bool|bool|size_t|ssize_t|off_t|mode_t|pid_t|time_t|u?int(?:8|16|32|64)_t|u?intptr_t|ptrdiff_t|wchar_t)\b/;
const STRINGY = /\b(?:const\s+)?(?:unsigned\s+|signed\s+)?char\s*\*\s*\w*$|\bchar\s+\w*\s*\[\s*\d*\s*\]$/;
function splitTop(s) { const o = []; let d = 0, c = ''; for (const ch of s) { if ('(['.includes(ch)) d++; else if (')]'.includes(ch)) d--; if (ch === ',' && d === 0) { o.push(c); c = ''; continue; } c += ch; } if (c.trim()) o.push(c); return o.map(x => x.trim()).filter(Boolean); }
function cls(p) { const t = p.replace(/\s+/g, ' ').trim();
    if (/^void$/.test(t)) return 'none'; if (/\.\.\./.test(t) || /\(\s*\*/.test(t)) return 'x';
    if (/\bvoid\s*\*/.test(t) || /\bFILE\b|\bDIR\b/i.test(t) || /\*\s*\*/.test(t)) return 'x';
    if (STRINGY.test(t)) return 'stringy'; if (/\bstruct\b|\bunion\b/.test(t)) return 'x';
    if (/\*/.test(t)) return SCALAR.test(t) ? 'scalarptr' : 'x';
    return SCALAR.test(t) ? 'scalar' : 'x'; }
const OK = new Set(['none', 'scalar', 'stringy', 'scalarptr']);

let unresolved = 0, harnessable = 0;
const buckets = { 'declared locally': [], 'caller-argument': [], 'other via': [] };
let noRootBuffer = 0, noCapacity = 0;

for (const r of j.repositories) {
    const repoDir = path.join(REPO_ROOT, r.repository);
    if (!fs.existsSync(repoDir)) continue;
    const context = new WorkspaceContext();
    context.build(collect(repoDir).map(f => { try { return { file: path.relative(repoDir, f).replace(/\\/g, '/'), source: fs.readFileSync(f, 'utf8') }; } catch { return undefined; } }).filter(Boolean));
    if (!context.isReady) { console.log('context not ready:', r.repository); continue; }

    for (const f of (r.findings || [])) {
        if (DECISIVE.has(f.evidenceOutcome)) continue;
        unresolved++;
        let source; try { source = fs.readFileSync(path.join(repoDir, f.file), 'utf8'); } catch { continue; }
        const fc = extractEnclosingFunctionContext(source, f.startLine, f.endLine);
        if (!fc || !fc.source) continue;
        const b = fc.source.indexOf('{'); if (b < 0) continue;
        const head = fc.source.slice(0, b), c = head.lastIndexOf(')'); if (c < 0) continue;
        let d = 0, o = -1;
        for (let i = c; i >= 0; i--) { if (head[i] === ')') d++; else if (head[i] === '(') { if (--d === 0) { o = i; break; } } }
        if (o < 0) continue;
        const ps = head.slice(o + 1, c).trim();
        const kinds = ps ? splitTop(ps).map(cls) : ['none'];
        if (kinds.some(k => !OK.has(k))) continue;
        if (!ps || ps === 'void') continue;      /* globals-driven, discounted as before */
        harnessable++;

        const lines = source.split(/\r?\n/);
        const sink = lines.slice(Math.max(0, f.startLine - 1), f.endLine).join('\n').trim();
        const buf = rootBufferOf(sink);
        if (!buf) { noRootBuffer++; continue; }
        const scope = enclosingFunctionName(fc.source);
        let cap; try { cap = context.resolveCapacity(buf, scope); } catch { cap = undefined; }
        if (!cap || !cap.found || typeof cap.capacity !== 'number') { noCapacity++; continue; }
        const key = cap.via === 'caller-argument' ? 'caller-argument' : (cap.via ? 'via:'+cap.via : 'declared locally'); if(!buckets[key])buckets[key]=[];
        buckets[key].push({ repo: r.repository, file: f.file, line: f.startLine, rule: f.ruleId, buf, scope,
            capacity: cap.capacity, evidence: cap.evidence, closedWorld: cap.closedWorld, sites: cap.callSiteCount, sink: sink.slice(0, 70) });
    }
}

console.log('\n=== DECISIVE WITNESS SURFACE ===');
console.log('unresolved findings                        :', unresolved);
console.log('of those, harness-able (probe 1 criterion) :', harnessable);
console.log('  no root buffer extracted from the sink   :', noRootBuffer);
console.log('  destination capacity not resolvable      :', noCapacity);
const total = Object.values(buckets).reduce((a, x) => a + x.length, 0);
console.log('  CAPACITY IS REAL (witness can decide)    :', total);
for (const [k, v] of Object.entries(buckets)) console.log(`      ${String(v.length).padStart(4)}  ${k}`);
console.log(`\ndecline rule was: under ~20 -> DECLINE.  Result: ${total >= 20 ? 'CLEARS' : 'DECLINES'} (${total})`);

for (const [k, v] of Object.entries(buckets)) {
    if (!v.length) continue;
    console.log(`\n--- ${k} (${v.length}) ---`);
    for (const x of v.slice(0, 25)) {
        console.log(`  ${x.repo}/${path.basename(x.file)}:${x.line} ${x.scope}  buf=${x.buf} cap=${x.capacity}${x.sites ? ` sites=${x.sites} closed=${x.closedWorld}` : ''}`);
        console.log(`      ${x.sink}`);
    }
}

/* AUDIT: a real capacity is not enough. A witness can only ever SUPPORT a
 * violation, so a sink whose extent is a constant no larger than the capacity
 * can never fault and is dead weight in this count. */
const all = Object.values(buckets).flat();
const clsSink = s => {
    if (/\bsnprintf\s*\(/.test(s)) return 'self-capped (snprintf)';
    const m = /\bmem(?:cpy|move|set)\s*\((?:[^,]+),(?:[^,]+),\s*([^)]+)\)/.exec(s);
    if (m) { const n = Number(m[1].trim()); return Number.isFinite(n) ? `constant extent ${n}` : 'runtime extent (mem*)'; }
    if (/\+\+|\+=/.test(s)) return 'unbounded increment';
    if (/\bsprintf\s*\(/.test(s)) return 'sprintf (unbounded)';
    if (/\bstr(?:cpy|cat)\s*\(/.test(s)) return 'strcpy/strcat (unbounded)';
    return 'other';
};
const tally = {}; const live = [];
for (const x of all) {
    const k = clsSink(x.sink); tally[k] = (tally[k] || 0) + 1;
    const cm = /^constant extent (\d+)$/.exec(k);
    if (cm && Number(cm[1]) <= x.capacity) continue;      // can never fault
    if (k === 'self-capped (snprintf)') continue;          // bounded by its own argument
    live.push({ ...x, shape: k });
}
console.log('\n=== AUDIT of the 66: can a witness ever fault? ===');
for (const [k, v] of Object.entries(tally).sort((a, b) => b[1] - a[1])) console.log(`  ${String(v).padStart(3)}  ${k}`);
console.log(`\nCAN FAULT (extent may exceed a real capacity): ${live.length}`);
for (const x of live) console.log(`  ${x.repo}/${path.basename(x.file)}:${x.line} ${x.scope} buf=${x.buf} cap=${x.capacity} [${x.shape}]\n      ${x.sink}`);
