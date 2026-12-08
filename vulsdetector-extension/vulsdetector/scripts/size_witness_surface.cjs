'use strict';
/*
 * Sizing probe for the dynamic-witness idea (SAILOR-style harness synthesis).
 *
 * Question: of the unresolved unseen findings, how many sit in a function a
 * harness could actually CALL? Execution can only decide an alert if we can
 * build a driver that reaches the sink. That needs, at minimum, parameters we
 * can synthesise values for.
 *
 * Decline threshold declared BEFORE running: under ~50 and this dies like the
 * other five. Measured generously first (signature only), then with the
 * stub burden that a real harness would have to carry.
 */
const path = require('path');
const fs = require('fs');
const PROJ = 'D:/FYP/vulsdetector-extension/vulsdetector';
const { extractEnclosingFunctionContext } = require(path.join(PROJ, 'out', 'adjudication.js'));
const j = require(path.join(PROJ, 'evaluation/results/external-repository-scan-unseen-c-v49.json'));
const REPO_ROOT = 'D:/FYP/unseen_evaluation/repos_c';
const DECISIVE = new Set(['violation-supported', 'bounded-safety-evidenced']);

const SCALAR = /^(?:unsigned|signed|const|volatile|register|static|inline|struct\s+timeval)?\s*\b(?:void|char|short|int|long|float|double|_Bool|bool|size_t|ssize_t|off_t|mode_t|pid_t|time_t|uid_t|gid_t|u?int(?:8|16|32|64)_t|u?intptr_t|ptrdiff_t|wchar_t|u_?(?:char|short|int|long)|byte)\b/;
/* A char* we can hand a NUL-terminated buffer to. */
const STRINGY = /\b(?:const\s+)?(?:unsigned\s+|signed\s+)?char\s*\*\s*\w*$|\bchar\s+\w*\s*\[\s*\d*\s*\]$/;

function splitTop(s) {
    const out = []; let depth = 0, cur = '';
    for (const ch of s) {
        if (ch === '(' || ch === '[' || ch === '<') depth++;
        else if (ch === ')' || ch === ']' || ch === '>') depth--;
        if (ch === ',' && depth === 0) { out.push(cur); cur = ''; continue; }
        cur += ch;
    }
    if (cur.trim()) out.push(cur);
    return out.map(x => x.trim()).filter(Boolean);
}

function signatureOf(src) {
    const brace = src.indexOf('{');
    if (brace < 0) return undefined;
    const head = src.slice(0, brace);
    const close = head.lastIndexOf(')');
    if (close < 0) return undefined;
    let depth = 0, open = -1;
    for (let i = close; i >= 0; i--) {
        if (head[i] === ')') depth++;
        else if (head[i] === '(') { if (--depth === 0) { open = i; break; } }
    }
    if (open < 0) return undefined;
    return { name: (head.slice(0, open).trim().split(/[\s*]+/).pop() || ''), params: head.slice(open + 1, close).trim(), head: head.trim() };
}

function classifyParam(p) {
    const t = p.replace(/\s+/g, ' ').trim();
    if (/^void$/.test(t)) return 'none';
    if (/\.\.\./.test(t)) return 'varargs';
    if (/\(\s*\*/.test(t)) return 'function-pointer';
    if (/\bvoid\s*\*/.test(t)) return 'void-pointer';
    if (/\bFILE\b|\bDIR\b|\bsocket\b/i.test(t)) return 'io-handle';
    if (/\*\s*\*/.test(t) || /\[\s*\]\s*\[/.test(t)) return 'pointer-to-pointer';
    if (STRINGY.test(t)) return 'stringy';
    if (/\bstruct\b|\bunion\b/.test(t)) return 'aggregate';
    if (/\*/.test(t)) return SCALAR.test(t) ? 'scalar-pointer' : 'opaque-pointer';
    if (SCALAR.test(t)) return 'scalar';
    return 'unknown-typedef';
}

const DRIVEABLE = new Set(['none', 'scalar', 'stringy', 'scalar-pointer']);
const LIBC = new Set(['memcpy','memmove','memset','strcpy','strncpy','strcat','strncat','strlen','strcmp','strncmp','sprintf','snprintf','vsnprintf','printf','fprintf','malloc','calloc','realloc','free','abs','toupper','tolower','isdigit','isalpha','isspace','strchr','strrchr','strstr','strdup','atoi','atol','strtol','strtoul','memcmp','exit','assert','sizeof','return','if','for','while','switch','sscanf']);

let unresolved = 0, noSig = 0;
const blockedBy = {}, byRepo = {};
let generous = 0; const strictList = [];

for (const r of j.repositories) {
    const repoDir = path.join(REPO_ROOT, r.repository);
    if (!fs.existsSync(repoDir)) continue;
    for (const f of (r.findings || [])) {
        if (DECISIVE.has(f.evidenceOutcome)) continue;
        unresolved++;
        let source; try { source = fs.readFileSync(path.join(repoDir, f.file), 'utf8'); } catch { continue; }
        const fc = extractEnclosingFunctionContext(source, f.startLine, f.endLine);
        const sig = fc && fc.source ? signatureOf(fc.source) : undefined;
        if (!sig) { noSig++; blockedBy['no parseable signature'] = (blockedBy['no parseable signature'] || 0) + 1; continue; }
        const kinds = sig.params ? splitTop(sig.params).map(classifyParam) : ['none'];
        const bad = kinds.filter(k => !DRIVEABLE.has(k));
        if (bad.length) { const k = bad[0]; blockedBy[k] = (blockedBy[k] || 0) + 1; continue; }
        generous++;
        byRepo[r.repository] = (byRepo[r.repository] || 0) + 1;
        /* Stub burden: project-internal calls the harness would have to link or stub. */
        const callees = new Set();
        for (const m of fc.source.matchAll(/\b([A-Za-z_]\w{2,})\s*\(/g)) { if (!LIBC.has(m[1]) && m[1] !== sig.name) callees.add(m[1]); }
        strictList.push({ repo: r.repository, file: f.file, line: f.startLine, rule: f.ruleId, fn: sig.name, params: sig.params.slice(0, 60), stubs: callees.size, callees: [...callees].slice(0, 5) });
    }
}

console.log('unresolved findings examined :', unresolved);
console.log('GENEROUS ceiling (all params synthesisable):', generous, `(${(100 * generous / unresolved).toFixed(1)}%)`);
console.log('\nwhat blocks the rest:');
for (const [k, v] of Object.entries(blockedBy).sort((a, b) => b[1] - a[1])) console.log(`  ${String(v).padStart(5)}  ${k}`);
console.log('\nby repo (generous):');
for (const [k, v] of Object.entries(byRepo).sort((a, b) => b[1] - a[1])) console.log(`  ${String(v).padStart(5)}  ${k}`);

for (const cap of [0, 1, 3, 5]) {
    console.log(`\nharness needs <= ${cap} stub(s)/link(s): ${strictList.filter(x => x.stubs <= cap).length}`);
}
console.log('\n=== the zero-stub cases (a harness could compile today) ===');
for (const x of strictList.filter(y => y.stubs === 0).slice(0, 40)) {
    console.log(`  ${x.repo}/${path.basename(x.file)}:${x.line} ${x.fn}(${x.params}) [${x.rule}]`);
}
console.log('\n=== sample of low-stub cases ===');
for (const x of strictList.filter(y => y.stubs > 0 && y.stubs <= 3).slice(0, 15)) {
    console.log(`  ${x.repo}/${path.basename(x.file)}:${x.line} ${x.fn}(${x.params}) stubs=${x.stubs} ${JSON.stringify(x.callees)}`);
}
