#!/usr/bin/env node
// Task 0.2: free-variable audit -- narrow the token-based "vscode-free" count to
// the provably safe set.
//
// A body screen for the literal token `vscode.` is not enough, for two reasons
// found empirically while trialing this on renderFindingCard:
//   1. A function can be vscode-free in its OWN body but call another top-level
//      function that reaches vscode -- taint must propagate through the call
//      graph to a fixpoint, not just check direct references.
//   2. A function with no `vscode.` token can still close over module-level
//      MUTABLE state (a `let`, or a `const` bound to a Map/Set/array) -- moving
//      it forks that state with no compiler error.
// Uses the TypeScript compiler API (not regex) to parse extension.ts, so nested
// template literals and multi-line signatures don't defeat detection.

import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..', '..');
const TARGET = path.join(ROOT, 'src', 'extension.ts');
const OUT = path.join(HERE, 'extractable.json');

const sourceText = readFileSync(TARGET, 'utf8');
const sf = ts.createSourceFile('extension.ts', sourceText, ts.ScriptTarget.Latest, true);

// --- collect module-level declarations ---
const moduleLet = new Set();       // let/var at module scope: always mutable
const moduleConstMutable = new Set(); // const bound to Map/Set/WeakMap/WeakSet/array/class-instance-ish `new`
const moduleConstFrozen = new Set();  // const bound to a primitive, frozen literal, or read-only lookup
const topLevelFnNames = new Set();

function textOf(node) { return node.getText(sf); }

for (const stmt of sf.statements) {
    if (ts.isVariableStatement(stmt)) {
        const isLet = (stmt.declarationList.flags & ts.NodeFlags.Let) !== 0;
        const isVar = (stmt.declarationList.flags & ts.NodeFlags.Const) === 0 && !isLet;
        for (const decl of stmt.declarationList.declarations) {
            if (!ts.isIdentifier(decl.name)) { continue; }
            const name = decl.name.text;
            if (isLet || isVar) { moduleLet.add(name); continue; }
            // const: mutable container vs frozen/primitive
            const init = decl.initializer;
            const initText = init ? textOf(init) : '';
            const isMutableContainer = init && (
                (ts.isNewExpression(init) && /^(Map|Set|WeakMap|WeakSet)$/.test(init.expression.getText(sf))) ||
                ts.isArrayLiteralExpression(init) ||
                (ts.isNewExpression(init) && !/^(Map|Set|WeakMap|WeakSet|RegExp)$/.test(init.expression.getText(sf)))
            );
            if (isMutableContainer) { moduleConstMutable.add(name); }
            else { moduleConstFrozen.add(name); void initText; }
        }
    } else if (ts.isFunctionDeclaration(stmt) && stmt.name) {
        topLevelFnNames.add(stmt.name.text);
    }
}

// --- collect each top-level function's full text, callees, and free identifiers ---
const fns = [];
for (const stmt of sf.statements) {
    if (ts.isFunctionDeclaration(stmt) && stmt.name && stmt.body) {
        const start = stmt.getStart(sf);
        const end = stmt.getEnd();
        const startLine = sf.getLineAndCharacterOfPosition(start).line + 1;
        const endLine = sf.getLineAndCharacterOfPosition(end).line + 1;
        fns.push({
            name: stmt.name.text,
            node: stmt,
            startLine,
            endLine,
            len: endLine - startLine + 1,
        });
    }
}
const byName = new Map(fns.map((f) => [f.name, f]));

function collectIdentifiers(node) {
    const ids = new Set();
    function visit(n) {
        if (ts.isIdentifier(n)) { ids.add(n.text); }
        ts.forEachChild(n, visit);
    }
    visit(node);
    return ids;
}

function collectCallees(node) {
    const callees = new Set();
    function visit(n) {
        if (ts.isCallExpression(n) && ts.isIdentifier(n.expression)) {
            callees.add(n.expression.text);
        }
        ts.forEachChild(n, visit);
    }
    visit(node);
    return callees;
}

function signatureText(fn) {
    // Parameter list + return type only, not the body -- for the vscode-in-signature check.
    const params = fn.node.parameters.map((p) => p.getText(sf)).join(', ');
    const ret = fn.node.type ? fn.node.type.getText(sf) : '';
    return `(${params})${ret ? ': ' + ret : ''}`;
}

for (const fn of fns) {
    fn.bodyText = fn.node.body ? fn.node.body.getText(sf) : '';
    fn.fullText = fn.node.getText(sf);
    fn.identifiers = collectIdentifiers(fn.node);
    fn.callees = new Set([...collectCallees(fn.node)].filter((c) => c !== fn.name && topLevelFnNames.has(c)));
    fn.directVscode = /\bvscode\./.test(fn.fullText);
    fn.signatureVscode = /\bvscode\./.test(signatureText(fn));
}

// --- propagate vscode taint through the call graph to a fixpoint ---
const tainted = new Set(fns.filter((f) => f.directVscode || f.signatureVscode).map((f) => f.name));
let changed = true;
while (changed) {
    changed = false;
    for (const fn of fns) {
        if (tainted.has(fn.name)) { continue; }
        for (const c of fn.callees) {
            if (tainted.has(c)) { tainted.add(fn.name); changed = true; break; }
        }
    }
}

// --- classify ---
const classified = [];
for (const fn of fns) {
    if (tainted.has(fn.name)) {
        const reason = fn.signatureVscode ? 'signature references a vscode type' : fn.directVscode ? 'direct vscode. reference in body' : 'calls a COUPLED function: ' + [...fn.callees].filter((c) => tainted.has(c)).join(', ');
        classified.push({ name: fn.name, lines: fn.len, class: 'COUPLED', reason });
        continue;
    }
    const mutableHits = [...fn.identifiers].filter((id) => (moduleLet.has(id) || moduleConstMutable.has(id)) && id !== fn.name);
    if (mutableHits.length) {
        classified.push({ name: fn.name, lines: fn.len, class: 'DEFERRED', reason: 'closes over module-level mutable state: ' + mutableHits.join(', ') });
        continue;
    }
    classified.push({ name: fn.name, lines: fn.len, class: 'SAFE', reason: 'no vscode reach, no mutable module-state closure' });
}

// --- cross-module import-direction check ---
// Confirmed by direct grep (2026-08-30, both re-run before every audit write):
//   grep -rln "from ['\"]\./extension['\"]" src/*.ts src/**/*.ts   -> zero hits
//   grep -rl "extension" scripts/*.cjs | xargs grep -lE "dist.{0,3}extension|require\(bundle\)|readFileSync\(bundle"
//     -> integration_test.cjs, smoke_test.cjs, unresolved_ranking_integration_test.cjs, vsix_smoke_test.cjs
// No src/*.ts module imports FROM ./extension, so Phase 1's "re-export shim only
// if a grep shows an existing consumer" clause never fires -- skip shims entirely.
// The 4 bundle-touching scripts are a SEPARATE hazard from ordinary imports: three
// only assert dist/extension.js exists. integration_test.cjs,
// unresolved_ranking_integration_test.cjs, AND smoke_test.cjs each append a
// `module.exports.__test = { name1, name2, ... }` block naming bundle-internal
// symbols BY NAME (smoke_test.cjs was miscategorized as existence-only in an
// earlier pass of this file -- Task 1.6 caught it binding buildThreatModelFallback
// and 15 others; re-verify this list with
// `grep -rl "__test\s*=\|dist/extension" scripts/*_test.cjs` before trusting it,
// don't just check the two most-recently-touched files). esbuild is free to
// rename a top-level function if the same name is later declared in an imported
// module (observed: a moved renderFindingCard collided and got renamed to
// renderFindingCard2, silently binding the test to a different function). Any
// move whose function name appears in ANY of these three files' binding list
// must keep a same-named wrapper at the call site, not just re-export the moved
// symbol. vsix_smoke_test.cjs only asserts the bundle/VSIX exists -- no `__test`
// block, genuinely existence-only.
const NAMED_BUNDLE_CONSUMERS = ['integration_test.cjs', 'unresolved_ranking_integration_test.cjs', 'smoke_test.cjs'];
const EXISTENCE_ONLY_BUNDLE_CONSUMERS = ['vsix_smoke_test.cjs'];
const CROSS_MODULE_IMPORTS_FROM_EXTENSION = []; // re-verify via the grep above before trusting this as still empty

const safe = classified.filter((c) => c.class === 'SAFE');
const deferred = classified.filter((c) => c.class === 'DEFERRED');
const coupled = classified.filter((c) => c.class === 'COUPLED');
const sum = (arr) => arr.reduce((s, f) => s + f.lines, 0);

const report = {
    generatedAt: new Date().toISOString(),
    totalFunctions: fns.length,
    counts: { SAFE: safe.length, DEFERRED: deferred.length, COUPLED: coupled.length },
    lineTotals: { SAFE: sum(safe), DEFERRED: sum(deferred), COUPLED: sum(coupled) },
    crossModuleImportsFromExtension: CROSS_MODULE_IMPORTS_FROM_EXTENSION,
    bundleByNameConsumers: NAMED_BUNDLE_CONSUMERS,
    bundleExistenceOnlyConsumers: EXISTENCE_ONLY_BUNDLE_CONSUMERS,
    functions: classified.sort((a, b) => b.lines - a.lines),
};

writeFileSync(OUT, JSON.stringify(report, null, 2) + '\n', 'utf8');

console.log(`Classified ${fns.length} top-level functions in src/extension.ts:`);
console.log(`  COUPLED : ${coupled.length} fns, ${sum(coupled)} lines`);
console.log(`  DEFERRED: ${deferred.length} fns, ${sum(deferred)} lines`);
console.log(`  SAFE    : ${safe.length} fns, ${sum(safe)} lines  <-- the Phase 1 budget`);
console.log('');
console.log(`Wrote ${path.relative(ROOT, OUT)}`);

if (fns.length !== safe.length + deferred.length + coupled.length) {
    console.error('INTERNAL ERROR: classification counts do not reconcile to totalFunctions');
    process.exitCode = 1;
}
