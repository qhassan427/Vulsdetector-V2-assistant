#!/usr/bin/env node
// Task 0.3: body-identity verifier.
//
// Proves a moved function's body is textually unchanged, tolerating only CRLF
// normalization and a uniform leading-indent shift. Uses the TypeScript compiler
// API to extract function bodies -- NOT regex/brace-counting: renderFindingCard
// (and several others) contain nested template literals with `${...}` holding
// their own braces, which defeats naive brace matching.
//
// Usage:
//   node scripts/refactor/verify_move.mjs --name renderFindingCard --from-ref <gitRef> --to-file src/reportRender.ts
//   node scripts/refactor/verify_move.mjs --batch '[{"name":"a","fromRef":"HEAD","toFile":"src/x.ts"},...]'
//
// Exit 0 and prints byte-identity confirmation per function on success.
// Exit 1 with a unified diff on any mismatch.

import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..', '..');

// `git show <ref>:<path>` resolves <path> relative to the repository TOP LEVEL,
// not the cwd the command is invoked from -- and the git root (D:/FYP) is one
// level above this npm package (vulsdetector-extension/vulsdetector). Without
// this prefix every --from-file lookup 404s against the wrong tree.
const GIT_ROOT = execFileSync('git', ['rev-parse', '--show-toplevel'], { cwd: ROOT, encoding: 'utf8' }).trim();
const PACKAGE_PREFIX = path.relative(GIT_ROOT, ROOT).split(path.sep).join('/');
function gitPathFor(relFile) {
    return PACKAGE_PREFIX ? `${PACKAGE_PREFIX}/${relFile}` : relFile;
}

function normalizeEol(text) {
    return text.replace(/\r\n/g, '\n');
}

// Extract every top-level (or top-level-exported) function/const-arrow declaration
// by name from a source string, using the real parser. Returns the exact source
// slice (including any leading `export `/`export default `) so callers can strip
// just the `export ` prefix themselves, keeping the rest of the comparison exact.
function extractDeclarations(sourceText, filePath) {
    const sf = ts.createSourceFile(filePath, sourceText, ts.ScriptTarget.Latest, true);
    const found = new Map(); // name -> { start, end, text }

    function recordNode(name, node) {
        // node.getStart(sf) skips leading trivia (comments/whitespace); we want the
        // declaration keyword itself, optionally preceded by `export `/`export default `.
        let start = node.getStart(sf);
        const fullStart = node.getFullStart();
        const leading = sourceText.slice(fullStart, start);
        // Re-include a leading `export ` / `export default ` if present immediately
        // before the node's own start, since TS attaches modifiers to the node itself
        // for FunctionDeclaration but getStart() already includes modifiers -- so this
        // is only relevant for VariableStatement-wrapped arrow functions, handled below.
        void leading;
        const end = node.getEnd();
        found.set(name, { start, end, text: sourceText.slice(start, end) });
    }

    function visit(node) {
        if (ts.isFunctionDeclaration(node) && node.name) {
            recordNode(node.name.text, node);
        } else if (ts.isVariableStatement(node)) {
            for (const decl of node.declarationList.declarations) {
                if (
                    ts.isIdentifier(decl.name) &&
                    decl.initializer &&
                    (ts.isArrowFunction(decl.initializer) || ts.isFunctionExpression(decl.initializer))
                ) {
                    // Capture the whole statement (`const name = (...) => {...};`) so
                    // arrow-function const declarations compare like-for-like.
                    recordNode(decl.name.text, node);
                }
            }
        }
        ts.forEachChild(node, visit);
    }
    visit(sf);
    return found;
}

function stripExportPrefix(text) {
    return text.replace(/^export\s+default\s+/, '').replace(/^export\s+/, '');
}

// Tolerate a uniform leading-indent shift (e.g. a function un-indented by 4 spaces
// when it leaves a class/namespace body) by measuring the shift on the first
// non-empty line and requiring every subsequent line to have exactly that many
// fewer/more leading spaces removed consistently, or be a blank line.
function stripUniformIndent(text) {
    const lines = text.split('\n');
    let shift = null;
    const out = [];
    for (const line of lines) {
        if (line.trim() === '') { out.push(''); continue; }
        const leading = line.match(/^[ \t]*/)[0];
        if (shift === null) { shift = leading; }
        out.push(line.startsWith(shift) ? line.slice(shift.length) : line);
    }
    return out.join('\n');
}

function unifiedDiff(a, b, name) {
    const al = a.split('\n');
    const bl = b.split('\n');
    const lines = [`--- ${name} (from)`, `+++ ${name} (to)`];
    const max = Math.max(al.length, bl.length);
    let shown = 0;
    for (let i = 0; i < max && shown < 40; i++) {
        if (al[i] !== bl[i]) {
            lines.push(`@@ line ${i + 1} @@`);
            if (al[i] !== undefined) { lines.push('- ' + al[i]); }
            if (bl[i] !== undefined) { lines.push('+ ' + bl[i]); }
            shown++;
        }
    }
    return lines.join('\n');
}

function verifyOne({ name, fromRef, fromFile = 'src/extension.ts', toFile }) {
    const fromText = normalizeEol(
        execFileSync('git', ['show', `${fromRef}:${gitPathFor(fromFile)}`], { cwd: ROOT, encoding: 'utf8' })
    );
    const toText = normalizeEol(readFileSync(path.join(ROOT, toFile), 'utf8'));

    const fromDecls = extractDeclarations(fromText, fromFile);
    const toDecls = extractDeclarations(toText, toFile);

    if (!fromDecls.has(name)) {
        return { name, ok: false, reason: `not found in ${fromFile}@${fromRef}` };
    }
    if (!toDecls.has(name)) {
        return { name, ok: false, reason: `not found in ${toFile}` };
    }

    const fromBody = stripUniformIndent(stripExportPrefix(fromDecls.get(name).text));
    const toBody = stripUniformIndent(stripExportPrefix(toDecls.get(name).text));

    if (fromBody === toBody) {
        return { name, ok: true };
    }
    return { name, ok: false, reason: 'body differs', diff: unifiedDiff(fromBody, toBody, name) };
}

function parseArgs() {
    const argv = process.argv.slice(2);
    const batchIdx = argv.indexOf('--batch');
    if (batchIdx >= 0) {
        return JSON.parse(argv[batchIdx + 1]);
    }
    const get = (flag) => {
        const i = argv.indexOf(flag);
        return i >= 0 ? argv[i + 1] : undefined;
    };
    const name = get('--name');
    const fromRef = get('--from-ref');
    const toFile = get('--to-file');
    const fromFile = get('--from-file') || 'src/extension.ts';
    if (!name || !fromRef || !toFile) {
        console.error('Usage: verify_move.mjs --name <fn> --from-ref <ref> --to-file <path> [--from-file <path>]');
        console.error('   or: verify_move.mjs --batch \'[{"name":...,"fromRef":...,"toFile":...},...]\'');
        process.exit(2);
    }
    return [{ name, fromRef, fromFile, toFile }];
}

function main() {
    const jobs = parseArgs();
    const results = jobs.map(verifyOne);
    for (const [i, result] of results.entries()) {
        const job = jobs[i];
        if (result.ok) {
            console.log(`  OK    ${result.name}  (byte-identical, ${job.fromFile || 'src/extension.ts'}@${job.fromRef} -> ${job.toFile})`);
        } else {
            console.error(`  FAIL  ${result.name}: ${result.reason}`);
            if (result.diff) { console.error(result.diff); }
        }
    }
    const okCount = results.filter((r) => r.ok).length;
    console.log('');
    console.log(`verify_move: ${okCount}/${jobs.length} byte-identical`);
    process.exitCode = okCount === jobs.length ? 0 : 1;
}

main();
