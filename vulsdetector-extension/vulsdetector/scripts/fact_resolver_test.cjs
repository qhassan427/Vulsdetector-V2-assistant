'use strict';
// Unit test for the VS-Code-free fact resolver and filesystem workspace walker.
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { resolveFactCore, resolveFactCoreAsync } = require('../out/core/factResolver.js');
const { buildWorkspaceContextCore, walkSourceFiles } = require('../out/core/workspaceFiles.js');

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-fact-'));
fs.mkdirSync(path.join(root, 'src'));
fs.mkdirSync(path.join(root, 'node_modules'));
fs.writeFileSync(path.join(root, 'src', 'defs.h'), [
  '#define BUFSZ 64',
  '#define DOUBLE_BUF (BUFSZ * 2)',
  'struct packet { char name[BUFSZ]; int len; char *payload; };',
  ''
].join('\n'));
fs.writeFileSync(path.join(root, 'src', 'main.c'), [
  '#include "defs.h"',
  'char global_buf[DOUBLE_BUF];',
  'void handler(const char *in) {',
  '    char local[16];',
  '    strcpy(local, in);',
  '}',
  ''
].join('\n'));
fs.writeFileSync(path.join(root, 'node_modules', 'ignored.c'), '#define IGNORED 1\n');

let failures = 0;
function check(name, fn) {
  return Promise.resolve().then(fn).then(() => console.log(`  ok   ${name}`), error => {
    failures++;
    console.log(`  FAIL ${name}\n       ${error.stack || error.message}`);
  });
}

(async () => {
  console.log('fact resolver core');
  await check('capacity of a global array resolves through macros with provenance', () => {
    const result = resolveFactCore({ symbol: 'global_buf', kind: 'capacity', workspaceRoot: root });
    assert.strictEqual(result.found, true);
    const fact = result.facts[0];
    assert.strictEqual(fact.kind, 'capacity');
    assert.strictEqual(fact.value, 128);
    assert.ok(/main\.c:2$/.test(String(fact.provenance).split(path.sep).join('/')), fact.provenance);
  });
  await check('scoped local declaration is preferred', () => {
    const result = resolveFactCore({ symbol: 'local', kind: 'declaration', scope: 'handler', workspaceRoot: root });
    assert.strictEqual(result.found, true);
    assert.strictEqual(result.facts[0].sizeExpression, '16');
    assert.strictEqual(result.facts[0].line, 4);
  });
  await check('macro resolves with chain and numeric value', () => {
    const result = resolveFactCore({ symbol: 'DOUBLE_BUF', kind: 'macro', workspaceRoot: root });
    assert.strictEqual(result.found, true);
    assert.strictEqual(result.facts[0].value, 128);
  });
  await check('struct array field is indexed', () => {
    const result = resolveFactCore({ symbol: 'struct packet', kind: 'struct', workspaceRoot: root });
    assert.strictEqual(result.found, true);
    const name = result.facts[0].fields.find(f => f.name === 'name');
    assert.ok(name, 'array field is indexed');
    assert.strictEqual(name.arraySize, 'BUFSZ');
  });
  await check('constant expression folds', () => {
    const result = resolveFactCore({ symbol: 'BUFSZ * 2 + 1', kind: 'expression', workspaceRoot: root });
    assert.strictEqual(result.found, true);
    assert.strictEqual(result.facts[0].value, 129);
  });
  await check('unknown symbol abstains instead of guessing', () => {
    const result = resolveFactCore({ symbol: 'no_such_symbol', workspaceRoot: root });
    assert.strictEqual(result.found, false);
    assert.strictEqual(result.facts.length, 0);
    assert.ok(result.abstentionBand);
    assert.ok(result.reason);
  });
  await check('empty symbol abstains', () => {
    assert.strictEqual(resolveFactCore({ symbol: '  ' }).found, false);
  });
  await check('file outside the workspace root is refused', () => {
    const outside = path.join(os.tmpdir(), 'elsewhere.c');
    const result = resolveFactCore({ symbol: 'x', workspaceRoot: root, filePath: outside });
    assert.strictEqual(result.found, false);
    assert.ok(/outside the declared workspace root/.test(result.reason));
  });
  await check('async variant discovers sources and honours cancellation', async () => {
    const found = await resolveFactCoreAsync({ symbol: 'global_buf', kind: 'capacity', workspaceRoot: root });
    assert.strictEqual(found.found, true);
    const controller = new AbortController();
    controller.abort();
    const cancelled = await resolveFactCoreAsync({ symbol: 'global_buf', workspaceRoot: root, signal: controller.signal });
    assert.strictEqual(cancelled.found, false);
    assert.ok(/cancelled/.test(cancelled.reason));
  });

  console.log('filesystem workspace walker');
  await check('walker is sorted and skips excluded directories', () => {
    const seen = [];
    walkSourceFiles(root, { extensions: new Set(['.c', '.h']), skip: name => name === 'node_modules' }, file => { seen.push(path.basename(file)); });
    assert.deepStrictEqual(seen, ['defs.h', 'main.c']);
  });
  await check('buildWorkspaceContextCore indexes the tree and records truncation', async () => {
    const host = { config: { get: (_k, fallback) => fallback }, roots: [root], workspaceTrusted: true };
    const context = await buildWorkspaceContextCore(host);
    assert.ok(context && context.isReady);
    assert.strictEqual(context.stats.files, 2);
    assert.strictEqual(context.stats.complete, true);
    const limited = await buildWorkspaceContextCore(host, { maxFiles: 1 });
    assert.strictEqual(limited.stats.files, 1);
    assert.strictEqual(limited.stats.truncated, true);
    assert.strictEqual(limited.isComplete, false);
    const disabled = await buildWorkspaceContextCore({ ...host, config: { get: (k, f) => k === 'enableContextResolution' ? false : f } });
    assert.strictEqual(disabled, undefined);
  });

  fs.rmSync(root, { recursive: true, force: true });
  if (failures) { console.log(`\n${failures} failure(s)`); process.exit(1); }
  console.log('\nfact resolver tests passed');
})();
