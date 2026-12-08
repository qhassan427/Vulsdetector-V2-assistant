const assert = require('assert');
const path = require('path');
const {
  arraysFromClangAst,
  collectCompilerFacts,
  compileCommandForFile,
  factsFromClangAst,
  parseClangRecordLayouts
} = require('../out/compilerFacts.js');

const facts = arraysFromClangAst({
  kind: 'TranslationUnitDecl',
  inner: [
    { kind: 'VarDecl', name: 'bytes', type: { qualType: 'unsigned char[16]' }, loc: { line: 4 } },
    { kind: 'VarDecl', name: 'records', type: { qualType: 'Record[2]' }, loc: { line: 5 } },
    { kind: 'ParmVarDecl', name: 'decayed', type: { qualType: 'char *' }, loc: { line: 6 } }
  ]
});
assert.deepStrictEqual(facts[0], {
  name: 'bytes',
  qualifiedType: 'unsigned char[16]',
  elementCount: 16,
  byteCapacity: 16,
  line: 4,
  fromMacro: false
});
assert.strictEqual(facts[1].byteCapacity, undefined, 'aggregate capacity requires compiler layout evidence');
assert.strictEqual(facts.some(fact => fact.name === 'decayed'), false, 'decayed parameters must not become array-capacity facts');

const fallback = compileCommandForFile('C:\\work\\sample.cpp', 'C:\\work');
assert.strictEqual(fallback.source, 'safe-fallback');
assert.strictEqual(fallback.profile.driver, 'clang');
assert.ok(fallback.profile.issues.some(issue => issue.code === 'source-unavailable'));

const layouts = parseClangRecordLayouts(`
*** Dumping AST Record Layout
         0 | struct Pair
         0 |   int left
         4 |   int right
           | [sizeof=8, align=4]
`);
assert.deepStrictEqual(layouts[0], { name: 'Pair', kind: 'struct', byteSize: 8, alignment: 4 });
const cppLayouts = parseClangRecordLayouts(`
*** Dumping AST Record Layout
         0 | struct ProfileRecord
         0 |   int first
         4 |   int second
           | [sizeof=8, dsize=8, align=4,
           |  nvsize=8, nvalign=4]
`);
assert.deepStrictEqual(cppLayouts[0], {name: 'ProfileRecord', kind: 'struct', byteSize: 8, alignment: 4});
const aggregateFacts = factsFromClangAst({
  kind: 'TranslationUnitDecl',
  inner: [{ kind: 'VarDecl', name: 'records', type: { qualType: 'struct Pair[2]' }, loc: { line: 3 } }]
}, layouts);
assert.strictEqual(aggregateFacts.arrays[0].byteCapacity, 16);

async function main() {
  const fixture = path.resolve(__dirname, '..', 'test-fixtures', 'compiler-facts.c');
  const options = {roots: [path.dirname(fixture)], workspaceTrusted: true};
  const live = await collectCompilerFacts(fixture, path.dirname(fixture), undefined, false, undefined, options);
  assert.strictEqual(live.status, 'verified', `expected installed Clang facts, got: ${live.diagnostics.join(' ')}`);
  assert.strictEqual(live.frontend, 'clang');
  assert.ok(live.recordLayouts.some(record => record.name === 'Pair' && record.byteSize === 8));
  assert.ok(live.arrays.some(array => array.name === 'records' && array.byteCapacity === 16));
  assert.ok(live.declarations.some(declaration => declaration.name === 'input' && declaration.kind === 'parameter'));
  assert.ok(live.aliases.some(alias => alias.alias === 'alias'));
  assert.ok(live.calls.some(call => call.callee === 'consume'));
  assert.ok(live.guards.some(guard => guard.referencedNames.includes('input')));
  const repeated = await collectCompilerFacts(fixture, path.dirname(fixture), undefined, false, undefined, options);
  const payload=bundle=>{const {scanReceipt,...facts}=bundle;return JSON.parse(JSON.stringify(facts));};
  assert.deepStrictEqual(payload(repeated),payload(live),'reused facts must retain their observable payload');
  assert.notStrictEqual(repeated.scanReceipt.id,live.scanReceipt.id,'cache reuse must bind a fresh admission receipt');
  assert.strictEqual(repeated.scanReceipt.sourceSha256,live.scanReceipt.sourceSha256);
  console.log('Compiler facts tests passed, including C/C++ record layouts');
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
