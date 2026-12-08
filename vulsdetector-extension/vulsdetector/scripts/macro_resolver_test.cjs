const assert = require('assert');
const {
  MacroIndex,
  collectMacroDefinitions,
  evaluateConstantExpression
} = require('../out/macroResolver.js');

let failures = 0;
function check(name, fn) {
  try {
    fn();
    console.log(`  ok   ${name}`);
  } catch (error) {
    failures++;
    console.log(`  FAIL ${name}\n       ${error.message}`);
  }
}

console.log('constant expression evaluation');

check('decimal, hex, octal and binary literals', () => {
  assert.strictEqual(evaluateConstantExpression('1024'), 1024);
  assert.strictEqual(evaluateConstantExpression('0x100'), 256);
  assert.strictEqual(evaluateConstantExpression('0755'), 493);
  assert.strictEqual(evaluateConstantExpression('0b1010'), 10);
});

check('integer suffixes are ignored', () => {
  assert.strictEqual(evaluateConstantExpression('64UL'), 64);
  assert.strictEqual(evaluateConstantExpression('8u'), 8);
});

check('arithmetic honours precedence and parentheses', () => {
  assert.strictEqual(evaluateConstantExpression('2*16+1'), 33);
  assert.strictEqual(evaluateConstantExpression('(2+3)*4'), 20);
  assert.strictEqual(evaluateConstantExpression('100/7'), 14, 'C integer division truncates');
  assert.strictEqual(evaluateConstantExpression('100%7'), 2);
});

check('shifts and unary operators', () => {
  assert.strictEqual(evaluateConstantExpression('1<<10'), 1024);
  assert.strictEqual(evaluateConstantExpression('1024>>2'), 256);
  assert.strictEqual(evaluateConstantExpression('-5+10'), 5);
});

check('sizeof(char) folds to 1', () => {
  assert.strictEqual(evaluateConstantExpression('sizeof(char)*64'), 64);
  assert.strictEqual(evaluateConstantExpression('sizeof(unsigned char)*8'), 8);
});

check('non-constant input yields undefined rather than a guess', () => {
  assert.strictEqual(evaluateConstantExpression('n+1'), undefined);
  assert.strictEqual(evaluateConstantExpression('len'), undefined);
  assert.strictEqual(evaluateConstantExpression(''), undefined);
  assert.strictEqual(evaluateConstantExpression('1/0'), undefined, 'division by zero must not throw');
  assert.strictEqual(evaluateConstantExpression('2 +'), undefined, 'trailing operator is not constant');
  assert.strictEqual(evaluateConstantExpression('(2+3'), undefined, 'unbalanced parens are not constant');
});

check('comparison and logical operators are refused, not mis-evaluated', () => {
  assert.strictEqual(evaluateConstantExpression('1<2'), undefined);
  assert.strictEqual(evaluateConstantExpression('1&&1'), undefined);
});

check('no code execution path exists for hostile input', () => {
  // Would be catastrophic under eval/new Function; must simply not evaluate.
  assert.strictEqual(evaluateConstantExpression('process.exit(1)'), undefined);
  assert.strictEqual(evaluateConstantExpression('(function(){return 1})()'), undefined);
});

console.log('\n#define extraction');

check('object-like and function-like definitions', () => {
  const defs = collectMacroDefinitions(
    '#define LINESIZE 1024\n#define MIN(a,b) ((a)<(b)?(a):(b))\n',
    'scheme-private.h'
  );
  assert.strictEqual(defs.length, 2);
  assert.deepStrictEqual(
    { name: defs[0].name, value: defs[0].value, fn: defs[0].isFunctionLike, line: defs[0].line },
    { name: 'LINESIZE', value: '1024', fn: false, line: 1 }
  );
  assert.strictEqual(defs[1].isFunctionLike, true);
});

check('line continuations are joined and the start line is kept', () => {
  const defs = collectMacroDefinitions('#define TOTAL (1 + \\\n     2 + \\\n     3)\n', 'a.h');
  assert.strictEqual(defs.length, 1);
  assert.strictEqual(defs[0].line, 1);
  assert.strictEqual(evaluateConstantExpression(defs[0].value), 6);
});

check('commented-out defines are ignored', () => {
  const defs = collectMacroDefinitions('/* #define DEAD 1 */\n// #define ALSO_DEAD 2\n#define LIVE 3\n', 'a.h');
  assert.deepStrictEqual(defs.map(d => d.name), ['LIVE']);
});

check('indented and spaced directives are recognised', () => {
  const defs = collectMacroDefinitions('  #  define SPACED 7\n', 'a.h');
  assert.deepStrictEqual(defs.map(d => [d.name, d.value]), [['SPACED', '7']]);
});

console.log('\nmacro index resolution');

function indexOf(files) {
  const index = new MacroIndex();
  for (const [path, source] of Object.entries(files)) {
    index.addFile(source, path);
  }
  return index;
}

check('resolves a numeric macro with provenance', () => {
  const index = indexOf({ 'scheme-private.h': '#define LINESIZE 1024\n' });
  const result = index.resolve('LINESIZE');
  assert.strictEqual(result.found, true);
  assert.strictEqual(result.numeric, 1024);
  assert.strictEqual(result.evidence, 'scheme-private.h:1');
  assert.strictEqual(result.conflicting, false);
});

check('folds arithmetic inside a macro body', () => {
  const index = indexOf({ 'a.h': '#define BUF (64 * 2 + 1)\n' });
  assert.strictEqual(index.resolve('BUF').numeric, 129);
});

check('follows an alias chain', () => {
  const index = indexOf({ 'a.h': '#define OUTER INNER\n#define INNER 512\n' });
  const result = index.resolve('OUTER');
  assert.strictEqual(result.numeric, 512);
  assert.deepStrictEqual(result.expansionChain, ['OUTER', 'INNER']);
});

check('cyclic definitions terminate without a value', () => {
  const index = indexOf({ 'a.h': '#define A B\n#define B A\n' });
  const result = index.resolve('A');
  assert.strictEqual(result.numeric, undefined);
  assert.match(result.reason, /cyclic/);
});

check('conflicting definitions refuse a number and say why', () => {
  const index = indexOf({
    'config_a.h': '#define MAXLEN 128\n',
    'config_b.h': '#define MAXLEN 256\n'
  });
  const result = index.resolve('MAXLEN');
  assert.strictEqual(result.conflicting, true);
  assert.strictEqual(result.numeric, undefined, 'build-dependent value must not be asserted');
  assert.strictEqual(result.definitionCount, 2);
  assert.match(result.reason, /build-dependent/);
});

check('identical duplicate definitions are not treated as conflicting', () => {
  const index = indexOf({ 'a.h': '#define SIZE 32\n', 'b.h': '#define SIZE 32\n' });
  const result = index.resolve('SIZE');
  assert.strictEqual(result.conflicting, false);
  assert.strictEqual(result.numeric, 32);
});

check('undefined macro reports absence rather than failing silently', () => {
  const index = indexOf({ 'a.h': '#define OTHER 1\n' });
  const result = index.resolve('PATH_MAX');
  assert.strictEqual(result.found, false);
  assert.strictEqual(result.numeric, undefined);
  assert.match(result.reason, /system header/);
});

check('function-like macros are found but not treated as constants', () => {
  const index = indexOf({ 'a.h': '#define MIN(a,b) ((a)<(b)?(a):(b))\n' });
  const result = index.resolve('MIN');
  assert.strictEqual(result.found, true);
  assert.strictEqual(result.numeric, undefined);
  assert.match(result.reason, /function-like/);
});

console.log('\nsize-expression evaluation');

check('substitutes macros and reports the substitutions', () => {
  const index = indexOf({ 'limits_local.h': '#define PATH_MAX 4096\n' });
  const result = index.evaluateExpression('PATH_MAX*2+50');
  assert.strictEqual(result.value, 8242);
  assert.deepStrictEqual(result.substitutions, ['PATH_MAX=4096']);
  assert.strictEqual(result.unresolved, undefined);
});

check('names the first unresolved identifier', () => {
  const index = new MacroIndex();
  const result = index.evaluateExpression('PATH_MAX*2+50');
  assert.strictEqual(result.value, undefined);
  assert.strictEqual(result.unresolved, 'PATH_MAX');
});

check('a conflicting macro leaves the expression unresolved', () => {
  const index = indexOf({ 'a.h': '#define N 8\n', 'b.h': '#define N 16\n' });
  const result = index.evaluateExpression('N*4');
  assert.strictEqual(result.value, undefined);
  assert.strictEqual(result.unresolved, 'N');
});

check('the real GIMP case resolves end to end', () => {
  // From the research corpus: reviewers abstained because sc->strbuff's
  // capacity was unavailable. LINESIZE is the fact that settles it.
  const index = indexOf({
    'plug-ins/script-fu/tinyscheme/scheme-private.h': '#define LINESIZE 1024\n'
  });
  const result = index.evaluateExpression('LINESIZE');
  assert.strictEqual(result.value, 1024);
  assert.strictEqual(index.resolve('LINESIZE').evidence,
    'plug-ins/script-fu/tinyscheme/scheme-private.h:1');
});

console.log(`\n${failures === 0 ? 'all macro resolver tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
