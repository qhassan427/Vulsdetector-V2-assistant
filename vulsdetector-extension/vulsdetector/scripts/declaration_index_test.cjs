const assert = require('assert');
const { DeclarationIndex, baseSymbol, typeNameOf } = require('../out/declarationIndex.js');
const { MacroIndex } = require('../out/macroResolver.js');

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

function build(files, macroFiles = {}) {
  const declarations = new DeclarationIndex();
  const macros = new MacroIndex();
  for (const [path, source] of Object.entries(files)) {
    declarations.addFile(source, path);
    macros.addFile(source, path);
  }
  for (const [path, source] of Object.entries(macroFiles)) {
    macros.addFile(source, path);
  }
  return { declarations, macros };
}

console.log('expression helpers');

check('baseSymbol reduces lvalues', () => {
  assert.strictEqual(baseSymbol('sc->strbuff'), 'strbuff');
  assert.strictEqual(baseSymbol('(char*)buf'), 'buf');
  assert.strictEqual(baseSymbol('tmp[i]'), 'tmp');
  assert.strictEqual(baseSymbol('&llao[4]'), 'llao');
  assert.strictEqual(baseSymbol('  *p '), 'p');
});

check('typeNameOf strips qualifiers and pointers', () => {
  assert.strictEqual(typeNameOf('struct nfc_llcp_local *'), 'nfc_llcp_local');
  assert.strictEqual(typeNameOf('const struct Foo'), 'Foo');
  assert.strictEqual(typeNameOf('scheme *'), 'scheme');
});

console.log('\nlocal array capacity');

check('literal extent resolves', () => {
  const { declarations, macros } = build({
    'a.c': 'void f(void) {\n    char tmp[255];\n    memcpy(tmp, src, len);\n}\n'
  });
  const result = declarations.resolveCapacity('tmp', macros, 'f');
  assert.strictEqual(result.found, true);
  assert.strictEqual(result.capacity, 255);
  assert.strictEqual(result.evidence, 'a.c:2');
  assert.strictEqual(result.via, 'declaration');
});

check('macro extent resolves and records the substitution', () => {
  const { declarations, macros } = build(
    { 'a.c': 'void f(void) {\n    char line[LINESIZE];\n}\n' },
    { 'limits.h': '#define LINESIZE 1024\n' }
  );
  const result = declarations.resolveCapacity('line', macros, 'f');
  assert.strictEqual(result.capacity, 1024);
  assert.deepStrictEqual(result.macroChain, ['LINESIZE=1024']);
  assert.strictEqual(result.sizeExpression, 'LINESIZE');
});

check('arithmetic extent with a macro folds', () => {
  const { declarations, macros } = build(
    { 'a.c': 'void f(void) {\n    char cmd[PATH_MAX*2+50];\n}\n' },
    { 'local.h': '#define PATH_MAX 4096\n' }
  );
  assert.strictEqual(declarations.resolveCapacity('cmd', macros, 'f').capacity, 8242);
});

check('extent from a system-header constant abstains and names it', () => {
  const { declarations, macros } = build({
    'a.c': 'void f(void) {\n    char cmd[PATH_MAX*2+50];\n}\n'
  });
  const result = declarations.resolveCapacity('cmd', macros, 'f');
  assert.strictEqual(result.found, false);
  assert.strictEqual(result.capacity, undefined);
  assert.match(result.reason, /PATH_MAX/);
  assert.strictEqual(result.band, 'not-read', 'the macro itself could not be read from the workspace');
  assert.strictEqual(result.subject, 'PATH_MAX');
});

check('a pointer reports no intrinsic capacity', () => {
  const { declarations, macros } = build({
    'a.c': 'void f(void) {\n    char *p;\n    p = something();\n}\n'
  });
  const result = declarations.resolveCapacity('p', macros, 'f');
  assert.strictEqual(result.found, false);
  assert.match(result.reason, /pointer/);
  assert.strictEqual(result.band, 'no-static-bound', 'read fully; a pointer just has no static extent');
  assert.strictEqual(result.subject, 'p');
});

check('multi-dimensional arrays use the innermost extent', () => {
  const { declarations, macros } = build({
    'a.c': 'void f(void) {\n    char grid[4][16];\n}\n'
  });
  assert.strictEqual(declarations.resolveCapacity('grid', macros, 'f').capacity, 16);
});

console.log('\nstruct fields, resolved through the base object type');

check('field capacity resolves via the declared type', () => {
  const { declarations, macros } = build(
    {
      'scheme-private.h': 'struct scheme {\n    int flags;\n    char strbuff[LINESIZE];\n};\n',
      'scheme.c': 'void atom2str(scheme *sc) {\n    strcpy(sc->strbuff, "#\\\\");\n}\n'
    },
    { 'scheme-private.h': '#define LINESIZE 1024\n' }
  );
  const result = declarations.resolveCapacity('sc->strbuff', macros, 'atom2str');
  assert.strictEqual(result.found, true);
  assert.strictEqual(result.capacity, 1024);
  assert.strictEqual(result.symbol, 'scheme.strbuff');
  assert.strictEqual(result.via, 'type-field');
});

check('a same-named field in an unrelated type is NOT used', () => {
  // The 88-`gb` case: resolving by field name alone picks the wrong struct.
  const { declarations, macros } = build({
    'omapdss.h': 'struct omap_dss_device {\n    short gb;\n};\n',
    'llcp.h': 'struct nfc_llcp_local {\n    unsigned char gb[48];\n};\n',
    'llcp_core.c': 'int nfc_llcp_build_gb(struct nfc_llcp_local *local) {\n    memcpy(gb_cur, local->gb, 4);\n}\n'
  });
  const result = declarations.resolveCapacity('local->gb', macros, 'nfc_llcp_build_gb');
  assert.strictEqual(result.found, true);
  assert.strictEqual(result.capacity, 48, 'must come from nfc_llcp_local, not omap_dss_device');
  assert.strictEqual(result.symbol, 'nfc_llcp_local.gb');
});

check('unknown base type abstains rather than guessing a field', () => {
  const { declarations, macros } = build({
    'a.c': 'void f(struct external_t *e) {\n    memcpy(e->buf, src, n);\n}\n'
  });
  const result = declarations.resolveCapacity('e->buf', macros, 'f');
  assert.strictEqual(result.found, false);
  assert.match(result.reason, /not declared|not defined|no field/);
  assert.strictEqual(result.band, 'not-read', 'the type is simply missing from the indexed workspace');
  assert.strictEqual(result.subject, 'external_t');
});

check('nested aggregates do not leak fields into the outer type', () => {
  const { declarations, macros } = build({
    'a.h': 'struct Outer {\n    struct Inner {\n        char inner_buf[8];\n    } nested;\n    char outer_buf[64];\n};\n'
  });
  const outer = declarations.resolveTypeDefinition('Outer');
  assert.ok(outer, 'Outer should be indexed');
  assert.deepStrictEqual(outer.fields.map(f => f.name).sort(), ['nested', 'outer_buf']);
  assert.strictEqual(declarations.resolveTypeDefinition('Inner').fields[0].name, 'inner_buf');
});

check('field resolution never falls back to a by-name search', () => {
  // `sc` is undeclared here, so the base type is unknown. A by-name lookup
  // would still find `strbuff` in the unrelated struct and report its extent.
  const { declarations, macros } = build({
    'other.h': 'struct unrelated {\n    char strbuff[7];\n};\n',
    'a.c': 'void f(void) {\n    strcpy(sc->strbuff, "x");\n}\n'
  });
  const result = declarations.resolveCapacity('sc->strbuff', macros, 'f');
  assert.strictEqual(result.found, false, 'unknown base type must not yield a capacity');
  assert.notStrictEqual(result.capacity, 7, 'must not borrow the unrelated struct extent');
});

check('the via field records how the capacity was reached', () => {
  const { declarations, macros } = build({
    'h.h': 'struct S {\n    char f[16];\n};\n',
    'a.c': 'void g(struct S *s) {\n    char local[32];\n    memcpy(s->f, local, 4);\n}\n'
  });
  assert.strictEqual(declarations.resolveCapacity('local', macros, 'g').via, 'declaration');
  assert.strictEqual(declarations.resolveCapacity('s->f', macros, 'g').via, 'type-field');
});

console.log('\nscope preference and ambiguity');

check('same-named locals in different functions resolve by scope', () => {
  const { declarations, macros } = build({
    'a.c': 'void small(void) {\n    char buf[8];\n}\n\nvoid large(void) {\n    char buf[4096];\n}\n'
  });
  assert.strictEqual(declarations.resolveCapacity('buf', macros, 'small').capacity, 8);
  assert.strictEqual(declarations.resolveCapacity('buf', macros, 'large').capacity, 4096);
});

check('unscoped lookup with several candidates is flagged ambiguous', () => {
  const { declarations } = build({
    'a.c': 'void small(void) {\n    char buf[8];\n}\n\nvoid large(void) {\n    char buf[4096];\n}\n'
  });
  const lookup = declarations.resolveDeclaration('buf');
  assert.strictEqual(lookup.candidateCount, 2);
  assert.strictEqual(lookup.ambiguous, true);
});

check('undeclared symbol reports absence', () => {
  const { declarations, macros } = build({ 'a.c': 'void f(void) {\n    int x;\n}\n' });
  const result = declarations.resolveCapacity('nowhere', macros, 'f');
  assert.strictEqual(result.found, false);
  assert.match(result.reason, /not declared/);
  assert.strictEqual(result.band, 'not-read');
  assert.strictEqual(result.subject, 'nowhere');
});

check('declarations inside comments and strings are ignored', () => {
  const { declarations } = build({
    'a.c': 'void f(void) {\n    /* char ghost[9]; */\n    const char *s = "char phantom[9];";\n}\n'
  });
  assert.strictEqual(declarations.resolveDeclaration('ghost').found, false);
  assert.strictEqual(declarations.resolveDeclaration('phantom').found, false);
});

console.log('\nmultiple declarators on one line');

check('each declarator keeps its own extent', () => {
  // toybox dhcpd.c: `char lease_nip6[16], duid[20];` recorded lease_nip6 as 20,
  // the size of the array beside it, and dropped duid entirely.
  const { declarations, macros } = build({
    'a.h': 'typedef struct {\n  char lease_nip6[16], duid[20];\n} dyn_lease6;\n'
  });
  const type = declarations.resolveTypeDefinition('dyn_lease6');
  assert.deepStrictEqual(type.fields.map(field => [field.name, field.arraySize]),
    [['lease_nip6', '16'], ['duid', '20']]);
  assert.strictEqual(declarations.resolveCapacity('lease_nip6', macros).capacity, 16);
  assert.strictEqual(declarations.resolveCapacity('duid', macros).capacity, 20);
});

check('pointer depth is per declarator, not per line', () => {
  const { declarations } = build({
    'a.c': 'void f(void)\n{\n  char a[4], *p, b[2][8];\n  use(a, p, b);\n}\n'
  });
  assert.strictEqual(declarations.resolveDeclaration('a', 'f').declaration.isPointer, false);
  assert.strictEqual(declarations.resolveDeclaration('p', 'f').declaration.isPointer, true);
  assert.strictEqual(declarations.resolveDeclaration('b', 'f').declaration.arraySize, '8',
    'the innermost extent of a multi-dimensional declarator');
});

check('initialisers do not swallow the following declarator', () => {
  const { declarations } = build({
    'a.c': 'void f(void)\n{\n  int n = 3, m;\n  use(n, m);\n}\n'
  });
  assert.strictEqual(declarations.resolveDeclaration('m', 'f').found, true);
});

console.log('\nmember access paths');

const { parseAccessPath } = require('../out/declarationIndex.js');

check('an access path splits into a base and its accessors', () => {
  assert.deepStrictEqual(parseAccessPath('a->b->c'),
    { base: 'a', steps: [{ kind: 'member', name: 'b' }, { kind: 'member', name: 'c' }] });
  assert.deepStrictEqual(parseAccessPath('&arr[i].f'),
    { base: 'arr', steps: [{ kind: 'index' }, { kind: 'member', name: 'f' }] });
  assert.strictEqual(parseAccessPath('plain'), undefined, 'no accessors is not a member access');
  assert.strictEqual(parseAccessPath('f(x)->g'), undefined, 'a call has no declaration to walk from');
  assert.strictEqual(parseAccessPath('(p + 1)->g'), undefined);
});

const NESTED = {
  'a.h': 'struct inner {\n    char name[64];\n    char *ptr;\n};\n'
    + 'struct outer {\n    struct inner slot;\n    struct inner *link;\n    struct inner list[8];\n};\n',
  'a.c': 'void f(struct outer *o) {\n    use(o);\n}\n'
};

check('a two-hop chain resolves through declared types', () => {
  const { declarations, macros } = build(NESTED);
  const result = declarations.resolveCapacity('o->link->name', macros, 'f');
  assert.strictEqual(result.found, true, result.reason);
  assert.strictEqual(result.capacity, 64);
});

check('an indexed base is a step, not a stop', () => {
  const { declarations, macros } = build(NESTED);
  const result = declarations.resolveCapacity('o->list[i].name', macros, 'f');
  assert.strictEqual(result.found, true, result.reason);
  assert.strictEqual(result.capacity, 64);
});

check('a trailing index abstains rather than report the array extent', () => {
  const { declarations, macros } = build(NESTED);
  const result = declarations.resolveCapacity('o->slot.name[i]', macros, 'f');
  assert.strictEqual(result.found, false);
  assert.match(result.reason, /indexed element/);
  assert.strictEqual(result.band, 'no-static-bound', 'read fully; an element has no extent of its own');
});

check('an unindexed type in the chain names the blocking type', () => {
  const { declarations, macros } = build({
    'a.h': 'struct outer { struct missing *link; };\n',
    'a.c': 'void f(struct outer *o) {\n    use(o);\n}\n'
  });
  const result = declarations.resolveCapacity('o->link->name', macros, 'f');
  assert.strictEqual(result.found, false);
  assert.match(result.reason, /type 'missing' is not defined/);
  assert.strictEqual(result.band, 'not-read');
  assert.strictEqual(result.subject, 'missing');
});

check('a member absent from the resolved type is not matched by name elsewhere', () => {
  const { declarations, macros } = build(NESTED);
  const result = declarations.resolveCapacity('o->slot.nope', macros, 'f');
  assert.strictEqual(result.found, false);
  assert.match(result.reason, /has no field 'nope'/);
  assert.strictEqual(result.band, 'not-read');
  assert.strictEqual(result.subject, 'inner');
});

check('parameters are distinguished from locals for caller fallback', () => {
  const { declarations } = build({
    'a.c': 'void f(char *buf) {\n    char local[4];\n}\n'
  });
  assert.strictEqual(declarations.isParameterOf('buf', 'f'), true);
  assert.strictEqual(declarations.isParameterOf('local', 'f'), false);
  assert.strictEqual(declarations.isParameterOf('buf', 'other'), false);
});

check('an indexed element does not report the extent of its array', () => {
  const { declarations, macros } = build({
    'a.c': 'void f(void) {\n    char *bufs[12];\n    use(bufs[i]);\n}\n'
  });
  const result = declarations.resolveCapacity('bufs[i]', macros, 'f');
  assert.strictEqual(result.found, false);
  assert.match(result.reason, /indexed element/);
  assert.strictEqual(result.band, 'no-static-bound');
});

console.log('file-scope globals');

// The line that motivated the pass, copied verbatim from toybox/toys.h:132.
const TOYS_H = 'extern char **environ, *toybox_version, toybuf[4096], libbuf[4096];\n';

check('a global array declared in a header carries its capacity', () => {
  const { declarations, macros } = build({
    'toys.h': TOYS_H,
    'a.c': 'void f(void) {\n    sprintf(toybuf, "%s", s);\n}\n'
  });
  const result = declarations.resolveCapacity('toybuf', macros, 'f');
  assert.strictEqual(result.found, true, result.reason);
  assert.strictEqual(result.capacity, 4096);
  assert.strictEqual(result.evidence, 'toys.h:1');
});

check('a neighbouring declarator does not lend its extent', () => {
  const { declarations, macros } = build({ 'toys.h': TOYS_H });
  assert.strictEqual(declarations.resolveCapacity('libbuf', macros).capacity, 4096);
  // `*toybox_version` is a pointer in the same list and must stay one.
  const pointer = declarations.resolveCapacity('toybox_version', macros);
  assert.strictEqual(pointer.found, false);
  assert.match(pointer.reason, /is a pointer/);
});

check('a local shadows a global of the same name', () => {
  const { declarations, macros } = build({
    'toys.h': TOYS_H,
    'a.c': 'void f(void) {\n    char toybuf[8];\n    sprintf(toybuf, "%s", s);\n}\n'
  });
  assert.strictEqual(declarations.resolveCapacity('toybuf', macros, 'f').capacity, 8);
});

check('declarations that disagree about extent do not resolve', () => {
  const { declarations, macros } = build({
    'toys.h': 'extern char toybuf[4096];\n',
    'small.c': 'char toybuf[512];\n'
  });
  const result = declarations.resolveCapacity('toybuf', macros);
  assert.strictEqual(result.found, false);
  assert.match(result.reason, /disagree about extent or pointer depth/);
  assert.strictEqual(result.band, 'not-read');
  assert.strictEqual(result.subject, 'toybuf');
});

check('an extern declaration and its matching definition still resolve', () => {
  const { declarations, macros } = build({
    'toys.h': 'extern char toybuf[4096];\n',
    'main.c': 'char toybuf[4096];\n'
  });
  assert.strictEqual(declarations.resolveCapacity('toybuf', macros).capacity, 4096);
});

check('function bodies, type bodies and prototypes are not read as globals', () => {
  const { declarations, macros } = build({
    'a.c': [
      'struct s {',
      '    char field[16];',
      '};',
      'int prototype(char *buf);',
      'typedef char alias[32];',
      'void f(void) {',
      '    char inner[64];',
      '}',
      ''
    ].join('\n')
  });
  // `field` is a field, not a global; `inner` is a local of `f`.
  assert.strictEqual(declarations.resolveDeclaration('field').declaration.kind, 'field');
  assert.strictEqual(declarations.resolveDeclaration('inner').declaration.kind, 'var');
  assert.strictEqual(declarations.resolveDeclaration('buf').found, false);
  assert.strictEqual(declarations.resolveDeclaration('alias').found, false);
});

check('a destination displaced by a constant reports the remaining room', () => {
  const { declarations, macros } = build({
    'a.c': 'void f(void) {\n  char buf[16];\n  memcpy(buf+4, s, 8);\n}\n'
  });
  const plus = declarations.resolveCapacity('buf + 4', macros, 'f');
  assert.strictEqual(plus.capacity, 12);
  assert.strictEqual(plus.baseCapacity, 16);
  assert.strictEqual(plus.offsetBytes, 4);
  // `&buf[4]` is the same displacement written with an index.
  assert.strictEqual(declarations.resolveCapacity('&buf[4]', macros, 'f').capacity, 12);
});

check('pointer arithmetic counts in elements, not bytes', () => {
  const { declarations, macros } = build({
    'a.c': 'void f(void) {\n  int nums[8];\n  memcpy(nums+2, s, 8);\n}\n'
  });
  assert.strictEqual(declarations.resolveCapacity('nums + 2', macros, 'f').capacity, 6);
});

check('a cast makes the displacement unit unknowable, so it does not fold', () => {
  // `(char *)nums + 4` advances four bytes, not four ints. Subtracting 4 from
  // a capacity counted in ints would overstate the room by three elements.
  const { declarations, macros } = build({
    'a.c': 'void f(void) {\n  int nums[8];\n  memcpy((char*)nums+4, s, 8);\n}\n'
  });
  const r = declarations.resolveCapacity('(char*)nums + 4', macros, 'f');
  assert.strictEqual(r.found, false);
  assert.strictEqual(r.capacity, undefined);
  assert.strictEqual(r.baseCapacity, 8, 'the base capacity is still a fact worth reporting');
});

check('a variable displacement abstains but names the base and its capacity', () => {
  const { declarations, macros } = build({
    'a.c': 'void f(int n) {\n  char buf[16];\n  memcpy(buf+n, s, 8);\n}\n'
  });
  const r = declarations.resolveCapacity('buf + n', macros, 'f');
  assert.strictEqual(r.found, false);
  assert.strictEqual(r.capacity, undefined, 'unknown room must not be reported as a capacity');
  assert.strictEqual(r.baseCapacity, 16);
  assert.match(r.reason, /displaced by 'n'/);
  assert.strictEqual(r.band, 'no-static-bound', 'the base is read fully; the offset just has no static bound');
  assert.strictEqual(r.subject, 'buf');
});

check('a displacement past the end of the base does not resolve', () => {
  const { declarations, macros } = build({
    'a.c': 'void f(void) {\n  char buf[8];\n  memcpy(buf+99, s, 1);\n}\n'
  });
  const r = declarations.resolveCapacity('buf + 99', macros, 'f');
  assert.strictEqual(r.found, false);
  assert.match(r.reason, /99 past 'buf'/);
  assert.strictEqual(r.band, 'no-static-bound');
  assert.strictEqual(r.subject, 'buf');
});

check('a backwards displacement resolves to nothing, not to its base', () => {
  // `buf - 4` addresses memory before the object. Reducing it to `buf` would
  // report 512 bytes of room for a destination that does not start there.
  const { declarations, macros } = build({
    'a.c': 'void f(void) {\n  char buf[512];\n  memcpy(buf-4, s, 8);\n}\n'
  });
  const r = declarations.resolveCapacity('buf - 4', macros, 'f');
  assert.strictEqual(r.found, false);
  assert.strictEqual(r.capacity, undefined);
  assert.match(r.reason, /displaced backwards/);
  assert.strictEqual(r.band, 'no-static-bound');
  assert.strictEqual(r.subject, 'buf');
});

check('a foldable offset expression is folded, and a member step is not a subtraction', () => {
  const { declarations, macros } = build({
    'h.h': 'struct vd_s { char f[40]; };\n',
    'a.c': 'void f(struct vd_s *s, int n) {\n  char buf[512];\n}\n'
  });
  // `510 - 4*16` is as fixed as `446`.
  assert.strictEqual(declarations.resolveCapacity('buf + 510 - 4*16', macros, 'f').capacity, 66);
  // The `-` in `->` must not read as a backwards displacement.
  assert.strictEqual(declarations.resolveCapacity('s->f + 4', macros, 'f').capacity, 36);
  assert.strictEqual(declarations.resolveCapacity('s->f + n', macros, 'f').baseCapacity, 40);
});

check('casts and address-of are stripped before resolution', () => {
  const { declarations, macros } = build({
    'h.h': 'struct vd_s { char payload[32]; };\n',
    'a.c': 'void f(struct vd_s *s) {\n  memcpy((void*)&s->payload, x, 4);\n}\n'
  });
  assert.strictEqual(declarations.resolveCapacity('(void*)&s->payload', macros, 'f').capacity, 32);
});

check('an attribute between struct and its tag does not hide the type', () => {
  const { declarations } = build({
    // toybox's `server_state_t`, verbatim in shape. Before this was handled the
    // header regex captured `__attribute__` as the tag, never reached `{`, and
    // the type plus every one of its fields was invisible.
    'state.h': [
      'typedef struct __attribute__((__may_alias__)) server_state_s {',
      '  unsigned char client_nip6[16];',
      '  char hostname[64];',
      '} server_state_t;',
      ''
    ].join('\n')
  });
  for (const spelling of ['server_state_s', 'server_state_t']) {
    const type = declarations.resolveTypeDefinition(spelling);
    assert.ok(type, `${spelling} should be indexed`);
    assert.strictEqual(Number(type.fields.find(f => f.name === 'hostname').arraySize), 64);
  }
});

check('a tagged typedef answers to both its tag and its alias', () => {
  const { declarations } = build({
    'dhcp.h': 'typedef struct dhcpc_state_s {\n  char iface[32];\n} dhcpc_result_t;\n'
  });
  assert.ok(declarations.resolveTypeDefinition('dhcpc_state_s'));
  assert.ok(declarations.resolveTypeDefinition('dhcpc_result_t'));
  // The alias is a type, never a member of whatever encloses the declaration.
  assert.strictEqual(declarations.resolveDeclaration('dhcpc_result_t').found, false);
});

check('a tagged aggregate with a trailing declarator still declares a member', () => {
  const { declarations } = build({
    'a.c': 'struct outer {\n  struct inner {\n    char b[8];\n  } nested;\n};\n'
  });
  // The counter-case for the alias change: without `typedef`, `nested` is a
  // member of `outer` and must not be registered as a type of its own.
  assert.strictEqual(declarations.resolveTypeDefinition('nested'), undefined);
  const outer = declarations.resolveTypeDefinition('outer');
  assert.ok(outer.fields.some(f => f.name === 'nested'));
});

check('an anonymous aggregate with a declarator is a member of its parent', () => {
  // toybox's server_state_s declares `union { ... } rcvd;`. Requiring a tag
  // meant `rcvd` was never a member, so gstate.rcvd.rcvd_pkt.chaddr could not
  // resolve at all.
  const { declarations, macros } = build({
    'state.h': 'typedef struct server_state_s {\n'
      + '  union {\n    struct inner_msg { char chaddr[16]; } rcvd_pkt;\n  } rcvd;\n'
      + '} server_state_t;\n',
    'state.c': 'void f(void) {\n  memcpy(gstate.rcvd.rcvd_pkt.chaddr, src, 16);\n}\n'
  });
  const state = declarations.resolveTypeDefinition('server_state_t');
  assert.ok(state.fields.some(f => f.name === 'rcvd'), 'rcvd must be a member');
  const chain = declarations.resolveCapacity('gstate.rcvd.rcvd_pkt.chaddr', macros, 'f');
  assert.strictEqual(chain.capacity, undefined, 'gstate is undeclared here, so the base must not resolve');
});

check('same-named anonymous aggregates in different parents do not collide', () => {
  // The unsafe-refutation shape: both were registered as a type named `data`,
  // and resolveTypeDefinition returns the first, so B's 4-byte member would
  // have reported A's 64-byte extent.
  const { declarations, macros } = build({
    'a.h': 'struct A {\n  union { char big[64]; } data;\n};\n'
      + 'struct B {\n  union { char small[4]; } data;\n};\n',
    'a.c': 'void f(struct A *a, struct B *b) {\n  memcpy(b->data.small, s, 4);\n}\n'
  });
  assert.strictEqual(declarations.resolveTypeDefinition('data'), undefined,
    'a declarator is not a type name');
  assert.strictEqual(declarations.resolveCapacity('b->data.small', macros, 'f').capacity, 4);
  assert.strictEqual(declarations.resolveCapacity('a->data.big', macros, 'f').capacity, 64);
});

check('an anonymous typedef at file scope is still named by its alias', () => {
  const { declarations } = build({
    'h.h': 'typedef struct {\n  char buf[32];\n} plain_t;\n'
  });
  assert.strictEqual(Number(declarations.resolveTypeDefinition('plain_t').fields[0].arraySize), 32);
});

check('packed and aligned attributes are tolerated on either side of the tag', () => {
  const { declarations } = build({
    'p.h': 'struct __attribute__((packed)) a { char x[4]; };\n'
      + 'struct b __attribute__((aligned(8))) { char y[9]; };\n'
  });
  assert.strictEqual(Number(declarations.resolveTypeDefinition('a').fields[0].arraySize), 4);
  assert.strictEqual(Number(declarations.resolveTypeDefinition('b').fields[0].arraySize), 9);
});

console.log(`\n${failures === 0 ? 'all declaration index tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
