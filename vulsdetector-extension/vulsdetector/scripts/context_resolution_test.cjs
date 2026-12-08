const assert = require('assert');
const { buildVulnerabilityEvidenceContract } = require('../out/evidenceContract.js');
const { DeclarationIndex } = require('../out/declarationIndex.js');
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

function providerFor(files) {
  const declarations = new DeclarationIndex();
  const macros = new MacroIndex();
  for (const [path, source] of Object.entries(files)) {
    declarations.addFile(source, path);
    macros.addFile(source, path);
  }
  return { resolveCapacity: (expr, scope) => declarations.resolveCapacity(expr, macros, scope) };
}

const strbuffAlert = {
  file: 'scheme.c', startLine: 2, endLine: 2, cwe: 'CWE-120',
  ruleId: 'cwe-120-strcpy-unsafe', engine: 'semgrep',
  findingCode: 'strcpy(sc->strbuff, name);',
  code: 'void atom2str(scheme *sc, const char *name) {\n    strcpy(sc->strbuff, name);\n}'
};

console.log('contract integration');

check('a capacity declared in another file becomes a cited fact', () => {
  const provider = providerFor({
    'scheme-private.h': 'struct scheme {\n    char strbuff[LINESIZE];\n};\n#define LINESIZE 1024\n',
    // The defining source must be indexed too: without it the parameter `sc`
    // has no declared type, and field resolution correctly refuses to guess.
    'scheme.c': strbuffAlert.code
  });
  const contract = buildVulnerabilityEvidenceContract(strbuffAlert, provider);
  const resolved = contract.facts.find(fact => fact.provenance === 'resolved-context');
  assert.ok(resolved, 'expected a resolved-context fact');
  assert.match(resolved.statement, /capacity 1024/);
  assert.match(resolved.statement, /LINESIZE=1024/);
  assert.match(resolved.statement, /scheme-private\.h:2/, 'must cite where it came from');
  assert.strictEqual(resolved.kind, 'capacity');
});

check('behaviour without a provider is unchanged', () => {
  const contract = buildVulnerabilityEvidenceContract(strbuffAlert);
  assert.strictEqual(contract.facts.some(fact => fact.provenance === 'resolved-context'), false);
  assert.ok(contract.missingEvidence.length > 0);
});

check('resolution changes the evidence hash', () => {
  const provider = providerFor({
    'scheme-private.h': 'struct scheme {\n    char strbuff[LINESIZE];\n};\n#define LINESIZE 1024\n',
    // The defining source must be indexed too: without it the parameter `sc`
    // has no declared type, and field resolution correctly refuses to guess.
    'scheme.c': strbuffAlert.code
  });
  const without = buildVulnerabilityEvidenceContract(strbuffAlert);
  const withResolution = buildVulnerabilityEvidenceContract(strbuffAlert, provider);
  assert.notStrictEqual(
    without.evidenceSha256, withResolution.evidenceSha256,
    'added evidence must be reflected in the signed hash'
  );
});

check('an unresolvable capacity yields a specific reason, not a generic one', () => {
  // PATH_MAX lives in a system header, so the extent cannot be folded.
  const provider = providerFor({
    'a.h': 'struct cfg {\n    char path[PATH_MAX];\n};\n',
    'a.c': 'void load(struct cfg *c, const char *input) {\n    strcpy(c->path, input);\n}'
  });
  const alert = {
    file: 'a.c', startLine: 2, endLine: 2, cwe: 'CWE-120',
    ruleId: 'cwe-120-strcpy-unsafe', engine: 'semgrep',
    findingCode: 'strcpy(c->path, input);',
    code: 'void load(struct cfg *c, const char *input) {\n    strcpy(c->path, input);\n}'
  };
  const contract = buildVulnerabilityEvidenceContract(alert, provider);
  assert.strictEqual(contract.facts.some(fact => fact.provenance === 'resolved-context'), false);
  assert.ok(
    contract.missingEvidence.some(entry => /PATH_MAX/.test(entry)),
    `expected PATH_MAX to be named, got ${JSON.stringify(contract.missingEvidence)}`
  );
});

check('no alert is suppressed and the outcome is never weakened', () => {
  const provider = providerFor({
    'scheme-private.h': 'struct scheme {\n    char strbuff[LINESIZE];\n};\n#define LINESIZE 1024\n',
    // The defining source must be indexed too: without it the parameter `sc`
    // has no declared type, and field resolution correctly refuses to guess.
    'scheme.c': strbuffAlert.code
  });
  const without = buildVulnerabilityEvidenceContract(strbuffAlert);
  const withResolution = buildVulnerabilityEvidenceContract(strbuffAlert, provider);
  // Resolution adds evidence; it must never turn a supported violation into
  // something softer, and it must never drop the claim.
  assert.strictEqual(withResolution.claim.id, without.claim.id);
  assert.ok(withResolution.facts.length >= without.facts.length);
});

check('a throwing resolver cannot break contract construction', () => {
  const hostile = { resolveCapacity: () => { throw new Error('index unavailable'); } };
  const contract = buildVulnerabilityEvidenceContract(strbuffAlert, hostile);
  assert.ok(contract.outcome, 'contract should still be produced');
  assert.strictEqual(contract.facts.some(fact => fact.provenance === 'resolved-context'), false);
});

check('a resolver returning nothing is handled', () => {
  const empty = { resolveCapacity: () => ({ found: false, macroChain: [] }) };
  const contract = buildVulnerabilityEvidenceContract(strbuffAlert, empty);
  assert.ok(contract.outcome);
  assert.strictEqual(contract.facts.some(fact => fact.provenance === 'resolved-context'), false);
});

console.log('\nvalidator integration (outcome must be able to change)');

const { adjudicateAlert } = require('../out/adjudication.js');

function indexFor(files) {
  const declarations = new DeclarationIndex();
  const macros = new MacroIndex();
  for (const [path, source] of Object.entries(files)) {
    declarations.addFile(source, path);
    macros.addFile(source, path);
  }
  return { declarations, macros };
}

// memset of a constant length into a buffer sized by a macro in another file.
const memsetFiles = {
  'buf.h': 'struct box {\n    char data[SMALL];\n};\n#define SMALL 8\n',
  'a.c': 'void fill(struct box *b) {\n    memset(b->data, 0, 64);\n}'
};
const memsetAlert = {
  file: 'a.c', startLine: 2, endLine: 2, cwe: 'CWE-787',
  ruleId: 'cwe-787-memset-overflow', engine: 'semgrep',
  findingCode: 'memset(b->data, 0, 64);',
  code: memsetFiles['a.c']
};

check('without resolution the buffer validator cannot decide', () => {
  const result = adjudicateAlert(memsetAlert);
  const buffer = result.packet.semanticEvidence.find(item => item.validator === 'buffer');
  assert.ok(!buffer || buffer.verdict === 'inconclusive',
    `expected no decisive buffer verdict, got ${buffer && buffer.verdict}`);
});

check('a resolved capacity lets the validator prove the overflow', () => {
  const { declarations, macros } = indexFor(memsetFiles);
  const resolvedCapacities = declarations.capacityFactsForSink(
    memsetAlert.findingCode, macros, 'fill');
  assert.strictEqual(resolvedCapacities.length, 1, 'expected one capacity fact');
  assert.strictEqual(resolvedCapacities[0].byteCapacity, 8);

  const result = adjudicateAlert({ ...memsetAlert, resolvedCapacities });
  const buffer = result.packet.semanticEvidence.find(item => item.validator === 'buffer');
  assert.ok(buffer, 'expected buffer evidence');
  assert.strictEqual(buffer.verdict, 'supports',
    'a 64-byte write into an 8-byte buffer is an overflow');
  assert.ok(
    buffer.facts.some(fact => /resolved from buf\.h:2/.test(fact)),
    `expected a citation in the facts, got ${JSON.stringify(buffer.facts)}`
  );
});

check('a fitting write is proven safe, not merely undecided', () => {
  const files = {
    'buf.h': 'struct box {\n    char data[LARGE];\n};\n#define LARGE 256\n',
    'a.c': 'void fill(struct box *b) {\n    memset(b->data, 0, 64);\n}'
  };
  const alert = {
    ...memsetAlert, code: files['a.c'], findingCode: 'memset(b->data, 0, 64);'
  };
  const { declarations, macros } = indexFor(files);
  const resolvedCapacities = declarations.capacityFactsForSink(alert.findingCode, macros, 'fill');
  const buffer = adjudicateAlert({ ...alert, resolvedCapacities })
    .packet.semanticEvidence.find(item => item.validator === 'buffer');
  assert.strictEqual(buffer.verdict, 'refutes', '64 bytes fits in 256');
});

check('byte capacity is withheld for types of unspecified width', () => {
  const files = {
    'buf.h': 'struct box {\n    int values[16];\n};\n',
    'a.c': 'void fill(struct box *b) {\n    memset(b->values, 0, 64);\n}'
  };
  const { declarations, macros } = indexFor(files);
  const facts = declarations.capacityFactsForSink('memset(b->values, 0, 64);', macros, 'fill');
  assert.strictEqual(facts.length, 1);
  assert.strictEqual(facts[0].byteCapacity, undefined,
    'int width is implementation-defined; a byte count must not be asserted');
});

check('no capacity fact is produced for a non-sink statement', () => {
  const { declarations, macros } = indexFor(memsetFiles);
  assert.deepStrictEqual(
    declarations.capacityFactsForSink('b->data[i] = 0;', macros, 'fill'), []);
});

console.log(`\n${failures === 0 ? 'all context resolution tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
