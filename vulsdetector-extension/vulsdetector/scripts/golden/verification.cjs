'use strict';
// Verification golden: drives the CURRENT repair/patch verification path
// (attachFixVerification -> verifySuggestedFix -> runFixContextVerification ->
// createVerificationCertificate, then validateVerificationCertificate) through the
// same vm + vscode-mock harness as the scan goldens, with real Semgrep/Cppcheck/gcc.
// Findings come from real scans, so they are bound to the extension's snapshot store.
const fs = require('fs');
const os = require('os');
const path = require('path');
const h = require('./harness.cjs');

const fixturesDir = path.join(h.root, 'scripts', 'fixtures');
const FILES = [
  ['verification', 'format_arg.c'],
  ['verification', 'copy_record.c'],
  ['verification', 'cppcheck_slot.c'],
  ['', 'overflow.c'],
  ['rule-recall', 'strlen_last_read.c'],
  ['rule-recall', 'extent_allocation_leads.cpp'],
  ['structural-recall', 'paired.c']
];

function makeDir(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-golden-'));
  const src = path.join(dir, 'src');
  fs.mkdirSync(src, { recursive: true });
  for (const [sub, name] of files) { fs.copyFileSync(path.join(fixturesDir, sub, name), path.join(src, name)); }
  return { dir, src };
}

// Each case: which scanned finding, and fixes of three kinds.
const CASES = [
  { id: 'format-arg', file: 'format_arg.c', ruleId: 'cwe-134-printf-non-literal-format', engine: 'semgrep', fixes: {
    bounding: 'int emit_record(const char *text) {\n    return printf("%s", text);\n}',
    sinkRemoved: 'int emit_record(const char *text) {\n    return fputs(text, stdout);\n}',
    broken: 'int emit_record(const char *text) {\n    return printf("%s", txt);\n}' } },
  { id: 'copy-record', file: 'copy_record.c', ruleId: 'cwe-120-strcpy-unsafe', engine: 'semgrep', fixes: {
    bounding: 'int pack_record(const char *src, char *dst, size_t cap) {\n    if (!src || !dst || strlen(src) >= cap) return -1;\n    memcpy(dst, src, strlen(src) + 1);\n    return (int)strlen(dst);\n}',
    sinkRemoved: 'int pack_record(const char *src, char *dst, size_t cap) {\n    if (!src || !dst || strlen(src) >= cap) return -1;\n    strncpy(dst, src, cap - 1);\n    dst[cap - 1] = 0;\n    return (int)strlen(dst);\n}',
    stillVulnerable: 'int pack_record(const char *src, char *dst, size_t cap) {\n    if (!src || !dst) return -1;\n    strcpy(dst, src);\n    return (int)strlen(dst);\n}' } },
  { id: 'overflow-c', file: 'overflow.c', engine: 'semgrep', fixes: {
    bounding: 'void copy_fixed(const char *src) {\n    char dst[8];\n    snprintf(dst, sizeof(dst), "%s", "0123456789012345");\n}',
    sinkRemoved: 'void copy_fixed(const char *src) {\n    char dst[8];\n    (void)dst;\n}' } },
  { id: 'strlen-last-read', file: 'strlen_last_read.c', ruleId: 'cwe-125-strlen-minus-one-read', startLine: 3, engine: 'semgrep', fixes: {
    bounding: 'int unguarded_length(const char *text) { size_t length=strlen(text); if(length==0) return 0; return text[length-1]; }',
    sinkRemoved: 'int unguarded_length(const char *text) { size_t length=strlen(text); (void)length; return 0; }',
    stillVulnerable: 'int unguarded_length(const char *text) { if (!text) return 0; size_t length=strlen(text); return text[length-1]; }' } },
  { id: 'cppcheck-slot', file: 'cppcheck_slot.c', engine: 'cppcheck', fixes: {
    bounding: 'int read_slot(void) {\n    int slots[4] = {0, 1, 2, 3};\n    return slots[3];\n}',
    stillVulnerable: 'int read_slot(void) {\n    int slots[4] = {0, 1, 2, 3};\n    return slots[0] + slots[4];\n}' } },
  { id: 'alloc-multiplication', file: 'extent_allocation_leads.cpp', ruleId: 'vulsdetector-separated-allocation-multiplication', startLine: 46, engine: 'semgrep', fixes: {
    bounding: null, // filled from the scanned finding.code below
    sinkRemoved: null } },
  { id: 'lifetime-two-bad', file: 'paired.c', engine: 'vulsdetector-lifetime', startLine: 17, fixes: {
    bounding: 'void life_two_bad(void) { int *p=malloc(sizeof(int)); release_two(p); }',
    broken: 'void life_two_bad(void) { int *p=malloc(sizeof(int)); release_two(q); *p=1; }' } }
];

const SCRUB_HASH_KEYS = /^(configurationSha256|certificateSha256|profileIdentity|profileSha256|evidenceSha256|originalEvidenceSha256|patchedEvidenceSha256|baselineDigest|patchedDigest|id)$/;
function scrub(value) {
  if (Array.isArray(value)) { return value.map(scrub); }
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) { out[k] = SCRUB_HASH_KEYS.test(k) && typeof v === 'string' ? '<PATHHASH>' : scrub(v); }
    return out;
  }
  return value;
}

async function captureVerification(only) {
  const env = h.createEnvironment();
  h.requireEngines(env);
  const { api, state, Uri } = env;
  const ctx = h.extensionContext();
  api.activate(ctx);
  const result = {};
  try {
    const { dir, src } = makeDir(FILES);
    state.workspaceFolders = [{ name: 'golden', uri: Uri.file(dir) }];
    state.editor = undefined;
    state.messages = { information: [], warning: [], error: [] };
    // A scan that loses a fixture finding (engine timeout under heavy load) is retried, never captured.
    let data;
    for (let attempt = 1; attempt <= 3; attempt++) {
      await api.scanRepository(h.extensionContext());
      data = api.getLatestScanData();
      const complete = data && CASES.filter(c => !only || only.includes(c.id)).every(c => data.findings.some(f =>
        path.basename(f.file) === c.file && f.engine === c.engine && (!c.ruleId || f.ruleId === c.ruleId) && (!c.startLine || f.startLine === c.startLine)));
      if (complete) { break; }
      if (attempt === 3) { throw new Error('verification golden: scan did not reproduce every fixture finding'); }
      console.error(`verification golden: incomplete scan (attempt ${attempt}), retrying`);
    }
    if (!data) { throw new Error('verification golden: scan produced no data'); }
    let normalize = h.makeNormalizer([dir]);
    const pick = c => {
      const matches = data.findings.filter(f => path.basename(f.file) === c.file && f.engine === c.engine
        && (!c.ruleId || f.ruleId === c.ruleId) && (!c.startLine || f.startLine === c.startLine));
      matches.sort((a, b) => a.startLine - b.startLine || a.ruleId.localeCompare(b.ruleId));
      if (!matches.length) { throw new Error(`verification golden: no finding for ${c.id}`); }
      return matches[0];
    };
    const explanationFor = (finding, fix) => ({
      schema_version: 2, verdict: 'supported', cwe: finding.cwe, explanation: 'Golden verification fixture',
      taint_flow: { source: '', propagator: '', sink: finding.findingCode || '' },
      fix_suggestion: fix,
      evidence: [{ file: finding.file, startLine: finding.startLine, endLine: finding.endLine, claim: 'Reported operation is present.' }]
    });
    const summarise = (finding, fix, output, extra) => {
      const fv = output.fix_verification;
      const { certificate, ...rest } = fv || {};
      const entry = {
        fix,
        explanationFix: output.fix_suggestion,
        verification: fv ? scrub(normalize(rest)) : null,
        certificateMinted: Boolean(certificate),
        certificate: certificate ? scrub(normalize({ ...certificate, issuedAt: '<TIMESTAMP>', certificateSha256: '<PATHHASH>' })) : null,
        ...extra
      };
      return entry;
    };
    for (const c of CASES) {
      if (only && !only.includes(c.id)) { continue; }
      const finding = pick(c);
      const base = { file: path.basename(finding.file), engine: finding.engine, ruleId: finding.ruleId, startLine: finding.startLine, cwe: finding.cwe };
      const out = { finding: base, variants: {} };
      const fixes = { ...c.fixes };
      if (c.id === 'alloc-multiplication') {
        // Same function, bounded by an explicit capacity check / allocation removed.
        const code = finding.code;
        fixes.bounding = code.replace(/(\s*)char \*result = \(char \*\)malloc\(count \* sizeof\(char\)\);/, '$1if (count > 128) { return; }$1char *result = (char *)malloc(count * sizeof(char));');
        fixes.sinkRemoved = code.replace(/\s*char \*result = \(char \*\)malloc\(count \* sizeof\(char\)\);\s*free\(result\);/, '\n        (void)count;');
      }
      for (const [kind, fix] of Object.entries(fixes)) {
        if (!fix) { continue; }
        const real = finding; // keep identity for snapshot binding
        const output = await api.attachFixVerification(real, explanationFor(real, fix));
        const cert = output.fix_verification?.certificate;
        const extra = {};
        if (cert) {
          const sourceFile = real.file;
          const originalText = fs.readFileSync(sourceFile, 'utf8');
          const validation = api.validateVerificationCertificate(cert, real, output.fix_suggestion);
          extra.validation = { fresh: validation };
          extra.validation.wrongPatch = api.validateVerificationCertificate(cert, real, output.fix_suggestion + '\n// edited');
          fs.writeFileSync(sourceFile, originalText + '\n// edited after verification\n');
          extra.validation.sourceChanged = api.validateVerificationCertificate(cert, real, output.fix_suggestion);
          fs.writeFileSync(sourceFile, originalText);
          extra.validation.restored = api.validateVerificationCertificate(cert, real, output.fix_suggestion);
          extra.validation.wrongRule = api.validateVerificationCertificate(cert, { ...real, ruleId: real.ruleId + '-x' }, output.fix_suggestion);
          extra.validation.noCertificate = api.validateVerificationCertificate(undefined, real, output.fix_suggestion);
          const tampered = { ...cert, patchSha256: '0'.repeat(64) };
          extra.validation.tampered = api.validateVerificationCertificate(tampered, real, output.fix_suggestion);
          // Direct mint on the same (still passing) verification must succeed again; on a weakened one it must not.
          const again = api.createVerificationCertificate(real, output.fix_suggestion, output.fix_verification);
          extra.remintOnSameVerification = Boolean(again);
          extra.mintOnWeakenedVerification = Boolean(api.createVerificationCertificate(real, output.fix_suggestion, { ...output.fix_verification, status: 'warning' }));
          extra.mintOnUnbound = Boolean(api.createVerificationCertificate({ ...real }, output.fix_suggestion, output.fix_verification));
          extra.mintWithOtherPatch = Boolean(api.createVerificationCertificate(real, output.fix_suggestion + ' ', output.fix_verification));
        }
        out.variants[kind] = summarise(real, fix, output, extra);
        out.variants[kind] = normalize(out.variants[kind]);
      }
      result[c.id] = out;
    }
    // Hand-built (unbound) finding: same fixture, no snapshot binding.
    {
      const finding = JSON.parse(JSON.stringify(pick(CASES[0])));
      const output = await api.attachFixVerification(finding, explanationFor(finding, CASES[0].fixes.bounding));
      result['unbound-format-arg'] = { variants: { bounding: normalize(summarise(finding, CASES[0].fixes.bounding, output, {})) } };
    }
    // File changed on disk after the scan: the snapshot receipt no longer matches.
    {
      const finding = pick(CASES[0]);
      const original = fs.readFileSync(finding.file, 'utf8');
      fs.writeFileSync(finding.file, original + '\n/* edited after scan */\n');
      try {
        const output = await api.attachFixVerification(finding, explanationFor(finding, CASES[0].fixes.bounding));
        result['source-changed-after-scan'] = { variants: { bounding: normalize(summarise(finding, CASES[0].fixes.bounding, output, {})) } };
      } finally { fs.writeFileSync(finding.file, original); }
    }
    // Unsaved editor edits in the workspace block verification outright.
    {
      const finding = pick(CASES[0]);
      const savedDocs = env.vscodeMock.workspace.textDocuments;
      env.vscodeMock.workspace.textDocuments = [{ isDirty: true, uri: Uri.file(finding.file), fileName: finding.file, getText: () => fs.readFileSync(finding.file, 'utf8') }];
      try {
        const output = await api.attachFixVerification(finding, explanationFor(finding, CASES[0].fixes.bounding));
        result['unsaved-source'] = { variants: { bounding: normalize(summarise(finding, CASES[0].fixes.bounding, output, {})) } };
      } finally { env.vscodeMock.workspace.textDocuments = savedDocs; }
    }
    fs.rmSync(dir, { recursive: true, force: true });
    // Evicted snapshot proof: store retains nothing, then the file changes before verification.
    {
      api.configureSnapshotStoreForTest({ maxEntries: 0 });
      const { dir: dir2, src: src2 } = makeDir([FILES[0]]);
      state.workspaceFolders = [{ name: 'golden', uri: Uri.file(dir2) }];
      let finding;
      for (let attempt = 1; attempt <= 3 && !finding; attempt++) {
        await api.scanRepository(h.extensionContext());
        finding = api.getLatestScanData()?.findings.find(f => f.engine === 'semgrep' && f.ruleId === 'cwe-134-printf-non-literal-format');
      }
      if (!finding) { throw new Error('verification golden: no finding in eviction scan'); }
      const original = fs.readFileSync(finding.file, 'utf8');
      normalize = h.makeNormalizer([dir2]);
      const normalize2 = value => value;
      const run = async label => {
        const output = await api.attachFixVerification(finding, explanationFor(finding, CASES[0].fixes.bounding));
        result[label] = { variants: { bounding: normalize2(summarise(finding, CASES[0].fixes.bounding, output, {})) } };
      };
      await run('evicted-source-unchanged');
      fs.writeFileSync(finding.file, original + '\n/* edited after scan */\n');
      try { await run('evicted-source-changed'); } finally { fs.writeFileSync(finding.file, original); }
      void src2;
      fs.rmSync(dir2, { recursive: true, force: true });
      api.configureSnapshotStoreForTest({});
    }
  } finally {
    for (const s of ctx.subscriptions) { try { s?.dispose?.(); } catch { /* ignore */ } }
  }
  return result;
}

module.exports = { captureVerification, CASES };
