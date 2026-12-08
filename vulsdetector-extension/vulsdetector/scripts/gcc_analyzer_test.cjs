'use strict';
// Opt-in GCC -fanalyzer engine. All process execution is mocked; no real gcc is required.
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { prepareGccAnalyzerInvocation, runGccAnalyzerTargets, parseGccSarif } = require('../out/gccAnalyzer.js');
const { mapGccAnalyzerSarif, extractGccAnalyzerCwe } = require('../out/sarifMapping.js');
const { summarizeCampaignCoverage, canReportNoFindings } = require('../out/scanOutcome.js');

function profile(file, overrides = {}) {
  return {
    id: 'test-gcc', file, compiler: 'gcc', driver: 'gcc', cwd: path.dirname(file), analysisArgs: ['-Wall'],
    origin: 'explicit', dependencyState: 'complete', dependencies: [], dependencySha256: 'deps',
    issues: [], selected: true, workspaceTrusted: true, language: 'c', ...overrides
  };
}
function sarif(results, extra = {}) {
  return JSON.stringify({
    version: '2.1.0', $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [{ tool: { driver: { name: 'GNU C17', rules: [] } },
      taxonomies: [{ name: 'CWE', taxa: [{ id: '476' }, { id: '401' }] }], results, ...extra }]
  });
}
const nullDeref = file => ({
  ruleId: '-Wanalyzer-null-dereference', level: 'warning', message: { text: "dereference of NULL 'p'" },
  taxa: [{ id: '476', toolComponent: { name: 'cwe' } }],
  locations: [{ physicalLocation: { artifactLocation: { uri: file }, region: { startLine: 1, startColumn: 28, endColumn: 30 } } }],
  codeFlows: [{ threadFlows: [{ locations: [
    { location: { physicalLocation: { artifactLocation: { uri: file }, region: { startLine: 2 } }, message: { text: 'argument NULL' } } },
    { location: { physicalLocation: { artifactLocation: { uri: file }, region: { startLine: 1 } }, message: { text: 'deref' } } }] }] }]
});
const ok = (stderr, code = 0, extra = {}) => async () => ({ code, stdout: '', stderr, timedOut: false, aborted: false, outputLimited: false, ...extra });

(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-gcc-test-'));
  try {
    const source = path.join(dir, 'bad.c');
    fs.writeFileSync(source, 'int read_bad(int *p) { return *p; }\nint main(void) { return read_bad(0); }\n');

    // Invocation shape.
    const posix = prepareGccAnalyzerInvocation(profile(source), 'linux');
    assert.ok(!('code' in posix));
    assert.deepStrictEqual(posix.args.slice(-8), ['-x', 'c', '-fanalyzer', '-fdiagnostics-format=sarif-stderr', '-c', source, '-o', '/dev/null']);
    assert.deepStrictEqual(prepareGccAnalyzerInvocation(profile(source), 'win32').args.slice(-2), ['-o', 'NUL']);
    assert.ok(!posix.args.includes('-fsyntax-only'));
    assert.ok(!posix.args.some(arg => /sarif-file/.test(arg)), 'SARIF stays on stderr');
    assert.ok('code' in prepareGccAnalyzerInvocation(profile(source, { driver: 'clang' })), 'Clang is not accepted as GCC');
    assert.ok('code' in prepareGccAnalyzerInvocation(profile(source, { workspaceTrusted: false })));
    assert.ok('code' in prepareGccAnalyzerInvocation(profile(source, { issues: [{ code: 'compiler-not-allowed', message: 'no' }] })));
    assert.ok('code' in prepareGccAnalyzerInvocation(profile(source, { selected: false })));

    // SARIF mapping: CWE from result.taxa + run.taxonomies, ordinary warnings excluded, line-only.
    assert.strictEqual(extractGccAnalyzerCwe({ taxa: [{ id: '476', toolComponent: { name: 'cwe' } }] }), 'CWE-476');
    const run = { taxonomies: [{ name: 'CWE', taxa: [{ id: '401' }, { id: '476' }] }] };
    assert.strictEqual(extractGccAnalyzerCwe({ taxa: [{ index: 1, toolComponent: { index: 0 } }] }, run), 'CWE-476', 'taxon index resolves through run.taxonomies');
    assert.strictEqual(extractGccAnalyzerCwe({ taxa: [{ id: '7', toolComponent: { name: 'other' } }] }), 'CWE-unknown');
    const mapped = mapGccAnalyzerSarif(dir, JSON.parse(sarif([nullDeref(source),
      { ruleId: '-Wunused-variable', message: { text: 'unused' }, locations: [{ physicalLocation: { artifactLocation: { uri: source }, region: { startLine: 1 } } }] },
      { ruleId: 'error', message: { text: 'error: boom' }, locations: [] }])));
    assert.strictEqual(mapped.length, 1, 'only analyzer diagnostics are admitted');
    assert.strictEqual(mapped[0].engine, 'gcc-analyzer');
    assert.strictEqual(mapped[0].cwe, 'CWE-476');
    assert.strictEqual(mapped[0].startColumn, undefined, 'display columns are not trusted');
    assert.strictEqual(mapped[0].mappingQuality, 'line-only');
    assert.strictEqual(mapped[0].dataFlow.engine, 'gcc-analyzer');
    assert.strictEqual(mapped[0].dataFlow.nodes.length, 2);
    assert.ok(parseGccSarif('warning: x\n' + sarif([]) + '\n'), 'SARIF is found among other stderr text');
    assert.strictEqual(parseGccSarif('plain compiler text'), undefined);

    // Disabled / unresolved.
    const disabled = await runGccAnalyzerTargets([source], [profile(source)], { runProcess: () => { throw new Error('must not run'); } });
    assert.strictEqual(disabled.status, 'skipped');
    assert.strictEqual(disabled.outcomes[0].state, 'skipped');
    const noProfile = await runGccAnalyzerTargets([source], [], { enabled: true });
    assert.strictEqual(noProfile.outcomes[0].state, 'unknown');
    assert.strictEqual(noProfile.status, 'unavailable');

    // Compiler missing / not allowed / wrong driver never run and never complete.
    for (const issue of ['compiler-unavailable', 'compiler-not-allowed']) {
      const blocked = await runGccAnalyzerTargets([source], [profile(source, { issues: [{ code: issue, message: issue }] })],
        { enabled: true, runProcess: () => { throw new Error('must not run'); } });
      assert.strictEqual(blocked.outcomes[0].state, 'unknown', issue);
      assert.ok(blocked.outcomes[0].issues[0].message.length > 0);
    }
    const clang = await runGccAnalyzerTargets([source], [profile(source, { driver: 'clang' })], { enabled: true, runProcess: () => { throw new Error('must not run'); } });
    assert.strictEqual(clang.outcomes[0].state, 'unknown');

    // Successful run with finding; complete only with certified dependency closure.
    const found = await runGccAnalyzerTargets([source], [profile(source)], { enabled: true, workspaceRoot: dir, runProcess: ok(sarif([nullDeref(source)])) });
    assert.strictEqual(found.outcomes[0].state, 'complete');
    assert.strictEqual(found.outcomes[0].configurationId, 'default');
    assert.strictEqual(found.findings.length, 1);
    assert.strictEqual(found.findings[0].analysisProvenance.configurationId, 'default');
    const partial = await runGccAnalyzerTargets([source], [profile(source, { dependencyState: 'partial' })], { enabled: true, runProcess: ok(sarif([nullDeref(source)])) });
    assert.strictEqual(partial.outcomes[0].state, 'partial');
    assert.strictEqual(partial.findings.length, 1, 'findings stay visible under partial coverage');
    assert.ok(partial.outcomes[0].issues.some(issue => issue.code === 'gcc-analyzer-dependency-closure-unknown'));

    // Failure modes are never "complete" or "no findings".
    const compileError = await runGccAnalyzerTargets([source], [profile(source)], { enabled: true,
      runProcess: ok(sarif([{ ruleId: 'error', level: 'error', message: { text: 'error: expected ; ' }, locations: [] }]), 1) });
    assert.strictEqual(compileError.outcomes[0].state, 'failed');
    assert.ok(compileError.outcomes[0].issues.some(issue => issue.code === 'gcc-analyzer-compiler-error'));
    const timedOut = await runGccAnalyzerTargets([source], [profile(source)], { enabled: true, runProcess: ok('', null, { timedOut: true }) });
    assert.notStrictEqual(timedOut.outcomes[0].state, 'complete');
    assert.ok(timedOut.outcomes[0].issues.some(issue => issue.code === 'gcc-analyzer-timeout'));
    const missing = await runGccAnalyzerTargets([source], [profile(source)], { enabled: true,
      runProcess: async () => ({ code: null, stdout: '', stderr: '', error: Object.assign(new Error('spawn gcc ENOENT'), { code: 'ENOENT' }), timedOut: false, aborted: false, outputLimited: false }) });
    assert.strictEqual(missing.outcomes[0].state, 'unknown');
    assert.strictEqual(missing.outcomes[0].issues[0].code, 'gcc-analyzer-unavailable');
    const garbage = await runGccAnalyzerTargets([source], [profile(source)], { enabled: true, runProcess: ok('internal compiler weirdness', 0) });
    assert.notStrictEqual(garbage.outcomes[0].state, 'complete', 'unparseable diagnostics are not a clean result');
    const silent = await runGccAnalyzerTargets([source], [profile(source)], { enabled: true, runProcess: ok('', 0) });
    assert.strictEqual(silent.outcomes[0].state, 'complete', 'exit 0 with no diagnostics is the clean receipt');
    const cancelled = new AbortController(); cancelled.abort();
    const aborted = await runGccAnalyzerTargets([source], [profile(source)], { enabled: true, signal: cancelled.signal, runProcess: () => { throw new Error('must not run'); } });
    assert.strictEqual(aborted.outcomes[0].state, 'cancelled');
    const exhausted = await runGccAnalyzerTargets([source], [profile(source)], { enabled: true, totalTimeoutMs: 1, runProcess: ok('') });
    assert.ok(['complete', 'unknown'].includes(exhausted.outcomes[0].state));

    // Stale disk input relative to the scan receipt: not analyzed.
    const stale = await runGccAnalyzerTargets([source], [profile(source)], { enabled: true, runProcess: () => { throw new Error('must not run'); },
      receipts: new Map([[source.replace(/\\/g, '/'), { sourceSha256: 'f'.repeat(64) }], [source, { sourceSha256: 'f'.repeat(64) }]]) });
    assert.strictEqual(stale.outcomes[0].state, 'unknown');
    assert.ok(stale.outcomes[0].issues.some(issue => issue.code === 'gcc-analyzer-input-changed'));

    // A throwing profile resolver and a throwing process are contained.
    const resolverFails = await runGccAnalyzerTargets([source], async () => { throw new Error('resolver down'); }, { enabled: true });
    assert.strictEqual(resolverFails.outcomes[0].state, 'unknown');

    // Bounded concurrency.
    const files = [];
    for (let index = 0; index < 6; index++) { const file = path.join(dir, `f${index}.c`); fs.writeFileSync(file, 'int x;\n'); files.push(file); }
    let active = 0, peak = 0;
    const many = await runGccAnalyzerTargets(files, file => [profile(file)], { enabled: true, concurrency: 2,
      runProcess: async () => { active++; peak = Math.max(peak, active); await new Promise(resolve => setTimeout(resolve, 15)); active--; return { code: 0, stdout: '', stderr: '', timedOut: false, aborted: false, outputLimited: false }; } });
    assert.ok(peak <= 2 && peak >= 1, `peak concurrency ${peak}`);
    assert.strictEqual(many.outcomes.length, 6);

    // Coverage never claims "no findings" when GCC coverage is unknown.
    const campaign = outcomes => ({ schemaVersion: 1, scanId: 's', discovery: { roots: [], includedFiles: [source], excludedFiles: [], includePatterns: [], excludePatterns: [], discoveryComplete: true, issues: [] },
      availableEngines: ['gcc-analyzer'], enabledEngines: ['gcc-analyzer'], requestedConfigurationIds: ['default'], outcomes });
    assert.strictEqual(canReportNoFindings(campaign(silent.outcomes)), true);
    assert.strictEqual(canReportNoFindings(campaign(missing.outcomes)), false);
    assert.strictEqual(canReportNoFindings(campaign(partial.outcomes)), false);
    assert.strictEqual(summarizeCampaignCoverage(campaign(noProfile.outcomes)).scopedComplete, false);

    // Never cached: the scan cache must not be wired to this engine.
    const cacheSource = fs.readFileSync(path.join(__dirname, '..', 'src', 'gccAnalyzer.ts'), 'utf8');
    assert.ok(!/scanCache|analysisResultCache/.test(cacheSource));
    console.log('gcc analyzer tests passed');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
})().catch(error => { console.error(error); process.exit(1); });
