// Catches hidden 2,000-file caps, exclusion/admission confusion, subtree pruning, cycles and duplicate-root inventory.
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const fsSync = require('node:fs');
const Module = require('node:module');
const os = require('node:os');
const path = require('node:path');
const {
  discoverSources,
  admitDiscoveredSources,
  discoverAndAdmitScopedRoots,
  DEFAULT_ANALYSIS_EXCLUDE_PATTERNS
} = require('../out/sourceDiscovery.js');
const { summarizeCampaignCoverage, canReportNoFindings } = require('../out/scanOutcome.js');

async function testDiscoveryAndAdmission() {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'vd-discovery-'));
  const lockedPruned = path.join(root, 'node_modules', 'pkg', 'locked');
  let lockedIncluded = '';
  try {
    await fs.mkdir(path.join(root, 'src'));
    await fs.mkdir(path.join(root, 'tests'));
    await fs.mkdir(path.join(root, '.git', 'objects'), { recursive: true });
    await fs.mkdir(lockedPruned, { recursive: true });
    await Promise.all(
      Array.from({ length: 2001 }, (_, i) => fs.writeFile(path.join(root, 'src', `f${i}.c`), 'int x;'))
    );
    await fs.writeFile(path.join(root, 'src', 'café space.cpp'), 'int x;');
    await fs.writeFile(path.join(root, 'src', 'helper_test.cpp'), 'int test_x;');
    await fs.writeFile(path.join(root, 'tests', 'fixture.c'), 'int x;');
    await fs.writeFile(path.join(root, '.git', 'objects', 'hook.c'), 'int g;');
    await fs.writeFile(path.join(lockedPruned, 'deep.c'), 'int n;');
    await fs.chmod(lockedPruned, 0o000);

    const config = { sourceAdmissionLimit: 1 };
    const all = await discoverSources([root, path.join(root, 'src'), root], config, new AbortController().signal);
    assert.equal(all.includedFiles.length, 2002);
    assert.equal(all.discoveryComplete, true, 'pruning excluded directories keeps eligible inventory complete');
    assert.equal(all.excludedFiles.length, 1, 'enumerated excluded file inside included tree must be counted');
    assert.ok((all.excludedDirectories || []).some(d => d.directory.endsWith('tests') && d.enumerated === false));
    assert.ok((all.excludedDirectories || []).some(d => d.directory.endsWith('node_modules') && d.enumerated === false));
    assert.ok((all.excludedDirectories || []).some(d => d.directory.endsWith('.git') && d.enumerated === false));
    assert.ok(all.includedFiles.some(f => f.includes('café space.cpp')));
    assert.ok(DEFAULT_ANALYSIS_EXCLUDE_PATTERNS.length > 0);

    // Deterministic order across repeated invocations
    const repeat = await discoverSources([root], {}, new AbortController().signal);
    assert.deepEqual(repeat.includedFiles, all.includedFiles);

    // Admission projection: default/10000 admits >2000 files, explicit 0 is uncapped, cap defers cleanly
    const defaultAdmit = admitDiscoveredSources(all, 10000);
    assert.equal(defaultAdmit.admittedFiles.length, 2002);
    assert.equal(defaultAdmit.deferredFiles.length, 0);
    assert.equal(defaultAdmit.eligibleLowerBound, 2002);
    assert.equal(defaultAdmit.eligibleExact, true);
    assert.equal(defaultAdmit.inventoryComplete, true);

    const uncappedAdmit = admitDiscoveredSources(all, 0);
    assert.equal(uncappedAdmit.admittedFiles.length, 2002);
    assert.equal(uncappedAdmit.deferredFiles.length, 0);

    const cappedAdmit = admitDiscoveredSources(all, 10);
    assert.equal(cappedAdmit.admittedFiles.length, 10);
    assert.equal(cappedAdmit.deferredFiles.length, 1992);
    assert.equal(cappedAdmit.eligibleLowerBound, 2002);
    assert.equal(cappedAdmit.eligibleExact, true);
    assert.equal(cappedAdmit.inventoryComplete, true);
    assert.deepEqual([...cappedAdmit.admittedFiles, ...cappedAdmit.deferredFiles], all.includedFiles);

    const narrowed = await discoverSources([root], { includePatterns: ['**/*.cpp'] }, new AbortController().signal);
    assert.equal(narrowed.includedFiles.length, 1);

    // Exactly-at-cap inventory behavior must remain complete; cap+1 triggers truncation
    const exactLimit = await discoverSources([root], { discoveryLimit: 2002 }, new AbortController().signal);
    assert.equal(exactLimit.includedFiles.length, 2002);
    assert.equal(exactLimit.discoveryComplete, true);
    assert.equal(exactLimit.truncationLimit, undefined);
    assert.equal(admitDiscoveredSources(exactLimit, 10000).eligibleExact, true);

    const capped = await discoverSources([root], { discoveryLimit: 10 }, new AbortController().signal);
    assert.equal(capped.discoveryComplete, false);
    assert.equal(capped.truncationLimit, 10);
    const cappedFromPartial = admitDiscoveredSources(capped, 5);
    assert.equal(cappedFromPartial.admittedFiles.length, 5);
    assert.equal(cappedFromPartial.deferredFiles.length, 5);
    assert.equal(cappedFromPartial.eligibleLowerBound, 10);
    assert.equal(cappedFromPartial.eligibleExact, false);
    assert.equal(cappedFromPartial.inventoryComplete, false);

    const cancelled = new AbortController();
    cancelled.abort();
    assert.equal((await discoverSources([root], {}, cancelled.signal)).discoveryComplete, false);
    const virtual = await discoverSources(['vscode-remote://host/a'], {}, new AbortController().signal);
    assert.equal(virtual.discoveryComplete, false);
    assert.equal(virtual.includedFiles.length, 0);
    const missing = await discoverSources([path.join(root, 'missing')], {}, new AbortController().signal);
    assert.equal(missing.discoveryComplete, false);

    // Symlink alias & cycle tests
    try {
      await fs.symlink(path.join(root, 'src'), path.join(root, 'alias'), 'junction');
      await fs.symlink(root, path.join(root, 'src', 'cycle-to-root'), 'dir');
      await fs.symlink('self-loop', path.join(root, 'src', 'self-loop'));
      const symlinked = await discoverSources([root], {}, new AbortController().signal);
      assert.equal(symlinked.includedFiles.length, 2002);
      assert.equal(symlinked.discoveryComplete, false, 'self-referential ELOOP link should disclose incomplete discovery');
      assert.ok(symlinked.issues.some(i => i.code === 'discovery-unreadable-link'));
      await fs.rm(path.join(root, 'src', 'self-loop'), { force: true });
      await fs.rm(path.join(root, 'src', 'cycle-to-root'), { force: true });
      const loopOnly = await discoverSources([root], {}, new AbortController().signal);
      assert.equal(loopOnly.includedFiles.length, 2002);
      assert.equal(loopOnly.discoveryComplete, true);
    } catch (e) {
      if (e.code !== 'EPERM') throw e;
      console.log('symlink unavailable: EPERM');
    }

    // Direct '..' parent escape must still be rejected as outside root
    try {
      await fs.symlink('..', path.join(root, 'parent-escape'), 'dir');
      const escapedParent = await discoverSources([root], {}, new AbortController().signal);
      assert.equal(escapedParent.discoveryComplete, false);
      assert.ok(escapedParent.issues.some(i => i.code === 'discovery-outside-root'));
      await fs.rm(path.join(root, 'parent-escape'), { force: true });
    } catch (e) {
      if (e.code !== 'EPERM') throw e;
    }

    const other = await fs.mkdtemp(path.join(os.tmpdir(), 'vd-other-root-'));
    try {
      await fs.writeFile(path.join(other, 'b.c'), 'int b;');
      try {
        await fs.symlink(other, path.join(root, 'z-other-root'), 'junction');
      } catch (e) {
        if (e.code !== 'EPERM') throw e;
      }
      const multi = await discoverSources([root, other], {}, new AbortController().signal);
      assert.equal(multi.includedFiles.length, 2003, 'rejected outside link cannot suppress later explicit root');
      assert.equal(multi.discoveryComplete, false);
      const multiReversed = await discoverSources([other, root], {}, new AbortController().signal);
      assert.deepEqual(multiReversed.includedFiles, multi.includedFiles, 'multi-root order must be deterministic');
      assert.equal(multiReversed.discoveryComplete, multi.discoveryComplete, 'multi-root completeness must not depend on root order');
      await fs.rm(path.join(root, 'z-other-root'), { force: true });

      // Multi-root resource-scoped settings exercise on clean roots
      const scoped = await discoverAndAdmitScopedRoots([
        { root, options: { includePatterns: ['**/*.cpp'], excludePatterns: ['**/node_modules/**'], sourceAdmissionLimit: 1 } },
        { root: other, options: { includePatterns: ['**/*.c'], excludePatterns: [], sourceAdmissionLimit: 0 } }
      ], new AbortController().signal);
      assert.equal(scoped.discovery.includedFiles.length, 3);
      assert.equal(scoped.admission.admittedFiles.length, 2, 'one cpp capped from root + explicit 0 uncapped b.c from other');
      assert.equal(scoped.admission.deferredFiles.length, 1);
      assert.equal(scoped.admission.eligibleExact, true);
    } finally {
      await fs.rm(path.join(root, 'z-other-root'), { force: true }).catch(() => {});
      await fs.rm(other, { recursive: true, force: true });
    }

    const outside = path.join(os.tmpdir(), `vd-outside-${Date.now()}.c`);
    try {
      await fs.writeFile(outside, 'int y;');
      await fs.symlink(outside, path.join(root, 'external-link.c'), 'file');
      const linked = await discoverSources([root], {}, new AbortController().signal);
      assert.equal(linked.includedFiles.length, 2002, 'external file link cannot extend declared scope');
      assert.equal(linked.discoveryComplete, false);
      await fs.rm(path.join(root, 'external-link.c'), { force: true });
    } catch (e) {
      if (e.code !== 'EPERM') throw e;
      console.log('file symlink unavailable: EPERM');
    } finally {
      await fs.rm(outside, { force: true });
    }

    // Unreadable included directory discloses failure cleanly
    lockedIncluded = path.join(root, 'src', 'unreadable');
    await fs.mkdir(lockedIncluded);
    await fs.writeFile(path.join(lockedIncluded, 'hidden.c'), 'int h;');
    await fs.chmod(lockedIncluded, 0o000);
    const unreadableResult = await discoverSources([root], {}, new AbortController().signal);
    if (process.getuid && process.getuid() !== 0) {
      assert.equal(unreadableResult.discoveryComplete, false);
      assert.ok(unreadableResult.issues.some(i => i.code === 'discovery-unreadable-directory'));
      assert.equal(admitDiscoveredSources(unreadableResult, 10000).eligibleExact, false);
      assert.equal(unreadableResult.includedFiles.length, 2002);
    }

    const customPartial = await fs.mkdtemp(path.join(os.tmpdir(), 'vd-partial-excl-'));
    try {
      await fs.mkdir(path.join(customPartial, 'partial'));
      await fs.mkdir(path.join(customPartial, 'sub', 'vendor'), { recursive: true });
      await fs.writeFile(path.join(customPartial, 'partial', 'only-c.c'), 'int a;');
      await fs.writeFile(path.join(customPartial, 'partial', 'keep.cpp'), 'int b;');
      await fs.writeFile(path.join(customPartial, 'sub', 'vendor', 'ignored.cpp'), 'int c;');
      const partialRes = await discoverSources([customPartial], {
        excludePatterns: ['partial/*.c', '**/vendor/**']
      }, new AbortController().signal);
      assert.equal(partialRes.includedFiles.length, 1);
      assert.ok(partialRes.includedFiles[0].endsWith('keep.cpp'));
      assert.equal(partialRes.excludedFiles.length, 1);
      assert.ok((partialRes.excludedDirectories || []).some(d => d.directory.endsWith('vendor') && d.enumerated === false));
    } finally {
      await fs.rm(customPartial, { recursive: true, force: true });
    }

    console.log('source discovery: boundary fixtures passed');
  } finally {
    await fs.chmod(lockedPruned, 0o755).catch(() => {});
    if (lockedIncluded) {
      await fs.chmod(lockedIncluded, 0o755).catch(() => {});
    }
    await fs.rm(root, { recursive: true, force: true });
  }
}

async function testPublicRepoScanEntryPointOver2000Files() {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'vd-host-repo-2001-'));
  const rules = path.join(root, 'rules.yaml');
  try {
    await fs.mkdir(path.join(root, 'src'));
    await fs.mkdir(path.join(root, 'tests'));
    await Promise.all(
      Array.from({ length: 2001 }, (_, i) => fs.writeFile(path.join(root, 'src', `u${i}.c`), `int f${i}(void) { return 0; }\n`))
    );
    await fs.writeFile(path.join(root, 'tests', 'skip.c'), 'int skip(void) { return 0; }\n');
    await fs.writeFile(rules, 'rules: []\n');

    const infoMessages = [];
    const configValues = {
      semgrepRulesPath: rules,
      enableCppcheck: false,
      enableRepoCodeQL: false,
      enableCodeQL: false,
      enableContextResolution: false,
      'parseRecovery.mode': 'off'
    };
    const vscodeMock = {
      Uri: { file: fsPath => ({ fsPath, scheme: 'file' }) },
      ViewColumn: { One: 1, Beside: 2 },
      DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
      CodeActionKind: { QuickFix: 'quickfix' },
      DiagnosticTag: { Unnecessary: 1, Deprecated: 2 },
      ProgressLocation: { Notification: 15 },
      Range: class { constructor(sl, sc, el, ec) { this.sl = sl; this.sc = sc; this.el = el; this.ec = ec; } },
      Position: class { constructor(l, c) { this.l = l; this.c = c; } },
      Diagnostic: class {},
      CodeAction: class {},
      workspace: {
        isTrusted: true,
        workspaceFolders: [{ name: 'repo', uri: { fsPath: root, scheme: 'file' } }],
        getWorkspaceFolder: () => ({ uri: { fsPath: root, scheme: 'file' } }),
        getConfiguration: () => ({ get: (key, fallback) => Object.hasOwn(configValues, key) ? configValues[key] : fallback }),
        textDocuments: []
      },
      window: {
        withProgress: async (_, run) => run({ report: () => {} }, { isCancellationRequested: false, onCancellationRequested: () => ({ dispose() {} }) }),
        createWebviewPanel: () => ({ webview: { html: '', onDidReceiveMessage: () => ({ dispose() {} }), postMessage: async () => true }, onDidDispose: () => ({ dispose() {} }), dispose: () => {} }),
        createOutputChannel: () => ({ clear() {}, appendLine() {}, show() {}, dispose() {} }),
        showInformationMessage: m => infoMessages.push(m),
        showWarningMessage: m => infoMessages.push(m),
        showErrorMessage: m => { throw new Error(`Unexpected scan error: ${m}`); }
      },
      languages: {
        createDiagnosticCollection: () => ({ set() {}, delete() {}, clear() {}, dispose() {} }),
        registerCodeActionsProvider: () => ({ dispose() {} })
      },
      commands: { registerCommand: () => ({ dispose() {} }) },
      env: { openExternal: async () => true }
    };
    const origLoad = Module._load;
    Module._load = function (req) { return req === 'vscode' ? vscodeMock : origLoad.apply(this, arguments); };
    let ext;
    try {
      ext = require('../out/extension');
    } finally {
      Module._load = origLoad;
    }

    const semgrepProc = require('../out/semgrepProcess');
    const origRunSemgrep = semgrepProc.runSemgrepCli;
    semgrepProc.runSemgrepCli = async (_, args) => {
      if (args.includes('--version')) { return { stdout: '1.168.0\n', stderr: '' }; }
      const target = args.at(-1);
      return {
        stdout: JSON.stringify({ version: '1.168.0', results: [], errors: [], paths: { scanned: [target] } }),
        stderr: ''
      };
    };

    try {
      assert.equal(typeof ext.scanRepository, 'function', 'scanRepository must be exported for host admission checks');
      await ext.scanRepository({
        extensionPath: path.resolve(__dirname, '..'),
        secrets: { get: async () => '', store: async () => {}, delete: async () => {} }
      });
      const data = ext.getLatestScanData();
      assert.ok(data, 'scanRepository must publish scan summary/export data');
      assert.equal(data.summary.scannedFiles, 2001, 'omitted sourceAdmissionLimit default 10000 must admit >2000 files');
      assert.equal(data.summary.campaign.discovery.includedFiles.length, 2001);
      const uncappedCov = summarizeCampaignCoverage(data.summary.campaign);
      assert.equal(uncappedCov.includedFiles, 2001);
      assert.equal(uncappedCov.analyzedFiles, 2001);
      assert.equal(uncappedCov.skippedFiles, 0);
      assert.equal(data.summary.campaign.outcomes.filter(o => o.engine === 'semgrep' && o.state === 'complete').length, 2001);
      // vulsdetector-structural is enabled and reports partial when no Clang compile database is present.
      assert.equal(uncappedCov.partialFiles, 2001);
      assert.equal(canReportNoFindings(data.summary.campaign), false);
      assert.ok(infoMessages.at(-1) && /2001 of 2001 included files.*not a clean result/i.test(infoMessages.at(-1)));

      // Now verify explicit limit defers remainder with skipped outcomes and blocks clean claim
      configValues['analysis.sourceAdmissionLimit'] = 5;
      await ext.scanRepository({
        extensionPath: path.resolve(__dirname, '..'),
        secrets: { get: async () => '', store: async () => {}, delete: async () => {} }
      });
      const cappedData = ext.getLatestScanData();
      assert.equal(cappedData.summary.scannedFiles, 5);
      const cov = summarizeCampaignCoverage(cappedData.summary.campaign);
      assert.equal(cov.includedFiles, 2001);
      assert.equal(cov.analyzedFiles, 5);
      assert.equal(cov.skippedFiles, 1996);
      assert.equal(canReportNoFindings(cappedData.summary.campaign), false);
      assert.ok(cappedData.summary.campaign.outcomes.some(o => o.issues.some(i => i.code === 'analysis-admission-limit')));
      assert.ok(infoMessages.at(-1) && /not a clean result/i.test(infoMessages.at(-1)));
    } finally {
      semgrepProc.runSemgrepCli = origRunSemgrep;
    }
    console.log('host repository scan admission (>2000 files + capped deferral): passed');
  } finally {
    fsSync.rmSync(root, { recursive: true, force: true });
  }
}

(async () => {
  await testDiscoveryAndAdmission();
  await testPublicRepoScanEntryPointOver2000Files();
})().catch(e => {
  console.error(e);
  process.exitCode = 1;
});
