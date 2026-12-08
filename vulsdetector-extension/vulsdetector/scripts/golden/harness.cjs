'use strict';
// Shared harness for the golden parity snapshot. Loads dist/extension.js in a
// vm with a minimal vscode mock (same approach as scripts/integration_test.cjs)
// and drives the real scanFile / scanRepository commands with real
// Semgrep + Cppcheck. Only the editor-facing surface is mocked.
const fs = require('fs');
const os = require('os');
const path = require('path');
const vm = require('vm');
const { execFileSync } = require('child_process');

const root = path.resolve(__dirname, '..', '..');
const bundle = path.join(root, 'dist', 'extension.js');
const rulesPath = path.join(root, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
const fixturesDir = path.join(root, 'scripts', 'fixtures');
const FIXTURE_FILES = ['overflow.c', 'safe.c'];

const defaultCppcheck = process.platform === 'win32' && fs.existsSync('C:\\msys64\\ucrt64\\bin\\cppcheck.exe')
  ? 'C:\\msys64\\ucrt64\\bin\\cppcheck.exe'
  : 'cppcheck';
const policyCompatibleSemgrep = process.platform === 'win32'
  ? { command: 'python', args: ['-c', 'from semgrep.console_scripts.pysemgrep import main; main()'] }
  : { command: 'semgrep', args: [] };

function commandExists(command) {
  if (path.isAbsolute(command)) { return fs.existsSync(command); }
  try {
    if (process.platform === 'win32') {
      execFileSync('where', [command], { stdio: 'ignore' });
    } else {
      execFileSync('/bin/sh', ['-c', 'command -v "$1"', 'sh', command], { stdio: 'ignore' });
    }
    return true;
  } catch { return false; }
}

function buildConfigValues() {
  return new Map([
    ['semgrepCommand', process.env.VULSDETECTOR_SEMGREP || policyCompatibleSemgrep.command],
    ['semgrepCommandArgs', policyCompatibleSemgrep.args],
    ['enableCppcheck', true],
    ['cppcheckCommand', process.env.VULSDETECTOR_CPPCHECK || defaultCppcheck],
    ['cppcheckSecurityOnly', true],
    ['cppcheckIncludePaths', []],
    ['codeqlCommand', 'codeql'],
    ['cCompilerCommand', 'gcc'],
    ['cppCompilerCommand', 'g++'],
    ['privacyMode', true],
    // Deterministic, offline, engine-limited profile.
    ['enableCodeQL', false],
    ['enableRepoCodeQL', false],
    ['enableGccAnalyzer', false],
    ['autoExplainCriticalAlerts', false],
    ['enableCache', false],
    ['enablePersistentLiveScanner', false]
  ]);
}

function createEnvironment() {
  const configValues = buildConfigValues();
  const state = { workspaceFolders: [], editor: undefined, messages: { information: [], warning: [], error: [] } };
  class Uri {
    constructor(fsPath) { this.fsPath = fsPath; this.scheme = 'file'; }
    static file(p) { return new Uri(p); }
    toString() { return this.fsPath; }
  }
  const isUnder = (parent, child) => {
    const rel = path.relative(parent, child);
    return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
  };
  const diagnosticCollections = new Map();
  const noop = () => ({ dispose() {} });
  const vscodeMock = {
    workspace: {
      isTrusted: true,
      registerTextDocumentContentProvider: noop,
      get workspaceFolders() { return state.workspaceFolders; },
      getConfiguration() {
        return {
          get(key, fallback) { return configValues.has(key) ? configValues.get(key) : fallback; },
          update(key, value) { configValues.set(key, value); return Promise.resolve(); }
        };
      },
      onDidSaveTextDocument: noop,
      onDidCloseTextDocument: noop,
      onDidChangeTextDocument: noop,
      findFiles: async () => [],
      openTextDocument: async file => ({
        uri: typeof file === 'string' ? Uri.file(file) : file,
        fileName: typeof file === 'string' ? file : file.fsPath,
        getText: () => fs.readFileSync(typeof file === 'string' ? file : file.fsPath, 'utf8'),
        positionAt: offset => ({ offset }),
        save: async () => true
      }),
      applyEdit: async () => true,
      getWorkspaceFolder: uri => state.workspaceFolders.find(f => isUnder(f.uri.fsPath, uri.fsPath))
    },
    window: {
      get activeTextEditor() { return state.editor; },
      createOutputChannel: () => ({ appendLine() {}, show() {}, dispose() {} }),
      setStatusBarMessage: noop,
      showInformationMessage: async m => { state.messages.information.push(String(m)); return m; },
      showWarningMessage: async m => { state.messages.warning.push(String(m)); return m; },
      showErrorMessage: async m => { state.messages.error.push(String(m)); return m; },
      showQuickPick: async () => undefined,
      showInputBox: async () => undefined,
      showOpenDialog: async () => undefined,
      showTextDocument: async d => d,
      withProgress: async (_o, cb) => cb({ report() {} }),
      createWebviewPanel: () => ({
        webview: { html: '', onDidReceiveMessage: noop, postMessage: async () => true },
        onDidDispose: noop, reveal() {}, dispose() {}
      })
    },
    languages: {
      createDiagnosticCollection: name => {
        const values = new Map();
        const c = {
          clear() { values.clear(); }, set(uri, d) { values.set(uri.fsPath, d); },
          get(uri) { return values.get(uri.fsPath) || []; }, delete(uri) { values.delete(uri.fsPath); },
          dispose() { values.clear(); }
        };
        diagnosticCollections.set(name, c);
        return c;
      },
      registerCodeLensProvider: noop,
      registerCodeActionsProvider: noop
    },
    commands: { registerCommand: noop },
    Uri,
    EventEmitter: class { event = () => ({ dispose() {} }); fire() {} dispose() {} },
    RelativePattern: class { constructor(base, pattern) { this.base = base; this.pattern = pattern; } },
    Range: class {
      constructor(a, b, c, d) {
        if (typeof a === 'number') { this.start = { line: a, character: b }; this.end = { line: c, character: d }; }
        else { this.start = a; this.end = b; }
      }
    },
    Diagnostic: class { constructor(range, message, severity) { this.range = range; this.message = message; this.severity = severity; } },
    DiagnosticSeverity: { Error: 0, Warning: 1 },
    CodeAction: class {},
    CodeActionKind: { QuickFix: 'quickfix' },
    WorkspaceEdit: class { constructor() { this.replacements = []; } replace() {} },
    ProgressLocation: { Notification: 1 },
    ViewColumn: { Beside: 2 },
    ConfigurationTarget: { Workspace: 1 }
  };

  const raw = fs.readFileSync(bundle, 'utf8');
  const code = raw + `
module.exports.__golden = { activate, scanFile, scanRepository, getLatestScanData, configureSnapshotStoreForTest, attachFixVerification, verifySuggestedFix, createVerificationCertificate, validateVerificationCertificate };`;
  const context = {
    module: { exports: {} }, exports: {},
    require: id => id === 'vscode' ? vscodeMock : require(id),
    console, process, Buffer, AbortController, AbortSignal, structuredClone,
    setTimeout, clearTimeout, URL, fetch,
    __dirname: path.dirname(bundle), __filename: bundle
  };
  vm.runInNewContext(code, context, { filename: bundle });
  const api = context.module.exports.__golden;
  return { api, state, configValues, vscodeMock, Uri, diagnosticCollections };
}

function copyFixtureDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-golden-'));
  const src = path.join(dir, 'src');
  fs.mkdirSync(src, { recursive: true });
  for (const name of FIXTURE_FILES) {
    fs.copyFileSync(path.join(fixturesDir, name), path.join(src, name));
  }
  return { dir, src };
}

// Recall corpus: rule-recall + structural-recall + overflow.c + safe.c in one temp dir.
function copyRecallDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-golden-'));
  const src = path.join(dir, 'src');
  fs.mkdirSync(src, { recursive: true });
  const sources = [];
  for (const sub of ['rule-recall', 'structural-recall']) {
    for (const name of fs.readdirSync(path.join(fixturesDir, sub)).sort()) {
      sources.push(path.join(fixturesDir, sub, name));
    }
  }
  for (const name of FIXTURE_FILES) { sources.push(path.join(fixturesDir, name)); }
  for (const file of sources) { fs.copyFileSync(file, path.join(src, path.basename(file))); }
  return { dir, src };
}

function extensionContext() {
  return { extensionPath: root, subscriptions: [], secrets: { get: () => '' } };
}

function requireEngines(env) {
  for (const key of ['semgrepCommand', 'cppcheckCommand']) {
    const cmd = env.configValues.get(key);
    if (!commandExists(cmd)) { throw new Error(`golden: required engine not found (${key}=${cmd})`); }
  }
}

// ---- normalisation -------------------------------------------------------
const VOLATILE_KEYS = new Set([
  'scanId', 'scanGenerationId', 'generatedAt', 'createdAt', 'startedAt', 'finishedAt', 'completedAt',
  'timestamp', 'durationMs', 'deadline', 'deadlineMs', 'capturedAt', 'receiptId', 'toolVersion', 'toolVersions'
]);
// Digests computed over temp-root-derived content cannot be path-normalised after hashing.
const PATH_HASH_KEYS = new Set(['profileSha256', 'evidenceSha256', 'signature']);
const TIMING_KEY = /(Ms|Duration|Timing)$/;

function pathForm(p) {
  let s = String(p).replace(/\\/g, '/');
  if (process.platform === 'win32') { s = s.toLowerCase(); }
  return s;
}

function makeNormalizer(rootDirs) {
  const roots = rootDirs.map(r => {
    const variants = new Set([r, r.replace(/\\/g, '/'), pathForm(r)]);
    try { variants.add(fs.realpathSync(r)); variants.add(fs.realpathSync(r).replace(/\\/g, '/')); } catch { /* ignore */ }
    return [...variants].filter(Boolean).sort((a, b) => b.length - a.length);
  }).flat();
  const rootRegexes = [...new Set(roots)].map(r => new RegExp(r.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&').replace(/\\\\|\//g, '[\\\\/]'), 'gi'));
  function str(value, key) {
    let s = value;
    for (const re of rootRegexes) { s = s.replace(re, '<ROOT>'); }
    s = s.replace(/<ROOT>([\\/][^\s"'<>|]*)?/g, (m, rest) => '<ROOT>' + (rest ? rest.replace(/\\/g, '/') : ''));
    if (process.platform === 'win32') {
      s = s.replace(/<ROOT>[^\s"'<>|]*/g, m => m.toLowerCase().replace('<root>', '<ROOT>'));
    }
    s = s.replace(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z/g, '<TIMESTAMP>');
    s = s.replace(/\.vulsdetector-tmp[\\/][A-Za-z0-9._-]+/g, '.vulsdetector-tmp/<TMP>');
    s = s.replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '<UUID>');
    s = s.replace(/"command":"(?:[^"\\]|\\.)*?(cppcheck|semgrep|python)(?:\.exe)?"/gi, '"command":"<$1>"');
    s = s.replace(/fallback-[0-9a-f]{16}/g, 'fallback-<PATHHASH>');
    s = s.replace(/vec-[0-9a-f]{20}(?![0-9a-f])/g, 'vec-<PATHHASH>');
    s = s.replace(/vulsdetector-golden-[A-Za-z0-9]+/g, 'vulsdetector-golden-<ID>');
    // The 5s `semgrep --version` probe can time out under load; that yields the same receipt minus the version.
    s = s.replace(/\bsemgrep-unversioned\b/g, 'semgrep <VERSION>');
    s = s.replace(/(semgrep|cppcheck|codeql|gcc|g\+\+)(\s+(version\s+)?|[ :@-])v?\d+\.\d+(\.\d+)*/gi, '$1 <VERSION>');
    return s;
  }
  function walk(v, key) {
    if (v === null || v === undefined) { return v; }
    if (typeof v === 'string') { return str(v, key); }
    if (typeof v === 'number') { return v; }
    if (typeof v === 'boolean') { return v; }
    if (typeof v === 'function') { return undefined; }
    if (v instanceof Map) { return walk(Object.fromEntries([...v.entries()].map(([k, val]) => [String(k), val])), key); }
    if (v instanceof Set) { return walk([...v], key); }
    if (Array.isArray(v)) { return v.map(x => walk(x, key)); }
    if (typeof v === 'object') {
      const out = {};
      for (const k of Object.keys(v).sort()) {
        if (VOLATILE_KEYS.has(k) || TIMING_KEY.test(k)) { out[k] = '<VOLATILE>'; continue; }
        if (PATH_HASH_KEYS.has(k) && typeof v[k] === 'string') { out[k] = '<PATHHASH>'; continue; }
        const nk = str(k);
        out[nk] = walk(v[k], k);
      }
      return out;
    }
    return String(v);
  }
  return value => walk(value, '');
}

function sortFindings(findings) {
  return [...findings].sort((a, b) =>
    String(a.file).localeCompare(String(b.file))
    || (a.startLine ?? 0) - (b.startLine ?? 0)
    || String(a.ruleId).localeCompare(String(b.ruleId))
    || String(a.engine || '').localeCompare(String(b.engine || '')));
}

function serializeScan(data, normalize) {
  const findings = sortFindings(data.findings).map(f => normalize(f));
  const summary = normalize(data.summary);
  const campaign = summary.campaign || {};
  return {
    findingCount: findings.length,
    findings,
    campaignOutcomes: campaign.outcomes ?? null,
    scanSummary: summary,
    coverageReceipt: readReceipt(data.rootPath, normalize)
  };
}

function readReceipt(rootPath, normalize) {
  // persistCampaignCoverageReceipt writes under <root>/.vulsdetector*; collect JSON receipts.
  const found = [];
  const visit = (dir, depth) => {
    if (depth > 4) { return; }
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) { if (e.name.startsWith('.vulsdetector')) { visit(p, depth + 1); } else if (depth === 0 && e.name === 'src') { /* skip */ } }
      else if (/coverage.*\.json$/i.test(e.name) || /receipt.*\.json$/i.test(e.name)) { found.push(p); }
    }
  };
  visit(rootPath, 0);
  found.sort();
  return found.map(p => ({
    file: normalize(path.relative(rootPath, p).replace(/\\/g, '/')),
    content: (() => { try { return normalize(JSON.parse(fs.readFileSync(p, 'utf8'))); } catch { return '<unparseable>'; } })()
  }));
}

async function captureAll() {
  const env = createEnvironment();
  requireEngines(env);
  const { api, state, Uri } = env;
  const result = {};
  const ctx = extensionContext();
  api.activate(ctx);
  try {
    // Single-file scans.
    for (const name of FIXTURE_FILES) {
      const { dir, src } = copyFixtureDir();
      const file = path.join(src, name);
      state.workspaceFolders = [{ name: 'golden', uri: Uri.file(dir) }];
      state.editor = { document: { fileName: file, uri: Uri.file(file), version: 1, isDirty: false, getText: () => fs.readFileSync(file, 'utf8') } };
      state.messages = { information: [], warning: [], error: [] };
      env.state.messages = state.messages;
      await api.scanFile(ctx);
      const data = api.getLatestScanData();
      if (!data) { throw new Error(`golden: scanFile(${name}) produced no scan data`); }
      const normalize = makeNormalizer([dir]);
      result[`scanFile:${name}`] = { ...serializeScan(data, normalize), messages: normalize(state.messages) };
      fs.rmSync(dir, { recursive: true, force: true });
    }
    // Repository scan.
    {
      const { dir } = copyFixtureDir();
      state.workspaceFolders = [{ name: 'golden', uri: Uri.file(dir) }];
      state.editor = undefined;
      state.messages = { information: [], warning: [], error: [] };
      await api.scanRepository(ctx);
      const data = api.getLatestScanData();
      if (!data) { throw new Error('golden: scanRepository produced no scan data'); }
      const normalize = makeNormalizer([dir]);
      result['scanRepository'] = { ...serializeScan(data, normalize), messages: normalize(state.messages) };
      fs.rmSync(dir, { recursive: true, force: true });
    }
    // Repository scan over the recall corpus (many findings, all engines).
    {
      const { dir } = copyRecallDir();
      state.workspaceFolders = [{ name: 'golden', uri: Uri.file(dir) }];
      state.editor = undefined;
      state.messages = { information: [], warning: [], error: [] };
      await api.scanRepository(ctx);
      const data = api.getLatestScanData();
      if (!data) { throw new Error('golden: scanRepository(recall) produced no scan data'); }
      const normalize = makeNormalizer([dir]);
      result['scanRepositoryRecall'] = { ...serializeScan(data, normalize), messages: normalize(state.messages) };
      fs.rmSync(dir, { recursive: true, force: true });
    }
  } finally {
    for (const s of ctx.subscriptions) { try { s?.dispose?.(); } catch { /* ignore */ } }
  }
  return result;
}

// Drives core runHeadlessScan directly (plain Node host, no vscode mock) over the recall corpus.
// Loads the tsc output in out/ (npm run compile-tests), not the esbuild bundle.
async function captureHeadlessRecall() {
  const outDir = path.join(root, 'out');
  const { runHeadlessScan, headlessFileRoot } = require(path.join(outDir, 'core', 'scanPipeline.js'));
  const { createPlainHostSessionHost } = require(path.join(outDir, 'core', 'hostSession.js'));
  const values = buildConfigValues();
  requireEngines({ configValues: values });
  const { dir } = copyRecallDir();
  try {
    const host = createPlainHostSessionHost({
      config: { get: (key, fallback) => (values.has(key) ? values.get(key) : fallback) },
      roots: [dir]
    });
    const result = await runHeadlessScan({
      host, rulesPath, scanGenerationId: require('crypto').randomUUID(),
      target: { kind: 'repository', root: headlessFileRoot(dir) }
    });
    if (result.status !== 'complete') { throw new Error(`golden: headless scan ended ${result.status}`); }
    const normalize = makeNormalizer([dir]);
    return serializeScan({ findings: result.findings, summary: result.summary, rootPath: dir }, normalize);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

module.exports = { sortFindings, captureAll, captureHeadlessRecall, root, bundle, makeNormalizer, createEnvironment, copyRecallDir, extensionContext, requireEngines };
