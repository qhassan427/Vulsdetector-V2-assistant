const fs = require('fs');
const os = require('os');
const path = require('path');
const vm = require('vm');
const { execFileSync, spawnSync } = require('child_process');

const root = path.resolve(__dirname, '..');
const bundle = path.join(root, 'dist', 'extension.js');
const commands = new Map();
let workspaceFolders = [];
let findFilesUris = [];
const outputChannels = [];

class Uri {
  constructor(fsPath) { this.fsPath = fsPath; }
  static file(fsPath) { return new Uri(fsPath); }
}

class RelativePattern {
  constructor(base, pattern) {
    this.base = base;
    this.pattern = pattern;
  }
}

const vscodeMock = {
  workspace: {
    get workspaceFolders() { return workspaceFolders; },
    getConfiguration() {
      return {
        get(key, fallback) {
          if (key === 'cppCompilerCommand') { return 'g++'; }
          return fallback;
        },
        update() { return Promise.resolve(); }
      };
    },
    onDidSaveTextDocument() { return { dispose() {} }; },
    onDidChangeTextDocument() { return { dispose() {} }; },
    registerTextDocumentContentProvider() { return { dispose() {} }; },
    onDidCloseTextDocument() { return { dispose() {} }; },
    findFiles: async () => findFilesUris,
    openTextDocument: async file => ({ fileName: typeof file === 'string' ? file : file.fsPath }),
    getWorkspaceFolder: () => undefined
  },
  window: {
    activeTextEditor: undefined,
    showInformationMessage: async message => message,
    showWarningMessage: async message => message,
    showErrorMessage: async message => message,
    showQuickPick: async () => undefined,
    showInputBox: async () => undefined,
    showOpenDialog: async () => undefined,
    showTextDocument: async doc => doc,
    withProgress: async (_opts, callback) => callback({ report() {} }),
    createWebviewPanel: () => ({ webview: { html: '', onDidReceiveMessage() {}, postMessage: async () => true } }),
    createOutputChannel: name => {
      const lines = [];
      const channel = {
        name,
        lines,
        appendLine: line => lines.push(line),
        clear: () => { lines.length = 0; },
        show() {},
        dispose() {}
      };
      outputChannels.push(channel);
      return channel;
    }
  },
  languages: {
    createDiagnosticCollection: () => ({ clear() {}, set() {}, get() { return []; }, delete() {}, dispose() {} }),
    registerCodeLensProvider: () => ({ dispose() {} }),
    registerCodeActionsProvider: () => ({ dispose() {} })
  },
  commands: {
    registerCommand(name, callback) {
      commands.set(name, callback);
      return { dispose() {} };
    }
  },
  Uri,
  EventEmitter: class { event = () => ({ dispose() {} }); fire() {} dispose() {} },
  RelativePattern,
  Range: class { constructor(...args) { this.args = args; } },
  Diagnostic: class {},
  DiagnosticSeverity: { Error: 0, Warning: 1 },
  CodeAction: class {},
  CodeActionKind: { QuickFix: 'quickfix' },
  WorkspaceEdit: class {},
  ProgressLocation: { Notification: 1 },
  ViewColumn: { Beside: 2 },
  ConfigurationTarget: { Workspace: 1 }
};

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

function loadExtensionTestApi() {
  const code = fs.readFileSync(bundle, 'utf8') + `
module.exports.__test = {
  buildTemplatePoc,
  buildPocHeader,
  buildThreatModelFallback,
  scanForSecrets,
  normalizeGeneratedSemgrepRule,
  appendCustomSemgrepRule,
  findRepoSourceFiles,
  shouldSkipRepoFile,
  generatePocExploit,
  chatWithGroq,
  chatWithGemini,
  chatWithOllama,
  assertPrivateOllamaEndpoint,
  createTimestampedReportPath,
  buildThreatModelReportDocument,
  checkPackageHealth
};`;
  const context = {
    module: { exports: {} },
    exports: {},
    require: id => id === 'vscode' ? vscodeMock : require(id),
    console,
    process,
    Buffer,
    setTimeout,
    clearTimeout,
    URL,
    fetch,
    AbortController,
    __dirname: path.dirname(bundle),
    __filename: bundle
  };
  vm.runInNewContext(code, context, { filename: bundle });
  return context.module.exports;
}

async function main() {
  assert(fs.existsSync(bundle), 'dist/extension.js does not exist. Run npm run compile first.');
  const extension = loadExtensionTestApi();
  const api = extension.__test;

  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-smoke-'));
  const extensionContext = {
    subscriptions: [],
    extensionPath: root,
    secrets: { get: async () => '', store: async () => {}, delete: async () => {} }
  };
  extension.activate(extensionContext);
  assert(commands.has('vulsdetector.checkSetup'), 'setup health command was not registered');
  assert(api.checkPackageHealth(extensionContext).every(check => check.status !== 'error'), 'extension package health check reported an error');

  const privacyConfig = {
    get(key, fallback) {
      const values = new Map([
        ['privacyMode', true],
        ['ollamaUrl', 'https://example.com/api/chat']
      ]);
      return values.has(key) ? values.get(key) : fallback;
    }
  };
  for (const [provider, request] of [
    ['Groq', () => api.chatWithGroq(privacyConfig, 'test-model', [], 1, 0)],
    ['Gemini', () => api.chatWithGemini(privacyConfig, 'test-model', [], 1, 0)],
    ['remote Ollama', () => api.chatWithOllama(privacyConfig, 'test-model', [], {})]
  ]) {
    let blocked = false;
    try {
      await request();
    } catch (error) {
      blocked = /Strict Privacy Mode blocked/.test(String(error && error.message ? error.message : error));
    }
    assert(blocked, `privacy mode did not block ${provider} at its request boundary`);
  }
  api.assertPrivateOllamaEndpoint({ get: (key, fallback) => key === 'privacyMode' ? true : fallback }, 'http://127.0.0.1:11434/api/chat');

  const reportDir = path.join(tempRoot, '.vulsdetector-reports');
  fs.mkdirSync(reportDir, { recursive: true });
  const reportTime = new Date('2026-07-10T12:34:56.789Z');
  const firstThreatPath = api.createTimestampedReportPath(reportDir, 'ThreatModel', '.md', reportTime);
  fs.writeFileSync(firstThreatPath, 'existing', 'utf8');
  const secondThreatPath = api.createTimestampedReportPath(reportDir, 'ThreatModel', '.md', reportTime);
  assert(firstThreatPath !== secondThreatPath && /-2\.md$/.test(secondThreatPath), 'threat-model report paths should not overwrite timestamp collisions');
  const threatDocument = api.buildThreatModelReportDocument('# Threat Model', {
    generatedAt: reportTime.toISOString(),
    workspace: tempRoot,
    relativeReportPath: '.vulsdetector-reports/ThreatModel-test.md',
    provider: 'Ollama / test',
    filesScanned: 1,
    findings: 2,
    semgrepFailures: 0,
    secretFailures: 0,
    usedFallback: false
  });
  assert(threatDocument.includes('VulsDetector threat-model metadata') && threatDocument.includes('# Threat Model'), 'threat-model report metadata was not generated');

  const cwes = ['CWE-78', 'CWE-119', 'CWE-120', 'CWE-134', 'CWE-190', 'CWE-415', 'CWE-416', 'CWE-476', 'CWE-787'];
  for (const [index, cwe] of cwes.entries()) {
    const finding = {
      file: path.join(tempRoot, 'source.cpp'),
      startLine: 10 + index,
      endLine: 10 + index,
      cwe,
      ruleId: `rule-${cwe}`,
      engine: 'semgrep',
      message: 'smoke test finding'
    };
    const filename = `poc_${cwe}.cpp`;
    const poc = path.join(tempRoot, filename);
    const body = api.buildTemplatePoc(finding);
    assert(body, `missing PoC template for ${cwe}`);
    fs.writeFileSync(poc, api.buildPocHeader(finding, filename, 'smoke', 'template') + body, 'utf8');
    execFileSync('g++', ['-std=c++17', '-fsyntax-only', poc], { stdio: 'pipe' });
  }

  const rulesPath = path.join(tempRoot, 'rules.yaml');
  const rule = api.normalizeGeneratedSemgrepRule('```yaml\nrules:\n  - id: smoke-rule\n    pattern: strcpy($DST, $SRC)\n    message: unsafe copy\n    languages: [cpp]\n    severity: WARNING\n```');
  api.appendCustomSemgrepRule(rulesPath, rule.appendBlock, rule.document);
  assert(fs.readFileSync(rulesPath, 'utf8').includes('smoke-rule'), 'custom rule append failed');

  const secretFile = path.join(tempRoot, 'secret.cpp');
  fs.writeFileSync(secretFile, [
    'const char* api_key = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4";',
    'const char* test_key = "your_api_key_here";',
    'static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";',
    'const char* bearer = "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCDE";',
    ''
  ].join('\n'), 'utf8');
  const secrets = api.scanForSecrets(secretFile);
  assert(secrets.length === 2, 'secret scanner should catch real/token-shaped secrets and ignore placeholder/alphabet strings');

  const sourceFile = path.join(tempRoot, 'src', 'good.cpp');
  const vendorFile = path.join(tempRoot, 'vendor', 'bad.cpp');
  fs.mkdirSync(path.dirname(sourceFile), { recursive: true });
  fs.mkdirSync(path.dirname(vendorFile), { recursive: true });
  fs.writeFileSync(sourceFile, 'int main(){return 0;}', 'utf8');
  fs.writeFileSync(vendorFile, 'int main(){return 0;}', 'utf8');
  findFilesUris = [Uri.file(sourceFile), Uri.file(vendorFile)];
  const found = await api.findRepoSourceFiles(Uri.file(tempRoot));
  assert(found.includes(sourceFile), 'repo source finder missed source file');
  assert(!found.includes(vendorFile) && api.shouldSkipRepoFile(vendorFile), 'repo source finder did not skip vendor file');

  const threat = api.buildThreatModelFallback([sourceFile], secrets, 0, 0, 'simulated LLM failure');
  assert(threat.includes('VulsDetector Threat Model') && threat.includes('simulated LLM failure'), 'threat model fallback failed');

  const flowWorkspace = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-poc-flow-'));
  workspaceFolders = [{ name: 'flow', uri: Uri.file(flowWorkspace) }];
  const flowFinding = {
    file: path.join(flowWorkspace, 'vuln.cpp'),
    startLine: 7,
    endLine: 7,
    cwe: 'CWE-120',
    ruleId: 'cwe-120-strcpy-unsafe',
    engine: 'semgrep',
    message: 'strcpy unsafe',
    findingCode: 'strcpy(buf, input);'
  };
  fs.writeFileSync(flowFinding.file, 'void x(){}', 'utf8');
  const pocPath = await api.generatePocExploit(flowFinding, vscodeMock.workspace.getConfiguration());
  assert(fs.existsSync(pocPath), 'generatePocExploit did not write a PoC');

  const bash = 'C:/Program Files/Git/bin/bash.exe';
  if (fs.existsSync(bash)) {
    const hookRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-hook-'));
    execFileSync('git', ['init'], { cwd: hookRepo, stdio: 'ignore' });
    const hookPath = path.join(hookRepo, '.git', 'hooks', 'pre-commit');
    fs.writeFileSync(hookPath, '#!/bin/bash\necho original-hook\nexit 0\n', 'utf8');
    workspaceFolders = [{ name: 'hook', uri: Uri.file(hookRepo) }];
    await commands.get('vulsdetector.installPreCommitHook')();
    fs.writeFileSync(path.join(hookRepo, 'secret.cpp'), 'const char* api_key = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4";\n', 'utf8');
    execFileSync('git', ['add', 'secret.cpp'], { cwd: hookRepo });
    const result = spawnSync(bash, [hookPath], { cwd: hookRepo, encoding: 'utf8' });
    assert(result.status === 1, 'pre-commit hook did not block staged secret');
  }

  console.log('VulsDetector smoke tests passed');
}

main().catch(error => {
  console.error(error && error.stack ? error.stack : error);
  process.exit(1);
});
