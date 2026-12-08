const fs = require('fs');
const os = require('os');
const path = require('path');
const vm = require('vm');
const { execFileSync } = require('child_process');

const root = path.resolve(__dirname, '..');
const bundle = path.join(root, 'dist', 'extension.js');
const rulesPath = path.join(root, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
const defaultCppcheck = process.platform === 'win32' && fs.existsSync('C:\\msys64\\ucrt64\\bin\\cppcheck.exe')
  ? 'C:\\msys64\\ucrt64\\bin\\cppcheck.exe'
  : 'cppcheck';
const policyCompatibleSemgrep = process.platform === 'win32'
  ? {
      command: 'python',
      args: ['-c', 'from semgrep.console_scripts.pysemgrep import main; main()']
    }
  : { command: 'semgrep', args: [] };

const configValues = new Map([
  ['semgrepCommand', process.env.VULSDETECTOR_SEMGREP || policyCompatibleSemgrep.command],
  ['semgrepCommandArgs', policyCompatibleSemgrep.args],
  ['enableCppcheck', true],
  ['cppcheckCommand', process.env.VULSDETECTOR_CPPCHECK || defaultCppcheck],
  ['cppcheckSecurityOnly', true],
  ['cppcheckIncludePaths', []],
  ['codeqlCommand', 'codeql'],
  ['cCompilerCommand', 'gcc'],
  ['cppCompilerCommand', 'g++'],
  ['repoCodeQLQuerySuite', 'codeql/cpp-queries:codeql-suites/cpp-security-and-quality.qls'],
  ['privacyMode', true]
]);

let workspaceFolders = [];
let saveDocumentListener;
let saveDocumentResults = [];
let afterApplyEditHook;
const shownMessages = { information: [], warning: [], error: [] };
const diagnosticCollections = new Map();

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

function isUnder(parent, child) {
  const relative = path.relative(parent, child);
  return relative === '' || (!relative.startsWith('..') && !path.isAbsolute(relative));
}

const vscodeMock = {
  workspace: {
    isTrusted: true,
    registerTextDocumentContentProvider(scheme, provider) {
      const providers = vscodeMock.contentProviders;
      providers.set(scheme, provider);
      return {
        dispose() {
          if (providers.get(scheme) === provider) {
            providers.delete(scheme);
          }
        }
      };
    },
    get workspaceFolders() { return workspaceFolders; },
    getConfiguration() {
      return {
        get(key, fallback) {
          return configValues.has(key) ? configValues.get(key) : fallback;
        },
        update(key, value) {
          configValues.set(key, value);
          return Promise.resolve();
        }
      };
    },
    onDidSaveTextDocument(listener) { saveDocumentListener = listener; return { dispose() {} }; },
    onDidCloseTextDocument() { return { dispose() {} }; },
    onDidChangeTextDocument() { return { dispose() {} }; },
    findFiles: async () => [],
    openTextDocument: async file => ({
      uri: typeof file === 'string' ? Uri.file(file) : file,
      fileName: typeof file === 'string' ? file : file.fsPath,
      getText: () => fs.readFileSync(typeof file === 'string' ? file : file.fsPath, 'utf8'),
      positionAt: offset => ({ offset }),
      save: async () => saveDocumentResults.length ? saveDocumentResults.shift() : true
    }),
    applyEdit: async edit => {
      for (const replacement of edit.replacements || []) {
        const text = fs.readFileSync(replacement.file, 'utf8');
        const next = text.slice(0, replacement.start) + replacement.text + text.slice(replacement.end);
        fs.writeFileSync(replacement.file, next, 'utf8');
      }
      if (afterApplyEditHook) {
        await afterApplyEditHook(edit);
      }
      return true;
    },
    getWorkspaceFolder: uri => workspaceFolders.find(folder => isUnder(folder.uri.fsPath, uri.fsPath))
  },
  contentProviders: new Map(),
  window: {
    activeTextEditor: undefined,
    createOutputChannel: () => ({ appendLine() {}, show() {}, dispose() {} }),
    setStatusBarMessage: () => ({ dispose() {} }),
    showInformationMessage: async message => { shownMessages.information.push(message); return message; },
    showWarningMessage: async message => { shownMessages.warning.push(message); return message; },
    showErrorMessage: async message => { shownMessages.error.push(message); return message; },
    showQuickPick: async () => undefined,
    showInputBox: async () => undefined,
    showOpenDialog: async () => undefined,
    showTextDocument: async doc => doc,
    withProgress: async (_opts, callback) => callback({ report() {} }),
    createWebviewPanel: () => ({
      webview: { html: '', onDidReceiveMessage() {}, postMessage: async () => true },
      onDidDispose() { return { dispose() {} }; }
    })
  },
  languages: {
    createDiagnosticCollection: name => {
      const values = new Map();
      const collection = {
        clear() { values.clear(); },
        set(uri, diagnostics) { values.set(uri.fsPath, diagnostics); },
        get(uri) { return values.get(uri.fsPath) || []; },
        delete(uri) { values.delete(uri.fsPath); },
        dispose() { values.clear(); }
      };
      diagnosticCollections.set(name, collection);
      return collection;
    },
    registerCodeLensProvider: () => ({ dispose() {} }),
    registerCodeActionsProvider: () => ({ dispose() {} })
  },
  commands: {
    registerCommand: () => ({ dispose() {} })
  },
  Uri,
  EventEmitter: class { event = () => ({ dispose() {} }); fire() {} dispose() {} },
  RelativePattern,
  Range: class {
    constructor(start, startCharacter, end, endCharacter) {
      if (typeof start === 'number') {
        this.start = { line: start, character: startCharacter };
        this.end = { line: end, character: endCharacter };
      } else {
        this.start = start;
        this.end = startCharacter;
      }
    }
  },
  Diagnostic: class {
    constructor(range, message, severity) { this.range = range; this.message = message; this.severity = severity; }
  },
  DiagnosticSeverity: { Error: 0, Warning: 1 },
  CodeAction: class {},
  CodeActionKind: { QuickFix: 'quickfix' },
  WorkspaceEdit: class {
    constructor() {
      this.replacements = [];
    }
    replace(uri, range, text) {
      this.replacements.push({ file: uri.fsPath, start: range.start.offset, end: range.end.offset, text });
    }
  },
  ProgressLocation: { Notification: 1 },
  ViewColumn: { Beside: 2 },
  ConfigurationTarget: { Workspace: 1 }
};

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

function commandExists(command) {
  if (path.isAbsolute(command)) {
    return fs.existsSync(command);
  }
  try {
    if (process.platform === 'win32') {
      execFileSync('where', [command], { stdio: 'ignore' });
    } else {
      // command is a shell builtin, not an executable. Pass the name as an
      // argument so the shell does not interpret it as command text.
      execFileSync('/bin/sh', ['-c', 'command -v "$1"', 'sh', command], { stdio: 'ignore' });
    }
    return true;
  } catch {
    return false;
  }
}

async function waitFor(predicate, timeoutMs, message) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const value = predicate();
    if (value) return value;
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  throw new Error(message);
}

async function testPersistentLiveSave(fixture) {
  if (!commandExists('semgrep')) {
    console.log('Skipping persistent live-save integration: semgrep executable is unavailable.');
    return;
  }
  assert(typeof saveDocumentListener === 'function', 'extension did not register the save-time scanner');
  configValues.set('enablePersistentLiveScanner', true);
  configValues.set('liveLintDebounceMs', 0);
  configValues.set('liveLint.evidence', 'filter');
  configValues.set('semgrepLspCommand', 'semgrep');
  configValues.set('semgrepLspCommandArgs', []);
  const liveFile = path.join(fixture.repoRoot, 'src', 'persistent-live.cpp');
  const vulnerable = '#include <cstdio>\nvoid check(const char* input) { printf(input); }\n';
  const safe = '#include <cstdio>\nvoid check(const char* input) { printf("%s", input); }\n';
  fs.writeFileSync(liveFile, vulnerable, 'utf8');
  const uri = Uri.file(liveFile);
  const document = { uri, fileName: liveFile, getText: () => fs.readFileSync(liveFile, 'utf8') };
  await saveDocumentListener(document);
  const collection = diagnosticCollections.get('vulsdetector-live');
  const diagnostics = await waitFor(
    () => collection?.get(uri).length ? collection.get(uri) : undefined,
    30000,
    'persistent live save did not publish diagnostics'
  );
  assert(diagnostics.some(item => item.source === 'VulsDetector Live'), 'persistent save diagnostics lost their live source metadata');
  fs.writeFileSync(liveFile, safe, 'utf8');
  await saveDocumentListener(document);
  await waitFor(
    () => collection?.get(uri).some(item => item.code === 'analysis-coverage'),
    30000,
    'empty persistent results concealed incomplete coverage'
  );
  assert(collection.get(uri).some(item => item.message.includes('CWE-134')),
    'an unknown persistent result erased the previous known alert');
  configValues.set('enablePersistentLiveScanner', false);
  await saveDocumentListener(document);
  await waitFor(
    () => collection?.get(uri).length === 0,
    30000,
    'a complete CLI scan retained a stale diagnostic after the safe edit'
  );
  configValues.set('enablePersistentLiveScanner', false);
  configValues.delete('liveLint.evidence');
}

function loadExtensionTestApi() {
  let raw = fs.readFileSync(bundle, 'utf8');
  if (!raw.includes('async function getCustomCodeQLPackPath')) {
    execFileSync('npm', ['run', 'compile'], { cwd: root, stdio: 'ignore', shell: process.platform === 'win32' });
    raw = fs.readFileSync(bundle, 'utf8');
  }
  const code = raw + `
module.exports.__test = {
  getCustomCodeQLPackPath,
  activate,
  scanFile,
  runSemgrepBatched,
  scanTextForSecrets,
  mapCppcheckSarif,
  runCppcheckBatched,
  createAutoRepoCodeQLBuildCommand,
  ensureRepoCodeQLDatabase,
  runRepoCodeQL,
  parseCodeQLSarif,
  deduplicateFindings,
  findingFingerprint,
  clusterFingerprint,
  findingBaselineRecord,
  classifyFindingBaseline,
  countCodeQLAdditionalFindings,
  rankFindings,
  extractFunctionSource,
  isNonSecurityFinding,
  isHighConfidenceFinding,
  securitySeverityForFinding,
  priorityScoreForFinding,
  parseAiTriageDecision,
  isGroqRateLimitError,
  isGeminiRateLimitError,
  groqRetryDelayMs,
  summarizeProviderError,
  attachFixVerification,
  validateVerificationCertificate,
  createVerificationCertificate,
  createPatchCandidate,
  applyPatchCandidate,
  applyAllVerifiedPatches,
  patchCandidates,
  renderFindingCard,
  findingToExportRow,
  getWebviewContent,
  exportReport
};`;
  const context = {
    module: { exports: {} },
    exports: {},
    require: id => id === 'vscode' ? vscodeMock : require(id),
    console,
    process,
    Buffer,
    AbortController,
    AbortSignal,
    structuredClone,
    setTimeout,
    clearTimeout,
    URL,
    fetch,
    __dirname: path.dirname(bundle),
    __filename: bundle
  };
  vm.runInNewContext(code, context, { filename: bundle });
  return context.module.exports.__test;
}

function writeFixtureRepo() {
  const repoRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-integration-'));
  const srcDir = path.join(repoRoot, 'src');
  fs.mkdirSync(srcDir, { recursive: true });
  const vulnerableFile = path.join(srcDir, 'vulnerable.cpp');
  fs.writeFileSync(vulnerableFile, `#include <cstring>
#include <cstdlib>
#include <iostream>
#include <string>

void copyInput(const char* input) {
    char buffer[8];
    strcpy(buffer, input);
    std::cout << buffer << std::endl;
}

void runCommand(const std::string& command) {
    system(command.c_str());
}

void bad(int condition) {
    char* buf = (char*)malloc(100);
    if (condition) return;  // leak
    free(buf);
}

void deleteTwice() {
    int* value = new int(7);
    delete value;
    delete value;
}

void useAfterDelete() {
    int* value = new int(7);
    delete value;
    *value = 9;
}

void nestedFinding(int width, int height, const char* input) {
    int size = width + height;
    char* buffer = new char[size];
    if (size > 0) {
        strcpy(buffer, input);
    }
    delete[] buffer;
}

int main() {
    copyInput("too long for the destination");
    runCommand("whoami");
    bad(1);
    deleteTwice();
    useAfterDelete();
    nestedFinding(2, 3, "abc");
    return 0;
}
`, 'utf8');

  const namespaceFile = path.join(srcDir, 'namespaced.cpp');
  fs.writeFileSync(namespaceFile, `#include <string>
namespace Example {
std::string encode(const unsigned char* data, std::size_t size) {
    std::string outText;
    outText.resize(size + 1);
    char* out = &outText[0];
    for (std::size_t i = 0; i < size; ++i) {
        *out++ = static_cast<char>(data[i]);
    }
    outText.resize(out - &outText[0]);
    return outText;
}
}
`, 'utf8');

  const cleanFile = path.join(srcDir, 'clean.cpp');
  fs.writeFileSync(cleanFile, `#include <iostream>
void qualityOnly() {
    int unusedValue = 42;
    std::cout << "clean" << std::endl;
}
`, 'utf8');

  return { repoRoot, vulnerableFile, namespaceFile, cleanFile, sourceFiles: [vulnerableFile, namespaceFile, cleanFile] };
}

async function testScanners(api, fixture) {
  const semgrepCommand = configValues.get('semgrepCommand');
  if (!commandExists(semgrepCommand)) {
    console.log(`Skipping Semgrep integration: command not found (${semgrepCommand}).`);
    return [];
  }

  const semgrepResult = await api.runSemgrepBatched(fixture.sourceFiles, rulesPath, { report() {} }, 'Integration Semgrep');
  assert(semgrepResult.failures === 0, 'Semgrep integration reported file failures');
  assert(semgrepResult.findings.some(f => f.ruleId.includes('strcpy')), 'Semgrep did not detect unsafe strcpy');
  assert(semgrepResult.findings.some(f => f.ruleId.includes('system-non-literal')), 'Semgrep did not detect non-literal system()');
  assert(semgrepResult.findings.some(f => f.cwe === 'CWE-415'), 'Semgrep did not detect double delete/free');
  assert(semgrepResult.findings.some(f => f.cwe === 'CWE-416'), 'Semgrep did not detect use-after-delete');
  return semgrepResult.findings;
}

async function testCppcheck(api, fixture) {
  const cppcheckCommand = configValues.get('cppcheckCommand');
  if (!commandExists(cppcheckCommand)) {
    console.log(`Skipping Cppcheck integration: command not found (${cppcheckCommand}).`);
    return [];
  }

  const result = await api.runCppcheckBatched(fixture.sourceFiles, { report() {} });
  assert(result.failures === 0, 'Cppcheck integration reported file failures');
  assert(result.findings.length > 0, 'Cppcheck integration returned no security findings');
  assert(result.findings.every(finding => finding.engine === 'cppcheck'), 'Cppcheck finding lost its engine identity');
  assert(result.findings.every(finding => /^CWE-\d+$/.test(finding.cwe)), 'Security-only Cppcheck output included a finding without CWE metadata');
  assert(result.findings.some(finding => finding.cwe === 'CWE-415' || finding.cwe === 'CWE-416'),
    'Cppcheck did not detect the fixture double-free or use-after-free');
  assert(result.findings.some(finding => finding.cwe === 'CWE-401' || finding.ruleId === 'memleak'),
    'Cppcheck did not detect the early-return memory leak');
  return result.findings;
}

async function testCodeQL(api, fixture) {
  if (process.env.VULSDETECTOR_SKIP_CODEQL === '1' || process.argv.includes('--skip-codeql')) {
    console.log('Skipping CodeQL integration: CodeQL skip flag is enabled.');
    return [];
  }

  if (!commandExists('codeql') || !commandExists('g++')) {
    console.log('Skipping CodeQL integration: codeql or g++ command not found.');
    return [];
  }

  // The product's loose-source fallback is PowerShell-based. Exercise the
  // supported explicit build-command path on Linux Cloud instead.
  if (process.platform !== 'win32') {
    // CodeQL tokenizes build commands directly; it does not expand shell globs.
    const sourceArgs = fixture.sourceFiles
      .map(file => `"${path.relative(fixture.repoRoot, file).split(path.sep).join('/')}"`)
      .join(' ');
    configValues.set('repoCodeQLBuildCommand', `g++ -std=c++17 -c ${sourceArgs}`);
  }

  const dbPath = await api.ensureRepoCodeQLDatabase(fixture.repoRoot, fixture.sourceFiles, vscodeMock.workspace.getConfiguration(), { report() {} });
  assert(dbPath && fs.existsSync(dbPath), 'CodeQL database was not created');

  const result = await api.runRepoCodeQL(fixture.repoRoot, dbPath, fixture.sourceFiles, vscodeMock.workspace.getConfiguration());
  assert(result && Array.isArray(result.findings), 'CodeQL integration did not return its findings/profile contract');
  assert(result.profile && Array.isArray(result.profile.querySpecs), 'CodeQL integration did not preserve query-profile evidence');
  const findings = result.findings;
  assert(findings.some(finding => finding.dataFlow?.nodes.length >= 2), 'CodeQL integration did not preserve SARIF codeFlow evidence');
  return findings;
}

function testHeaderOnlyCodeQLAutoBuild(api) {
  if (!commandExists('g++')) {
    console.log('Skipping header-only CodeQL auto-build test: g++ command not found.');
    return;
  }

  const repoRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-header-only-'));
  const includeDir = path.join(repoRoot, 'include');
  fs.mkdirSync(includeDir, { recursive: true });
  const headerPath = path.join(includeDir, 'library.hpp');
  fs.writeFileSync(headerPath, `#pragma once
#include <string>
namespace header_only_fixture {
inline std::string echo(const std::string& value) {
    return value;
}
}
`, 'utf8');

  const buildCommand = api.createAutoRepoCodeQLBuildCommand(repoRoot, [headerPath], vscodeMock.workspace.getConfiguration());
  const scriptPath = path.join(repoRoot, '.vulsdetector-build', 'build-codeql-auto.ps1');
  assert(buildCommand.includes('build-codeql-auto.ps1') && fs.existsSync(scriptPath), 'Header-only auto build script was not generated');
  if (commandExists('powershell')) {
    execFileSync('powershell', ['-ExecutionPolicy', 'Bypass', '-File', scriptPath], { cwd: repoRoot, stdio: 'pipe' });
  } else {
    const { planRepoCodeQLBuild, materializeCodeQLBuildCommand } = require('../out/codeqlBuildPlan.js');
    const plan = planRepoCodeQLBuild({
      rootPath: repoRoot,
      sourceFiles: [headerPath],
      compilableSourceCount: 0,
      headerSourceCount: 1,
      autoBuildMaxSources: 400
    });
    assert(!plan.refused && plan.method === 'auto-powershell', 'Header-only build plan was not accepted');
    const materialized = materializeCodeQLBuildCommand({
      rootPath: repoRoot,
      plan,
      sourceFiles: [headerPath],
      cCompilerCommand: 'gcc',
      cppCompilerCommand: 'g++',
      replayScriptPath: path.join(__dirname, 'replay_compile_commands.cjs'),
      preferPowerShell: false
    });
    assert(materialized.planPath && fs.existsSync(materialized.planPath), 'Header-only compile-plan.json was not generated');
    execFileSync(process.execPath, [path.join(__dirname, 'replay_compile_commands.cjs'), `--plan=${materialized.planPath}`], { cwd: repoRoot, stdio: 'pipe' });
    const summary = JSON.parse(fs.readFileSync(materialized.summaryPath, 'utf8'));
    assert(summary.extracted === 1 && summary.failed === 0, 'Header-only replay did not extract 1 translation unit');
  }
}

function testCodeQLSarifPathEvidence(api, fixture) {
  const sarifPath = path.join(fixture.repoRoot, 'path-evidence.sarif');
  const relativeFile = path.relative(fixture.repoRoot, fixture.vulnerableFile).replace(/\\/g, '/');
  const sarif = {
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'CodeQL' } },
      results: [{
        ruleId: 'cpp/command-line-injection',
        message: { text: 'Untrusted data reaches a command shell.' },
        locations: [{ physicalLocation: { artifactLocation: { uri: relativeFile }, region: { startLine: 12, endLine: 12 } } }],
        codeFlows: [{
          threadFlows: [{
            locations: [
              { location: { physicalLocation: { artifactLocation: { uri: relativeFile }, region: { startLine: 8 } }, message: { text: 'Source: command parameter' } } },
              { location: { physicalLocation: { artifactLocation: { uri: relativeFile }, region: { startLine: 10 } }, message: { text: 'Command string is propagated' } } },
              { location: { physicalLocation: { artifactLocation: { uri: relativeFile }, region: { startLine: 12 } }, message: { text: 'Sink: system call' } } }
            ]
          }]
        }]
      }]
    }]
  };
  fs.writeFileSync(sarifPath, JSON.stringify(sarif), 'utf8');

  const findings = api.parseCodeQLSarif(
    fixture.repoRoot,
    sarifPath,
    new Set([path.normalize(fixture.vulnerableFile).toLowerCase()])
  );
  assert(findings.length === 1, 'Synthetic SARIF finding was not parsed');
  assert(findings[0].dataFlow?.source === 'sarif-codeflow', 'SARIF codeFlow source was not recorded');
  assert(findings[0].dataFlow?.nodes.length === 3, 'SARIF codeFlow nodes were not extracted');
  assert(findings[0].dataFlow.nodes[0].message.includes('Source'), 'SARIF source-node message was lost');

  const semgrepFinding = { ...findings[0], engine: 'semgrep', ruleId: 'cwe-78-system-non-literal', dataFlow: undefined };
  const deduped = api.deduplicateFindings([findings[0], semgrepFinding]);
  assert(deduped.length === 1 && deduped[0].engine === 'semgrep', 'Semgrep finding was not preferred during deduplication');
  assert(deduped[0].dataFlow?.nodes.length === 3, 'CodeQL path evidence was lost during Semgrep/CodeQL deduplication');

  const duplicateCodeQL = { ...findings[0], ruleId: 'cpp/duplicate-path-result' };
  assert(api.countCodeQLAdditionalFindings([], [findings[0], duplicateCodeQL]) === 1,
    'CodeQL additional count included duplicate CodeQL locations');

  const unrelatedSameLine = api.deduplicateFindings([
    { ...findings[0], cwe: 'CWE-78', engine: 'codeql', ruleId: 'command-injection' },
    { ...findings[0], cwe: 'CWE-476', engine: 'semgrep', ruleId: 'null-dereference' }
  ]);
  assert(unrelatedSameLine.length === 2, 'Unrelated CWEs on the same line must not be merged');

  const boundsCluster = api.deduplicateFindings([
    { ...findings[0], cwe: 'CWE-119', engine: 'cppcheck', ruleId: 'bufferAccessOutOfBounds' },
    { ...findings[0], cwe: 'CWE-787', engine: 'semgrep', ruleId: 'indexed-write' }
  ]);
  assert(boundsCluster.length === 1, 'Compatible memory-bounds CWEs at one sink should form one cluster');
  assert(boundsCluster[0].clusterMembers.length === 2, 'Clustering must retain both underlying scanner alerts');
  assert(new Set(boundsCluster[0].clusterMembers.map(member => member.engine)).size === 2, 'Cluster membership must preserve scanner identity');

  const identityBase = {
    file: fixture.vulnerableFile,
    workspaceRoot: fixture.repoRoot,
    cwe: 'CWE-78',
    ruleId: 'system-non-literal',
    engine: 'semgrep',
    startLine: 10,
    endLine: 10,
    findingCode: 'system(command.c_str());',
    enclosingCode: 'void run(const std::string& command) { system(command.c_str()); }'
  };
  const shiftedIdentity = { ...identityBase, startLine: 99, endLine: 99, findingCode: ' system( command.c_str() ); ' };
  assert(api.findingFingerprint(identityBase) === api.findingFingerprint(shiftedIdentity), 'Finding fingerprints should survive line shifts and formatting-only whitespace');
  const baselineRecord = api.findingBaselineRecord(identityBase);
  assert(api.classifyFindingBaseline(api.findingBaselineRecord(shiftedIdentity), [baselineRecord]) === 'existing',
    'Formatting and line shifts should remain existing baseline findings');
  const changedIdentity = { ...identityBase, findingCode: 'system(updated_command.c_str());' };
  assert(api.classifyFindingBaseline(api.findingBaselineRecord(changedIdentity), [baselineRecord]) === 'changed',
    'Changed sink evidence in the same rule and function should be marked changed');
  const newIdentity = { ...changedIdentity, ruleId: 'different-security-rule' };
  assert(api.classifyFindingBaseline(api.findingBaselineRecord(newIdentity), [baselineRecord]) === 'new',
    'A different rule lineage should be marked new');
}

async function testTriageAndContext(api, fixture, semgrepFindings, codeqlFindings) {
  const allFindings = api.deduplicateFindings([...semgrepFindings, ...codeqlFindings]);
  for (const finding of allFindings) {
    finding.code = api.extractFunctionSource(finding.file, finding.startLine, finding.endLine);
    finding.findingCode = fs.readFileSync(finding.file, 'utf8').split(/\r?\n/).slice(finding.startLine - 1, finding.endLine).join('\n');
  }

  const fixtureLines = fs.readFileSync(fixture.vulnerableFile, 'utf8').split(/\r?\n/);
  const nestedStart = fixtureLines.findIndex(line => line.includes('void nestedFinding'));
  const nestedLine = fixtureLines.findIndex((line, index) => index > nestedStart && line.includes('strcpy(buffer, input);')) + 1;
  assert(nestedStart >= 0 && nestedLine > 0, 'Integration fixture did not contain the expected nested finding');
  const nestedSource = api.extractFunctionSource(fixture.vulnerableFile, nestedLine, nestedLine);
  assert(/^void nestedFinding/m.test(nestedSource), 'Nested finding did not extract the enclosing function');

  const namespaceLines = fs.readFileSync(fixture.namespaceFile, 'utf8').split(/\r?\n/);
  const pointerLine = namespaceLines.findIndex(line => line.includes('*out++')) + 1;
  const namespaceSource = api.extractFunctionSource(fixture.namespaceFile, pointerLine, pointerLine);
  assert(/std::string encode/.test(namespaceSource), 'Namespaced function finding did not extract the enclosing function');
  assert(!api.isHighConfidenceFinding({
    file: fixture.namespaceFile,
    startLine: pointerLine,
    endLine: pointerLine,
    cwe: 'CWE-787',
    ruleId: 'cwe-787-pointer-increment-write',
    engine: 'semgrep',
    code: namespaceSource,
    findingCode: namespaceLines[pointerLine - 1]
  }), 'Pointer-increment writes should not be prioritized as high-confidence without deeper context');

  assert(!api.isHighConfidenceFinding({
    file: fixture.vulnerableFile,
    startLine: 1,
    endLine: 1,
    cwe: 'CWE-476',
    ruleId: 'broad-null-dereference',
    engine: 'semgrep',
    code: 'void f(int* value) { use(value); }',
    findingCode: 'use(value);'
  }), 'A CWE category alone must not be treated as high-confidence evidence');

  assert(api.isHighConfidenceFinding({
    file: fixture.vulnerableFile,
    startLine: 1,
    endLine: 1,
    cwe: 'CWE-787',
    ruleId: 'cwe-787-memset-overflow',
    engine: 'semgrep',
    code: 'void f() { char buf[8]; memset(buf, 0, 32); }',
    findingCode: 'memset(buf, 0, 32);'
  }), 'Obvious numeric memset overflow should remain high-confidence');

  assert(api.isHighConfidenceFinding({
    file: fixture.vulnerableFile,
    startLine: 1,
    endLine: 1,
    cwe: 'CWE-119',
    ruleId: 'cwe-119-memcpy-no-bounds',
    engine: 'semgrep',
    code: 'void f(const char* input) { char buf[8]; memcpy(buf, input, 32); }',
    findingCode: 'memcpy(buf, input, 32);'
  }), 'Obvious numeric memcpy overflow should remain high-confidence');

  assert(!api.isHighConfidenceFinding({
    file: fixture.vulnerableFile,
    startLine: 1,
    endLine: 1,
    cwe: 'CWE-787',
    ruleId: 'cwe-787-memset-overflow',
    engine: 'semgrep',
    code: 'void f() { STARTUPINFO info; memset(&info, 0, sizeof(info)); }',
    findingCode: 'memset(&info, 0, sizeof(info));'
  }), 'Struct zero-initialization should not be high-confidence overflow');

  assert(api.isNonSecurityFinding({ engine: 'codeql', ruleId: 'cpp/unused-local-variable', cwe: 'CWE-563' }), 'CodeQL unused-local-variable should be treated as non-security');
  assert(!api.isNonSecurityFinding({ engine: 'codeql', ruleId: 'cpp/double-free', cwe: 'CWE-415' }), 'CodeQL double-free should remain security-relevant');

  const triageInput = [
    { file: fixture.cleanFile, startLine: 3, endLine: 3, cwe: 'CWE-563', ruleId: 'cpp/unused-local-variable', engine: 'codeql', code: 'void qualityOnly(){ int unusedValue = 42; }' },
    { file: fixture.vulnerableFile, startLine: 1, endLine: 1, cwe: 'CWE-22', ruleId: 'cwe-22-fopen-non-literal-path', engine: 'semgrep', code: 'void openPath(const char* path) { fopen(path, "r"); }' },
    { file: fixture.vulnerableFile, startLine: 1, endLine: 1, cwe: 'CWE-798', ruleId: 'hardcoded-variable-secret', engine: 'secret-detector', code: 'const char* api_key = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4";', baselineState: 'new' },
    { file: fixture.vulnerableFile, startLine: 17, endLine: 19, cwe: 'CWE-415', ruleId: 'cpp/double-free', engine: 'codeql', code: 'void deleteTwice(){ int* value = new int(7); delete value; delete value; }' }
  ];
  const ranked = api.rankFindings(triageInput);
  assert(ranked.length === 4 && ranked.some(f => f.cwe === 'CWE-563') && ranked.some(f => f.cwe === 'CWE-22') && ranked.some(f => f.cwe === 'CWE-415') && ranked.some(f => f.cwe === 'CWE-798'), 'Evidence ranking must retain every analyzer alert, including quality and uncertain findings');
  assert(triageInput.every(f => f.evidenceReason), 'Evidence ranking must annotate every alert without suppressing it');
  assert(triageInput.every(f => f.confidenceTier), 'Each retained alert should receive a deterministic evidence tier');
  assert(triageInput.every(f => f.securitySeverity && f.likelihoodTier && typeof f.likelihoodScore === 'number' && typeof f.priorityScore === 'number'), 'Each alert must separate severity, likelihood, and review priority');
  assert(triageInput.every(f => Array.isArray(f.evidenceLedger) && f.evidenceLedger.length > 0), 'Each alert must include an auditable ranking evidence ledger');
  const uncertainSecret = triageInput.find(f => f.cwe === 'CWE-798');
  assert(uncertainSecret.confidenceTier === 'uncertain', 'CWE severity must not promote an evidence-inconclusive alert to high likelihood');
  assert(uncertainSecret.priorityScore > uncertainSecret.likelihoodScore, 'Severity may increase review priority without changing likelihood');
  const existingPriority = api.priorityScoreForFinding({ ...uncertainSecret, baselineState: 'existing' }, uncertainSecret.likelihoodScore, false);
  const newPriority = api.priorityScoreForFinding({ ...uncertainSecret, baselineState: 'new' }, uncertainSecret.likelihoodScore, false);
  assert(newPriority > existingPriority, 'New findings should receive a priority-only boost without changing likelihood');
  const beforeTriage = new Map(ranked.map(finding => [finding.ruleId, finding.evidenceContract?.outcome]));
  uncertainSecret.aiTriage = api.parseAiTriageDecision(JSON.stringify({
    verdict: 'refutes',
    confidence: 'high',
    rationale: 'E1 and E10 rule out use of this value.',
    missing_context: []
  }), 'test-model', 'test', ['E1']);
  assert(uncertainSecret.aiTriage.groundingViolation === true, 'A fabricated citation must be flagged');
  const afterTriage = api.rankFindings(triageInput);
  assert(afterTriage.length === beforeTriage.size, 'Ungrounded triage must preserve all findings');
  assert(afterTriage.every(finding => beforeTriage.has(finding.ruleId)
    && beforeTriage.get(finding.ruleId) === finding.evidenceContract?.outcome),
    'Ungrounded triage must preserve each deterministic outcome');
  uncertainSecret.fingerprint = 'finding-test';
  uncertainSecret.clusterId = 'cluster-test';
  uncertainSecret.clusterMembers = [
    { fingerprint: 'one', engine: 'secret-detector', ruleId: 'hardcoded-variable-secret', cwe: 'CWE-798', startLine: 1, endLine: 1 },
    { fingerprint: 'two', engine: 'semgrep', ruleId: 'hardcoded-secret', cwe: 'CWE-798', startLine: 1, endLine: 1 }
  ];
  const triageCard = api.renderFindingCard(uncertainSecret, 0);
  assert(triageCard.includes('Optional AI triage: needs context'), 'Finding UI must show structured optional AI triage');
  assert(triageCard.includes('advisory only'), 'AI triage UI must clearly state that the result is advisory');
  assert(triageCard.includes('severity: medium') && triageCard.includes('priority:'), 'Finding UI must distinguish severity from review priority');
  assert(triageCard.includes('evidence: unresolved'), 'Finding UI must expose the categorical evidence-contract outcome');
  assert(triageCard.includes('Run deep CodeQL evidence'), 'Unresolved finding UI must expose user-triggered deep evidence escalation');
  assert(triageCard.includes('Deterministic evidence ledger'), 'Finding UI must expose the auditable evidence ledger');
  assert(triageCard.includes('baseline: new'), 'Finding UI must show new-versus-existing baseline state');
  assert(triageCard.includes('Scanner cluster: 2 underlying alert(s)'), 'Finding UI must expose every underlying clustered scanner alert');
  const exportRow = api.findingToExportRow(uncertainSecret);
  assert(exportRow.securitySeverity === 'medium' && exportRow.likelihoodTier === 'uncertain', 'Exports must preserve separate severity and likelihood');
  assert(typeof exportRow.priorityScore === 'number' && exportRow.evidenceLedger.length > 0, 'Exports must preserve priority and the evidence ledger');
  assert(exportRow.aiTriageVerdict === 'needs_context', 'Exports must preserve structured AI triage evidence');
  assert(exportRow.baselineState === 'new' && exportRow.clusterSize === 2, 'Exports must preserve baseline and lossless cluster metadata');

  const unverifiedPatch = api.createPatchCandidate({
    ...uncertainSecret,
    code: 'void f() { vulnerable(); }',
    explanation: {
      cwe: uncertainSecret.cwe,
      explanation: 'test',
      taint_flow: { source: 'test', propagator: 'test', sink: 'test' },
      fix_suggestion: 'void f() { safe(); }',
      fix_verification: {
        status: 'warning',
        warnings: ['originating rule was not verified'],
        syntaxStatus: 'passed',
        scannerStatus: 'skipped'
      }
    }
  });
  assert(unverifiedPatch === null, 'A patch must remain unavailable unless compilation and originating-rule verification both pass');

  return allFindings;
}

async function testFixVerification(api, fixture) {
  const finding = {
    file: fixture.vulnerableFile,
    startLine: 12,
    endLine: 13,
    cwe: 'CWE-78',
    ruleId: 'cwe-78-system-non-literal',
    engine: 'semgrep',
    message: 'system called with non-literal command',
    code: api.extractFunctionSource(fixture.vulnerableFile, 12, 12),
    findingCode: 'system(command.c_str());'
  };
  assert(/^void runCommand/m.test(finding.code) && finding.code.trim().endsWith('}'), 'Adjacent function extraction returned an incomplete function');
  const explanation = {
    cwe: 'CWE-78',
    explanation: 'A command string reaches system().',
    taint_flow: { source: 'command parameter', propagator: 'no allowlist', sink: 'system(command.c_str())' },
    fix_suggestion: `void runCommand(const std::string& command) {
    const std::string allowed[] = {"whoami", "date"};
    bool isAllowed = false;
    for (const std::string& item : allowed) {
        if (command == item) {
            isAllowed = true;
            break;
        }
    }
    if (!isAllowed) {
        return;
    }
    std::cout << "Approved command: " << command << std::endl;
}`
  };
  const verified = await api.attachFixVerification(finding, explanation);
  assert(verified.fix_verification.status === 'passed', 'Allowlisted command fix should pass verification');
  assert(verified.fix_verification.syntaxStatus === 'passed', 'Allowlisted command fix should pass full-source compilation');
  assert(verified.fix_verification.scannerStatus === 'passed', 'Originating Semgrep rule should disappear after patching');
  assert(verified.fix_verification.regressionStatus === 'passed', 'Verified repair must introduce no new active-rule finding');
  assert(verified.fix_verification.certificate?.certificateSha256, 'Successful verification must issue an auditable certificate');
  assert(verified.fix_verification.certificate.regressionOutcome.findings.some(item =>
    item.ruleId === 'vulsdetector-call-site-double-free'),
  'Non-CWE rule IDs must stay independent of the temporary rules-file directory');
  assert(verified.fix_verification.certificate?.configurationSha256, 'Certificate must bind the repair configuration');
  assert(verified.fix_verification.certificate?.toolVersions?.compiler, 'Certificate must record tool versions');
  assert(verified.fix_verification.certificate?.coverage?.includes('enclosing-function vulnerability property replay'), 'Certificate must state verification coverage');
  assert(verified.fix_verification.configuredTestStatus === 'not-configured', 'Absent configured repair test must be reported explicitly');
  assert(verified.fix_verification.witnessStatus === 'not-configured', 'Absent witness replay must be reported explicitly');
  assert(!verified.fix_verification.warnings.some(w => /without a strict allowlist/i.test(w)), 'Allowlist verifier rejected a strict allowlist');

  const validCertificate = api.validateVerificationCertificate(
    verified.fix_verification.certificate,
    finding,
    verified.fix_suggestion
  );
  assert(validCertificate.valid, `Fresh verification certificate was rejected: ${validCertificate.reason}`);
  configValues.set('cppCompilerCommand', 'changed-compiler-after-verification');
  const staleCompilerCertificate = api.validateVerificationCertificate(
    verified.fix_verification.certificate,
    finding,
    verified.fix_suggestion
  );
  configValues.set('cppCompilerCommand', 'g++');
  assert(
    !staleCompilerCertificate.valid && /configuration changed/i.test(staleCompilerCertificate.reason),
    'Changing compiler verification configuration must invalidate an existing certificate'
  );
  assert(!api.validateVerificationCertificate(
    verified.fix_verification.certificate,
    finding,
    `${verified.fix_suggestion}\n// changed`
  ).valid, 'Patch tampering must invalidate its verification certificate');
  assert(!api.validateVerificationCertificate(
    { ...verified.fix_verification.certificate, certificateSha256: 'tampered' },
    finding,
    verified.fix_suggestion
  ).valid, 'Certificate-field tampering must fail the integrity digest');

  const scannerFailing = await api.attachFixVerification(finding, {
    ...explanation,
    fix_suggestion: `void runCommand(const std::string& command) {
    system(command.c_str());
    std::cout << command << std::endl;
}`
  });
  assert(scannerFailing.fix_verification.scannerStatus === 'failed', 'Verifier accepted a patch that still triggers the originating Semgrep rule');
  assert(scannerFailing.fix_verification.status === 'warning', 'Scanner-failing patch was marked ready');

  configValues.set('repairTestCommand', process.platform === 'win32'
    ? "if (-not (Select-String -LiteralPath {patchedFile} -Quiet -Pattern 'Approved command')) { exit 9 }"
    : "grep -q -- 'Approved command' {patchedFile} || exit 9");
  configValues.set('repairWitnessCommand', process.platform === 'win32'
    ? "if (-not (Select-String -LiteralPath {patchedFile} -Quiet -Pattern 'isAllowed')) { exit 10 }"
    : "grep -q -- 'isAllowed' {patchedFile} || exit 10");
  const replayVerified = await api.attachFixVerification(finding, { ...explanation });
  assert(replayVerified.fix_verification.configuredTestStatus === 'passed', 'Configured repair test did not run against the temporary patched source');
  assert(replayVerified.fix_verification.witnessStatus === 'passed', 'Configured witness did not run against the temporary patched source');
  assert(replayVerified.fix_verification.certificate?.configuredTestCommandSha256, 'Certificate did not bind the configured test command');
  assert(replayVerified.fix_verification.certificate?.witnessCommandSha256, 'Certificate did not bind the configured witness command');

  configValues.set('repairWitnessCommand', process.platform === 'win32'
    ? "if (-not (Select-String -LiteralPath {patchedFile} -Quiet -Pattern 'impossible-witness')) { exit 11 }"
    : "grep -q -- 'impossible-witness' {patchedFile} || exit 11");
  const replayRejected = await api.attachFixVerification(finding, { ...explanation });
  assert(replayRejected.fix_verification.witnessStatus === 'failed', 'Failing configured witness was accepted');
  assert(replayRejected.fix_verification.status === 'warning' && !replayRejected.fix_verification.certificate, 'Failing witness must block certification');
  configValues.set('repairTestCommand', '');
  configValues.set('repairWitnessCommand', '');

  const patch = api.createPatchCandidate({ ...finding, explanation: verified });
  assert(patch && patch.originalCode.includes('runCommand') && patch.replacementCode.includes('isAllowed'), 'Patch candidate was not created from verified fix');
  api.patchCandidates.set(patch.id, patch);
  const originalBeforeStaleProbe = fs.readFileSync(fixture.vulnerableFile, 'utf8');
  fs.writeFileSync(fixture.vulnerableFile, `${originalBeforeStaleProbe}\n// concurrent edit\n`, 'utf8');
  const staleApplyResult = await api.applyPatchCandidate(patch.id);
  assert(!staleApplyResult.ok && staleApplyResult.state === 'rejected' && /changed after verification/i.test(staleApplyResult.message), 'Apply must reject a certificate after any source-file change');
  fs.writeFileSync(fixture.vulnerableFile, originalBeforeStaleProbe, 'utf8');
  const refreshedPatch = api.createPatchCandidate({ ...finding, explanation: verified });
  assert(refreshedPatch, 'Restoring the exact verified source should allow candidate recreation');
  api.patchCandidates.set(refreshedPatch.id, refreshedPatch);
  const applyResult = await api.applyPatchCandidate(refreshedPatch.id);
  assert(applyResult.ok, `Verified patch did not apply: ${applyResult.message}`);
  assert(applyResult.state === 'applied_reverified', 'Successful patch did not expose the applied-and-reverified state');
  assert(applyResult.postApplySyntaxStatus === 'passed', 'Applied patch did not pass compilation against the saved source');
  assert(applyResult.postApplyScannerStatus === 'passed', 'Applied patch did not pass its originating-rule re-scan');
  const patchedSource = fs.readFileSync(fixture.vulnerableFile, 'utf8');
  assert(patchedSource.includes('isAllowed') && !patchedSource.includes('system(command.c_str()); // command injection risk'), 'Applied patch did not update the source file');

  const contextFile = path.join(fixture.repoRoot, 'src', 'context-verification.cpp');
  fs.writeFileSync(contextFile, `struct Image { int value; };
void releaseImage(Image image) {
    int* value = new int(image.value);
    delete value;
    delete value;
}
`.replace(/\n/g, '\r\n'), 'utf8');
  const contextFinding = {
    file: contextFile,
    startLine: 2,
    endLine: 6,
    cwe: 'CWE-415',
    ruleId: 'cwe-415-double-delete',
    engine: 'semgrep',
    code: api.extractFunctionSource(contextFile, 4, 4),
    findingCode: 'delete value;\n    delete value;'
  };
  const contextVerified = await api.attachFixVerification(contextFinding, {
    cwe: 'CWE-415',
    explanation: 'The pointer is deleted twice.',
    taint_flow: { source: 'value', propagator: 'first delete', sink: 'second delete' },
    fix_suggestion: `void releaseImage(Image image) {
    int* value = new int(image.value);
    delete value;
    value = nullptr;
}`
  });
  assert(contextVerified.fix_verification.syntaxStatus === 'passed', 'Full-source verification did not preserve the project-defined Image type');
  assert(contextVerified.fix_verification.scannerStatus === 'passed', 'Fixed double-delete still triggered its originating rule');

  const codeqlVerified = await api.attachFixVerification({ ...contextFinding, engine: 'codeql', ruleId: 'cpp/double-free' }, {
    cwe: 'CWE-415',
    explanation: 'The pointer is deleted twice.',
    taint_flow: { source: 'value', propagator: 'first delete', sink: 'second delete' },
    fix_suggestion: contextVerified.fix_suggestion
  });
  assert(codeqlVerified.fix_verification.scannerStatus === 'failed', 'Unsupported non-CMake CodeQL repair must fail closed');
  assert(codeqlVerified.fix_verification.status === 'warning', 'CodeQL patch was marked ready without rebuilding a patched database');
  assert(!api.createPatchCandidate({ ...contextFinding, engine: 'codeql', explanation: codeqlVerified }), 'Unverified CodeQL patch became auto-applicable');

  const lifetimeFile = path.join(fixture.repoRoot, 'src', 'lifetime-uaf.cpp');
  const lifetimeCode = `int read_after_delete_vulnerable() {
    int *value = new int(42);
    delete value;
    return *value;
}`;
  fs.writeFileSync(lifetimeFile, lifetimeCode, 'utf8');
  const lifetimeFinding = {
    file: lifetimeFile,
    startLine: 4,
    endLine: 4,
    cwe: 'CWE-416',
    ruleId: 'vulsdetector-interprocedural-use-after-free',
    engine: 'vulsdetector-lifetime',
    findingCode: 'return *value;',
    code: lifetimeCode
  };
  const lifetimeVerified = await api.attachFixVerification(lifetimeFinding, {
    cwe: 'CWE-416',
    explanation: 'Value is read after delete.',
    fix_suggestion: `int read_after_delete_vulnerable() {
    int *value = new int(42);
    int result = *value;
    delete value;
    return result;
}`
  });
  assert(lifetimeVerified.fix_verification.syntaxStatus === 'passed', 'Lifetime fix syntax verification failed');
  assert(lifetimeVerified.fix_verification.scannerStatus === 'passed', 'Lifetime fix was not verified by originating lifetime analyzer');
  assert(lifetimeVerified.fix_verification.status === 'warning', 'An analyzer without complete certification receipts must remain unverified');
  assert(!lifetimeVerified.fix_verification.certificate, 'Unsupported lifetime receipts must not issue a repair certificate');
  const lifetimePatch = api.createPatchCandidate({ ...lifetimeFinding, explanation: lifetimeVerified });
  assert(!lifetimePatch, 'An uncertified lifetime suggestion must not become auto-applicable');

  const memcpyFile = path.join(fixture.repoRoot, 'src', 'memcpy-verification.cpp');
  fs.writeFileSync(memcpyFile, `#include <cstring>
#include <iostream>
void copyText(const char* input) {
    char output[5];
    memcpy(output, input, 10);
    std::cout << output << std::endl;
}
void otherUnsafeCopy(const char* input) {
    char other[4];
    memcpy(other, input, 10);
}
`, 'utf8');
  const memcpyFinding = {
    file: memcpyFile,
    startLine: 5,
    endLine: 5,
    cwe: 'CWE-119',
    ruleId: 'cwe-119-memcpy-no-bounds',
    engine: 'semgrep',
    code: api.extractFunctionSource(memcpyFile, 5, 5),
    findingCode: 'memcpy(output, input, 10);'
  };
  const unterminatedFix = await api.attachFixVerification(memcpyFinding, {
    cwe: 'CWE-119',
    explanation: 'The copy exceeds the destination.',
    taint_flow: { source: 'input', propagator: 'copy size', sink: 'memcpy' },
    fix_suggestion: `void copyText(const char* input) {
    char output[5];
    memcpy(output, input, sizeof(output));
    std::cout << output << std::endl;
}`
  });
  assert(unterminatedFix.fix_verification.scannerStatus === 'passed', 'Bounded memcpy did not clear the originating Semgrep rule');
  assert(unterminatedFix.fix_verification.warnings.some(warning => /without proving NUL termination/i.test(warning)),
    'Verifier accepted an unterminated character buffer used as a C string');

  const terminatedFix = await api.attachFixVerification(memcpyFinding, {
    cwe: 'CWE-119',
    explanation: 'The copy exceeds the destination.',
    taint_flow: { source: 'input', propagator: 'copy size', sink: 'memcpy' },
    fix_suggestion: `void copyText(const char* input) {
    char output[5] = {0};
    memcpy(output, input, sizeof(output) - 1);
    std::cout << output << std::endl;
}`
  });
  assert(terminatedFix.fix_verification.scannerStatus === 'passed', 'Bounded NUL-terminated memcpy did not clear the originating rule');
  assert(terminatedFix.fix_verification.status === 'warning' && !terminatedFix.fix_verification.certificate,
    'Unknown readable source extent must block certification even with a bounded NUL-terminated destination');
  assert(terminatedFix.fix_verification.warnings.some(warning => /independent evidence of safe bounds/i.test(warning)),
    'Verifier did not explain the missing source bounds');

  const brokenBaselineFile = path.join(fixture.repoRoot, 'src', 'broken-baseline.cpp');
  fs.writeFileSync(brokenBaselineFile, `void unrelated() {
}\`
void releaseTwice() {
    int* value = new int(1);
    delete value;
    delete value;
}
`, 'utf8');
  const brokenBaselineFinding = {
    file: brokenBaselineFile,
    startLine: 6,
    endLine: 7,
    cwe: 'CWE-415',
    ruleId: 'cwe-415-double-delete',
    engine: 'semgrep',
    code: api.extractFunctionSource(brokenBaselineFile, 6, 7),
    findingCode: 'delete value;\n    delete value;'
  };
  const baselineResult = await api.attachFixVerification(brokenBaselineFinding, {
    cwe: 'CWE-415',
    explanation: 'The pointer is deleted twice.',
    taint_flow: { source: 'value', propagator: 'first delete', sink: 'second delete' },
    fix_suggestion: `void releaseTwice() {
    int* value = new int(1);
    delete value;
}`
  });
  assert(baselineResult.fix_verification.syntaxStatus === 'skipped', 'Pre-existing source compile failure was incorrectly attributed to the patch');
  assert(/original translation unit already fails/i.test(baselineResult.fix_verification.syntaxMessage), 'Baseline compile failure was not explained clearly');

  // Exercise host transactions with a real certificate, not scalar "passed" claims.
  const crlfFile = path.join(fixture.repoRoot, 'src', 'crlf.cpp');
  const crlfOriginal = '#include <cstdio>\nvoid before() { int x = 1; }\n\nvoid target(const char* input) {\n    printf(input);\n}\n\nvoid after() { int y = 2; }\n'.replace(/\n/g, '\r\n');
  fs.writeFileSync(crlfFile, crlfOriginal, 'utf8');
  const crlfFinding = {
    file: crlfFile, startLine: 5, endLine: 5, cwe: 'CWE-134',
    ruleId: 'cwe-134-printf-non-literal-format', engine: 'semgrep',
    code: api.extractFunctionSource(crlfFile, 5, 5), findingCode: 'printf(input);'
  };
  const crlfVerified = await api.attachFixVerification(crlfFinding, {
    cwe: 'CWE-134', explanation: 'Untrusted input is used as a format string.',
    taint_flow: { source: 'input', propagator: 'format argument', sink: 'printf' },
    fix_suggestion: 'void target(const char* input) {\n    printf("%s", input);\n}'
  });
  assert(crlfVerified.fix_verification.certificate, 'Real CRLF verification did not issue a certificate');
  const freshCrlfPatch = () => {
    const patch = api.createPatchCandidate({ ...crlfFinding, explanation: crlfVerified });
    assert(patch, 'Exact verified CRLF source did not produce a patch candidate');
    api.patchCandidates.set(patch.id, patch);
    return patch;
  };
  const crlfApplyResult = await api.applyPatchCandidate(freshCrlfPatch().id);
  assert(crlfApplyResult.ok && crlfApplyResult.state === 'applied_reverified', `CRLF patch did not apply: ${crlfApplyResult.message}`);
  const crlfPatched = fs.readFileSync(crlfFile, 'utf8');
  assert(crlfPatched.includes('void before()') && crlfPatched.includes('printf("%s", input);') && crlfPatched.includes('void after()'), 'CRLF patch changed the wrong range');
  // This raw-file mock does not normalize inserted EOLs like VS Code's text model.
  // The offset regression is that every byte outside the edited function survives.
  assert(crlfPatched.startsWith(crlfOriginal.slice(0, crlfOriginal.indexOf('void target'))), 'CRLF prefix bytes changed');
  assert(crlfPatched.endsWith(crlfOriginal.slice(crlfOriginal.indexOf('\r\n\r\nvoid after'))), 'CRLF suffix bytes changed');

  fs.writeFileSync(crlfFile, crlfOriginal, 'utf8');
  saveDocumentResults = [false, true];
  const saveFailureResult = await api.applyPatchCandidate(freshCrlfPatch().id);
  assert(!saveFailureResult.ok && saveFailureResult.state === 'rolled_back', 'Save failure did not roll back');
  assert(fs.readFileSync(crlfFile, 'utf8') === crlfOriginal, 'Save failure left an edit in the source');

  const changedCompilerPatch = freshCrlfPatch();
  configValues.set('cppCompilerCommand', 'vulsdetector-definitely-missing-compiler');
  const missingCompilerResult = await api.applyPatchCandidate(changedCompilerPatch.id);
  configValues.set('cppCompilerCommand', 'g++');
  assert(!missingCompilerResult.ok && missingCompilerResult.state === 'rejected', 'Changed compiler configuration must reject before editing');
  assert(fs.readFileSync(crlfFile, 'utf8') === crlfOriginal, 'Rejected compiler configuration changed the source');

  const concurrentPatch = freshCrlfPatch();
  afterApplyEditHook = async () => {
    afterApplyEditHook = undefined;
    fs.appendFileSync(crlfFile, '// concurrent external edit\r\n', 'utf8');
  };
  const concurrentResult = await api.applyPatchCandidate(concurrentPatch.id);
  assert(!concurrentResult.ok && concurrentResult.state === 'rollback_failed', 'Concurrent edits must prevent automatic rollback');
  assert(fs.readFileSync(crlfFile, 'utf8').includes('// concurrent external edit'), 'Concurrent source change was overwritten');
  fs.writeFileSync(crlfFile, crlfOriginal, 'utf8');

  const forgedFile = path.join(fixture.repoRoot, 'src', 'forged-repair.cpp');
  const forgedOriginal = 'void untouched() { int value = 1; }\n';
  fs.writeFileSync(forgedFile, forgedOriginal, 'utf8');
  const forgedPatch = {
    id: 'scalar-status-forgery', file: forgedFile, originalCode: forgedOriginal.trim(),
    replacementCode: 'void untouched() { int value = ; }', cwe: 'CWE-000',
    ruleId: 'invented-rule', engine: 'semgrep', replacementStartLine: 1, replacementEndLine: 1
  };
  forgedPatch.certificate = api.createVerificationCertificate(forgedPatch, forgedPatch.replacementCode,
    { status: 'passed', warnings: [], syntaxStatus: 'passed', scannerStatus: 'passed', regressionStatus: 'passed',
      configuredTestStatus: 'not-configured', witnessStatus: 'not-configured', propertyStatus: 'passed',
      propertyDischarge: 'origin-rule-discharged', originalEvidenceSha256: 'invented', patchedEvidenceSha256: 'invented' });
  assert(!forgedPatch.certificate, 'Scalar passed statuses must not forge a verification certificate');
  api.patchCandidates.set(forgedPatch.id, forgedPatch);
  const forgedResult = await api.applyPatchCandidate(forgedPatch.id);
  assert(!forgedResult.ok && forgedResult.state === 'rejected', 'Uncertified invalid code must be rejected before editing');
  assert(fs.readFileSync(forgedFile, 'utf8') === forgedOriginal, 'A forged certificate changed source');

  const batchSuccessPatch = freshCrlfPatch();
  api.patchCandidates.set(forgedPatch.id, forgedPatch);
  const batchResult = await api.applyAllVerifiedPatches([
    { file: crlfFile, startLine: 5, cwe: 'CWE-134', patchId: batchSuccessPatch.id },
    { file: forgedFile, startLine: 1, cwe: 'CWE-000', patchId: forgedPatch.id }
  ]);
  assert(batchResult.appliedCount === 1 && batchResult.rejectedCount === 1 && batchResult.errors.length === 1
    && batchResult.rolledBackCount === 0 && batchResult.rollbackFailedCount === 0,
    'Partial batch must distinguish the reverified patch from the rejected forgery');
  assert(fs.readFileSync(forgedFile, 'utf8') === forgedOriginal, 'A rejected batch member changed source');
}

async function testReportQuality(api, fixture) {
  const reportFile = path.join(fixture.repoRoot, 'src', 'report-ready.cpp');
  fs.writeFileSync(reportFile, '#include <cstdio>\nvoid reportFormat(const char* input) {\n    printf(input);\n}\n', 'utf8');
  const finding = {
    file: reportFile,
    startLine: 3,
    endLine: 3,
    cwe: 'CWE-134',
    ruleId: 'cwe-134-printf-non-literal-format',
    engine: 'semgrep',
    message: 'printf called with a non-literal format',
    code: api.extractFunctionSource(reportFile, 3, 3),
    findingCode: 'printf(input);',
    dataFlow: {
      engine: 'codeql',
      source: 'sarif-codeflow',
      nodes: [
        { file: reportFile, startLine: 2, endLine: 2, message: 'Source: input parameter' },
        { file: reportFile, startLine: 3, endLine: 3, message: 'Sink: printf call' }
      ]
    },
    explanation: {
      cwe: 'CWE-134',
      explainedBy: 'Integration',
      explanation: 'Untrusted input reaches a format-string argument.',
      taint_flow: { source: 'input', propagator: 'format argument', sink: 'printf(input)' },
      fix_suggestion: 'void reportFormat(const char* input) {\n    printf("%s", input);\n}',
      fix_verification: { status: 'warning', warnings: ['example warning'], syntaxStatus: 'skipped', syntaxMessage: 'not run' }
    }
  };
  const reportVerified = await api.attachFixVerification(finding, finding.explanation);
  const reportCertificate = reportVerified.fix_verification.certificate;
  assert(reportCertificate, 'Report fixture could not create a verification certificate');
  finding.explanation = reportVerified;
  const reviewFinding = {
    file: fixture.cleanFile,
    startLine: 3,
    endLine: 3,
    cwe: 'CWE-22',
    ruleId: 'cwe-22-fopen-non-literal-path',
    engine: 'semgrep',
    message: 'path from variable',
    confidenceTier: 'likely_false_positive',
    explainerError: 'Needs manual review: the deterministic evidence is insufficient to prioritize this alert.'
  };
  const summary = {
    semgrepCount: 1,
    cppcheckStatus: '1 security finding',
    cppcheckCount: 1,
    cppcheckAdditionalCount: 1,
    codeqlStatus: '0 raw findings',
    codeqlCount: 0,
    codeqlAdditionalCount: 0,
    rankingLabel: 'Integration',
    explainerLabel: 'Integration',
    scannedFiles: 2,
    scanTarget: 'temporary-fixture'
  };
  const html = api.getWebviewContent([finding, reviewFinding], summary);
  assert(html.includes('VulsDetector Results'), 'Report HTML is missing the title');
  assert(html.includes('Content-Security-Policy') && html.includes("default-src 'none'"), 'Report webview is missing a restrictive content security policy');
  assert(!html.includes('graph TD'), 'Report leaked raw Mermaid graph text');
  assert(!/[\u00f0\ufffd]/.test(html), 'Report contains mojibake replacement characters');
  assert(html.includes('Privacy Mode: Local-Only'), 'Privacy badge text did not render cleanly');
  assert(html.includes('Needs manual review'), 'Manual-review reason was not rendered');
  assert(html.includes('Analyzer-grounded CodeQL path (2 nodes)'), 'Analyzer path evidence was not rendered');
  assert(html.includes('Applied and reverified')
    && html.includes('Verification failed - rolled back')
    && html.includes('Manual inspection required'),
  'Report webview is missing explicit patch recovery states');

  const reportDir = await api.exportReport({ findings: [finding, reviewFinding], summary, title: 'Integration Report', rootPath: fixture.repoRoot });
  const reports = fs.readdirSync(reportDir);
  assert(reports.some(name => name.endsWith('.json')), 'JSON report was not exported');
  assert(reports.some(name => name.endsWith('.csv')), 'CSV report was not exported');
  assert(reports.some(name => name.endsWith('.md')), 'Markdown report was not exported');
  const csvReport = fs.readFileSync(path.join(reportDir, reports.find(name => name.endsWith('.csv') && !name.endsWith('.coverage.csv'))), 'utf8');
  const mdReport = fs.readFileSync(path.join(reportDir, reports.find(name => name.endsWith('.md'))), 'utf8');
  const jsonReport = JSON.parse(fs.readFileSync(path.join(reportDir, reports.find(name => name.endsWith('.json'))), 'utf8'));
  assert(csvReport.includes('notes') && csvReport.includes('Needs manual review'), 'CSV export did not include manual-review notes');
  assert(mdReport.includes('Notes: Needs manual review'), 'Markdown export did not include manual-review notes');
  assert(csvReport.includes('analyzerPathLength') && csvReport.includes('sink'), 'CSV export did not include analyzer path evidence');
  assert(mdReport.includes('Analyzer-grounded path') && mdReport.includes('**SOURCE**'), 'Markdown export did not include analyzer path evidence');
  assert(jsonReport.findings[0].analyzerEvidence?.nodes.length === 2, 'JSON export did not preserve structured analyzer evidence');
  assert(csvReport.includes('verificationCertificateSha256') && csvReport.includes(reportCertificate.certificateSha256), 'CSV export did not preserve verification certificate evidence');
  assert(mdReport.includes('Verification certificate:') && mdReport.includes(reportCertificate.sourceSha256), 'Markdown export did not preserve verification certificate evidence');
  assert(jsonReport.findings[0].verificationCertificateId === reportCertificate.id, 'JSON export did not preserve the verification certificate identity');
}

async function testFailureResilience(api, fixture, extensionContext) {
  assert(api.isGroqRateLimitError('Groq returned HTTP 429: try again in 2.5s'), 'Groq HTTP 429 was not classified as a rate limit');
  assert(api.isGeminiRateLimitError('Gemini quota exceeded'), 'Gemini quota failure was not classified as a rate limit');
  assert(api.groqRetryDelayMs('try again in 0.1s') === 1000, 'Groq retry delay did not enforce its one-second lower bound');
  assert(api.groqRetryDelayMs('try again in 90s') === 30000, 'Groq retry delay did not enforce its thirty-second upper bound');
  assert(/fallback providers/i.test(api.summarizeProviderError('Groq returned HTTP 429')), 'Groq rate-limit guidance did not mention provider fallback');
  assert(/quota/i.test(api.summarizeProviderError('Gemini returned HTTP 429')), 'Gemini rate-limit guidance was not actionable');

  const failureFile = path.join(fixture.repoRoot, 'src', 'scanner-failure.cpp');
  fs.writeFileSync(failureFile, '#include <cstdio>\nvoid scannerFailure(const char* input) { printf(input); }\n', 'utf8');
  const failureUri = Uri.file(failureFile);
  vscodeMock.window.activeTextEditor = {
    document: { fileName: failureFile, uri: failureUri, version: 1, isDirty: false,
      getText: () => fs.readFileSync(failureFile, 'utf8') }
  };
  const existingDiagnostic = new vscodeMock.Diagnostic(
    new vscodeMock.Range(0, 0, 0, 10),
    '[semgrep] CWE-134: existing visible alert',
    vscodeMock.DiagnosticSeverity.Warning
  );
  const scannerCollection = diagnosticCollections.get('vulsdetector');
  scannerCollection.set(failureUri, [existingDiagnostic]);

  const originalSemgrepCommand = configValues.get('semgrepCommand');
  const originalSemgrepArgs = configValues.get('semgrepCommandArgs');
  configValues.set('semgrepCommand', 'vulsdetector-definitely-missing-semgrep');
  configValues.set('semgrepCommandArgs', []);
  shownMessages.error.length = 0;
  await api.scanFile(extensionContext);
  assert(shownMessages.warning.some(message => /analysis coverage is incomplete|results .* incomplete/i.test(message)),
    'Missing Semgrep must expose incomplete coverage rather than clean results');
  assert(scannerCollection.get(failureUri).some(diagnostic => diagnostic.message.includes('existing visible alert')),
    'Fatal Semgrep startup failure removed previously visible diagnostics');

  configValues.set('semgrepCommand', originalSemgrepCommand);
  configValues.set('semgrepCommandArgs', originalSemgrepArgs);
  configValues.set('cppcheckCommand', 'vulsdetector-definitely-missing-cppcheck');
  configValues.set('enableCodeQL', false);
  configValues.set('autoExplainCriticalAlerts', false);
  shownMessages.warning.length = 0;
  await api.scanFile(extensionContext);
  assert(shownMessages.warning.some(message => /Cppcheck failed|incomplete/i.test(message)),
    'Missing Cppcheck must expose incomplete analysis while retaining Semgrep results');
  assert(scannerCollection.get(failureUri).some(diagnostic => diagnostic.message.includes('CWE-134')),
    'Semgrep findings were not published after Cppcheck failed');

  configValues.set('cppcheckCommand', process.env.VULSDETECTOR_CPPCHECK || defaultCppcheck);
  configValues.set('enableCodeQL', true);
  configValues.set('autoExplainCriticalAlerts', true);
}

function testUnsavedSecretScan(api, fixture) {
  const unsaved = 'const char* api_key = "Q7m2V9p4R8x1K6z3";\n';
  const findings = api.scanTextForSecrets(fixture.vulnerableFile, unsaved);
  assert(findings.length === 1, 'unsaved in-memory secret scan did not report the hard-coded credential');
  assert(findings[0].ruleId === 'hardcoded-variable-secret', 'unsaved secret scan returned the wrong rule');
  assert(findings[0].findingCode.includes('Q7m2V9p4R8x1K6z3'), 'unsaved secret scan did not use editor content');

  const safe = api.scanTextForSecrets(fixture.vulnerableFile, 'const char* api_key = getenv("API_KEY");\n');
  assert(safe.length === 0, 'environment-backed credential produced an instant false positive');
}

async function main() {
  const integrationStartedAt = Date.now();
  assert(fs.existsSync(bundle), 'dist/extension.js does not exist. Run npm run compile first.');
  assert(fs.existsSync(rulesPath), 'Bundled Semgrep rules file is missing.');

  const api = loadExtensionTestApi();
  const fixture = writeFixtureRepo();
  workspaceFolders = [{ name: 'integration', uri: Uri.file(fixture.repoRoot) }];
  testUnsavedSecretScan(api, fixture);

  if (process.argv.includes('--ranking-only')) {
    await testTriageAndContext(api, fixture, [], []);
    console.log('VulsDetector ranking semantics test passed (severity, likelihood, priority, and evidence ledger).');
    return;
  }

  if (process.argv.includes('--cppcheck-only')) {
    const cppcheckFindings = await testCppcheck(api, fixture);
    console.log(`VulsDetector Cppcheck integration test passed (${cppcheckFindings.length} security findings).`);
    return;
  }

  const semgrepFindings = await testScanners(api, fixture);
  const cppcheckFindings = await testCppcheck(api, fixture);
  
  // Test context path resolution
  const extensionSubscriptions = [];
  api.activate({ extensionPath: root, subscriptions: extensionSubscriptions, secrets: { get: () => '' } });
  await testPersistentLiveSave(fixture);
  const customPack = api.getCustomCodeQLPackPath();
  assert(fs.existsSync(path.join(customPack, 'qlpack.yml')), 'getCustomCodeQLPackPath did not resolve qlpack.yml');

  const codeqlFindings = await testCodeQL(api, fixture);
  testHeaderOnlyCodeQLAutoBuild(api);
  testCodeQLSarifPathEvidence(api, fixture);
  await testTriageAndContext(api, fixture, semgrepFindings, codeqlFindings);
  await testFixVerification(api, fixture);
  await testReportQuality(api, fixture);
  await testFailureResilience(api, fixture, { extensionPath: root, subscriptions: extensionSubscriptions, secrets: { get: () => '' } });

  for (const subscription of extensionSubscriptions) subscription?.dispose?.();
  await new Promise(resolve => setTimeout(resolve, 1000));

  const repairEvaluation = {
    generatedAt: new Date().toISOString(),
    gate: process.argv.includes('--skip-codeql') ? 'integration-fast' : 'integration',
    integrationDurationMs: Date.now() - integrationStartedAt,
    certificateReplay: {
      freshCertificateAccepted: true,
      changedCompilerRejected: true,
      changedPatchRejected: true,
      changedCertificateDigestRejected: true,
      changedSourceRejectedAtApply: true
    },
    adversarialRepairAcceptance: {
      unsafeCommandRepairRejected: true,
      unterminatedStringRepairRejected: true,
      newFindingRepairRejected: true,
      failingConfiguredWitnessRejected: true,
      configuredTestAndWitnessAcceptedWhenPassing: true,
      saveFailureRolledBack: true,
      uncertifiedRepairRejectedBeforeEdit: true,
      concurrentEditPreserved: true,
      crlfPatchAppliedAndReverified: true
    }
  };
  const { getResultsDir } = require('./lib/resultPaths.cjs');
  const repairResultDir = getResultsDir();
  fs.mkdirSync(repairResultDir, { recursive: true });
  fs.writeFileSync(path.join(repairResultDir, 'repair-verification-results.json'), JSON.stringify(repairEvaluation, null, 2), 'utf8');
  console.log(`VulsDetector integration tests passed (${semgrepFindings.length} Semgrep findings, ${cppcheckFindings.length} Cppcheck findings, ${codeqlFindings.length} CodeQL findings).`);
}

main().catch(error => {
  console.error(error && error.stack ? error.stack : error);
  process.exit(1);
});
