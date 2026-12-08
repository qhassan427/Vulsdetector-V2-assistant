const fs = require('fs');
const path = require('path');
const { performance } = require('perf_hooks');
const { spawn, spawnSync } = require('child_process');
const { pathToFileURL } = require('url');

const root = path.resolve(__dirname, '..');
const workspace = path.join(root, '.vulsdetector-tmp', 'lsp-prototype');
const rules = path.join(root, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
const target = path.join(workspace, 'live.cpp');
const targetUri = pathToFileURL(target).href;
const reportPath = path.join(root, 'evaluation', 'results', 'semgrep-lsp-prototype.json');
const vulnerable = '#include <cstdio>\nvoid check(const char* input) { printf(input); }\n';
const safe = '#include <cstdio>\nvoid check(const char* input) { printf("%s", input); }\n';
const timeoutMs = 60000;

fs.mkdirSync(workspace, { recursive: true });
fs.writeFileSync(target, vulnerable, 'utf8');
fs.copyFileSync(rules, path.join(workspace, '.semgrep.yml'));

// The policy-compatible Python scan launcher does not route the `lsp` subcommand.
// Keep this experimental command independent until setup validation proves LSP support.
const command = process.env.VULSDETECTOR_SEMGREP_LSP || 'semgrep';
const prefix = process.env.VULSDETECTOR_SEMGREP_LSP_ARGS
  ? JSON.parse(process.env.VULSDETECTOR_SEMGREP_LSP_ARGS)
  : [];
const child = spawn(command, [...prefix, 'lsp'], {
  cwd: workspace,
  stdio: ['pipe', 'pipe', 'pipe'],
  windowsHide: true
});

let buffer = Buffer.alloc(0);
let nextId = 1;
const pending = new Map();
const diagnosticWaiters = [];
const observedDiagnostics = [];
let stderr = '';
let resolveRulesReady;
const rulesReady = new Promise(resolve => { resolveRulesReady = resolve; });
let rulesWereRefreshed = false;
let resolveStartupIdle;
const startupIdle = new Promise(resolve => { resolveStartupIdle = resolve; });

function send(message) {
  const payload = Buffer.from(JSON.stringify(message), 'utf8');
  child.stdin.write(`Content-Length: ${payload.length}\r\n\r\n`);
  child.stdin.write(payload);
}

function request(method, params) {
  const id = nextId++;
  send({ jsonrpc: '2.0', id, method, params });
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error(`${method} timed out; buffered stdout=${JSON.stringify(buffer.toString('utf8').slice(0, 500))}; stderr=${stderr.slice(-1000)}`));
    }, timeoutMs);
    pending.set(id, {
      resolve: value => { clearTimeout(timer); resolve(value); },
      reject: error => { clearTimeout(timer); reject(error); }
    });
  });
}

function notify(method, params) {
  send({ jsonrpc: '2.0', method, params });
}

function dispatch(message) {
  if (message.method === 'semgrep/rulesRefreshed') {
    rulesWereRefreshed = true;
    resolveRulesReady();
  }
  if (rulesWereRefreshed && message.method === '$/progress' && message.params?.value?.kind === 'end') {
    resolveStartupIdle();
  }
  if (message.id !== undefined && pending.has(message.id)) {
    const waiter = pending.get(message.id);
    pending.delete(message.id);
    if (message.error) waiter.reject(new Error(JSON.stringify(message.error)));
    else waiter.resolve(message.result);
    return;
  }
  if (message.method === 'textDocument/publishDiagnostics') {
    observedDiagnostics.push({ uri: message.params.uri, count: message.params.diagnostics.length });
    for (let index = diagnosticWaiters.length - 1; index >= 0; index--) {
      const waiter = diagnosticWaiters[index];
      if (waiter.predicate(message.params)) {
        diagnosticWaiters.splice(index, 1);
        clearTimeout(waiter.timer);
        waiter.resolve(message.params);
      }
    }
  }
}

function parseMessages() {
  while (true) {
    let boundary = buffer.indexOf('\r\n\r\n');
    let separatorLength = 4;
    if (boundary < 0) {
      boundary = buffer.indexOf('\n\n');
      separatorLength = 2;
    }
    if (boundary < 0) return;
    const header = buffer.subarray(0, boundary).toString('ascii');
    const match = /Content-Length:\s*(\d+)/i.exec(header);
    if (!match) throw new Error(`Invalid LSP header: ${header}`);
    const length = Number(match[1]);
    const bodyStart = boundary + separatorLength;
    if (buffer.length < bodyStart + length) return;
    const body = buffer.subarray(bodyStart, bodyStart + length).toString('utf8');
    buffer = buffer.subarray(bodyStart + length);
    dispatch(JSON.parse(body));
  }
}

function waitForDiagnostics(predicate) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      const index = diagnosticWaiters.findIndex(item => item.resolve === resolve);
      if (index >= 0) diagnosticWaiters.splice(index, 1);
      reject(new Error(`Timed out waiting for diagnostics. observed=${JSON.stringify(observedDiagnostics.slice(-10))}; stderr: ${stderr.slice(-1000)}`));
    }, timeoutMs);
    diagnosticWaiters.push({ predicate, resolve, reject, timer });
  });
}

child.stdout.on('data', chunk => { buffer = Buffer.concat([buffer, chunk]); parseMessages(); });
child.stderr.on('data', chunk => { stderr += chunk.toString('utf8'); });
child.on('exit', (code, signal) => {
  const error = new Error(`Semgrep LSP exited before completion (code=${code}, signal=${signal}). stderr=${stderr.slice(-6000)}`);
  for (const waiter of pending.values()) waiter.reject(error);
  pending.clear();
});

function stopChild() {
  if (child.exitCode !== null) return;
  if (process.platform === 'win32') {
    spawnSync('taskkill', ['/pid', String(child.pid), '/t', '/f'], { windowsHide: true, stdio: 'ignore' });
  } else {
    child.kill('SIGTERM');
  }
}

async function shutdownGracefully() {
  send({ jsonrpc: '2.0', id: nextId++, method: 'shutdown' });
  await new Promise(resolve => setTimeout(resolve, 250));
  notify('exit');
  return new Promise(resolve => {
    if (child.exitCode !== null) return resolve(true);
    const timer = setTimeout(() => { stopChild(); resolve(false); }, 3000);
    child.once('exit', () => { clearTimeout(timer); resolve(true); });
  });
}

async function measureDiagnostics(action, predicate) {
  const waiting = waitForDiagnostics(predicate);
  const started = performance.now();
  action();
  const result = await waiting;
  return {
    latencyMs: Number((performance.now() - started).toFixed(1)),
    diagnostics: result.diagnostics.length,
    sample: result.diagnostics[0] || null
  };
}

function sameDocumentUri(uri) {
  const normalize = value => decodeURIComponent(value)
    .replace(/^file:\/+/i, '')
    .replace(/\\/g, '/')
    .toLowerCase();
  return normalize(uri) === normalize(targetUri) || normalize(uri).endsWith('/lsp-prototype/live.cpp');
}

async function main() {
  const started = performance.now();
  await request('initialize', {
    processId: process.pid,
    rootUri: pathToFileURL(workspace).href,
    initializationOptions: {
      scan: {
        configuration: [rules],
        onlyGitDirty: false,
        ci: false,
        pro_intrafile: false,
        jobs: 1
      }
    },
    capabilities: { workspace: { workspaceFolders: true }, textDocument: { publishDiagnostics: {} } },
    workspaceFolders: [{ uri: pathToFileURL(workspace).href, name: 'lsp-prototype' }]
  });
  const initializeMs = Number((performance.now() - started).toFixed(1));
  notify('initialized', {});
  await Promise.race([
    rulesReady,
    new Promise((_, reject) => setTimeout(() => reject(new Error('Timed out waiting for semgrep/rulesRefreshed')), timeoutMs))
  ]);
  await Promise.race([
    startupIdle,
    new Promise((_, reject) => setTimeout(() => reject(new Error('Timed out waiting for startup scan completion')), timeoutMs))
  ]);
  const readyMs = Number((performance.now() - started).toFixed(1));

  const opened = await measureDiagnostics(
    () => notify('textDocument/didOpen', { textDocument: { uri: targetUri, languageId: 'cpp', version: 1, text: vulnerable } }),
    params => sameDocumentUri(params.uri) && params.diagnostics.length > 0
  );
  const safeChange = await measureDiagnostics(
    () => {
      fs.writeFileSync(target, safe, 'utf8');
      notify('textDocument/didChange', { textDocument: { uri: targetUri, version: 2 }, contentChanges: [{ text: safe }] });
      notify('textDocument/didSave', { textDocument: { uri: targetUri }, text: safe });
    },
    params => sameDocumentUri(params.uri) && params.diagnostics.length === 0
  );
  const vulnerableChange = await measureDiagnostics(
    () => {
      fs.writeFileSync(target, vulnerable, 'utf8');
      notify('textDocument/didChange', { textDocument: { uri: targetUri, version: 3 }, contentChanges: [{ text: vulnerable }] });
      notify('textDocument/didSave', { textDocument: { uri: targetUri }, text: vulnerable });
    },
    params => sameDocumentUri(params.uri) && params.diagnostics.length > 0
  );

  notify('textDocument/didClose', { textDocument: { uri: targetUri } });
  const cleanShutdown = await shutdownGracefully();
  const report = { generatedAt: new Date().toISOString(), semgrepInterface: 'lsp', initializeMs, readyMs, opened, safeChange, vulnerableChange, cleanShutdown, observedDiagnostics };
  fs.mkdirSync(path.dirname(reportPath), { recursive: true });
  fs.writeFileSync(reportPath, `${JSON.stringify(report, null, 2)}\n`, 'utf8');
  console.log(JSON.stringify(report, null, 2));
  console.log(`Report written to ${path.relative(root, reportPath)}`);
}

const hardStop = setTimeout(stopChild, timeoutMs * 4);
main().then(() => {
  clearTimeout(hardStop);
  setTimeout(stopChild, 1000).unref();
}).catch(error => {
  clearTimeout(hardStop);
  stopChild();
  console.error(error.stack || error);
  process.exitCode = 1;
});
