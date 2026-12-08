const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { performance } = require('perf_hooks');
const { SemgrepLspWorker } = require('../out/semgrepLspWorker.js');

(async () => {
  const root = path.resolve(__dirname, '..');
  const workspace = path.join(root, '.vulsdetector-tmp', 'lsp-worker-test');
  const rulesPath = path.join(root, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
  const file = path.join(workspace, 'worker.cpp');
  const vulnerable = '#include <cstdio>\nvoid check(const char* input) { printf(input); }\n';
  const safe = '#include <cstdio>\nvoid check(const char* input) { printf("%s", input); }\n';
  fs.mkdirSync(workspace, { recursive: true });
  fs.writeFileSync(file, vulnerable, 'utf8');

  const started = performance.now();
  const worker = await SemgrepLspWorker.create({ command: process.env.VULSDETECTOR_SEMGREP_LSP || 'semgrep', prefixArgs: [], workspaceRoot: workspace, rulesPath });
  const readyMs = performance.now() - started;
  const controller = new AbortController();
  const vulnerableStarted = performance.now();
  const vulnerableDiagnostics = await worker.scan(file, vulnerable, controller.signal);
  const vulnerableMs = performance.now() - vulnerableStarted;
  assert(vulnerableDiagnostics.some(item => String(item.code).includes('cwe-134-printf-non-literal-format')), 'persistent worker missed vulnerable format string');

  fs.writeFileSync(file, safe, 'utf8');
  const safeStarted = performance.now();
  const safeDiagnostics = await worker.scan(file, safe, controller.signal);
  const safeMs = performance.now() - safeStarted;
  assert.strictEqual(safeDiagnostics.length, 0, 'persistent worker retained a stale finding after safe save');
  await worker.dispose();
  console.log(`Semgrep LSP worker integration passed (ready=${readyMs.toFixed(1)}ms, vulnerable=${vulnerableMs.toFixed(1)}ms, safe=${safeMs.toFixed(1)}ms)`);
})().catch(error => { console.error(error); process.exitCode = 1; });
