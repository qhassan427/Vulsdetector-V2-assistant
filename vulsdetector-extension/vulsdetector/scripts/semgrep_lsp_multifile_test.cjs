const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { performance } = require('perf_hooks');
const { PersistentScanManager } = require('../out/persistentScanManager.js');
const { SemgrepLspWorker } = require('../out/semgrepLspWorker.js');

(async () => {
  const root = path.resolve(__dirname, '..');
  const workspace = path.join(root, '.vulsdetector-tmp', 'lsp-multifile-test');
  const rulesPath = path.join(root, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
  const files = ['alpha.cpp', 'beta.cpp', 'gamma.cpp'].map(name => path.join(workspace, name));
  const vulnerable = name => `#include <cstdio>\nvoid ${name}(const char* input) { printf(input); }\n`;
  const safe = name => `#include <cstdio>\nvoid ${name}(const char* input) { printf("%s", input); }\n`;
  fs.mkdirSync(workspace, { recursive: true });
  files.forEach((file, index) => fs.writeFileSync(file, vulnerable(`check${index}`), 'utf8'));

  const manager = new PersistentScanManager(
    () => SemgrepLspWorker.create({
      command: process.env.VULSDETECTOR_SEMGREP_LSP || 'semgrep',
      prefixArgs: [],
      workspaceRoot: workspace,
      rulesPath,
      requestTimeoutMs: 15000
    }),
    20000
  );
  const signal = new AbortController().signal;
  const fallback = async () => { throw new Error('Persistent multi-file scan unexpectedly used CLI fallback'); };

  const vulnerableStarted = performance.now();
  const vulnerableResults = await Promise.all(files.map((file, index) =>
    manager.scan('production-rules', file, vulnerable(`check${index}`), signal, fallback)
  ));
  const vulnerableMs = performance.now() - vulnerableStarted;
  vulnerableResults.forEach((diagnostics, index) => {
    assert.strictEqual(
      diagnostics.filter(item => String(item.code).includes('cwe-134-printf-non-literal-format')).length,
      1,
      `File ${path.basename(files[index])} did not receive exactly one isolated format-string diagnostic`
    );
  });

  files.forEach((file, index) => fs.writeFileSync(file, safe(`check${index}`), 'utf8'));
  const safeStarted = performance.now();
  const safeResults = await Promise.all(files.map((file, index) =>
    manager.scan('production-rules', file, safe(`check${index}`), signal, fallback)
  ));
  const safeMs = performance.now() - safeStarted;
  safeResults.forEach((diagnostics, index) => {
    assert.strictEqual(diagnostics.length, 0, `Safe edit retained or mixed diagnostics in ${path.basename(files[index])}`);
  });

  fs.writeFileSync(files[0], vulnerable('check0'), 'utf8');
  const restored = await manager.scan('production-rules', files[0], vulnerable('check0'), signal, fallback);
  assert.strictEqual(
    restored.filter(item => String(item.code).includes('cwe-134-printf-non-literal-format')).length,
    1,
    'Re-saving a vulnerable file duplicated or lost its diagnostic'
  );

  const stats = manager.snapshot();
  assert.strictEqual(stats.persistentSuccesses, 7, 'Not every multi-file scan used the persistent worker');
  assert.strictEqual(stats.fallbacks, 0, 'Multi-file integration unexpectedly used fallback');
  await manager.dispose();

  console.log(
    `Semgrep LSP multi-file integration passed `
    + `(3 vulnerable=${vulnerableMs.toFixed(1)}ms, 3 safe=${safeMs.toFixed(1)}ms, isolated diagnostics, no duplicates)`
  );
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
