const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const repoRoot = path.resolve(__dirname, '..');
const defaultCodeql = path.resolve(repoRoot, '..', '..', 'codeql', 'codeql.exe');
const codeql = process.env.VULSDETECTOR_CODEQL || (fs.existsSync(defaultCodeql) ? defaultCodeql : 'codeql');
const query = path.join(repoRoot, 'vulsdetector-queries', 'cpp', 'queries', 'UncheckedAllocationMultiplication.ql');
const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-codeql-query-'));
const source = path.join(temp, 'allocation.cpp');
const database = path.join(temp, 'db');
const bqrs = path.join(temp, 'result.bqrs');

fs.writeFileSync(source, `#include <cstdlib>
#include <cstdint>

void *unguarded(size_t count, size_t width) {
    return malloc(count * width);
}

void *guarded(size_t count, size_t width) {
    if (width != 0 && count > SIZE_MAX / width) return nullptr;
    return malloc(count * width);
}

void *late_guard(size_t count, size_t width) {
    void *result = malloc(count * width);
    if (width != 0 && count > SIZE_MAX / width) return nullptr;
    return result;
}

void *non_exiting_guard(size_t count, size_t width) {
    if (width != 0 && count > SIZE_MAX / width) count = 0;
    return malloc(count * width);
}
`, 'utf8');

function run(args) {
  const result = spawnSync(codeql, args, {
    cwd: temp,
    encoding: 'utf8',
    windowsHide: true,
    timeout: 180000
  });
  if (result.status !== 0) {
    throw new Error(`CodeQL ${args.join(' ')} failed:\n${result.stderr || result.stdout}`);
  }
  return result.stdout;
}

try {
  run([
    'database', 'create', database,
    '--language=cpp',
    `--source-root=${temp}`,
    '--command=g++ -std=c++17 -c allocation.cpp -o allocation.o'
  ]);
  run(['query', 'run', `--database=${database}`, `--output=${bqrs}`, query]);
  const csv = run(['bqrs', 'decode', '--format=csv', '--no-titles', bqrs]);
  const resultLines = csv.split(/\r?\n/).filter(line => line.includes('unchecked $@'));
  assert(resultLines.some(line => line.includes('in unguarded ')), `Missing unguarded result:\n${csv}`);
  assert(resultLines.some(line => line.includes('in late_guard ')), `Missing late-guard result:\n${csv}`);
  assert(resultLines.some(line => line.includes('in non_exiting_guard ')), `Missing non-exiting-guard result:\n${csv}`);
  assert(!resultLines.some(line => line.includes('in guarded ')), `Dominating rejecting guard was incorrectly reported:\n${csv}`);
  console.log('CodeQL allocation dominance tests passed (4 cases).');
} finally {
  fs.rmSync(temp, { recursive: true, force: true });
}
