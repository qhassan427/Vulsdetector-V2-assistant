const fs = require('fs');
const path = require('path');
const { performance } = require('perf_hooks');
const { spawnSync } = require('child_process');

const root = path.resolve(__dirname, '..');
const rules = path.join(root, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
const outputDir = path.join(root, 'evaluation', 'results');
const requestedSamples = Number(process.argv.find(arg => arg.startsWith('--samples='))?.split('=')[1] || 5);
const samples = Number.isInteger(requestedSamples) && requestedSamples >= 3 && requestedSamples <= 20 ? requestedSamples : 5;
const targets = [
  ['small', 'tests/corpus/format_string.cpp'],
  ['medium', 'tests/corpus/path_traversal.cpp'],
  ['largest-corpus-file', 'tests/corpus/unsafe_memory_copy.cpp']
];

function invocation() {
  if (process.platform === 'win32') {
    return {
      command: process.env.VULSDETECTOR_SEMGREP || 'python',
      prefix: process.env.VULSDETECTOR_SEMGREP_ARGS
        ? JSON.parse(process.env.VULSDETECTOR_SEMGREP_ARGS)
        : ['-c', 'from semgrep.console_scripts.pysemgrep import main; main()']
    };
  }
  return { command: process.env.VULSDETECTOR_SEMGREP || 'semgrep', prefix: [] };
}

function percentile(values, percentileValue) {
  const sorted = [...values].sort((a, b) => a - b);
  const index = Math.max(0, Math.ceil(percentileValue * sorted.length) - 1);
  return sorted[index];
}

function scan(command, prefix, file) {
  const started = performance.now();
  const result = spawnSync(command, [...prefix, '--config', rules, '--json', file], {
    cwd: root,
    encoding: 'utf8',
    windowsHide: true,
    maxBuffer: 20 * 1024 * 1024,
    timeout: 120000
  });
  const durationMs = performance.now() - started;
  if (result.error || result.status !== 0) {
    throw new Error(`Semgrep benchmark failed for ${file}: ${result.error?.message || result.stderr || `exit ${result.status}`}`);
  }
  const parsed = JSON.parse(result.stdout);
  return { durationMs, findings: parsed.results?.length || 0 };
}

const semgrep = invocation();
const results = [];
for (const [label, relativePath] of targets) {
  const file = path.join(root, relativePath);
  const durations = [];
  let findings = 0;
  for (let sample = 0; sample < samples; sample++) {
    const measurement = scan(semgrep.command, semgrep.prefix, file);
    durations.push(Number(measurement.durationMs.toFixed(1)));
    findings = measurement.findings;
  }
  results.push({
    label,
    file: relativePath.replace(/\\/g, '/'),
    bytes: fs.statSync(file).size,
    samples: durations,
    p50Ms: Number(percentile(durations, 0.50).toFixed(1)),
    p95Ms: Number(percentile(durations, 0.95).toFixed(1)),
    findings
  });
}

const report = {
  generatedAt: new Date().toISOString(),
  platform: `${process.platform}-${process.arch}`,
  node: process.version,
  samplesPerTarget: samples,
  measurement: 'fresh Semgrep process from invocation to parsed JSON output',
  results
};
fs.mkdirSync(outputDir, { recursive: true });
fs.writeFileSync(path.join(outputDir, 'live-scan-performance.json'), `${JSON.stringify(report, null, 2)}\n`, 'utf8');
const rows = results.map(item => `| ${item.label} | \`${item.file}\` | ${item.bytes} | ${item.findings} | ${item.p50Ms.toFixed(1)} | ${item.p95Ms.toFixed(1)} |`).join('\n');
fs.writeFileSync(path.join(outputDir, 'live-scan-performance.md'), `# Live Scan Performance Benchmark

Generated: ${report.generatedAt}

Measurement: ${report.measurement}. Platform: ${report.platform}. Samples per target: ${samples}.

| Target | File | Bytes | Findings | p50 ms | p95 ms |
|---|---|---:|---:|---:|---:|
${rows}

These timings include external-process startup and are machine-specific. They are performance evidence, not detection-accuracy metrics.
`, 'utf8');

for (const item of results) {
  console.log(`${item.label}: p50=${item.p50Ms.toFixed(1)}ms p95=${item.p95Ms.toFixed(1)}ms (${item.findings} findings)`);
}
console.log('Reports written to evaluation/results/live-scan-performance.{json,md}');
