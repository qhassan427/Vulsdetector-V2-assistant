const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const root = path.resolve(__dirname, '..');
const julietRoot = path.resolve(process.argv[2] || path.join(root, '.vulsdetector-tmp', 'juliet-cpp-1.3'));
const testcaseRoot = path.join(julietRoot, 'testcases');
const partitionArgument = process.argv.find(argument => argument.startsWith('--partition='));
const partitionName = partitionArgument?.slice('--partition='.length);
const generationArgument = process.argv.find(argument => argument.startsWith('--generation='));
const generation = generationArgument?.slice('--generation='.length) || '1';
if (!['1', '2'].includes(generation)) throw new Error(`Unknown evaluation generation: ${generation}`);
const allowedPartitions = new Set(['development', 'validation', 'frozenTest']);
if (partitionName && !allowedPartitions.has(partitionName)) throw new Error(`Unknown Juliet partition: ${partitionName}`);
const resultStem = partitionName
  ? `juliet-${generation === '2' ? 'v2-' : ''}${partitionName.replace(/[A-Z]/g, letter => `-${letter.toLowerCase()}`)}`
  : 'juliet-static-tools';
const resultJson = path.join(root, 'evaluation', 'results', `${resultStem}.json`);
const resultMarkdown = path.join(root, 'evaluation', 'results', `${resultStem}.md`);
const baselineManifestPath = path.join(root, 'evaluation', 'juliet-static-tools-manifest.json');
const partitionManifestPath = path.join(root, 'evaluation', 'juliet-accuracy-partitions.json');
const partitionManifestV2Path = path.join(root, 'evaluation', 'juliet-accuracy-partitions-v2.json');
const manifestPath = partitionName
  ? (generation === '2' ? partitionManifestV2Path : partitionManifestPath)
  : baselineManifestPath;
const rulesPath = path.join(root, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
const { extractEnclosingFunctionContext, adjudicateAlert } = require(path.join(root, 'out', 'adjudication.js'));
const { buildVulnerabilityEvidenceContract } = require(path.join(root, 'out', 'evidenceContract.js'));
const { lineRevision, validateSuppliedSinkAnchor } = require(path.join(root, 'out', 'sinkAnchor.js'));
const { sanitizeScannerSnippet } = require(path.join(root, 'out', 'sarifMapping.js'));
const { findingMatchesOpportunity } = require(path.join(root, 'scripts', 'juliet_scoring.cjs'));
const { analyzeIntegerIntervals } = require(path.join(root, 'out', 'intervalAnalyzer.js'));
const {
  analyzeInterproceduralBuffers,
  analyzeInterproceduralLifetime
} = require(path.join(root, 'out', 'functionSummaries.js'));

const SAMPLE_SEED = 'vulsdetector-juliet-v1-20260728';
const FILES_PER_FAMILY = 30;
const FAMILIES = [
  { directory: 'CWE121_Stack_Based_Buffer_Overflow', compatible: ['CWE-119', 'CWE-121', 'CWE-787'] },
  { directory: 'CWE122_Heap_Based_Buffer_Overflow', compatible: ['CWE-119', 'CWE-122', 'CWE-787'] },
  { directory: 'CWE126_Buffer_Overread', compatible: ['CWE-125', 'CWE-126'] },
  { directory: 'CWE134_Uncontrolled_Format_String', compatible: ['CWE-134'] },
  { directory: 'CWE190_Integer_Overflow', compatible: ['CWE-190'] },
  { directory: 'CWE191_Integer_Underflow', compatible: ['CWE-191'] },
  { directory: 'CWE415_Double_Free', compatible: ['CWE-415'] },
  { directory: 'CWE416_Use_After_Free', compatible: ['CWE-416'] },
  { directory: 'CWE476_NULL_Pointer_Dereference', compatible: ['CWE-476'] },
  { directory: 'CWE78_OS_Command_Injection', compatible: ['CWE-78'] }
];

function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function run(executable, args, timeout = 180000) {
  const started = Date.now();
  const result = spawnSync(executable, args, {
    cwd: root,
    encoding: 'utf8',
    windowsHide: true,
    timeout,
    maxBuffer: 100 * 1024 * 1024
  });
  return {
    ...result,
    stdout: String(result.stdout || ''),
    stderr: String(result.stderr || ''),
    durationMs: Date.now() - started
  };
}

function git(args) {
  const result = run('git', ['-C', julietRoot, ...args], 30000);
  if (result.status !== 0) throw new Error(result.stderr || result.stdout);
  return result.stdout.trim();
}

function walk(directory) {
  const files = [];
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    const absolute = path.join(directory, entry.name);
    if (entry.isDirectory()) files.push(...walk(absolute));
    else if (entry.isFile() && ['.c', '.cpp'].includes(path.extname(entry.name).toLowerCase())) files.push(absolute);
  }
  return files;
}

function isSingleFileVariant(file) {
  const basename = path.basename(file);
  const match = basename.match(/_(\d\d)(?:[a-z])?\.(?:c|cpp)$/i);
  if (!match || Number(match[1]) > 22) return false;
  const source = fs.readFileSync(file, 'utf8');
  return source.includes('FLAW:') && source.includes('FIX:');
}

function deterministicSample(files, count) {
  return files
    .map(file => ({ file, order: sha256(`${SAMPLE_SEED}:${path.relative(julietRoot, file).replace(/\\/g, '/')}`) }))
    .sort((a, b) => a.order.localeCompare(b.order))
    .slice(0, count)
    .map(item => item.file);
}

function makeManifest() {
  const families = FAMILIES.map(family => {
    const directory = path.join(testcaseRoot, family.directory);
    const candidates = walk(directory).filter(isSingleFileVariant);
    const selected = deterministicSample(candidates, FILES_PER_FAMILY);
    if (selected.length !== FILES_PER_FAMILY) {
      throw new Error(`${family.directory} has only ${selected.length} eligible files`);
    }
    return {
      ...family,
      eligibleFiles: candidates.length,
      selectedFiles: selected.map(file => ({
        path: path.relative(julietRoot, file).replace(/\\/g, '/'),
        sha256: sha256(fs.readFileSync(file))
      }))
    };
  });
  const unsigned = {
    schemaVersion: 1,
    suite: 'Juliet Test Suite for C/C++ 1.3',
    source: git(['remote', 'get-url', 'origin']),
    commit: git(['rev-parse', 'HEAD']),
    sampleSeed: SAMPLE_SEED,
    filesPerFamily: FILES_PER_FAMILY,
    labelPolicy: 'Functions containing Juliet FLAW markers are vulnerable; functions containing FIX markers are safe.',
    scorePolicy: 'A compatible-CWE alert anywhere in the labeled function counts as detection.',
    families
  };
  return { ...unsigned, manifestSha256: sha256(JSON.stringify(unsigned)) };
}

function loadEvaluationManifest() {
  if (!partitionName) {
    const manifest = makeManifest();
    fs.mkdirSync(path.dirname(baselineManifestPath), { recursive: true });
    fs.writeFileSync(baselineManifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
    return manifest;
  }
  const partitions = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  if (partitionName === 'frozenTest') {
    const implementationLock = path.join(
      root,
      'evaluation',
      generation === '2' ? 'accuracy-generation2-implementation-lock.json' : 'accuracy-improvement-implementation-lock.json'
    );
    if (!process.argv.includes('--open-frozen') || !fs.existsSync(implementationLock)) {
      throw new Error('Frozen Juliet evaluation requires --open-frozen and a locked improvement implementation.');
    }
  }
  const records = partitions.splits[partitionName];
  const families = FAMILIES
    .map(family => ({
      ...family,
      selectedFiles: records
        .filter(record => record.path.startsWith(`testcases/${family.directory}/`))
        .map(record => ({ path: record.path, sha256: record.sha256 }))
    }))
    .filter(family => family.selectedFiles.length > 0);
  for (const family of families) {
    for (const selected of family.selectedFiles) {
      const actual = sha256(fs.readFileSync(path.join(julietRoot, selected.path)));
      if (actual !== selected.sha256) throw new Error(`Partition source hash mismatch: ${selected.path}`);
    }
  }
  return {
    schemaVersion: 1,
    suite: partitions.suite,
    source: partitions.source,
    commit: partitions.commit,
    sampleSeed: `frozen-partition:${partitionName}`,
    filesPerFamily: null,
    labelPolicy: 'NIST manifest FLAW lines are vulnerable opportunities; Juliet good functions are safe opportunities.',
    scorePolicy: 'A bad opportunity is detected only when a compatible-CWE alert range covers its exact manifest FLAW line; a compatible alert anywhere in a good function is a false positive.',
    manifestSha256: partitions.partitionSha256,
    partition: partitionName,
    families
  };
}

function batches(values, size) {
  const output = [];
  for (let index = 0; index < values.length; index += size) output.push(values.slice(index, index + size));
  return output;
}

function cweValue(value) {
  const text = Array.isArray(value) ? value.join(' ') : String(value || '');
  const match = text.match(/CWE[-_\s:]*(\d+)/i);
  return match ? `CWE-${match[1]}` : 'CWE-unknown';
}

function semgrepScan(files) {
  const findings = [];
  const errors = [];
  let durationMs = 0;
  for (const batch of batches(files, 100)) {
    const result = run('semgrep', ['--config', rulesPath, '--json', ...batch]);
    durationMs += result.durationMs;
    let parsed;
    try {
      parsed = JSON.parse(result.stdout);
    } catch {
      errors.push(`JSON failure (exit ${result.status}): ${(result.stderr || result.stdout).slice(-500)}`);
      continue;
    }
    errors.push(...(parsed.errors || []).map(error => JSON.stringify(error)));
    for (const item of parsed.results || []) {
      const startColumn = Number.isInteger(item.start?.col) && item.start.col >= 1 ? item.start.col : undefined;
      const endColumn = Number.isInteger(item.end?.col) && item.end.col >= 1 ? item.end.col : undefined;
      const rawLines = typeof item.extra?.lines === 'string'
        && item.extra.lines.trim()
        && !/^requires login$/i.test(item.extra.lines.trim())
        ? item.extra.lines.replace(/\r\n?/g, '\n')
        : undefined;
      findings.push({
        engine: 'semgrep',
        ruleId: String(item.check_id || 'unknown'),
        cwe: cweValue(item.extra?.metadata?.cwe),
        file: path.resolve(item.path),
        startLine: Number(item.start?.line || 1),
        endLine: Number(item.end?.line || item.start?.line || 1),
        ...(startColumn !== undefined ? { startColumn, coordinateUnit: 'unicodeCodePoints' } : {}),
        ...(endColumn !== undefined ? { endColumn } : {}),
        ...(rawLines !== undefined ? { scannerSnippet: rawLines } : {}),
        message: String(item.extra?.message || '')
      });
    }
  }
  return { findings, errors, durationMs };
}

function resolveCppcheckPath(uri, files) {
  let decoded = decodeURIComponent(uri).replace(/^file:\/\//i, '');
  if (/^\/[a-z]:\//i.test(decoded)) decoded = decoded.slice(1);
  decoded = decoded.replace(/\//g, path.sep);
  let resolved = path.resolve(decoded);
  if (fs.existsSync(resolved)) return resolved;
  const suffix = decoded.replace(/^(\.\.[\\/])+/, '').replace(/^[.][\\/]/, '').toLowerCase();
  const matches = files.filter(file =>
    file.toLowerCase().endsWith(`${path.sep}${suffix}`)
    || path.basename(file).toLowerCase() === path.basename(suffix).toLowerCase()
  );
  if (matches.length === 1) resolved = matches[0];
  return resolved;
}

function cppcheckScan(files) {
  const findings = [];
  const errors = [];
  let durationMs = 0;
  for (const batch of batches(files, 50)) {
    const result = run('cppcheck', [
      '--output-format=sarif', '--enable=warning', '--inconclusive', '--check-level=normal',
      '--inline-suppr', '--quiet', ...batch
    ]);
    durationMs += result.durationMs;
    const raw = (result.stderr || result.stdout).trim();
    if (!raw.startsWith('{')) {
      if (result.status !== 0 || raw) errors.push(`SARIF failure (exit ${result.status}): ${raw.slice(-500)}`);
      continue;
    }
    let sarif;
    try {
      sarif = JSON.parse(raw);
    } catch {
      errors.push(`SARIF parse failure (exit ${result.status})`);
      continue;
    }
    for (const runResult of sarif.runs || []) {
      const rules = new Map((runResult.tool?.driver?.rules || []).map(rule => [String(rule.id), rule]));
      for (const item of runResult.results || []) {
        const ruleId = String(item.ruleId || 'unknown');
        const rule = rules.get(ruleId) || {};
        const cwe = cweValue(rule.properties?.cwe || rule.properties?.tags);
        if (cwe === 'CWE-unknown') continue;
        const locations = (item.locations || []).map(location => location.physicalLocation).filter(Boolean);
        const primary = locations.at(-1);
        if (!primary?.artifactLocation?.uri) continue;
        const startColumn = Number.isInteger(primary.region?.startColumn) && primary.region.startColumn >= 1 ? primary.region.startColumn : undefined;
        const endColumn = Number.isInteger(primary.region?.endColumn) && primary.region.endColumn >= 1 ? primary.region.endColumn : undefined;
        const scannerSnippet = sanitizeScannerSnippet(primary.region?.snippet?.text);
        findings.push({
          engine: 'cppcheck',
          ruleId,
          cwe,
          file: resolveCppcheckPath(primary.artifactLocation.uri, files),
          startLine: Number(primary.region?.startLine || 1),
          endLine: Number(primary.region?.endLine || primary.region?.startLine || 1),
          ...(startColumn !== undefined ? { startColumn, coordinateUnit: 'utf8Bytes' } : {}),
          ...(endColumn !== undefined ? { endColumn } : {}),
          ...(scannerSnippet !== undefined ? { scannerSnippet } : {}),
          message: String(item.message?.text || '')
        });
      }
    }
  }
  return { findings, errors, durationMs };
}

function lineAtOffset(source, offset) {
  return source.slice(0, offset).split(/\r?\n/).length;
}

function findClosingBrace(source, openOffset) {
  let depth = 0;
  let string = null;
  let escaped = false;
  let lineComment = false;
  let blockComment = false;
  for (let index = openOffset; index < source.length; index++) {
    const char = source[index];
    const next = source[index + 1];
    if (lineComment) {
      if (char === '\n') lineComment = false;
      continue;
    }
    if (blockComment) {
      if (char === '*' && next === '/') {
        blockComment = false;
        index++;
      }
      continue;
    }
    if (string) {
      if (escaped) escaped = false;
      else if (char === '\\') escaped = true;
      else if (char === string) string = null;
      continue;
    }
    if (char === '/' && next === '/') {
      lineComment = true;
      index++;
    } else if (char === '/' && next === '*') {
      blockComment = true;
      index++;
    } else if (char === '"' || char === "'") string = char;
    else if (char === '{') depth++;
    else if (char === '}' && --depth === 0) return index;
  }
  return source.length - 1;
}

function labeledFunctions(file) {
  const source = fs.readFileSync(file, 'utf8');
  const regex = /^[ \t]*(?:static[ \t]+)?(?:void|int|char|short|long|float|double|size_t|wchar_t)(?:[ \t]*\*)?[ \t]+([A-Za-z_]\w*)[ \t]*\([^;{}]*\)\s*\{/gm;
  const functions = [];
  for (const match of source.matchAll(regex)) {
    const openOffset = match.index + match[0].lastIndexOf('{');
    const closeOffset = findClosingBrace(source, openOffset);
    const text = source.slice(openOffset, closeOffset + 1);
    const hasFlaw = text.includes('FLAW:');
    const hasFix = text.includes('FIX:');
    if (!hasFlaw && !hasFix) continue;
    const label = /bad/i.test(match[1]) ? 'bad' : /good/i.test(match[1]) ? 'good' : null;
    if (!label) continue;
    functions.push({
      name: match[1],
      label,
      startLine: lineAtOffset(source, match.index),
      endLine: lineAtOffset(source, closeOffset),
      source: source.slice(match.index, closeOffset + 1)
    });
  }
  return { source, functions };
}

function metrics(rows) {
  const tp = rows.filter(row => row.label === 'bad' && row.detected).length;
  const fn = rows.filter(row => row.label === 'bad' && !row.detected).length;
  const fp = rows.filter(row => row.label === 'good' && row.detected).length;
  const tn = rows.filter(row => row.label === 'good' && !row.detected).length;
  const precision = tp + fp ? tp / (tp + fp) : null;
  const recall = tp + fn ? tp / (tp + fn) : null;
  const specificity = tn + fp ? tn / (tn + fp) : null;
  const f1 = precision !== null && recall !== null && precision + recall ? 2 * precision * recall / (precision + recall) : null;
  return { tp, fp, tn, fn, precision, recall, specificity, f1 };
}

function formatPercent(value) {
  return value === null ? 'n/a' : `${(value * 100).toFixed(1)}%`;
}

function julietFlawLines() {
  const xml = fs.readFileSync(path.join(julietRoot, 'manifest.xml'), 'utf8');
  const result = new Map();
  for (const fileMatch of xml.matchAll(/<file\s+path="([^"]+)"[^>]*>([\s\S]*?)<\/file>/g)) {
    const lines = [...fileMatch[2].matchAll(/<flaw\s+line="(\d+)"/g)].map(match => Number(match[1]));
    if (lines.length) result.set(fileMatch[1].replace(/\\/g, '/'), lines);
  }
  return result;
}

if (!fs.existsSync(path.join(julietRoot, '.git'))) throw new Error(`Juliet checkout not found: ${julietRoot}`);
const manifest = loadEvaluationManifest();
const selectedFiles = manifest.families.flatMap(family =>
  family.selectedFiles.map(item => path.join(julietRoot, item.path))
);

const startedAt = new Date().toISOString();
const semgrep = semgrepScan(selectedFiles);
const cppcheck = cppcheckScan(selectedFiles);
const intervalFindings = selectedFiles.flatMap(file => analyzeIntegerIntervals(file, fs.readFileSync(file, 'utf8')));
const lifetimeFindings = analyzeInterproceduralLifetime(selectedFiles.map(file => ({
  file,
  source: fs.readFileSync(file, 'utf8')
}))).findings;
const bufferSummaryFindings = analyzeInterproceduralBuffers(selectedFiles.map(file => ({
  file,
  source: fs.readFileSync(file, 'utf8')
}))).findings;
const allFindings = [...semgrep.findings, ...cppcheck.findings, ...intervalFindings, ...lifetimeFindings, ...bufferSummaryFindings];
const rows = [];
const contractRows = [];
const flawsByBasename = julietFlawLines();

for (const family of manifest.families) {
  const compatible = new Set(family.compatible);
  for (const selected of family.selectedFiles) {
    const file = path.join(julietRoot, selected.path);
    const parsed = labeledFunctions(file);
    const opportunities = [
      ...(flawsByBasename.get(path.basename(selected.path)) || []).map(line => ({
        function: parsed.functions.find(fn => fn.label === 'bad' && line >= fn.startLine && line <= fn.endLine),
        label: 'bad',
        line
      })),
      ...parsed.functions.filter(fn => fn.label === 'good').map(fn => ({
        function: fn,
        label: 'good',
        line: undefined
      }))
    ].filter(opportunity => opportunity.function);
    for (const opportunity of opportunities) {
      const fn = opportunity.function;
      const matching = allFindings.filter(finding =>
        path.resolve(finding.file).toLowerCase() === path.resolve(file).toLowerCase()
        && findingMatchesOpportunity(finding, opportunity, fn, compatible)
      );
      const byEngine = {
        semgrep: matching.some(finding => finding.engine === 'semgrep'),
        cppcheck: matching.some(finding => finding.engine === 'cppcheck'),
        interval: matching.some(finding => finding.engine === 'vulsdetector-interval'),
        lifetime: matching.some(finding => finding.engine === 'vulsdetector-lifetime'),
        bufferSummary: matching.some(finding => finding.engine === 'vulsdetector-buffer-summary')
      };
      rows.push({
        family: family.directory,
        file: selected.path,
        function: fn.name,
        label: opportunity.label,
        flawLine: opportunity.line,
        detected: matching.length > 0,
        byEngine,
        findingCount: matching.length
      });
      const sourceLines = parsed.source.split(/\r?\n/);
      const sourceHash = sha256(parsed.source);
      for (const finding of matching) {
        const functionContext = extractEnclosingFunctionContext(parsed.source, finding.startLine, finding.endLine);
        const rawSink = sourceLines.slice(Math.max(0, finding.startLine - 1), finding.endLine).join('\n');
        const rawRevision = lineRevision(rawSink);
        const baseAlert = {
          ...finding,
          sourceSha256: finding.sourceSha256 || sourceHash,
          currentSourceSha256: sourceHash,
          sourceRevision: finding.sourceRevision || rawRevision,
          currentRevision: rawRevision,
          code: functionContext.source,
          codeStartLine: functionContext.startLine,
          findingCode: rawSink
        };
        const sinkAnchor = validateSuppliedSinkAnchor(baseAlert);
        const alert = { ...baseAlert, sinkAnchor };
        const contract = buildVulnerabilityEvidenceContract(alert);
        const priority = adjudicateAlert(alert);
        contractRows.push({
          family: family.directory,
          file: selected.path,
          function: fn.name,
          label: opportunity.label,
          flawLine: opportunity.line,
          engine: finding.engine,
          ruleId: finding.ruleId,
          cwe: finding.cwe,
          line: finding.startLine,
          priorityTier: priority.tier,
          evidenceOutcome: contract.outcome,
          evidenceSummary: contract.summary,
          evidenceSha256: contract.evidenceSha256
        });
      }
    }
  }
}

const familyReports = manifest.families.map(family => {
  const familyRows = rows.filter(row => row.family === family.directory);
  return {
    family: family.directory,
    opportunities: familyRows.length,
    combined: metrics(familyRows),
    semgrep: metrics(familyRows.map(row => ({ ...row, detected: row.byEngine.semgrep }))),
    cppcheck: metrics(familyRows.map(row => ({ ...row, detected: row.byEngine.cppcheck }))),
    interval: metrics(familyRows.map(row => ({ ...row, detected: row.byEngine.interval }))),
    lifetime: metrics(familyRows.map(row => ({ ...row, detected: row.byEngine.lifetime }))),
    bufferSummary: metrics(familyRows.map(row => ({ ...row, detected: row.byEngine.bufferSummary })))
  };
});
const decisiveContracts = contractRows.filter(row =>
  ['violation-supported', 'bounded-safety-evidenced'].includes(row.evidenceOutcome)
);
const supported = decisiveContracts.filter(row => row.evidenceOutcome === 'violation-supported');
const safety = decisiveContracts.filter(row => row.evidenceOutcome === 'bounded-safety-evidenced');
const rawFindingDistribution = [...allFindings.reduce((groups, finding) => {
  const key = `${finding.engine}\0${finding.cwe}\0${finding.ruleId}`;
  const current = groups.get(key) || {
    engine: finding.engine,
    cwe: finding.cwe,
    ruleId: finding.ruleId,
    count: 0
  };
  current.count += 1;
  groups.set(key, current);
  return groups;
}, new Map()).values()].sort((left, right) => right.count - left.count);
const report = {
  schemaVersion: 1,
  generatedAt: new Date().toISOString(),
  startedAt,
  manifest: path.relative(root, manifestPath).replace(/\\/g, '/'),
  manifestSha256: manifest.manifestSha256,
  suiteCommit: manifest.commit,
  policy: {
    lane: 'frozen synthetic benchmark; not training data during this run',
    candidateDiscovery: 'Exact NIST manifest FLAW-line detection for bad opportunities and function-level alerting for good opportunities.',
    evidence: 'Evidence outcomes evaluated only for scanner-produced compatible findings.',
    limitation: 'Juliet is synthetic and may not represent macro-heavy, project-aware production code.'
  },
  tools: {
    semgrep: run('semgrep', ['--version'], 30000).stdout.trim(),
    cppcheck: run('cppcheck', ['--version'], 30000).stdout.trim()
  },
  summary: {
    selectedFiles: selectedFiles.length,
    labeledFunctions: rows.length,
    combined: metrics(rows),
    semgrep: metrics(rows.map(row => ({ ...row, detected: row.byEngine.semgrep }))),
    cppcheck: metrics(rows.map(row => ({ ...row, detected: row.byEngine.cppcheck }))),
    interval: metrics(rows.map(row => ({ ...row, detected: row.byEngine.interval }))),
    lifetime: metrics(rows.map(row => ({ ...row, detected: row.byEngine.lifetime }))),
    bufferSummary: metrics(rows.map(row => ({ ...row, detected: row.byEngine.bufferSummary }))),
    rawFindings: {
      semgrep: semgrep.findings.length,
      cppcheck: cppcheck.findings.length,
      interval: intervalFindings.length,
      lifetime: lifetimeFindings.length,
      bufferSummary: bufferSummaryFindings.length
    },
    rawFindingDistribution,
    scannerErrors: { semgrep: semgrep.errors.length, cppcheck: cppcheck.errors.length },
    evidence: {
      evaluatedFindings: contractRows.length,
      decisiveFindings: decisiveContracts.length,
      decisiveCoverage: contractRows.length ? decisiveContracts.length / contractRows.length : 0,
      violationSupported: supported.length,
      violationSupportedPrecision: supported.length ? supported.filter(row => row.label === 'bad').length / supported.length : null,
      safetyEvidenced: safety.length,
      safetyEvidencePrecision: safety.length ? safety.filter(row => row.label === 'good').length / safety.length : null,
      unresolved: contractRows.filter(row => row.evidenceOutcome === 'unresolved').length,
      unavailable: contractRows.filter(row => row.evidenceOutcome === 'analysis-unavailable').length
    }
  },
  byFamily: familyReports,
  rows,
  evidenceRows: contractRows,
  scannerErrorDetails: { semgrep: semgrep.errors, cppcheck: cppcheck.errors }
};

fs.mkdirSync(path.dirname(resultJson), { recursive: true });
fs.writeFileSync(resultJson, `${JSON.stringify(report, null, 2)}\n`);
const markdown = [
  '# Juliet C/C++ static-tools benchmark',
  '',
  `Suite commit: \`${manifest.commit}\``,
  '',
  `Frozen manifest: \`${report.manifestSha256}\``,
  '',
  `Files: **${report.summary.selectedFiles}**; labeled functions: **${report.summary.labeledFunctions}**`,
  '',
  '| CWE family | TP | FP | TN | FN | Precision | Recall | Specificity | F1 |',
  '|---|---:|---:|---:|---:|---:|---:|---:|---:|',
  ...familyReports.map(item => {
    const m = item.combined;
    return `| ${item.family} | ${m.tp} | ${m.fp} | ${m.tn} | ${m.fn} | ${formatPercent(m.precision)} | ${formatPercent(m.recall)} | ${formatPercent(m.specificity)} | ${formatPercent(m.f1)} |`;
  }),
  '',
  '## Overall candidate discovery',
  '',
  `Combined: precision **${formatPercent(report.summary.combined.precision)}**, recall **${formatPercent(report.summary.combined.recall)}**, F1 **${formatPercent(report.summary.combined.f1)}**.`,
  '',
  `Semgrep: precision **${formatPercent(report.summary.semgrep.precision)}**, recall **${formatPercent(report.summary.semgrep.recall)}**.`,
  '',
  `Cppcheck: precision **${formatPercent(report.summary.cppcheck.precision)}**, recall **${formatPercent(report.summary.cppcheck.recall)}**.`,
  '',
  `Interval analyzer: precision **${formatPercent(report.summary.interval.precision)}**, recall **${formatPercent(report.summary.interval.recall)}**.`,
  '',
  `Lifetime analyzer: precision **${formatPercent(report.summary.lifetime.precision)}**, recall **${formatPercent(report.summary.lifetime.recall)}**.`,
  '',
  '## Evidence contract',
  '',
  `Decisive coverage: **${formatPercent(report.summary.evidence.decisiveCoverage)}**.`,
  '',
  `Violation-supported precision: **${formatPercent(report.summary.evidence.violationSupportedPrecision)}**.`,
  '',
  `Safety-evidence precision: **${formatPercent(report.summary.evidence.safetyEvidencePrecision)}**.`,
  '',
  `Scanner parser/error records: Semgrep **${semgrep.errors.length}**, Cppcheck **${cppcheck.errors.length}**.`,
  '',
  'Juliet is synthetic. These metrics test known weakness patterns and must not be presented as production-repository accuracy.'
];
fs.writeFileSync(resultMarkdown, `${markdown.join('\n')}\n`);
console.log(JSON.stringify(report.summary, null, 2));
console.log(`Wrote ${resultJson} and ${resultMarkdown}; read partition data from ${manifestPath}`);
