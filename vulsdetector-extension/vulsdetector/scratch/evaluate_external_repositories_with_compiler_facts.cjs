const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const projectRoot = path.resolve(__dirname, '..');
const repositoryRoot = path.resolve(process.argv[2] || path.join(projectRoot, '.vulsdetector-tmp', 'random-repo-evaluation'));
const tagArgument = process.argv.find(argument => argument.startsWith('--tag='));
const outputTag = tagArgument?.slice('--tag='.length).replace(/[^a-z0-9-]/gi, '-');
const outputStem = outputTag ? `external-repository-scan-${outputTag}` : 'external-repository-scan';
const outputJson = path.join(projectRoot, 'evaluation', 'results', `${outputStem}.json`);
const outputMarkdown = path.join(projectRoot, 'evaluation', 'results', `${outputStem}.md`);
const rulesPath = path.join(projectRoot, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
const { extractEnclosingFunctionContext, adjudicateAlert } = require(path.join(projectRoot, 'out', 'adjudication.js'));
const { buildVulnerabilityEvidenceContract } = require(path.join(projectRoot, 'out', 'evidenceContract.js'));
const { analyzeIntegerIntervals } = require(path.join(projectRoot, 'out', 'intervalAnalyzer.js'));
const { analyzeInterproceduralLifetime } = require(path.join(projectRoot, 'out', 'functionSummaries.js'));
const { WorkspaceContext, enclosingFunctionName } = require(path.join(projectRoot, 'out', 'workspaceContext.js'));
const { clusterFindings, rootBufferOf } = require(path.join(projectRoot, 'out', 'findingClusters.js'));
const { collectCompilerFacts } = require(path.join(projectRoot, 'out', 'compilerFacts.js'));

/*
 * Mirrors extension.ts's attachCompilerFacts exactly (same CWE gate, same
 * collectCompilerFacts call shape, allowSyntaxOnlyFallback=false) - this
 * evaluation harness otherwise skips the clang-AST fact layer the real
 * extension always runs, understating decisive coverage on real repos.
 */
const COMPILER_FACT_CWES = new Set(['CWE-119', 'CWE-120', 'CWE-121', 'CWE-122', 'CWE-125', 'CWE-126', 'CWE-131', 'CWE-170', 'CWE-190', 'CWE-191', 'CWE-467', 'CWE-787', 'CWE-788']);
async function attachCompilerFacts(findings, workspaceRoot) {
  const files = [...new Set(findings
    .filter(finding => COMPILER_FACT_CWES.has(finding.cwe))
    .map(finding => path.resolve(finding.file)))];
  const bundles = new Map();
  for (let index = 0; index < files.length; index += 3) {
    const batch = files.slice(index, index + 3);
    const results = await Promise.all(batch.map(async file => {
      const fallback = path.extname(file).toLowerCase() === '.c' ? 'gcc' : 'g++';
      return [file, await collectCompilerFacts(file, workspaceRoot, fallback, false)];
    }));
    for (const [file, bundle] of results) { bundles.set(file.toLowerCase(), bundle); }
  }
  for (const finding of findings) {
    finding.compilerFacts = bundles.get(path.resolve(finding.file).toLowerCase());
  }
}
/*
 * The parse-recovery logic is loaded from the compiled product, not restated
 * here. PIPELINE_STATUS.md §7 measured that 61% of files hit a scanner error
 * and 15 translation units are never read at all; recovering them is worth
 * +330 findings, so a benchmark run without it measures a tool with 14 of its
 * 41 rules switched off.
 */
const {
  canRenameReservedWords,
  renameCxxReservedWords,
  sliceOwnRegions,
  preprocessCommandFor,
  mapRecoveredLine
} = require(path.join(projectRoot, 'out', 'parseRecovery.js'));

/** The repository a file belongs to, used to bound compile_commands.json lookup. */
function repoRootFor(file) {
  const resolved = path.resolve(file);
  if (!resolved.toLowerCase().startsWith(repositoryRoot.toLowerCase())) return undefined;
  const relative = path.relative(repositoryRoot, resolved).split(path.sep)[0];
  return relative ? path.join(repositoryRoot, relative) : undefined;
}

/*
 * Context resolution, matching what a real scan does in the extension host.
 * Off via VULSDETECTOR_CONTEXT_RESOLUTION=0 so the arms are a rerun of this
 * same script rather than a code change.
 */
const contextResolutionEnabled = process.env.VULSDETECTOR_CONTEXT_RESOLUTION !== '0';

const SOURCE_EXTENSIONS = new Set(['.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.hxx']);
const SKIPPED_DIRECTORIES = new Set([
  '.git', 'node_modules', 'dist', 'out', 'build', '.vscode', 'test', 'tests', 'docs',
  'examples', 'contrib', 'vendor', 'third_party', 'external'
]);

function run(executable, args, options = {}) {
  const started = Date.now();
  const result = spawnSync(executable, args, {
    cwd: options.cwd || projectRoot,
    encoding: 'utf8',
    windowsHide: true,
    timeout: options.timeout || 180000,
    maxBuffer: 50 * 1024 * 1024
  });
  return {
    ...result,
    durationMs: Date.now() - started,
    stdout: String(result.stdout || ''),
    stderr: String(result.stderr || '')
  };
}

function git(repo, args) {
  const result = run('git', ['-C', repo, ...args], { timeout: 30000 });
  if (result.status !== 0) {
    throw new Error(`git ${args.join(' ')} failed in ${repo}: ${result.stderr || result.stdout}`);
  }
  return result.stdout.trim();
}

function shouldSkip(relativePath) {
  const parts = relativePath.replace(/\\/g, '/').split('/');
  if (parts.slice(0, -1).some(part =>
    SKIPPED_DIRECTORIES.has(part.toLowerCase())
    || /^cmake-build/i.test(part)
    || /^\.vulsdetector-/i.test(part)
    || /^(?:test|tests|demo|example|examples|sample|samples)(?:[-_].*)?$/i.test(part)
  )) {
    return true;
  }
  const basename = parts.at(-1);
  return /(?:^|[-_.])(test|tests|demo|example|sample)(?:[-_.]|$)/i.test(basename)
    || /tests?\.cpp$/i.test(basename);
}

const MAX_FILES_PER_REPOSITORY = 250;

function collectSourceFiles(repo) {
  const files = [];
  const visit = directory => {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const absolute = path.join(directory, entry.name);
      const relative = path.relative(repo, absolute);
      if (shouldSkip(relative)) continue;
      if (entry.isDirectory()) {
        visit(absolute);
      } else if (entry.isFile() && SOURCE_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) {
        files.push(absolute);
      }
      if (files.length >= MAX_FILES_PER_REPOSITORY) return;
    }
  };
  visit(repo);
  return files.sort((a, b) => a.localeCompare(b));
}

function batches(values, size = 250) {
  const result = [];
  for (let index = 0; index < values.length; index += size) {
    result.push(values.slice(index, index + size));
  }
  return result;
}

function cweValue(value) {
  const text = Array.isArray(value) ? value.join(' ') : String(value || '');
  const match = text.match(/CWE[-_\s:]*(\d+)/i);
  return match ? `CWE-${match[1]}` : 'CWE-unknown';
}

function semgrepFindingsFrom(parsed, fileOverride, lineMap) {
  return (parsed.results || []).map(item => ({
    engine: 'semgrep',
    ruleId: String(item.check_id || 'unknown'),
    cwe: cweValue(item.extra?.metadata?.cwe),
    file: fileOverride || path.resolve(item.path),
    startLine: mapRecoveredLine(Number(item.start?.line || 1), lineMap),
    endLine: mapRecoveredLine(Number(item.end?.line || item.start?.line || 1), lineMap),
    message: String(item.extra?.message || '')
  }));
}

/** Files this scan could not parse at all, read out of Semgrep's `errors`. */
function totallyUnparsed(parsed) {
  const files = new Set();
  for (const error of parsed.errors || []) {
    const kind = Array.isArray(error.type) ? String(error.type[0]) : String(error.type || '');
    if (!/syntax error|lexical error/i.test(kind)) continue;
    if (error.path) files.add(path.resolve(String(error.path)));
  }
  return files;
}

/**
 * Second chance for files the parser refused, using the SHIPPED logic from
 * out/parseRecovery.js rather than a copy -- a benchmark that measured its own
 * private implementation would not be measuring the product.
 *
 * Both strategies are tried and the better result kept, exactly as
 * recoverUnparsedFiles does in the extension (PIPELINE_STATUS.md §10.6/§10.7).
 */
function recoverFile(file, tempDir) {
  const outcomes = [];
  let source;
  try { source = fs.readFileSync(file, 'utf8'); } catch { return undefined; }

  const attempt = (text, tag, lineMap) => {
    const copy = path.join(tempDir, `${tag}-${path.basename(file)}`);
    fs.writeFileSync(copy, text, 'utf8');
    const result = run('semgrep', ['--config', rulesPath, '--json', copy]);
    let parsed;
    try { parsed = JSON.parse(result.stdout); } catch { return; }
    if (totallyUnparsed(parsed).size > 0) return;
    outcomes.push({ findings: semgrepFindingsFrom(parsed, file, lineMap), durationMs: result.durationMs });
  };

  if (canRenameReservedWords(file, source)) {
    const renamed = renameCxxReservedWords(source);
    if (renamed.renamed > 0) attempt(renamed.text, 'rename');
  }

  const command = preprocessCommandFor(file, repoRootFor(file));
  if (command) {
    const pp = run(command.compiler, command.args, { cwd: fs.existsSync(command.cwd) ? command.cwd : path.dirname(file) });
    if (pp.stdout && pp.stdout.trim()) {
      const slice = sliceOwnRegions(pp.stdout, file);
      if (slice.text.trim()) attempt(slice.text, 'pp', slice.lineMap);
    }
  }

  if (outcomes.length === 0) return undefined;
  return outcomes.reduce((best, next) => (next.findings.length > best.findings.length ? next : best));
}

function semgrepScan(files) {
  const findings = [];
  const errors = [];
  let durationMs = 0;
  const unparsed = new Set();

  for (const batch of batches(files)) {
    const result = run('semgrep', ['--config', rulesPath, '--json', ...batch]);
    durationMs += result.durationMs;
    let parsed;
    try {
      parsed = JSON.parse(result.stdout);
    } catch {
      errors.push(`Semgrep batch JSON failure (exit ${result.status}): ${(result.stderr || result.stdout).slice(-800)}`);
      continue;
    }
    for (const error of parsed.errors || []) errors.push(JSON.stringify(error));
    for (const file of totallyUnparsed(parsed)) unparsed.add(file);
    findings.push(...semgrepFindingsFrom(parsed));
  }

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-eval-reparse-'));
  const recovered = [];
  try {
    for (const file of unparsed) {
      const outcome = recoverFile(file, tempDir);
      if (!outcome) continue;
      durationMs += outcome.durationMs;
      findings.push(...outcome.findings);
      recovered.push({ file, findings: outcome.findings.length });
    }
  } finally {
    try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { /* not worth failing the run */ }
  }

  return { findings, errors, durationMs, unparsed: [...unparsed], recovered };
}

function cppcheckScan(files) {
  const findings = [];
  const errors = [];
  let durationMs = 0;
  for (const batch of batches(files)) {
    const result = run('cppcheck', [
      '--output-format=sarif', '--enable=warning', '--inconclusive', '--check-level=normal',
      '--inline-suppr', '--quiet', ...batch
    ]);
    durationMs += result.durationMs;
    const raw = (result.stderr || result.stdout).trim();
    if (!raw.startsWith('{')) {
      if (result.status !== 0 || raw) errors.push(`Cppcheck batch failure (exit ${result.status}): ${raw.slice(-800)}`);
      continue;
    }
    let sarif;
    try {
      sarif = JSON.parse(raw);
    } catch {
      errors.push(`Cppcheck SARIF parse failure (exit ${result.status}): ${raw.slice(-800)}`);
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
        const uri = primary?.artifactLocation?.uri;
        if (!uri) continue;
        let decoded = decodeURIComponent(uri).replace(/^file:\/\//i, '');
        if (/^\/[a-z]:\//i.test(decoded)) decoded = decoded.slice(1);
        decoded = decoded.replace(/\//g, path.sep);
        let resolvedFile = path.resolve(decoded);
        if (!path.isAbsolute(decoded) || !fs.existsSync(resolvedFile)) {
          const suffix = decoded
            .replace(/^(\.\.[\\/])+/, '')
            .replace(/^[.][\\/]/, '')
            .toLowerCase();
          const matches = files.filter(file =>
            file.toLowerCase().endsWith(`${path.sep}${suffix}`)
            || path.basename(file).toLowerCase() === path.basename(suffix).toLowerCase()
          );
          if (matches.length === 1) resolvedFile = matches[0];
        }
        const region = primary.region || {};
        findings.push({
          engine: 'cppcheck',
          ruleId,
          cwe,
          file: resolvedFile,
          startLine: Number(region.startLine || 1),
          endLine: Number(region.endLine || region.startLine || 1),
          message: String(item.message?.text || '')
        });
      }
    }
  }
  return { findings, errors, durationMs };
}

function enrichFinding(finding, repo, context) {
  let source = '';
  try {
    source = fs.readFileSync(finding.file, 'utf8');
  } catch {
    return {
      ...finding,
      file: path.relative(repo, finding.file).replace(/\\/g, '/'),
      evidenceOutcome: 'analysis-unavailable',
      evidenceError: 'source could not be read'
    };
  }
  const lines = source.split(/\r?\n/);
  const functionContext = extractEnclosingFunctionContext(source, finding.startLine, finding.endLine);
  const alert = {
    ...finding,
    code: functionContext.source,
    codeStartLine: functionContext.startLine,
    findingCode: lines.slice(Math.max(0, finding.startLine - 1), finding.endLine).join('\n')
  };
  const scope = enclosingFunctionName(alert.code);
  const resolvedCapacities = context ? context.capacityFactsForSink(alert.findingCode, scope) : [];
  const adjudication = adjudicateAlert({ ...alert, resolvedCapacities });
  const contract = buildVulnerabilityEvidenceContract({ ...alert, resolvedCapacities }, context);
  return {
    engine: finding.engine,
    ruleId: finding.ruleId,
    cwe: finding.cwe,
    file: path.relative(repo, finding.file).replace(/\\/g, '/'),
    startLine: finding.startLine,
    endLine: finding.endLine,
    message: finding.message,
    priorityTier: adjudication.tier,
    priorityScore: adjudication.score,
    // Attached for the clustering (presentation) layer: the enclosing function
    // and the base buffer written, so co-located alerts collapse into one unit.
    functionName: scope || '',
    rootBuffer: rootBufferOf(alert.findingCode) || '',
    evidenceOutcome: contract.outcome,
    propertyPack: contract.claim.propertyPack,
    evidenceSummary: contract.summary,
    missingEvidence: contract.missingEvidence,
    condition: contract.condition,
    evidenceSha256: contract.evidenceSha256,
    resolvedCapacityCount: resolvedCapacities.length
  };
}

function countBy(values, key) {
  return values.reduce((counts, value) => {
    const name = value[key] ?? 'unknown';
    counts[name] = (counts[name] || 0) + 1;
    return counts;
  }, {});
}

if (!fs.existsSync(repositoryRoot)) throw new Error(`Repository root not found: ${repositoryRoot}`);
(async () => {
const repositories = fs.readdirSync(repositoryRoot, { withFileTypes: true })
  // stat, not the dirent: a junction or symlink to a repository reports as a
  // link rather than a directory, and would be skipped silently.
  .filter(entry => {
    const candidate = path.join(repositoryRoot, entry.name);
    try { return fs.statSync(candidate).isDirectory() && fs.existsSync(path.join(candidate, '.git')); }
    catch { return false; }
  })
  .map(entry => ({ name: entry.name, directory: path.join(repositoryRoot, entry.name) }))
  .sort((a, b) => a.name.localeCompare(b.name));

const startedAt = new Date().toISOString();
const repositoryReports = [];
for (const repository of repositories) {
  const files = collectSourceFiles(repository.directory);
  process.stdout.write(`[external] ${repository.name}: ${files.length} source files\n`);
  const semgrep = semgrepScan(files);
  const cppcheck = cppcheckScan(files);
  const interval = files.flatMap(file => {
    try {
      return analyzeIntegerIntervals(file, fs.readFileSync(file, 'utf8'));
    } catch {
      return [];
    }
  });
  const lifetime = analyzeInterproceduralLifetime(files.flatMap(file => {
    try {
      return [{ file, source: fs.readFileSync(file, 'utf8') }];
    } catch {
      return [];
    }
  })).findings;
  const seen = new Set();
  const rawFindings = [...semgrep.findings, ...cppcheck.findings, ...interval, ...lifetime].filter(finding => {
    const key = [finding.engine, finding.ruleId, finding.file.toLowerCase(), finding.startLine, finding.endLine].join('|');
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  // Index the repository once, then score every finding against it.
  let context;
  if (contextResolutionEnabled) {
    const started = Date.now();
    context = new WorkspaceContext();
    const stats = context.build(files.map(file => {
      try { return { file: path.relative(repository.directory, file).replace(/\\/g, '/'), source: fs.readFileSync(file, 'utf8') }; }
      catch { return undefined; }
    }).filter(Boolean));
    console.log(`  indexed ${stats.files} files (${stats.macros} macros, ${stats.declarations} declarations) in ${Date.now() - started}ms`);
    if (!context.isReady) { context = undefined; }
  }
  const compilerFactStarted = Date.now();
  await attachCompilerFacts(rawFindings, repository.directory);
  const withFacts = rawFindings.filter(f => f.compilerFacts?.status === 'verified').length;
  console.log(`  compiler facts: ${withFacts}/${rawFindings.length} findings got a verified clang-AST bundle in ${Date.now() - compilerFactStarted}ms`);
  const findings = rawFindings.map(finding => enrichFinding(finding, repository.directory, context));
  repositoryReports.push({
    repository: repository.name,
    origin: git(repository.directory, ['remote', 'get-url', 'origin']),
    commit: git(repository.directory, ['rev-parse', 'HEAD']),
    sourceFiles: files.length,
    scannerDurationMs: semgrep.durationMs + cppcheck.durationMs,
    scannerErrors: { semgrep: semgrep.errors, cppcheck: cppcheck.errors },
    // Which files the parser refused, and which of those were recovered. Both
    // halves matter: the second is the gain, the first is the coverage still
    // missing, and reporting only the gain would overstate the result.
    parseRecovery: {
      unparsed: semgrep.unparsed.map(file => path.relative(repository.directory, file)),
      recovered: semgrep.recovered.map(entry => ({
        file: path.relative(repository.directory, entry.file),
        findings: entry.findings
      }))
    },
    findingCounts: countBy(findings, 'engine'),
    evidenceOutcomes: countBy(findings, 'evidenceOutcome'),
    propertyPacks: countBy(findings, 'propertyPack'),
    findings
  });
}

const allFindings = repositoryReports.flatMap(report =>
  report.findings.map(finding => ({ repository: report.repository, ...finding }))
);
const decisive = allFindings.filter(finding =>
  ['violation-supported', 'bounded-safety-evidenced'].includes(finding.evidenceOutcome)
);
// The reviewer's worklist is everything not proven safe. Clustering collapses
// co-located alerts (one loop, one buffer, one copied helper) into a single
// root-cause unit, ranked most-actionable first. It decides nothing — a pure
// presentation layer over records that already exist.
const actionable = allFindings.filter(finding => finding.evidenceOutcome !== 'bounded-safety-evidenced');
const clusters = clusterFindings(actionable);
const report = {
  schemaVersion: 1,
  generatedAt: new Date().toISOString(),
  startedAt,
  selection: {
    kind: 'fixed-seed convenience sample',
    seed: 20260728,
    tuningPolicy: 'No rules, thresholds, or property packs were changed after repository selection.',
    sourceFileCapPerRepository: MAX_FILES_PER_REPOSITORY,
    accuracyPolicy: 'Unlabeled findings measure behavior and evidence coverage, not vulnerability precision or recall.'
  },
  tools: {
    semgrep: run('semgrep', ['--version'], { timeout: 30000 }).stdout.trim(),
    cppcheck: run('cppcheck', ['--version'], { timeout: 30000 }).stdout.trim(),
    lifetime: 'vulsdetector interprocedural lifetime summaries'
  },
  summary: {
    repositories: repositoryReports.length,
    sourceFiles: repositoryReports.reduce((sum, item) => sum + item.sourceFiles, 0),
    findings: allFindings.length,
    findingsByEngine: countBy(allFindings, 'engine'),
    evidenceOutcomes: countBy(allFindings, 'evidenceOutcome'),
    propertyPacks: countBy(allFindings, 'propertyPack'),
    // Counted apart from decisive coverage: a condition names the one question
    // that would settle an alert, which is not the same as having settled it.
    conditionalFindings: allFindings.filter(finding => finding.condition).length,
    decisiveEvidenceCoverage: allFindings.length ? decisive.length / allFindings.length : 0,
    // The clustering (presentation) layer: how much the actionable worklist
    // collapses into root-cause units. Not a coverage claim — a triage figure.
    actionableFindings: actionable.length,
    rootCauseClusters: clusters.length,
    clusterCompression: clusters.length ? actionable.length / clusters.length : 0,
    scannerErrors: repositoryReports.reduce((sum, item) =>
      sum + item.scannerErrors.semgrep.length + item.scannerErrors.cppcheck.length, 0)
  },
  clusters,
  repositories: repositoryReports
};

fs.mkdirSync(path.dirname(outputJson), { recursive: true });
fs.writeFileSync(outputJson, `${JSON.stringify(report, null, 2)}\n`);
const markdown = [
  '# External repository scan',
  '',
  `Generated: ${report.generatedAt}`,
  '',
  'This is an unlabeled, fixed-seed convenience sample. It measures scanner behavior and decisive evidence coverage, not vulnerability accuracy.',
  '',
  '| Repository | Commit | Files | Semgrep | Cppcheck | Interval | Lifetime | Supported | Safety evidenced | Unresolved | Unavailable | Errors |',
  '|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|',
  ...repositoryReports.map(item =>
    `| ${item.repository} | \`${item.commit.slice(0, 12)}\` | ${item.sourceFiles} | ${item.findingCounts.semgrep || 0} | ${item.findingCounts.cppcheck || 0} | ${item.findingCounts['vulsdetector-interval'] || 0} | ${item.findingCounts['vulsdetector-lifetime'] || 0} | ${item.evidenceOutcomes['violation-supported'] || 0} | ${item.evidenceOutcomes['bounded-safety-evidenced'] || 0} | ${item.evidenceOutcomes.unresolved || 0} | ${item.evidenceOutcomes['analysis-unavailable'] || 0} | ${item.scannerErrors.semgrep.length + item.scannerErrors.cppcheck.length} |`
  ),
  '',
  `Total source files: **${report.summary.sourceFiles}**`,
  '',
  `Total findings: **${report.summary.findings}**`,
  '',
  `Decisive evidence coverage: **${(report.summary.decisiveEvidenceCoverage * 100).toFixed(1)}%**`,
  '',
  'A finding is not confirmed true or false until independently reviewed against project intent, build configuration, and reachable behavior.'
];
fs.writeFileSync(outputMarkdown, `${markdown.join('\n')}\n`);
console.log(JSON.stringify(report.summary, null, 2));
console.log(`Reports written to ${outputJson} and ${outputMarkdown}`);
})().catch(error => { console.error(error); process.exit(1); });
