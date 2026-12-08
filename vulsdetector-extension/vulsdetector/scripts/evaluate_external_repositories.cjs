const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const projectRoot = path.resolve(__dirname, '..');
const DEFAULT_MAX_FILES_PER_REPOSITORY = 250;
const MAX_FILES_PER_REPOSITORY = DEFAULT_MAX_FILES_PER_REPOSITORY;

function parseCliArgs(argv) {
  let positionalRoot;
  let tag;
  let batchSize = 250;
  let maxFiles = DEFAULT_MAX_FILES_PER_REPOSITORY;
  let maxFilesExplicit = false;
  let cppcheckJobs = 1;
  let repoFilter;
  let outPath;
  let resultsDir;
  let failedOutPath;
  let targetManifestPath;
  let scanTimeoutMs = null;

  for (const arg of argv) {
    if (arg.startsWith('--tag=')) {
      tag = arg.slice('--tag='.length).replace(/[^a-z0-9-]/gi, '-');
    } else if (arg.startsWith('--batch-size=')) {
      batchSize = Math.max(1, Number(arg.slice('--batch-size='.length)) || 250);
    } else if (arg.startsWith('--max-files=')) {
      const parsed = Number(arg.slice('--max-files='.length));
      if (!Number.isInteger(parsed) || parsed < 1) {
        throw new Error(`Invalid --max-files value (must be positive integer): ${arg.slice('--max-files='.length)}`);
      }
      maxFiles = parsed;
      maxFilesExplicit = true;
    } else if (arg.startsWith('--cppcheck-jobs=')) {
      const parsed = Number(arg.slice('--cppcheck-jobs='.length));
      if (!Number.isInteger(parsed) || parsed < 1) {
        throw new Error(`Invalid --cppcheck-jobs value: ${arg.slice('--cppcheck-jobs='.length)}`);
      }
      cppcheckJobs = parsed;
    } else if (arg.startsWith('--scan-timeout-ms=')) {
      const parsed = Number(arg.slice('--scan-timeout-ms='.length));
      if (!Number.isInteger(parsed) || parsed < 1) {
        throw new Error(`Invalid --scan-timeout-ms value: ${arg.slice('--scan-timeout-ms='.length)}`);
      }
      scanTimeoutMs = parsed;
    } else if (arg.startsWith('--repo=')) {
      repoFilter = arg.slice('--repo='.length);
    } else if (arg.startsWith('--out=')) {
      outPath = path.resolve(arg.slice('--out='.length));
    } else if (arg.startsWith('--results-dir=')) {
      resultsDir = path.resolve(arg.slice('--results-dir='.length));
    } else if (arg.startsWith('--failed-out=')) {
      failedOutPath = path.resolve(arg.slice('--failed-out='.length));
    } else if (arg.startsWith('--target-manifest=')) {
      targetManifestPath = path.resolve(arg.slice('--target-manifest='.length));
    } else if (arg.startsWith('--')) {
      throw new Error(`Unknown flag: ${arg}`);
    } else if (!positionalRoot) {
      positionalRoot = arg;
    }
  }

  const repositoryRoot = path.resolve(positionalRoot || path.join(projectRoot, '.vulsdetector-tmp', 'random-repo-evaluation'));
  const outputStem = tag ? `external-repository-scan-${tag}` : 'external-repository-scan';
  const baseResultsDir = resultsDir || path.join(projectRoot, 'evaluation', 'results');
  const outputJson = outPath || path.join(baseResultsDir, `${outputStem}.json`);
  const outputMarkdown = outputJson.endsWith('.json')
    ? outputJson.slice(0, -'.json'.length) + '.md'
    : `${outputJson}.md`;

  return {
    repositoryRoot,
    outputTag: tag,
    batchSize,
    maxFiles,
    maxFilesExplicit,
    cppcheckJobs,
    scanTimeoutMs,
    repoFilter,
    outputJson,
    outputMarkdown,
    failedOutPath,
    targetManifestPath
  };
}

const cli = require.main === module ? parseCliArgs(process.argv.slice(2)) : parseCliArgs([]);
const repositoryRoot = cli.repositoryRoot;
const outputTag = cli.outputTag;
// Batch size is recorded in the report because it is part of the instrument:
// grouping is inert on cleanly-parsed files but partially-parsed ones can
// differ, so a scan has to state the size it was measured at.
const batchSize = cli.batchSize;
const maxFilesPerRepository = cli.maxFiles;
const outputJson = cli.outputJson;
const outputMarkdown = cli.outputMarkdown;
const rulesPath = path.join(projectRoot, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
const { extractEnclosingFunctionContext, adjudicateAlert } = require(path.join(projectRoot, 'out', 'adjudication.js'));
const { buildVulnerabilityEvidenceContract } = require(path.join(projectRoot, 'out', 'evidenceContract.js'));
const { lineRevision, validateSuppliedSinkAnchor } = require(path.join(projectRoot, 'out', 'sinkAnchor.js'));
const { analyzeIntegerIntervals } = require(path.join(projectRoot, 'out', 'intervalAnalyzer.js'));
const { analyzeInterproceduralLifetime } = require(path.join(projectRoot, 'out', 'functionSummaries.js'));
const { WorkspaceContext, enclosingFunctionName } = require(path.join(projectRoot, 'out', 'workspaceContext.js'));
const { clusterFindings, rootBufferOf } = require(path.join(projectRoot, 'out', 'findingClusters.js'));
const { discoverSources, admitDiscoveredSources } = require(path.join(projectRoot, 'out', 'sourceDiscovery.js'));
const { sourceIdentity } = require(path.join(projectRoot, 'out', 'scanOutcome.js'));
const {
  SCANNER_COORDINATE_UNITS,
  bindFindingLocationToSource,
  lookupFileEntry,
  positiveInt,
  resolveSarifColumnKind,
  sanitizeScannerSnippet,
  splitSourceLines
} = require(path.join(projectRoot, 'out', 'sarifMapping.js'));
const { mapRecoveredColumn } = require(path.join(projectRoot, 'out', 'recoveryCoordinator.js'));
const { scanInBatches, batches, unscannedReport } = require('./lib/semgrepBatch.cjs');
const { summarizeRepositoryCoverage, summarizeScanCoverage } = require('./lib/campaignScanReceipt.cjs');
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
  restoreRecoveryIdentifiers,
  unwrapCxxLinkageGuards,
  sliceOwnRegions,
  preprocessCommandFor,
  mapRecoveredLine
} = require(path.join(projectRoot, 'out', 'parseRecovery.js'));

let activeRepositoryDirectories = [];

function sha256Text(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function sha256FileIfExists(filePath) {
  try {
    return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
  } catch {
    return null;
  }
}

function collectBuildContextProvenance(repoDir) {
  const compileDbPath = path.join(repoDir, 'compile_commands.json');
  const compileDatabaseSha256 = sha256FileIfExists(compileDbPath);
  let compileDatabaseEntries = null;
  if (compileDatabaseSha256) {
    try {
      const parsed = JSON.parse(fs.readFileSync(compileDbPath, 'utf8'));
      if (Array.isArray(parsed)) compileDatabaseEntries = parsed.length;
    } catch {
      compileDatabaseEntries = null;
    }
  }
  const generatedDir = path.join(repoDir, '.vulsdetector-generated');
  const generatedFiles = [];
  if (fs.existsSync(generatedDir)) {
    const walkGenerated = dir => {
      const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
      for (const entry of entries) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walkGenerated(full);
        else if (entry.isFile()) {
          const rel = path.relative(repoDir, full).replace(/\\/g, '/');
          generatedFiles.push({ path: rel, sha256: sha256FileIfExists(full) });
        }
      }
    };
    walkGenerated(generatedDir);
  }
  const generatedHeadersDigest = generatedFiles.length > 0
    ? sha256Text(generatedFiles.map(item => `${item.path}:${item.sha256}\n`).join(''))
    : null;
  return {
    present: Boolean(compileDatabaseSha256 || generatedHeadersDigest),
    compileDatabaseSha256,
    compileDatabaseEntries,
    generatedHeadersDigest,
    generatedHeaderCount: generatedFiles.length,
    generatedHeaders: generatedFiles.map(item => item.path)
  };
}

/** The repository a file belongs to, used to bound compile_commands.json lookup. */
function repoRootFor(file) {
  const resolved = path.resolve(file);
  for (const dir of activeRepositoryDirectories) {
    const resolvedDir = path.resolve(dir);
    if (resolved === resolvedDir || resolved.toLowerCase().startsWith((resolvedDir + path.sep).toLowerCase())) {
      return resolvedDir;
    }
  }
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
    stderr: String(result.stderr || ''),
    childMaxRssBytes: null
  };
}

let python3Available;
function hasPython3() {
  if (python3Available !== undefined) return python3Available;
  if (process.platform !== 'linux' || process.env.VULSDETECTOR_SKIP_CHILD_RUSAGE === '1') {
    python3Available = false;
    return false;
  }
  const probe = spawnSync('python3', ['--version'], { stdio: 'ignore', timeout: 5000 });
  python3Available = probe.status === 0;
  return python3Available;
}

function runMeasured(executable, args, options = {}) {
  if (!hasPython3()) {
    return run(executable, args, options);
  }
  const timeoutSec = Math.max(1, Math.ceil((options.timeout || 180000) / 1000));
  const rusageFile = path.join(os.tmpdir(), `vd-rusage-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}.json`);
  const wrapper = [
    'import json, os, resource, subprocess, sys',
    'out_path, timeout_s, exe = sys.argv[1], float(sys.argv[2]), sys.argv[3]',
    'cmd = [exe] + sys.argv[4:]',
    'timed_out = False',
    'rc = 1',
    'proc = subprocess.Popen(cmd)',
    'try:',
    '    rc = proc.wait(timeout=timeout_s)',
    'except subprocess.TimeoutExpired:',
    '    timed_out = True',
    '    proc.kill()',
    '    rc = proc.wait()',
    'ru = resource.getrusage(resource.RUSAGE_CHILDREN)',
    'with open(out_path, "w") as fh:',
    '    json.dump({"ruMaxRssKiB": int(ru.ru_maxrss), "timedOut": timed_out, "status": rc}, fh)',
    'sys.exit(rc)'
  ].join('\n');
  const started = Date.now();
  const result = spawnSync('python3', ['-c', wrapper, rusageFile, String(timeoutSec), executable, ...args], {
    cwd: options.cwd || projectRoot,
    encoding: 'utf8',
    windowsHide: true,
    timeout: (options.timeout || 180000) + 10000,
    maxBuffer: 50 * 1024 * 1024
  });
  let childMaxRssBytes = null;
  let timedOut = false;
  try {
    if (fs.existsSync(rusageFile)) {
      const meta = JSON.parse(fs.readFileSync(rusageFile, 'utf8'));
      if (Number.isFinite(meta.ruMaxRssKiB) && meta.ruMaxRssKiB >= 0) {
        childMaxRssBytes = meta.ruMaxRssKiB * 1024;
      }
      timedOut = Boolean(meta.timedOut);
    }
  } catch { /* keep null if unreadable */ } finally {
    try { if (fs.existsSync(rusageFile)) fs.unlinkSync(rusageFile); } catch {}
  }
  return {
    ...result,
    ...(timedOut ? { error: Object.assign(new Error(`Command timed out after ${options.timeout || 180000}ms`), { code: 'ETIMEDOUT' }) } : {}),
    durationMs: Date.now() - started,
    stdout: String(result.stdout || ''),
    stderr: String(result.stderr || ''),
    childMaxRssBytes
  };
}

function captureMemorySnapshot(childPeakBytes = null, childPeakByEngine = null) {
  const ru = process.resourceUsage();
  const mu = process.memoryUsage();
  const parentMaxRssBytes = process.platform === 'linux'
    ? Math.round(Number(ru.maxRSS) * 1024)
    : process.platform === 'win32'
      ? Math.round(Number(ru.maxRSS) * 1024)
      : Math.round(Number(ru.maxRSS));
  const maxAcrossAll = Math.max(parentMaxRssBytes, Number(childPeakBytes || 0));
  return {
    units: 'bytes',
    scope: childPeakBytes !== null
      ? 'parent Node.js process peak RSS (process.resourceUsage().maxRSS * 1024 on Linux) plus child scanner trees peak RSS (POSIX RUSAGE_CHILDREN ru_maxrss * 1024 per batch via wait4)'
      : 'parent Node.js process peak RSS only (process.resourceUsage().maxRSS * 1024 on Linux); child scanner subprocesses excluded',
    parentMaxRssBytes,
    parentCurrentRssBytes: mu.rss,
    parentHeapTotalBytes: mu.heapTotal,
    parentHeapUsedBytes: mu.heapUsed,
    childScannerPeakRssBytes: childPeakBytes,
    ...(childPeakByEngine ? { childPeakByEngine } : {}),
    maxRssBytes: maxAcrossAll
  };
}

function git(repo, args) {
  const result = run('git', ['-C', repo, ...args], { timeout: 30000 });
  if (result.status !== 0) {
    throw new Error(`git ${args.join(' ')} failed in ${repo}: ${result.stderr || result.stdout}`);
  }
  return result.stdout.trim();
}

function tryGitOrigin(repo) {
  try {
    return git(repo, ['remote', 'get-url', 'origin']);
  } catch {
    return null;
  }
}

async function collectRepositorySources(repo, limit = maxFilesPerRepository) {
  const discovery = await discoverSources([repo], {}, new AbortController().signal);
  const admission = admitDiscoveredSources(discovery, limit);
  return { discovery, admission };
}


function cweValue(value) {
  const text = Array.isArray(value) ? value.join(' ') : String(value || '');
  const match = text.match(/CWE[-_\s:]*(\d+)/i);
  return match ? `CWE-${match[1]}` : 'CWE-unknown';
}

function semgrepFindingsFrom(parsed, fileOverride, lineMap, options) {
  return (parsed.results || []).map(item => {
    const file = fileOverride || path.resolve(item.path);
    const rawStartLine = Number(item.start?.line || 1);
    const rawEndLine = Number(item.end?.line || item.start?.line || 1);
    const startLine = mapRecoveredLine(rawStartLine, lineMap);
    const endLine = mapRecoveredLine(rawEndLine, lineMap);
    const startColumn = lineMap ? undefined : positiveInt(item.start?.col);
    const endColumn = lineMap ? undefined : positiveInt(item.end?.col);
    const sourceText = lookupFileEntry(options?.sourcesByFile, [file, item.path]);
    const providedSha = lookupFileEntry(options?.sourceSha256ByFile, [file, item.path]);
    const finding = {
      engine: 'semgrep',
      ruleId: String(item.check_id || 'unknown'),
      cwe: cweValue(item.extra?.metadata?.cwe),
      file,
      startLine,
      endLine,
      startColumn,
      endColumn,
      coordinateUnit: SCANNER_COORDINATE_UNITS.semgrep,
      scannerSnippet: sanitizeScannerSnippet(item.extra?.lines),
      sourceSha256: providedSha,
      mappingQuality: startColumn !== undefined ? 'exact' : 'line-only',
      recovered: Boolean(options?.recovered || lineMap),
      message: String(item.extra?.message || '')
    };
    if (!lineMap && sourceText !== undefined) {
      bindFindingLocationToSource(finding, sourceText, providedSha, Boolean(options?.recovered));
    }
    return finding;
  });
}

/** Files this scan could not parse at all, read out of Semgrep's `errors`. */
function totallyUnparsed(parsed, baseDir = projectRoot) {
  const files = new Set();
  for (const error of parsed.errors || []) {
    const kind = Array.isArray(error.type) ? String(error.type[0]) : String(error.type || '');
    if (!/syntax error|lexical error/i.test(kind)) continue;
    if (error.path) {
      const rawPath = String(error.path);
      files.add(path.isAbsolute(rawPath) ? path.resolve(rawPath) : path.resolve(baseDir, rawPath));
    }
  }
  return files;
}

let cachedFallbackCCompiler;
function resolveFallbackCCompiler() {
  if (cachedFallbackCCompiler !== undefined) return cachedFallbackCCompiler;
  for (const candidate of ['gcc', 'clang']) {
    const probe = spawnSync(candidate, ['--version'], { stdio: 'ignore', timeout: 5000, windowsHide: true });
    if (probe.status === 0) {
      cachedFallbackCCompiler = candidate;
      return cachedFallbackCCompiler;
    }
  }
  cachedFallbackCCompiler = null;
  return cachedFallbackCCompiler;
}

function semgrepPathMatches(rawPath, targetFile, baseDir = projectRoot) {
  if (typeof rawPath !== 'string' || !rawPath) return false;
  const resolved = path.isAbsolute(rawPath) ? path.resolve(rawPath) : path.resolve(baseDir, rawPath);
  return sourceIdentity(resolved) === sourceIdentity(path.resolve(targetFile));
}

function semgrepScannedFile(parsed, targetFile, baseDir = projectRoot) {
  const scanned = parsed?.paths?.scanned;
  if (!Array.isArray(scanned)) return false;
  return scanned.some(rawPath => semgrepPathMatches(rawPath, targetFile, baseDir));
}

function semgrepSkippedFile(parsed, targetFile, baseDir = projectRoot) {
  const skipped = parsed?.paths?.skipped;
  if (!Array.isArray(skipped)) return false;
  return skipped.some(entry => {
    const rawPath = typeof entry === 'string' ? entry : entry?.path;
    return semgrepPathMatches(rawPath, targetFile, baseDir);
  });
}

function hasFatalRetryError(parsed) {
  for (const error of parsed.errors || []) {
    const kind = Array.isArray(error?.type) ? String(error?.type[0]) : String(error?.type || '');
    if (/internal error|fatal error|ruleparseerror|outofmemory|invalid rule|invalidyaml|missing config|semgreperror|timeout/i.test(kind)) {
      return true;
    }
    if (String(error?.level || '').toLowerCase() === 'fatal') return true;
  }
  return false;
}

/**
 * Second chance for files the parser refused, using the SHIPPED logic from
 * out/parseRecovery.js rather than a copy -- a benchmark that measured its own
 * private implementation would not be measuring the product.
 *
 * All eligible strategies are tried and the best verified result kept, matching
 * recoverFile in the extension.
 */
function recoverFile(file, tempDir, options = {}) {
  const outcomes = [];
  let source;
  try { source = fs.readFileSync(file, 'utf8'); } catch { return undefined; }
  const sourceHash = sha256Text(source);
  const sourceLines = splitSourceLines(source).map(line => line.text);
  const runner = typeof options.run === 'function' ? options.run : run;
  const semgrepCwd = options.cwd || projectRoot;

  const attempt = (text, tag, lineMap, reverseIdentifiers) => {
    if (!text || !text.trim()) return;
    const copy = path.join(tempDir, `${tag}-${path.basename(file)}`);
    fs.writeFileSync(copy, text, 'utf8');
    // Pinned Semgrep invocation does not pass --error, so exit 0 is the only
    // non-error status (exit 2+ are fatal/config/target/CLI failures).
    const result = runner('semgrep', ['--config', rulesPath, '--json', copy], {
      cwd: semgrepCwd,
      timeout: options.timeoutMs
    });
    if (!result || result.error || result.signal || result.status !== 0) return;
    let parsed;
    try { parsed = JSON.parse(result.stdout); } catch { return; }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || !Array.isArray(parsed.results) || !Array.isArray(parsed.errors)) return;
    if (!semgrepScannedFile(parsed, copy, semgrepCwd) || semgrepSkippedFile(parsed, copy, semgrepCwd)) return;
    if (!parsed.results.every(item => semgrepPathMatches(item?.path, copy, semgrepCwd))) return;
    if (totallyUnparsed(parsed, semgrepCwd).size > 0 || hasFatalRetryError(parsed)) return;
    const residualErrors = parsed.errors || [];
    if (residualErrors.some(err => typeof err?.path === 'string' && err.path && !semgrepPathMatches(err.path, copy, semgrepCwd))) return;
    if (parsed.results.length === 0 && residualErrors.length > 0) return;
    const isPartial = residualErrors.length > 0;
    const residualDiagnosticKinds = isPartial
      ? [...new Set(residualErrors.map(err => (Array.isArray(err?.type) ? String(err.type[0] || '') : String(err?.type || '')) || 'unknown'))]
      : [];

    const copyLines = splitSourceLines(text).map(line => line.text);
    const findingsOnCopy = semgrepFindingsFrom(parsed, copy, undefined, {
      sourcesByFile: new Map([[copy, text]]),
      sourceSha256ByFile: new Map([[copy, sha256Text(text)]]),
      recovered: false
    });
    const hasReverse = reverseIdentifiers && Object.keys(reverseIdentifiers).length > 0;
    const findings = findingsOnCopy.map(item => {
      const restoredMessage = hasReverse && item.message
        ? restoreRecoveryIdentifiers(item.message, reverseIdentifiers)
        : item.message;
      const restoredSnippet = hasReverse && item.scannerSnippet
        ? restoreRecoveryIdentifiers(item.scannerSnippet, reverseIdentifiers)
        : item.scannerSnippet;
      if (lineMap) {
        const startLine = mapRecoveredLine(item.startLine, lineMap);
        const endLine = mapRecoveredLine(item.endLine, lineMap);
        return {
          ...item,
          file,
          startLine,
          endLine,
          startColumn: undefined,
          endColumn: undefined,
          coordinateUnit: 'utf16CodeUnits',
          scannerSnippet: restoredSnippet,
          sourceSha256: sourceHash,
          mappingQuality: startLine >= 1 && endLine >= startLine && endLine <= sourceLines.length ? 'line-only' : 'unavailable',
          recovered: true,
          recoveryStrategy: tag,
          partialRecovery: isPartial,
          ...(residualDiagnosticKinds.length > 0 ? { residualDiagnosticKinds } : {}),
          message: restoredMessage
        };
      }
      const mappedStartCol = item.startLine >= 1 && item.startLine <= sourceLines.length
        ? mapRecoveredColumn(copyLines[item.startLine - 1], sourceLines[item.startLine - 1], item.startColumn, item.coordinateUnit || 'utf16CodeUnits')
        : undefined;
      const mappedEndCol = item.endLine >= 1 && item.endLine <= sourceLines.length
        ? mapRecoveredColumn(copyLines[item.endLine - 1], sourceLines[item.endLine - 1], item.endColumn, item.coordinateUnit || 'utf16CodeUnits')
        : undefined;
      const restored = {
        ...item,
        file,
        startColumn: mappedStartCol,
        endColumn: mappedEndCol,
        coordinateUnit: 'utf16CodeUnits',
        scannerSnippet: restoredSnippet,
        sourceSha256: sourceHash,
        mappingQuality: mappedStartCol !== undefined ? 'recovered-exact' : 'line-only',
        recovered: true,
        recoveryStrategy: tag,
        partialRecovery: isPartial,
        ...(residualDiagnosticKinds.length > 0 ? { residualDiagnosticKinds } : {}),
        message: restoredMessage
      };
      return bindFindingLocationToSource(restored, source, sourceHash, true);
    });
    outcomes.push({
      findings,
      durationMs: Number(result.durationMs || 0),
      partial: isPartial,
      strategy: tag,
      residualDiagnosticKinds
    });
  };

  try {
    const linkage = unwrapCxxLinkageGuards(file, source);
    const rewriteBase = linkage.unwrapped > 0 ? linkage.text : source;
    if (canRenameReservedWords(file, rewriteBase)) {
      const renamed = renameCxxReservedWords(rewriteBase);
      if (renamed.renamed > 0 || linkage.unwrapped > 0) {
        attempt(renamed.text, renamed.renamed > 0 ? 'rename' : 'linkage', undefined, renamed.reverseIdentifiers);
      }
    } else if (linkage.unwrapped > 0) {
      attempt(linkage.text, 'linkage');
    }
  } catch (error) {
    if (error?.code !== 'RECOVERY_WORK_LIMIT') { throw error; }
  }

  const root = options.root || repoRootFor(file) || path.dirname(file);
  const ext = path.extname(file).toLowerCase();
  const fallbackCompiler = options.fallbackCompiler !== undefined
    ? options.fallbackCompiler
    : (ext === '.c' && !options.run ? resolveFallbackCCompiler() : undefined);
  const command = options.preprocessCommand !== undefined
    ? options.preprocessCommand
    : preprocessCommandFor(file, root, {
        roots: [root],
        workspaceTrusted: true,
        ...(fallbackCompiler ? { fallbackCompiler } : {})
      });
  if (command) {
    const ppCwd = fs.existsSync(command.cwd) ? command.cwd : path.dirname(file);
    const pp = runner(command.compiler, command.args, {
      cwd: ppCwd,
      timeout: options.timeoutMs
    });
    if (pp && !pp.error && !pp.signal && pp.status === 0 && pp.stdout && pp.stdout.trim()) {
      const slice = sliceOwnRegions(pp.stdout, file);
      if (slice.text.trim()) {
        attempt(slice.text, 'pp', slice.lineMap);
        try {
          if (canRenameReservedWords(file, slice.text)) {
            const ppRenamed = renameCxxReservedWords(slice.text);
            if (ppRenamed.renamed > 0) {
              attempt(ppRenamed.text, 'pp-rename', slice.lineMap, ppRenamed.reverseIdentifiers);
            }
          }
        } catch (error) {
          if (error?.code !== 'RECOVERY_WORK_LIMIT') { throw error; }
        }
      }
    }
  }

  if (outcomes.length === 0) return undefined;
  return outcomes.reduce((best, next) => (
    next.findings.length > best.findings.length ||
    (next.findings.length === best.findings.length && best.partial && !next.partial)
      ? next
      : best
  ));
}

function checkScanDeadline(scanState, stage) {
  if (!scanState?.deadlineMs) return null;
  const remainingMs = scanState.deadlineMs - Date.now();
  if (remainingMs <= 0) {
    const err = new Error(`Scan timed out during ${stage} after exceeding --scan-timeout-ms=${scanState.timeoutMs}`);
    err.code = 'SCAN_TIMEOUT';
    throw err;
  }
  return remainingMs;
}

function semgrepScan(files, scanState = null) {
  const findings = [];
  const errors = [];
  const unscanned = [];
  let durationMs = 0;
  let childMaxRssBytes = null;
  const unparsed = new Set();

  // A batch killed by the run() timeout is split and retried rather than
  // dropped; whatever still fails is named in `unscanned` so the caller can
  // refuse to publish a partial scan. See scripts/lib/semgrepBatch.cjs.
  const batchedList = batches(files, batchSize);
  const topLevelIndex = new Map(batchedList.map((b, i) => [b.join('\0'), i + 1]));
  if (scanState?.progress) {
    scanState.progress.stage = 'semgrep-batches';
    scanState.progress.semgrepBatchesTotal = batchedList.length;
  }
  const batched = scanInBatches(
    files,
    batch => {
      const remainingMs = checkScanDeadline(scanState, 'semgrep-batches');
      const idx = topLevelIndex.get(batch.join('\0'));
      if (files.length > 500) {
        console.log(idx
          ? `  [semgrep] batch ${idx}/${batchedList.length} (${batch.length} files)...`
          : `  [semgrep] split-retry (${batch.length} files)...`);
      }
      const batchTimeoutMs = remainingMs !== null ? Math.max(1000, Math.min(180000, remainingMs)) : 180000;
      const res = runMeasured('semgrep', ['--config', rulesPath, '--json', ...batch], { timeout: batchTimeoutMs });
      if (res.childMaxRssBytes !== null && res.childMaxRssBytes !== undefined) {
        childMaxRssBytes = Math.max(childMaxRssBytes || 0, res.childMaxRssBytes);
        if (scanState) {
          scanState.semgrepChildPeakBytes = Math.max(scanState.semgrepChildPeakBytes || 0, res.childMaxRssBytes);
        }
      }
      if (scanState?.deadlineMs && Date.now() >= scanState.deadlineMs && (res.error?.code === 'ETIMEDOUT' || res.status === null)) {
        const err = new Error(`Scan timed out during semgrep batch after exceeding --scan-timeout-ms=${scanState.timeoutMs}`);
        err.code = 'SCAN_TIMEOUT';
        throw err;
      }
      if (res.status === 0 && scanState?.progress) {
        if (idx) { scanState.progress.semgrepBatchesCompleted = idx; }
        scanState.progress.semgrepScannedFiles += batch.length;
      }
      return res;
    },
    { batchSize }
  );
  durationMs += batched.durationMs;
  errors.push(...batched.errors);
  unscanned.push(...batched.unscanned);
  for (const parsed of batched.payloads) {
    for (const file of totallyUnparsed(parsed)) unparsed.add(file);
    findings.push(...semgrepFindingsFrom(parsed));
  }

  if (files.length > 500) {
    console.log(`  [semgrep] finished ${batchedList.length} batches in ${durationMs}ms (unparsed=${unparsed.size})`);
  }

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-eval-reparse-'));
  const unparsedList = [...unparsed];
  const attemptedRecovery = [];
  const recovered = [];
  if (scanState) {
    scanState.liveSemgrepErrors = errors;
    scanState.liveSemgrepUnscanned = unscanned;
    scanState.liveRecovery = {
      unparsed: [...unparsedList],
      attemptedRecovery: [],
      recovered: []
    };
  }
  if (scanState?.progress) {
    scanState.progress.stage = 'semgrep-recovery';
    scanState.progress.semgrepRejectedFiles = unparsedList.length;
    scanState.progress.semgrepRecoveryAttempted = 0;
  }
  try {
    for (const file of unparsedList) {
      const remainingMs = checkScanDeadline(scanState, 'semgrep-recovery');
      attemptedRecovery.push(file);
      if (scanState?.progress) {
        scanState.progress.semgrepRecoveryAttempted = attemptedRecovery.length;
      }
      if (scanState?.liveRecovery) {
        scanState.liveRecovery.attemptedRecovery = [...attemptedRecovery];
      }
      const outcome = recoverFile(file, tempDir, {
        timeoutMs: remainingMs !== null ? Math.max(1000, Math.min(180000, remainingMs)) : undefined
      });
      if (remainingMs !== null && Date.now() >= scanState.deadlineMs) {
        checkScanDeadline(scanState, 'semgrep-recovery');
      }
      if (!outcome) continue;
      durationMs += outcome.durationMs;
      findings.push(...outcome.findings);
      recovered.push({
        file,
        findings: outcome.findings.length,
        partial: Boolean(outcome.partial),
        ...(outcome.strategy ? { strategy: outcome.strategy } : {}),
        ...(outcome.residualDiagnosticKinds?.length ? { residualDiagnosticKinds: outcome.residualDiagnosticKinds } : {})
      });
      if (scanState?.liveRecovery) {
        scanState.liveRecovery.recovered = [...recovered];
      }
    }
  } finally {
    try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { /* not worth failing the run */ }
  }

  return {
    findings,
    errors,
    unscanned,
    durationMs,
    childMaxRssBytes,
    unparsed: unparsedList,
    attemptedRecovery,
    recovered
  };
}

function cppcheckSarifFindingsFrom(raw, files, options) {
  const sarif = typeof raw === 'string' ? JSON.parse(raw) : raw;
  const findings = [];
  for (const runResult of sarif.runs || []) {
    const columnUnit = resolveSarifColumnKind(runResult, 'cppcheck');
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
      const startColumn = positiveInt(region.startColumn);
      const endColumn = positiveInt(region.endColumn);
      const sourceText = lookupFileEntry(options?.sourcesByFile, [resolvedFile, uri]);
      const providedSha = lookupFileEntry(options?.sourceSha256ByFile, [resolvedFile, uri]);
      const finding = {
        engine: 'cppcheck',
        ruleId,
        cwe,
        file: resolvedFile,
        startLine: Number(region.startLine || 1),
        endLine: Number(region.endLine || region.startLine || 1),
        startColumn,
        endColumn,
        coordinateUnit: columnUnit,
        scannerSnippet: sanitizeScannerSnippet(region.snippet?.text),
        sourceSha256: providedSha,
        mappingQuality: startColumn !== undefined ? 'exact' : 'line-only',
        message: String(item.message?.text || '')
      };
      if (sourceText !== undefined) {
        bindFindingLocationToSource(finding, sourceText, providedSha, false);
      }
      findings.push(finding);
    }
  }
  return findings;
}

function cppcheckScan(files, scanState = null) {
  const findings = [];
  const errors = [];
  const unscanned = [];
  let durationMs = 0;
  let childMaxRssBytes = null;
  const jobsArgs = cli.cppcheckJobs > 1 ? ['-j', String(cli.cppcheckJobs)] : [];
  const cppcheckBatches = batches(files, batchSize);
  if (scanState?.progress) {
    scanState.progress.stage = 'cppcheck-batches';
    scanState.progress.cppcheckBatchesTotal = cppcheckBatches.length;
  }
  let cppIdx = 0;
  for (const batch of cppcheckBatches) {
    const remainingMs = checkScanDeadline(scanState, 'cppcheck-batches');
    cppIdx++;
    if (files.length > 500) {
      console.log(`  [cppcheck] batch ${cppIdx}/${cppcheckBatches.length} (${batch.length} files)...`);
    }
    const batchTimeoutMs = remainingMs !== null ? Math.max(1000, Math.min(180000, remainingMs)) : 180000;
    const result = runMeasured('cppcheck', [
      ...jobsArgs,
      '--output-format=sarif', '--enable=warning', '--inconclusive', '--check-level=normal',
      '--inline-suppr', '--quiet', ...batch
    ], { timeout: batchTimeoutMs });
    durationMs += result.durationMs;
    if (result.childMaxRssBytes !== null && result.childMaxRssBytes !== undefined) {
      childMaxRssBytes = Math.max(childMaxRssBytes || 0, result.childMaxRssBytes);
      if (scanState) {
        scanState.cppcheckChildPeakBytes = Math.max(scanState.cppcheckChildPeakBytes || 0, result.childMaxRssBytes);
      }
    }
    if (scanState?.deadlineMs && Date.now() >= scanState.deadlineMs && (result.error?.code === 'ETIMEDOUT' || result.status === null)) {
      const err = new Error(`Scan timed out during cppcheck batch after exceeding --scan-timeout-ms=${scanState.timeoutMs}`);
      err.code = 'SCAN_TIMEOUT';
      throw err;
    }
    const raw = (result.stderr || result.stdout).trim();
    if (!raw.startsWith('{')) {
      // Exit 0 with no output is a clean batch that found nothing, not a
      // failure. Anything else means these files went unscanned.
      if (result.status !== 0 || raw) {
        const reason = `Cppcheck batch failure (exit ${result.status}): ${raw.slice(-800)}`;
        errors.push(reason);
        for (const file of batch) unscanned.push({ file, reason });
      } else if (scanState?.progress) {
        scanState.progress.cppcheckBatchesCompleted = cppIdx;
        scanState.progress.cppcheckScannedFiles += batch.length;
      }
      continue;
    }
    try {
      findings.push(...cppcheckSarifFindingsFrom(raw, files));
      if (scanState?.progress) {
        scanState.progress.cppcheckBatchesCompleted = cppIdx;
        scanState.progress.cppcheckScannedFiles += batch.length;
      }
    } catch {
      const reason = `Cppcheck SARIF parse failure (exit ${result.status}): ${raw.slice(-800)}`;
      errors.push(reason);
      for (const file of batch) unscanned.push({ file, reason });
      continue;
    }
  }
  return { findings, errors, unscanned, durationMs, childMaxRssBytes };
}

function buildExternalAlertInput(finding, source, sourceHash, context) {
  const actualHash = sourceHash || sha256Text(source);
  const capturedSourceSha256 = finding.sourceSha256 || actualHash;
  const boundFinding = bindFindingLocationToSource({ ...finding }, source, capturedSourceSha256, Boolean(finding.recovered));
  const lines = source.split(/\r?\n/);
  const rawSinkLines = lines.slice(Math.max(0, boundFinding.startLine - 1), boundFinding.endLine).join('\n');
  const functionContext = extractEnclosingFunctionContext(source, boundFinding.startLine, boundFinding.endLine);
  const baseAlert = {
    ...boundFinding,
    code: functionContext.source,
    codeStartLine: functionContext.startLine,
    findingCode: rawSinkLines,
    currentSourceSha256: actualHash,
    sourceRevision: finding.sourceRevision || lineRevision(rawSinkLines),
    currentRevision: lineRevision(rawSinkLines)
  };
  const sinkAnchor = validateSuppliedSinkAnchor(baseAlert);
  const scope = enclosingFunctionName(baseAlert.code);
  const resolvedCapacities = context ? context.capacityFactsForSink(baseAlert.findingCode, scope) : [];
  return {
    boundFinding,
    scope,
    resolvedCapacities,
    alert: {
      ...baseAlert,
      sinkAnchor,
      resolvedCapacities
    }
  };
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
  const sourceHash = sha256Text(source);
  const { boundFinding, scope, resolvedCapacities, alert } = buildExternalAlertInput(finding, source, sourceHash, context);
  const adjudication = adjudicateAlert(alert);
  const contract = buildVulnerabilityEvidenceContract(alert, context);
  return {
    engine: boundFinding.engine,
    ruleId: boundFinding.ruleId,
    cwe: boundFinding.cwe,
    file: path.relative(repo, boundFinding.file).replace(/\\/g, '/'),
    startLine: boundFinding.startLine,
    endLine: boundFinding.endLine,
    startColumn: boundFinding.startColumn,
    endColumn: boundFinding.endColumn,
    coordinateUnit: boundFinding.coordinateUnit,
    scannerSnippet: boundFinding.scannerSnippet,
    sourceSha256: boundFinding.sourceSha256,
    sourceRevision: alert.sourceRevision,
    sinkAnchor: contract.sinkAnchor || alert.sinkAnchor,
    mappingQuality: boundFinding.mappingQuality,
    message: boundFinding.message,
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
    abstentions: contract.abstentions,
    resolvedCapacityCount: resolvedCapacities.length,
    ...(boundFinding.recovered ? {
      recovered: true,
      ...(finding.recoveryStrategy || boundFinding.recoveryStrategy ? { recoveryStrategy: finding.recoveryStrategy || boundFinding.recoveryStrategy } : {}),
      partialRecovery: Boolean(finding.partialRecovery ?? boundFinding.partialRecovery),
      ...(Array.isArray(finding.residualDiagnosticKinds) && finding.residualDiagnosticKinds.length > 0
        ? { residualDiagnosticKinds: finding.residualDiagnosticKinds }
        : {})
    } : {})
  };
}

function countBy(values, key) {
  return values.reduce((counts, value) => {
    const name = value[key] ?? 'unknown';
    counts[name] = (counts[name] || 0) + 1;
    return counts;
  }, {});
}

// Tallies banded abstention reasons across findings. A finding can carry
// multiple abstentions (one per unresolved evidence question), so this
// flattens across `abstentions` rather than counting one value per finding
// the way `countBy` does.
function countAbstentionBands(values) {
  return values.reduce((counts, value) => {
    for (const abstention of value.abstentions || []) {
      counts[abstention.band] = (counts[abstention.band] || 0) + 1;
    }
    return counts;
  }, {});
}

function resolveRepositories(rootDir, repoFilter = null) {
  if (!fs.existsSync(rootDir)) {
    throw new Error(`Repository root not found: ${rootDir}`);
  }
  let repos = [];
  if (fs.existsSync(path.join(rootDir, '.git'))) {
    repos = [{ name: path.basename(rootDir), directory: rootDir }];
  } else {
    repos = fs.readdirSync(rootDir, { withFileTypes: true })
      // stat, not the dirent: a junction or symlink to a repository reports as a
      // link rather than a directory, and would be skipped silently.
      .filter(entry => {
        const candidate = path.join(rootDir, entry.name);
        try { return fs.statSync(candidate).isDirectory() && fs.existsSync(path.join(candidate, '.git')); }
        catch { return false; }
      })
      .map(entry => ({ name: entry.name, directory: path.join(rootDir, entry.name) }))
      .sort((a, b) => a.name.localeCompare(b.name));
  }
  if (repoFilter) {
    const resolvedFilter = path.resolve(repoFilter);
    repos = repos.filter(r => r.name === repoFilter || path.resolve(r.directory) === resolvedFilter);
    if (repos.length === 0) {
      throw new Error(`No repository matched --repo=${repoFilter} under ${rootDir}`);
    }
  }
  return repos;
}

function writeJsonAtomic(filePath, payload) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.tmp.${process.pid}.${Date.now()}`;
  try {
    fs.writeFileSync(tmpPath, `${JSON.stringify(payload, null, 2)}\n`, 'utf8');
    fs.renameSync(tmpPath, filePath);
  } catch (error) {
    try { if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath); } catch {}
    throw error;
  }
}

let activeFailureState = null;

async function main() {
const runStartedMs = Date.now();
const startedAt = new Date().toISOString();
const toolsInfo = {
  node: process.version,
  semgrep: run('semgrep', ['--version'], { timeout: 30000 }).stdout.trim(),
  cppcheck: run('cppcheck', ['--version'], { timeout: 30000 }).stdout.trim(),
  interval: 'vulsdetector integer interval analyzer',
  lifetime: 'vulsdetector interprocedural lifetime summaries'
};

activeFailureState = {
  runStartedMs,
  startedAt,
  tools: toolsInfo,
  frozenTargetManifest: null,
  semgrepChildPeakBytes: null,
  cppcheckChildPeakBytes: null,
  repositories: []
};

const repositories = resolveRepositories(repositoryRoot, cli.repoFilter);
activeRepositoryDirectories = repositories.map(r => r.directory);

let frozenTargetManifest = null;
if (cli.targetManifestPath) {
  if (!fs.existsSync(cli.targetManifestPath)) {
    throw new Error(`Frozen target manifest not found: ${cli.targetManifestPath}`);
  }
  frozenTargetManifest = JSON.parse(fs.readFileSync(cli.targetManifestPath, 'utf8'));
  activeFailureState.frozenTargetManifest = frozenTargetManifest;
  if (!frozenTargetManifest.available) {
    throw new Error(`Frozen target manifest reports unavailable target: ${frozenTargetManifest.selectionEvidence?.reason || 'unknown'}`);
  }
  const expectedCommit = frozenTargetManifest.targetRevision?.commit;
  if (expectedCommit && repositories.length === 1) {
    const actualHead = git(repositories[0].directory, ['rev-parse', 'HEAD']);
    if (actualHead !== expectedCommit) {
      throw new Error(`Repository HEAD ${actualHead} does not match frozen commit ${expectedCommit}`);
    }
  }
}

const scanDeadlineMs = cli.scanTimeoutMs ? runStartedMs + cli.scanTimeoutMs : null;
let semgrepChildPeakBytes = null;
let cppcheckChildPeakBytes = null;
const repositoryReports = [];

for (const repository of repositories) {
  const repoStartedMs = Date.now();
  const { discovery, admission } = await collectRepositorySources(repository.directory, maxFilesPerRepository);
  const files = admission.admittedFiles;
  const eligibleFiles = discovery.includedFiles.length;
  const excludedFiles = discovery.excludedFiles.length;
  const discoveredFiles = eligibleFiles + excludedFiles;
  const admittedFiles = admission.admittedFiles.length;
  const deferredFiles = admission.deferredFiles.length;
  const skippedFilesInitial = excludedFiles + deferredFiles;

  const repoProgress = {
    stage: 'discovered',
    semgrepBatchesCompleted: 0,
    semgrepBatchesTotal: 0,
    semgrepScannedFiles: 0,
    cppcheckBatchesCompleted: 0,
    cppcheckBatchesTotal: 0,
    cppcheckScannedFiles: 0
  };
  const repoBuildContext = collectBuildContextProvenance(repository.directory);
  const pathProvenance = {
    platform: process.platform,
    checkoutRoot: repository.directory,
    scannerCwd: projectRoot
  };
  const toRelPath = file => path.relative(repository.directory, file).split(path.sep).join('/');
  const admittedPaths = files.map(toRelPath);

  const liveRepoEntry = {
    repository: repository.name,
    pathProvenance,
    admittedPaths,
    origin: tryGitOrigin(repository.directory),
    commit: git(repository.directory, ['rev-parse', 'HEAD']),
    discoveredFiles,
    eligibleFiles,
    excludedFiles,
    admittedFiles,
    deferredFiles,
    skippedFiles: skippedFilesInitial,
    scannedFiles: 0,
    erroredFiles: 0,
    unscannedFiles: admittedFiles,
    progress: repoProgress,
    buildContext: repoBuildContext
  };
  activeFailureState.repositories.push(liveRepoEntry);

  const scanState = {
    deadlineMs: scanDeadlineMs,
    timeoutMs: cli.scanTimeoutMs,
    progress: repoProgress,
    semgrepChildPeakBytes: null,
    cppcheckChildPeakBytes: null
  };

  process.stdout.write(`[external] ${repository.name}: ${files.length} source files (eligible=${eligibleFiles}, maxFiles=${maxFilesPerRepository})\n`);
  let semgrep;
  let cppcheck;
  try {
    semgrep = semgrepScan(files, scanState);
    cppcheck = cppcheckScan(files, scanState);
  } finally {
    if (scanState.semgrepChildPeakBytes !== null) {
      semgrepChildPeakBytes = Math.max(semgrepChildPeakBytes || 0, scanState.semgrepChildPeakBytes);
      activeFailureState.semgrepChildPeakBytes = semgrepChildPeakBytes;
    }
    if (scanState.cppcheckChildPeakBytes !== null) {
      cppcheckChildPeakBytes = Math.max(cppcheckChildPeakBytes || 0, scanState.cppcheckChildPeakBytes);
      activeFailureState.cppcheckChildPeakBytes = cppcheckChildPeakBytes;
    }
    const minScanned = Math.min(repoProgress.semgrepScannedFiles, repoProgress.cppcheckScannedFiles);
    liveRepoEntry.scannedFiles = minScanned;
    liveRepoEntry.unscannedFiles = Math.max(0, admittedFiles - minScanned);
    liveRepoEntry.wallClockMs = Date.now() - repoStartedMs;
    const stage = repoProgress.stage;
    liveRepoEntry.notAttemptedByEngine = {
      semgrep: stage === 'discovered' ? admittedFiles : (stage === 'semgrep-recovery' || stage.startsWith('cppcheck') ? 0 : null),
      cppcheck: stage === 'discovered' || stage.startsWith('semgrep') ? admittedFiles : null
    };
    if (scanState.liveSemgrepUnscanned) {
      liveRepoEntry.unscannedByEngine = {
        semgrep: scanState.liveSemgrepUnscanned.length,
        cppcheck: stage.startsWith('semgrep') || stage === 'discovered' ? 0 : undefined
      };
    }
    if (scanState.liveSemgrepErrors) {
      liveRepoEntry.scannerErrors = { semgrep: scanState.liveSemgrepErrors, cppcheck: [] };
    }
    if (scanState.liveRecovery) {
      const liveRecSet = new Set(scanState.liveRecovery.recovered.map(r => sourceIdentity(r.file)));
      const liveAttSet = new Set(scanState.liveRecovery.attemptedRecovery.map(f => sourceIdentity(f)));
      const liveUnparsed = scanState.liveRecovery.unparsed;
      const liveRecovered = scanState.liveRecovery.recovered.map(entry => ({
        file: toRelPath(entry.file),
        findings: entry.findings,
        partial: Boolean(entry.partial),
        ...(entry.strategy ? { strategy: entry.strategy } : {}),
        ...(entry.residualDiagnosticKinds?.length ? { residualDiagnosticKinds: entry.residualDiagnosticKinds } : {})
      }));
      liveRepoEntry.parseRecovery = {
        unparsed: liveUnparsed.map(toRelPath),
        initiallyRejected: liveUnparsed.map(toRelPath),
        recovered: liveRecovered,
        cleanRecovered: liveRecovered.filter(e => !e.partial),
        partialRecovered: liveRecovered.filter(e => e.partial),
        stillRejected: liveUnparsed.filter(f => liveAttSet.has(sourceIdentity(f)) && !liveRecSet.has(sourceIdentity(f))).map(toRelPath),
        recoveryNotAttempted: liveUnparsed.filter(f => !liveAttSet.has(sourceIdentity(f))).map(toRelPath),
        attemptedRecovery: scanState.liveRecovery.attemptedRecovery.map(toRelPath),
        unrecoveredCount: liveUnparsed.filter(f => !liveRecSet.has(sourceIdentity(f))).length
      };
    }
  }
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
    const key = [
      finding.engine,
      finding.ruleId,
      sourceIdentity(finding.file),
      finding.startLine,
      finding.endLine,
      finding.startColumn ?? '',
      finding.endColumn ?? ''
    ].join('|');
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
  const findings = rawFindings.map(finding => enrichFinding(finding, repository.directory, context));
  const combinedUnscanned = [...semgrep.unscanned, ...cppcheck.unscanned];
  const erroredSet = new Set(combinedUnscanned.map(entry => sourceIdentity(entry.file)));
  const erroredFiles = erroredSet.size;
  const unscannedFiles = erroredSet.size;
  const scannedFiles = Math.max(0, admittedFiles - unscannedFiles);
  const skippedFiles = excludedFiles + deferredFiles;
  const recoveredSet = new Set(semgrep.recovered.map(r => sourceIdentity(r.file)));
  const attemptedSet = new Set((semgrep.attemptedRecovery || []).map(f => sourceIdentity(f)));
  const unparsedUnrecovered = semgrep.unparsed.filter(f => !recoveredSet.has(sourceIdentity(f)));
  const stillRejectedFiles = semgrep.unparsed.filter(f => attemptedSet.has(sourceIdentity(f)) && !recoveredSet.has(sourceIdentity(f)));
  const recoveryNotAttemptedFiles = semgrep.unparsed.filter(f => !attemptedSet.has(sourceIdentity(f)));
  const recoveredEntriesRel = semgrep.recovered.map(entry => ({
    file: toRelPath(entry.file),
    findings: entry.findings,
    partial: Boolean(entry.partial),
    ...(entry.strategy ? { strategy: entry.strategy } : {}),
    ...(entry.residualDiagnosticKinds?.length ? { residualDiagnosticKinds: entry.residualDiagnosticKinds } : {})
  }));

  const repoEntry = {
    repository: repository.name,
    pathProvenance,
    admittedPaths,
    origin: tryGitOrigin(repository.directory),
    commit: git(repository.directory, ['rev-parse', 'HEAD']),
    sourceFiles: files.length,
    discoveredFiles,
    eligibleFiles,
    excludedFiles,
    admittedFiles,
    deferredFiles,
    scannedFiles,
    skippedFiles,
    erroredFiles,
    unscannedFiles,
    unscannedByEngine: {
      semgrep: semgrep.unscanned.length,
      cppcheck: cppcheck.unscanned.length
    },
    notAttemptedByEngine: {
      semgrep: 0,
      cppcheck: 0
    },
    wallClockMs: Date.now() - repoStartedMs,
    discovery: {
      eligibleLowerBound: admission.eligibleLowerBound,
      eligibleExact: admission.eligibleExact,
      inventoryComplete: admission.inventoryComplete,
      discovered: discoveredFiles,
      admitted: admittedFiles,
      deferred: deferredFiles,
      excludedFiles,
      excludedDirectories: (discovery.excludedDirectories || []).length
    },
    buildContext: repoBuildContext,
    scannerDurationMs: semgrep.durationMs + cppcheck.durationMs,
    scannerErrors: { semgrep: semgrep.errors, cppcheck: cppcheck.errors },
    // Files no engine could scan, after split-and-retry. A non-empty list makes
    // the whole run invalid: the findings below are a subset of the truth, and
    // publishing them as a measurement is how v50/v51 went wrong.
    unscanned: combinedUnscanned.map(entry => ({
      file: path.relative(repository.directory, entry.file),
      reason: entry.reason
    })),
    // Which files the parser refused, and which of those were recovered cleanly vs partially vs still rejected vs not attempted.
    parseRecovery: {
      unparsed: semgrep.unparsed.map(toRelPath),
      initiallyRejected: semgrep.unparsed.map(toRelPath),
      recovered: recoveredEntriesRel,
      cleanRecovered: recoveredEntriesRel.filter(entry => entry.partial === false),
      partialRecovered: recoveredEntriesRel.filter(entry => entry.partial === true),
      stillRejected: stillRejectedFiles.map(toRelPath),
      recoveryNotAttempted: recoveryNotAttemptedFiles.map(toRelPath),
      attemptedRecovery: (semgrep.attemptedRecovery || []).map(toRelPath),
      unrecoveredCount: unparsedUnrecovered.length
    },
    findingCounts: countBy(findings, 'engine'),
    evidenceOutcomes: countBy(findings, 'evidenceOutcome'),
    abstentionBands: countAbstentionBands(findings),
    propertyPacks: countBy(findings, 'propertyPack'),
    findings
  };
  const repoCov = summarizeRepositoryCoverage(repoEntry);
  repoEntry.batchExecution = repoCov.batchExecution;
  repoEntry.parseCoverage = repoCov.parseCoverage;
  repositoryReports.push(repoEntry);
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

const validChildPeaks = [semgrepChildPeakBytes, cppcheckChildPeakBytes].filter(v => v !== null);
const childPeakBytes = validChildPeaks.length > 0 ? Math.max(...validChildPeaks) : null;
const memory = captureMemorySnapshot(childPeakBytes, {
  semgrepBytes: semgrepChildPeakBytes,
  cppcheckBytes: cppcheckChildPeakBytes
});

const totalDiscovered = repositoryReports.reduce((sum, item) => sum + item.discoveredFiles, 0);
const totalEligible = repositoryReports.reduce((sum, item) => sum + item.eligibleFiles, 0);
const totalExcluded = repositoryReports.reduce((sum, item) => sum + item.excludedFiles, 0);
const totalAdmitted = repositoryReports.reduce((sum, item) => sum + item.admittedFiles, 0);
const totalDeferred = repositoryReports.reduce((sum, item) => sum + item.deferredFiles, 0);
const totalScanned = repositoryReports.reduce((sum, item) => sum + item.scannedFiles, 0);
const totalSkipped = repositoryReports.reduce((sum, item) => sum + item.skippedFiles, 0);
const totalErrored = repositoryReports.reduce((sum, item) => sum + item.erroredFiles, 0);
const totalUnscanned = repositoryReports.reduce((sum, item) => sum + item.unscannedFiles, 0);
const wallClockMs = Date.now() - runStartedMs;

const report = {
  schemaVersion: 1,
  generatedAt: new Date().toISOString(),
  startedAt,
  selection: {
    kind: cli.maxFilesExplicit ? 'explicit-large-target-measurement' : 'fixed-seed convenience sample',
    seed: 20260728,
    tuningPolicy: 'No rules, thresholds, or property packs were changed after repository selection.',
    sourceFileCapPerRepository: maxFilesPerRepository,
    defaultSourceFileCapPerRepository: DEFAULT_MAX_FILES_PER_REPOSITORY,
    maxFilesExplicit: cli.maxFilesExplicit,
    batchSize,
    cppcheckJobs: cli.cppcheckJobs,
    ...(frozenTargetManifest ? {
      frozenTarget: {
        probeId: frozenTargetManifest.probeId,
        targetRevision: frozenTargetManifest.targetRevision,
        eligibleSourceCount: frozenTargetManifest.eligibleSourceCount
      }
    } : {}),
    accuracyPolicy: 'Unlabeled findings measure behavior and evidence coverage, not vulnerability precision or recall.'
  },
  tools: toolsInfo,
  summary: {
    repositories: repositoryReports.length,
    sourceFiles: repositoryReports.reduce((sum, item) => sum + item.sourceFiles, 0),
    wallClockMs,
    maxRssBytes: memory.maxRssBytes,
    memoryUnits: memory.units,
    memoryScope: memory.scope,
    memory,
    admission: {
      maxFilesPerRepository,
      discovered: totalDiscovered,
      eligible: totalEligible,
      excluded: totalExcluded,
      admitted: totalAdmitted,
      deferred: totalDeferred,
      truncated: totalDeferred > 0
    },
    files: {
      discovered: totalDiscovered,
      eligible: totalEligible,
      excluded: totalExcluded,
      admitted: totalAdmitted,
      deferred: totalDeferred,
      scanned: totalScanned,
      skipped: totalSkipped,
      errored: totalErrored,
      unscanned: totalUnscanned
    },
    findings: allFindings.length,
    findingsRecovered: allFindings.filter(finding => finding.recovered).length,
    findingsPartialRecovery: allFindings.filter(finding => finding.partialRecovery).length,
    findingsByEngine: countBy(allFindings, 'engine'),
    evidenceOutcomes: countBy(allFindings, 'evidenceOutcome'),
    abstentionBands: countAbstentionBands(allFindings),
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
      sum + item.scannerErrors.semgrep.length + item.scannerErrors.cppcheck.length, 0),
    buildContext: Object.fromEntries(repositoryReports.map(item => [item.repository, item.buildContext]))
  },
  clusters,
  repositories: repositoryReports
};
const summaryCoverage = summarizeScanCoverage(report);
report.summary.batchExecution = summaryCoverage.batchExecution;
report.summary.parseCoverage = summaryCoverage.parseCoverage;

// A scan either measures every file or produces nothing. A partial scan that
// writes a report is indistinguishable from a real one at a glance — the whole
// point of this gate is that a lost batch can never become a number.
const gate = unscannedReport(repositoryReports);
if (!gate.publishable) {
  console.error(`\nSCAN INVALID: ${gate.total} file(s) could not be scanned after retry.\n`);
  for (const item of gate.offenders) {
    console.error(`  ${item.repository}: ${item.unscanned.length} unscanned`);
    for (const entry of item.unscanned.slice(0, 10)) {
      console.error(`    ${entry.file} — ${entry.reason.split('\n')[0].slice(0, 160)}`);
    }
    if (item.unscanned.length > 10) console.error(`    ... and ${item.unscanned.length - 10} more`);
  }
  if (cli.failedOutPath) {
    writeJsonAtomic(cli.failedOutPath, {
      ...report,
      status: 'failed',
      failureReason: `SCAN INVALID: ${gate.total} file(s) could not be scanned after retry.`,
      offenders: gate.offenders
    });
    console.error(`Failed scan receipt written to ${cli.failedOutPath}`);
  }
  console.error('\nNo publishable report written. Re-run when the machine is quiet, or lower --batch-size.');
  process.exitCode = 1;
} else {
  writeJsonAtomic(outputJson, report);
  const markdown = [
    '# External repository scan',
    '',
    `Generated: ${report.generatedAt}`,
    '',
    'This is an unlabeled, convenience or declared-target sample. It measures scanner behavior and decisive evidence coverage, not vulnerability accuracy.',
    '',
    '| Repository | Commit | Discovered | Eligible | Admitted | Scanned | Skipped | Errored | Semgrep | Cppcheck | Interval | Lifetime | Supported | Safety evidenced | Unresolved | Unavailable | Elapsed (ms) | Errors |',
    '|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|',
    ...repositoryReports.map(item =>
      `| ${item.repository} | \`${item.commit.slice(0, 12)}\` | ${item.discoveredFiles} | ${item.eligibleFiles} | ${item.admittedFiles} | ${item.scannedFiles} | ${item.skippedFiles} | ${item.erroredFiles} | ${item.findingCounts.semgrep || 0} | ${item.findingCounts.cppcheck || 0} | ${item.findingCounts['vulsdetector-interval'] || 0} | ${item.findingCounts['vulsdetector-lifetime'] || 0} | ${item.evidenceOutcomes['violation-supported'] || 0} | ${item.evidenceOutcomes['bounded-safety-evidenced'] || 0} | ${item.evidenceOutcomes.unresolved || 0} | ${item.evidenceOutcomes['analysis-unavailable'] || 0} | ${item.wallClockMs} | ${item.scannerErrors.semgrep.length + item.scannerErrors.cppcheck.length} |`
    ),
    '',
    `Total admitted source files: **${report.summary.sourceFiles}** (eligible: **${report.summary.admission.eligible}**, cap: **${maxFilesPerRepository}**)`,
    '',
    `Elapsed wall clock: **${report.summary.wallClockMs} ms**`,
    '',
    `Max RSS memory (${report.summary.memoryUnits}): **${report.summary.maxRssBytes}** (${report.summary.memoryScope})`,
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
}
}

if (require.main === module) {
  main().catch(error => {
    console.error(error);
    if (cli.failedOutPath) {
      try {
        const st = activeFailureState || {};
        const validPeaks = [st.semgrepChildPeakBytes, st.cppcheckChildPeakBytes].filter(v => v !== null && v !== undefined);
        const childPeak = validPeaks.length > 0 ? Math.max(...validPeaks) : null;
        const mem = captureMemorySnapshot(childPeak, {
          semgrepBytes: st.semgrepChildPeakBytes ?? null,
          cppcheckBytes: st.cppcheckChildPeakBytes ?? null
        });
        const repos = st.repositories || [];
        const wallClockMs = st.runStartedMs ? Date.now() - st.runStartedMs : 0;
        const sumField = key => repos.reduce((acc, r) => acc + Number(r[key] || 0), 0);
        const failurePayload = {
          schemaVersion: 1,
          status: 'failed',
          startedAt: st.startedAt || null,
          failedAt: new Date().toISOString(),
          wallClockMs,
          errorCode: error.code || null,
          failureReason: error.message || String(error),
          tools: st.tools || null,
          memory: mem,
          summary: {
            repositories: repos.length,
            wallClockMs,
            maxRssBytes: mem.maxRssBytes,
            memoryUnits: mem.units,
            memoryScope: mem.scope,
            memory: mem,
            files: {
              discovered: sumField('discoveredFiles'),
              eligible: sumField('eligibleFiles'),
              excluded: sumField('excludedFiles'),
              admitted: sumField('admittedFiles'),
              deferred: sumField('deferredFiles'),
              scanned: sumField('scannedFiles'),
              skipped: sumField('skippedFiles'),
              errored: sumField('erroredFiles'),
              unscanned: sumField('unscannedFiles')
            }
          },
          repositories: repos
        };
        const failureCov = summarizeScanCoverage(failurePayload);
        failurePayload.summary.batchExecution = failureCov.batchExecution;
        failurePayload.summary.parseCoverage = failureCov.parseCoverage;
        writeJsonAtomic(cli.failedOutPath, failurePayload);
      } catch {}
    }
    process.exitCode = 1;
  });
}

module.exports = {
  DEFAULT_MAX_FILES_PER_REPOSITORY,
  MAX_FILES_PER_REPOSITORY,
  semgrepFindingsFrom,
  cppcheckSarifFindingsFrom,
  semgrepPathMatches,
  semgrepScannedFile,
  semgrepSkippedFile,
  hasFatalRetryError,
  recoverFile,
  buildExternalAlertInput,
  enrichFinding,
  parseCliArgs,
  resolveRepositories,
  collectRepositorySources,
  captureMemorySnapshot
};
