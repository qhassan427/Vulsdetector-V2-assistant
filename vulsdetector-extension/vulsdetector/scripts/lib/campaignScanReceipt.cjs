'use strict';

const nodePath = require('node:path');

const engines = ['semgrep', 'cppcheck'];
const platforms = new Set(['win32', 'linux', 'darwin', 'aix', 'freebsd', 'openbsd', 'sunos', 'android', 'netbsd', 'haiku', 'cygwin']);
const parserRejections = new Set(['syntax error', 'other syntax error', 'lexical error']);
const count = value => (Number.isSafeInteger(value) && value >= 0 ? value : null);
const total = values => (values.length && values.every(value => value !== null) ? values.reduce((a, b) => a + b, 0) : null);

function parseNotice(value) {
  if (value && typeof value === 'object' && !Array.isArray(value)) return value;
  if (typeof value !== 'string') return null;
  try {
    const data = JSON.parse(value);
    return data && typeof data === 'object' && !Array.isArray(data) ? data : null;
  } catch {
    return null;
  }
}

// Resolve using the producer's path rules. In particular, win32.resolve()
// can consult the replay host for a drive-relative path unless we reject it.
function repositoryFileKey(provenance = {}, source) {
  const { platform, checkoutRoot, scannerCwd } = provenance;
  const windows = platform === 'win32';
  const paths = windows ? nodePath.win32 : nodePath.posix;
  const isAbsolute = value => typeof value === 'string' && paths.isAbsolute(value)
    && (!windows || /^(?:[a-z]:[\\/]|[\\/]{2}[^?./\\][^/\\]*[\\/][^/\\]+)/i.test(value));
  const base = source === 'diagnostic' ? scannerCwd : checkoutRoot;

  return value => {
    if (typeof value !== 'string' || !value.trim() || value.includes('\0')) return null;
    if (!platforms.has(platform) || !isAbsolute(checkoutRoot)) {
      // Recovery inventories are repository-relative by contract. Without a
      // root we can compare those lists, but cannot join scanner paths to them.
      if (source === 'diagnostic' || /^[a-z]:/i.test(value) || value.includes('\\') || paths.isAbsolute(value)) return null;
      const key = paths.normalize(value);
      return key === '.' || key === '..' || key.startsWith('../') ? null : key;
    }
    if (windows && (/^[a-z]:(?![\\/])/i.test(value) || /^[\\/]{2}[?.][\\/]/.test(value))) return null;
    if ((windows && /^[/\\]{2}/.test(value) && !isAbsolute(value)) || (!isAbsolute(value) && !isAbsolute(base))) return null;
    const resolved = isAbsolute(value) ? paths.normalize(value) : paths.resolve(base, value);
    const key = paths.relative(checkoutRoot, resolved);
    if (!key || key === '..' || key.startsWith(`..${paths.sep}`) || paths.isAbsolute(key)) return null;
    return windows ? key.replace(/\\/g, '/').toLowerCase() : key;
  };
}

function uniqueFiles(files, key) {
  if (!Array.isArray(files)) return null;
  const ids = files.map(key);
  return ids.includes(null) ? null : new Set(ids);
}

const difference = (a, b) => new Set([...a].filter(file => !b.has(file)));
const within = (a, b) => [...a].every(file => b.has(file));
const same = (a, b) => a.size === b.size && within(a, b);
const union = (...sets) => new Set(sets.flatMap(set => [...set]));
const size = set => set?.size ?? null;

function analyzeSemgrepRecovery(recovery, inventoryKey) {
  const files = entries => uniqueFiles(entries, entry => inventoryKey(typeof entry === 'string' ? entry : entry?.file));
  const rejected = files(recovery?.initiallyRejected ?? recovery?.unparsed);
  const legacyRejected = files(recovery?.unparsed);
  const recovered = files(recovery?.recovered);
  const attempted = files(recovery?.attemptedRecovery);
  const unrecoveredFiles = count(recovery?.unrecoveredCount);
  const classified = recovery?.recovered;
  const classifiedByFlag = Array.isArray(classified) && classified.every(entry => typeof entry?.partial === 'boolean');
  const clean = recovery?.cleanRecovered !== undefined ? files(recovery.cleanRecovered)
    : classifiedByFlag ? files(classified.filter(entry => !entry.partial)) : null;
  const explicitPartial = Array.isArray(classified) ? classified.filter(entry => entry?.partial === true) : [];
  const partial = recovery?.partialRecovered !== undefined ? files(recovery.partialRecovered)
    : (classifiedByFlag || explicitPartial.length > 0) ? files(explicitPartial) : null;

  let still = files(recovery?.stillRejected);
  let notAttempted = files(recovery?.recoveryNotAttempted);
  if (recovery?.stillRejected === undefined && recovery?.recoveryNotAttempted === undefined) {
    if (rejected && attempted && recovered) {
      still = difference(difference(rejected, recovered), difference(rejected, attempted));
      notAttempted = difference(rejected, attempted);
    } else if (unrecoveredFiles === 0 && rejected && clean && partial) {
      still = notAttempted = new Set();
    }
  }

  let recoveryKnown = false;
  if (rejected && clean && partial && still && notAttempted) {
    const groups = [clean, partial, still, notAttempted];
    const partition = union(...groups);
    const hasResidualDiagnostics = entry => Boolean(entry?.residualDiagnosticKinds?.length);
    recoveryKnown = partition.size === groups.reduce((sum, group) => sum + group.size, 0)
      && same(partition, rejected)
      && (recovery.unparsed === undefined || (legacyRejected && same(legacyRejected, rejected)))
      && (recovery.recovered === undefined || (recovered && same(recovered, union(clean, partial))))
      && (recovery.attemptedRecovery === undefined || (attempted && same(attempted, union(clean, partial, still))))
      && (recovery.unrecoveredCount === undefined || unrecoveredFiles === still.size + notAttempted.size)
      && (recovery.cleanRecovered ?? []).every(entry => entry?.partial !== true && !hasResidualDiagnostics(entry))
      && (recovery.partialRecovered ?? []).every(entry => entry?.partial !== false)
      && (!Array.isArray(classified) || classified.every(entry => {
        if (hasResidualDiagnostics(entry)) return entry.partial !== false && partial.has(inventoryKey(entry.file));
        return typeof entry?.partial !== 'boolean' || (entry.partial ? partial : clean).has(inventoryKey(entry.file));
      }));
  }
  return { rejected, recovered, clean, partial, still, notAttempted, unrecoveredFiles, recoveryKnown: Boolean(recoveryKnown) };
}

function diagnosticKind(notice) {
  const type = Array.isArray(notice?.type) ? notice.type[0] : notice?.type;
  return typeof type === 'string' ? type.toLowerCase() : '';
}

function diagnosticPaths(notice) {
  const spans = [
    ...(Array.isArray(notice?.type) ? notice.type.slice(1).flat(Infinity) : []),
    ...(Array.isArray(notice?.spans) ? notice.spans : [])
  ];
  return [notice?.path, ...spans.map(span => span?.path ?? span?.file)]
    .filter(value => value !== undefined && value !== null && value !== '');
}

function semgrepCoverage(repository, notices, execution) {
  const provenance = repository.pathProvenance ?? {};
  const inventoryKey = repositoryFileKey(provenance, 'inventory');
  const noticeKey = repositoryFileKey(provenance, 'diagnostic');
  const admitted = uniqueFiles(repository.admittedPaths, inventoryKey);
  const { admittedFiles, completedFiles } = execution;
  const recovery = analyzeSemgrepRecovery(repository.parseRecovery, inventoryKey);
  const partialPaths = new Set();
  const timedOutPaths = new Set();
  let unattributedNotices = 0;
  let rawPartialParsingNotices = 0;
  let missingPartialPath = false;

  for (const notice of notices ?? []) {
    const kind = diagnosticKind(notice);
    if (kind === 'partialparsing') rawPartialParsingNotices++;
    const keys = diagnosticPaths(notice).map(noticeKey);
    const validKeys = keys.filter(key => key !== null && (!admitted || admitted.has(key)));
    const allPathsKnown = validKeys.length > 0 && validKeys.length === keys.length;
    if (kind === 'partialparsing') {
      for (const key of validKeys) partialPaths.add(key);
      if (!allPathsKnown) missingPartialPath = true;
    }
    const ruleTimeout = kind === 'timeout' && typeof notice?.rule_id === 'string' && Boolean(notice.rule_id.trim());
    if (ruleTimeout && allPathsKnown) {
      for (const key of validKeys) timedOutPaths.add(key);
    }
    const accountedRejection = parserRejections.has(kind)
      && validKeys.every(key => recovery.rejected?.has(key));
    if (!allPathsKnown || (kind !== 'partialparsing' && !accountedRejection && !ruleTimeout)) {
      // A fatal, unrecognized, or unaccounted parser notice cannot certify
      // clean parsing. A recognized rejection must be in the recovery ledger.
      unattributedNotices++;
    }
  }

  const partialOnly = recovery.rejected ? difference(partialPaths, recovery.rejected) : null;
  const inventoryKnown = admittedFiles !== null && (repository.admittedPaths === undefined
    || (Array.isArray(repository.admittedPaths) && admitted?.size === admittedFiles && admitted.size === repository.admittedPaths.length));
  const originallyIncomplete = union(recovery.rejected ?? new Set(), partialPaths);
  const observed = union(originallyIncomplete, timedOutPaths);
  const partitionValid = inventoryKnown && recovery.recoveryKnown
    && (!admitted || within(observed, admitted)) && observed.size <= admittedFiles;
  const incomplete = partitionValid ? union(partialOnly, recovery.partial, recovery.still, recovery.notAttempted) : new Set();
  const canCountKnownClean = partitionValid && completedFiles === admittedFiles && notices !== null && unattributedNotices === 0;
  // An attributed rule timeout leaves only that file uncertain. A file with
  // independently established incomplete parsing stays in the incomplete group.
  const clean = canCountKnownClean ? admittedFiles - union(incomplete, timedOutPaths).size : 0;
  const unknown = admittedFiles === null ? null : admittedFiles - clean - incomplete.size;
  const exact = canCountKnownClean && unknown === 0;
  const partialPathsKnown = notices !== null && notices.every(Boolean) && !missingPartialPath;

  return {
    rejectedFiles: size(recovery.rejected),
    recoveredFiles: size(recovery.recovered),
    cleanRecoveredFiles: size(recovery.clean),
    partialRecoveredFiles: size(recovery.partial),
    stillRejectedFiles: size(recovery.still),
    recoveryNotAttemptedFiles: size(recovery.notAttempted),
    unrecoveredFiles: recovery.unrecoveredFiles,
    partialParseOnlyFiles: partialPathsKnown ? size(partialOnly) : null,
    partialParseFiles: partialPathsKnown ? partialPaths.size : null,
    historicalCoverageUnknown: !exact,
    recoveryKnown: recovery.recoveryKnown,
    rawPartialParseNoticeCount: notices !== null && notices.every(Boolean) ? rawPartialParsingNotices : null,
    unattributedNotices: notices !== null ? unattributedNotices : null,
    rawCleanFiles: exact ? admittedFiles - originallyIncomplete.size : null,
    cleanCompleteParseFiles: exact ? clean : null,
    incompleteParseFiles: exact ? incomplete.size : null,
    knownCleanParseFiles: admittedFiles === null ? null : clean,
    knownIncompleteParseFiles: admittedFiles === null ? null : incomplete.size,
    unknownParseFiles: unknown
  };
}

function engineSummary(repository, engine, activeStage) {
  const raw = repository.scannerErrors?.[engine];
  const notices = Array.isArray(raw) ? raw.map(parseNotice) : null;
  const allNoticesParsed = Boolean(notices && notices.every(Boolean));
  const notStarted = activeStage === 'discovered' || (engine === 'cppcheck' && activeStage?.startsWith('semgrep'));

  const admittedFiles = count(repository.admittedFiles ?? repository.sourceFiles);
  const unscannedFiles = count(repository.unscannedByEngine?.[engine]);
  const notAttemptedFiles = count(repository.notAttemptedByEngine?.[engine]) ?? (notStarted ? admittedFiles : null);
  const completedFiles = admittedFiles !== null && unscannedFiles !== null && notAttemptedFiles !== null
    && unscannedFiles + notAttemptedFiles <= admittedFiles
    ? admittedFiles - unscannedFiles - notAttemptedFiles
    : null;
  const recovery = engine === 'semgrep' ? semgrepCoverage(repository, notices, { admittedFiles, completedFiles }) : {};
  const diagnosticKey = repositoryFileKey(repository.pathProvenance ?? {}, 'diagnostic');
  const pathsByNotice = notices?.map(diagnosticPaths);
  const rawDiagnosticPaths = pathsByNotice?.every(paths => paths.length) ? uniqueFiles(pathsByNotice.flat(), diagnosticKey) : null;

  return {
    engine,
    diagnosticCount: notices?.length ?? null,
    diagnosticFiles: size(rawDiagnosticPaths),
    partialParseFiles: null,
    rawPartialParseNoticeCount: null,
    rejectedFiles: null,
    recoveredFiles: null,
    cleanRecoveredFiles: null,
    partialRecoveredFiles: null,
    stillRejectedFiles: null,
    recoveryNotAttemptedFiles: null,
    partialParseOnlyFiles: null,
    unrecoveredFiles: null,
    historicalCoverageUnknown: false,
    allNoticesParsed,
    recoveryKnown: false,
    ...recovery,
    admittedFiles,
    completedFiles,
    unscannedFiles,
    notAttemptedFiles
  };
}

function summarizeRepositoryCoverage(repository, stageOverride = null) {
  const stage = stageOverride ?? (typeof repository?.progress?.stage === 'string' ? repository.progress.stage : null);
  const semgrep = engineSummary(repository, 'semgrep', stage);
  const cppcheck = engineSummary(repository, 'cppcheck', stage);

  const discoveredFiles = count(repository.discoveredFiles);
  const eligibleFiles = count(repository.eligibleFiles);
  const excludedFiles = count(repository.excludedFiles);
  const admittedFiles = count(repository.admittedFiles ?? repository.sourceFiles);
  const deferredFiles = count(repository.deferredFiles);
  const inventoryKey = repositoryFileKey(repository.pathProvenance ?? {}, 'inventory');
  const batchUnscannedFiles = count(repository.unscannedFiles) ??
    size(uniqueFiles(repository.unscanned, entry => inventoryKey(entry?.file)));
  const batchErroredFiles = count(repository.erroredFiles);
  const batchScannedFiles = count(repository.scannedFiles);

  return {
    repository: repository.repository,
    stage,
    admittedFiles,
    unscannedFiles: batchUnscannedFiles,
    engines: [semgrep, cppcheck],
    batchExecution: {
      discoveredFiles,
      eligibleFiles,
      excludedFiles,
      admittedFiles,
      deferredFiles,
      scannedFiles: batchScannedFiles,
      unscannedFiles: batchUnscannedFiles,
      erroredFiles: batchErroredFiles,
      byEngine: {
        semgrep: {
          admittedFiles: semgrep.admittedFiles,
          completedFiles: semgrep.completedFiles,
          unscannedFiles: semgrep.unscannedFiles,
          notAttemptedFiles: semgrep.notAttemptedFiles
        },
        cppcheck: {
          admittedFiles: cppcheck.admittedFiles,
          completedFiles: cppcheck.completedFiles,
          unscannedFiles: cppcheck.unscannedFiles,
          notAttemptedFiles: cppcheck.notAttemptedFiles
        }
      }
    },
    parseCoverage: {
      rawDiagnostics: {
        totalNotices: semgrep.diagnosticCount !== null && cppcheck.diagnosticCount !== null
          ? semgrep.diagnosticCount + cppcheck.diagnosticCount
          : null,
        semgrepNotices: semgrep.diagnosticCount,
        semgrepPartialParsingNotices: semgrep.rawPartialParseNoticeCount,
        cppcheckNotices: cppcheck.diagnosticCount
      },
      initiallyRejectedFiles: semgrep.rejectedFiles,
      cleanRecoveredFiles: semgrep.cleanRecoveredFiles,
      partialRecoveredFiles: semgrep.partialRecoveredFiles,
      stillRejectedFiles: semgrep.stillRejectedFiles,
      recoveryNotAttemptedFiles: semgrep.recoveryNotAttemptedFiles,
      partialParseOnlyFiles: semgrep.partialParseOnlyFiles,
      rawCleanFiles: semgrep.rawCleanFiles,
      cleanCompleteParseFiles: semgrep.cleanCompleteParseFiles,
      incompleteParseFiles: semgrep.incompleteParseFiles,
      knownCleanParseFiles: semgrep.knownCleanParseFiles,
      knownIncompleteParseFiles: semgrep.knownIncompleteParseFiles,
      unknownParseFiles: semgrep.unknownParseFiles,
      unattributedSemgrepNotices: semgrep.unattributedNotices,
      legacyRecoveredFiles: semgrep.recoveredFiles,
      unrecoveredFiles: semgrep.unrecoveredFiles,
      rawPartialParseFiles: semgrep.partialParseFiles,
      historicalCoverageUnknown: semgrep.historicalCoverageUnknown
    }
  };
}

function summarizeScanCoverage(report) {
  const repositories = (Array.isArray(report?.repositories) ? report.repositories : [])
    .filter(repository => typeof repository?.repository === 'string')
    .map(repository => summarizeRepositoryCoverage(repository));

  const pickSemgrep = fn => repositories.map(repo => fn(repo.parseCoverage, repo.engines[0]));
  const pickBatch = fn => repositories.map(repo => fn(repo.batchExecution));

  const semgrepNotices = total(pickSemgrep(p => p.rawDiagnostics.semgrepNotices));
  const cppcheckNotices = total(pickSemgrep(p => p.rawDiagnostics.cppcheckNotices));
  const admittedByRepository = total(pickBatch(b => b.admittedFiles));
  const admittedFiles = count(report?.summary?.files?.admitted) ?? admittedByRepository;
  const cohortKnown = admittedByRepository !== null && admittedFiles === admittedByRepository;

  return {
    schemaVersion: 1,
    batchExecution: {
      discoveredFiles: count(report?.summary?.files?.discovered) ?? total(pickBatch(b => b.discoveredFiles)),
      eligibleFiles: count(report?.summary?.files?.eligible) ?? total(pickBatch(b => b.eligibleFiles)),
      excludedFiles: count(report?.summary?.files?.excluded) ?? total(pickBatch(b => b.excludedFiles)),
      admittedFiles,
      deferredFiles: count(report?.summary?.files?.deferred) ?? total(pickBatch(b => b.deferredFiles)),
      scannedFiles: count(report?.summary?.files?.scanned) ?? total(pickBatch(b => b.scannedFiles)),
      unscannedFiles: count(report?.summary?.files?.unscanned) ?? total(pickBatch(b => b.unscannedFiles)),
      erroredFiles: count(report?.summary?.files?.errored) ?? total(pickBatch(b => b.erroredFiles)),
      byEngine: {
        semgrep: {
          admittedFiles: total(pickBatch(b => b.byEngine.semgrep.admittedFiles)),
          completedFiles: total(pickBatch(b => b.byEngine.semgrep.completedFiles)),
          unscannedFiles: total(pickBatch(b => b.byEngine.semgrep.unscannedFiles)),
          notAttemptedFiles: total(pickBatch(b => b.byEngine.semgrep.notAttemptedFiles))
        },
        cppcheck: {
          admittedFiles: total(pickBatch(b => b.byEngine.cppcheck.admittedFiles)),
          completedFiles: total(pickBatch(b => b.byEngine.cppcheck.completedFiles)),
          unscannedFiles: total(pickBatch(b => b.byEngine.cppcheck.unscannedFiles)),
          notAttemptedFiles: total(pickBatch(b => b.byEngine.cppcheck.notAttemptedFiles))
        }
      }
    },
    parseCoverage: {
      rawDiagnostics: {
        totalNotices: count(report?.summary?.scannerErrors) ??
          (semgrepNotices !== null && cppcheckNotices !== null ? semgrepNotices + cppcheckNotices : null),
        semgrepNotices,
        semgrepPartialParsingNotices: total(pickSemgrep(p => p.rawDiagnostics.semgrepPartialParsingNotices)),
        cppcheckNotices
      },
      initiallyRejectedFiles: total(pickSemgrep(p => p.initiallyRejectedFiles)),
      cleanRecoveredFiles: total(pickSemgrep(p => p.cleanRecoveredFiles)),
      partialRecoveredFiles: total(pickSemgrep(p => p.partialRecoveredFiles)),
      stillRejectedFiles: total(pickSemgrep(p => p.stillRejectedFiles)),
      recoveryNotAttemptedFiles: total(pickSemgrep(p => p.recoveryNotAttemptedFiles)),
      partialParseOnlyFiles: total(pickSemgrep(p => p.partialParseOnlyFiles)),
      rawCleanFiles: cohortKnown ? total(pickSemgrep(p => p.rawCleanFiles)) : null,
      cleanCompleteParseFiles: cohortKnown ? total(pickSemgrep(p => p.cleanCompleteParseFiles)) : null,
      incompleteParseFiles: cohortKnown ? total(pickSemgrep(p => p.incompleteParseFiles)) : null,
      knownCleanParseFiles: cohortKnown ? total(pickSemgrep(p => p.knownCleanParseFiles)) : null,
      knownIncompleteParseFiles: cohortKnown ? total(pickSemgrep(p => p.knownIncompleteParseFiles)) : null,
      unknownParseFiles: cohortKnown ? total(pickSemgrep(p => p.unknownParseFiles)) : null,
      unattributedSemgrepNotices: total(pickSemgrep(p => p.unattributedSemgrepNotices)),
      legacyRecoveredFiles: total(pickSemgrep(p => p.legacyRecoveredFiles)),
      unrecoveredFiles: total(pickSemgrep(p => p.unrecoveredFiles)),
      rawPartialParseFiles: total(pickSemgrep(p => p.rawPartialParseFiles)),
      historicalCoverageUnknown: !cohortKnown || repositories.some(r => r.parseCoverage.historicalCoverageUnknown)
    },
    repositories
  };
}

function summarizeScanFailure({ step, code, artifact, report }) {
  const coverage = summarizeScanCoverage(report);
  const repositories = coverage.repositories;
  const active = repositories.findLast(repository => repository.stage !== null);
  const failedEngine = report?.errorCode === 'SCAN_TIMEOUT' && typeof report.failureReason === 'string'
    ? engines.find(engine => active?.stage.startsWith(engine) && report.failureReason.includes(engine)) ?? null
    : null;
  const diagnosticCounts = repositories.flatMap(repository => repository.engines.map(engine => engine.diagnosticCount));
  const diagnosticFilesCounts = repositories.flatMap(repository => repository.engines.map(engine => engine.diagnosticFiles));

  return {
    step,
    code,
    artifact,
    producerErrorCode: typeof report?.errorCode === 'string' ? report.errorCode : null,
    failedRepository: failedEngine ? active.repository : null,
    failedEngine,
    totals: {
      diagnostics: count(report?.summary?.scannerErrors) ?? total(diagnosticCounts),
      diagnosticFiles: total(diagnosticFilesCounts),
      admittedFiles: coverage.batchExecution.admittedFiles,
      unscannedFiles: coverage.batchExecution.unscannedFiles
    },
    batchExecution: coverage.batchExecution,
    parseCoverage: coverage.parseCoverage,
    repositories: repositories.map(repo => ({
      repository: repo.repository,
      stage: repo.stage,
      admittedFiles: repo.admittedFiles,
      unscannedFiles: repo.unscannedFiles,
      engines: repo.engines,
      batchExecution: repo.batchExecution,
      parseCoverage: repo.parseCoverage
    }))
  };
}

module.exports = {
  parseNotice,
  engineSummary,
  summarizeRepositoryCoverage,
  summarizeScanCoverage,
  summarizeScanFailure
};
