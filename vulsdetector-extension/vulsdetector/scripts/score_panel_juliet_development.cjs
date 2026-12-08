'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { fileURLToPath } = require('node:url');
const { sha256Hex, writeJsonAtomic } = require('./lib/probeRecord.cjs');
const {
  loadProductModules, buildCanonicalAlertInputs, buildWorkspaceContexts,
  runRawScannerPriorityArm, runCurrentVulsDetectorArm
} = require('./score_panel_evaluation.cjs');
const { summarize } = require('./score_published_benchmark.cjs');

const CUTOFFS = [5, 10, 25];
const DATA_MODEL = 'unknown';
const COHORT_SHA = 'be6b76dc01508c3a788773488def208c208c201881180dc2b2801ded9d7865d6';
const normalizeCwes = value => [...new Set(
  [...JSON.stringify(value ?? '').matchAll(/CWE[-_\s:]*(\d+)/gi)].map(match => `CWE-${match[1]}`)
)];

function disposition(file, item, compatible) {
  if (!file) return 'outsidePrimary';
  const { startLine, endLine, reportedCwes } = item;
  if (!Number.isInteger(startLine) || !Number.isInteger(endLine) || startLine < 1 ||
      endLine < startLine || endLine > file.lines) return 'invalidRange';
  if (!compatible.some(cwe => reportedCwes.includes(cwe))) return 'incompatibleCwe';
  const positive = file.positive && startLine <= file.positive.endLine && endLine >= file.positive.startLine;
  const safe = file.safeRegions.some(span => startLine >= span.startLine && endLine <= span.endLine);
  if (positive) return 'true';
  return safe ? 'false' : 'unlabeledRegion';
}

function semgrepAlerts(doc) {
  return doc.results.map(item => ({
    engine: 'semgrep',
    scannerPath: item.path,
    ruleId: item.check_id,
    reportedCwes: normalizeCwes(item.extra?.metadata?.cwe ?? item.check_id),
    startLine: item.start?.line,
    endLine: item.end?.line,
    severity: item.extra?.severity,
    message: item.extra?.message ?? ''
  }));
}

function cppcheckAlerts(doc) {
  return doc.runs.flatMap(run => {
    const rules = new Map((run.tool?.driver?.rules ?? []).map(rule => [rule.id, rule]));
    return (run.results ?? []).map(item => {
      const site = item.locations?.at(-1)?.physicalLocation;
      const rule = rules.get(item.ruleId ?? run.tool?.driver?.rules?.[item.ruleIndex]?.id);
      return {
        engine: 'cppcheck',
        scannerPath: site?.artifactLocation?.uri,
        ruleId: item.ruleId ?? rule?.id,
        reportedCwes: normalizeCwes([rule?.properties?.cwe, rule?.properties?.tags]),
        startLine: site?.region?.startLine,
        endLine: site?.region?.endLine ?? site?.region?.startLine,
        severity: item.level,
        message: item.message?.text ?? ''
      };
    });
  });
}

function relativeFile(root, value) {
  if (typeof value !== 'string') return null;
  const decoded = value.startsWith('file:') ? fileURLToPath(value) : decodeURIComponent(value);
  const candidate = path.relative(root, path.resolve(root, decoded)).replace(/\\/g, '/');
  return candidate.startsWith('src/') ? candidate : null;
}

function readScan(root, receipt, engine) {
  const input = receipt.scans[engine];
  const stdout = fs.readFileSync(path.join(root, engine + '.stdout'));
  const stderr = fs.readFileSync(path.join(root, engine + '.stderr'));
  if (input.exit !== 0 || sha256Hex(stdout) !== input.stdoutSha256 || sha256Hex(stderr) !== input.stderrSha256) {
    throw new Error(`Unsuccessful or changed scanner receipt: ${engine}.`);
  }
  return JSON.parse(engine === 'cppcheck' && !stdout.toString().trim() ? stderr : stdout);
}

function detection(rows, cases) {
  const detected = new Set(rows.filter(row => row.status === 'true').map(row => row.caseId));
  const positive = rows.filter(row => row.status === 'true').length;
  const falsePositive = rows.filter(row => row.status === 'false').length;
  const scored = positive + falsePositive;
  const byCwe = {};
  for (const cwe of [...new Set(cases.map(row => row.cwe))].sort()) {
    const subset = cases.filter(row => row.cwe === cwe);
    byCwe[cwe] = { detected: subset.filter(row => detected.has(row.caseId)).length, total: subset.length };
  }
  return {
    alerts: rows.length,
    statuses: Object.fromEntries([...new Set(rows.map(row => row.status))].sort().map(
      key => [key, rows.filter(row => row.status === key).length]
    )),
    positiveRegionRecall: { numerator: detected.size, denominator: cases.length },
    judgedAlertPrecision: { numerator: positive, denominator: scored, rate: scored ? positive / scored : null },
    byCwe
  };
}

function run(root, lockPath) {
  const labelsBytes = fs.readFileSync(path.join(root, 'labels.json'));
  const labelDoc = JSON.parse(labelsBytes);
  const receiptBytes = fs.readFileSync(path.join(root, 'scanner-receipt.json'));
  const receipt = JSON.parse(receiptBytes);
  if (lockPath) {
    const lockBytes = fs.readFileSync(lockPath);
    const lock = JSON.parse(lockBytes);
    const holdout = receipt.heldOut;
    if (holdout?.lockSha256 !== sha256Hex(lockBytes) || lock.cohortSha256 !== COHORT_SHA ||
        !Object.hasOwn(lock.rules, holdout.variant) || receipt.rulesSha256 !== lock.rules[holdout.variant] ||
        Object.keys(lock.scanners).some(name => lock.scanners[name] !== receipt.scans[name]?.version)) {
      throw new Error('Held-out scan receipt differs from the implementation lock.');
    }
  }
  if (labelDoc.split !== (lockPath ? 'heldOut' : 'development') || labelDoc.cohortSha256 !== COHORT_SHA ||
      receipt.labelSha256BeforeScan !== sha256Hex(labelsBytes) ||
      receipt.targetListSha256 !== sha256Hex(fs.readFileSync(path.join(root, 'targets.txt')))) {
    throw new Error(`Expected the frozen ${lockPath ? 'held-out' : 'development'} labels recorded before scanning.`);
  }
  const cases = new Map(labelDoc.cases.map(row => [row.caseId, row]));
  const workspace = {};
  for (const [file, info] of Object.entries(labelDoc.files)) {
    if (relativeFile(root, file) !== file || !cases.has(info.caseId)) throw new Error('Invalid development source path.');
    const raw = fs.readFileSync(path.join(root, file));
    if (sha256Hex(raw) !== info.sha256) throw new Error(`Changed development source: ${file}`);
    const repo = `juliet/case-${info.caseId}`;
    workspace[repo] ??= {};
    workspace[repo][file] = raw.toString('utf8');
  }

  const semgrep = readScan(root, receipt, 'semgrep');
  const cppcheck = readScan(root, receipt, 'cppcheck');
  const alerts = [];
  const truth = new Map();
  const rows = [];
  for (const item of [...semgrepAlerts(semgrep), ...cppcheckAlerts(cppcheck)]) {
    const file = relativeFile(root, item.scannerPath);
    const source = Object.hasOwn(labelDoc.files, file) ? labelDoc.files[file] : null;
    const info = source ? cases.get(source.caseId) : null;
    const compatible = info?.compatible ?? [];
    const status = disposition(source, item, compatible);
    const id = `JUL-${rows.length + 1}`;
    rows.push({ id, engine: item.engine, ruleId: item.ruleId, file, caseId: source?.caseId ?? null,
      reportedCwes: item.reportedCwes, startLine: item.startLine, endLine: item.endLine, status });
    if (['outsidePrimary', 'invalidRange', 'incompatibleCwe'].includes(status)) continue;
    const { scannerPath, reportedCwes, ...input } = item;
    alerts.push({ ...input, id, file, repository: `juliet/case-${source.caseId}`,
      cwe: item.reportedCwes.find(cwe => compatible.includes(cwe)) });
    if (status === 'true' || status === 'false') truth.set(id, status);
  }

  const mods = loadProductModules();
  const { byRepoSources, contextByRepo } = buildWorkspaceContexts(alerts, workspace, mods);
  const prepared = buildCanonicalAlertInputs(alerts, byRepoSources, mods, true);
  const raw = runRawScannerPriorityArm(alerts, mods);
  const current = runCurrentVulsDetectorArm(prepared, contextByRepo, mods, DATA_MODEL);
  const contextOff = runCurrentVulsDetectorArm(prepared, new Map(), mods, DATA_MODEL);
  const sameIds = JSON.stringify(alerts.map(item => item.id).sort());
  for (const arm of [raw, current, contextOff]) {
    if (JSON.stringify(arm.map(item => item.id).sort()) !== sameIds) throw new Error('Mismatched ranking cohort.');
  }
  const scanned = new Set((semgrep.paths?.scanned ?? []).map(value => relativeFile(root, value)));
  const semgrepMissing = Object.keys(labelDoc.files).filter(file => !scanned.has(file));
  const semgrepDiagnostics = semgrep.errors?.length ?? 0;
  const cppcheckNotifications = cppcheck.runs.reduce((count, run) => count +
    (run.invocations ?? []).reduce((n, i) => n + (i.toolExecutionNotifications?.length ?? 0) +
      (i.executionSuccessful === false ? 1 : 0), 0), 0);
  const cppcheckParseAlerts = rows.filter(row => row.engine === 'cppcheck' &&
    /^(syntaxError|internalError|preprocessorErrorDirective)$/.test(row.ruleId)).length;
  const allCases = [...cases.values()];
  const rawScore = summarize(raw, truth, CUTOFFS);
  const currentScore = summarize(current, truth, CUTOFFS);
  const contextOffScore = summarize(contextOff, truth, CUTOFFS);
  const withUnjudgedCounts = score => {
    for (const cutoff of Object.values(score.topK)) {
      cutoff.unjudged = cutoff.observedK - cutoff.determinate - cutoff.dependent;
    }
    return score;
  };
  return {
    schemaVersion: 1, split: labelDoc.split, labelProvenance: 'published_juliet', humanReviewCompleted: false,
    ...(lockPath ? { heldOut: receipt.heldOut } : {}),
    cohortSha256: COHORT_SHA, labelsSha256: sha256Hex(labelsBytes), scannerReceiptSha256: sha256Hex(receiptBytes),
    input: { cases: cases.size, files: Object.keys(labelDoc.files).length,
      safeRegions: Object.values(labelDoc.files).reduce((n, item) => n + item.safeRegions.length, 0), dataModel: DATA_MODEL },
    coverage: { semgrepMissing, semgrepDiagnostics, cppcheckNotifications, cppcheckParseAlerts,
      provisional: Boolean(semgrepMissing.length || semgrepDiagnostics || cppcheckNotifications || cppcheckParseAlerts) },
    detection: {
      semgrep: detection(rows.filter(row => row.engine === 'semgrep'), allCases),
      cppcheck: detection(rows.filter(row => row.engine === 'cppcheck'), allCases),
      union: detection(rows, allCases)
    },
    arms: {
      rawPriority: { rankedIds: rawScore.rankedIds, topK: withUnjudgedCounts(rawScore).topK },
      current: withUnjudgedCounts(currentScore), contextOff: withUnjudgedCounts(contextOffScore)
    },
    rows,
    predictionSha256: sha256Hex(JSON.stringify({ raw, current, contextOff }))
  };
}

if (require.main === module) {
  try {
    if (![3, 4].includes(process.argv.length)) {
      throw new Error('Usage: score_panel_juliet_development.cjs EVIDENCE_DIRECTORY [HELD_OUT_LOCK]');
    }
    const root = path.resolve(process.argv[2]);
    writeJsonAtomic(path.join(root, 'baseline.json'), run(root, process.argv[3]));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}

module.exports = { disposition };
