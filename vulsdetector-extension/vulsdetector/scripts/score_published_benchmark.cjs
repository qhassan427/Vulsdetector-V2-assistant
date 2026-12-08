'use strict';

const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { sha256Hex, writeJsonAtomic } = require('./lib/probeRecord.cjs');
const {
  loadProductModules, buildCanonicalAlertInputs, buildWorkspaceContexts,
  runCurrentVulsDetectorArm, summarizeArmMetrics
} = require('./score_panel_evaluation.cjs');

const SCHEMA = 1;
const LABELS = new Map([
  ['true', 'true_alert'], ['false', 'false_alarm'], ['dependent', 'insufficient_evidence']
]);
const sourceExtension = /\.(?:c|cc|cpp|cxx|h|hh|hpp|hxx|inl)$/i;
const binaryKind = ['true', 'false'];
const text = value => typeof value === 'string' && Boolean(value.trim());
const record = value => Boolean(value && typeof value === 'object' && !Array.isArray(value));
const shaJson = value => sha256Hex(JSON.stringify(value));
const countBy = (rows, key) => {
  const counts = new Map();
  for (const row of rows) counts.set(row[key], (counts.get(row[key]) ?? 0) + 1);
  return Object.fromEntries(counts);
};
const parseJson = bytes => JSON.parse(bytes.toString('utf8'));

function portablePath(value) {
  return text(value) && !/[\\:\x00-\x1f]/.test(value)
    && value.split('/').every(part => part !== '' && part !== '..' && part !== '.');
}

function readConfig(bytes) {
  const config = parseJson(bytes);
  if (!record(config) || config.schemaVersion !== SCHEMA || !text(config.benchmark) || !text(config.publisher)
    || typeof config.revision !== 'string' || !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(config.revision)
    || (config.sourcePrefix !== '' && !portablePath(config.sourcePrefix))
    || !record(config.ruleMap) || !['LP64', 'LLP64', 'ILP32', 'unknown'].includes(config.dataModel)
    || !Array.isArray(config.kCutoffs) || !config.kCutoffs.length
    || new Set(config.kCutoffs).size !== config.kCutoffs.length
    || !config.kCutoffs.every(k => Number.isSafeInteger(k) && k > 0)) {
    throw new Error('Invalid benchmark config, settings, or pinned source revision.');
  }
  for (const map of Object.values(config.ruleMap)) {
    if (!record(map) || Object.values(map).some(cwe => !/^CWE-[1-9]\d*$/.test(cwe))) {
      throw new Error('Invalid tool/rule to CWE mapping.');
    }
  }
  if (config.expectedLabelSha256 !== undefined && !/^[a-f0-9]{64}$/.test(config.expectedLabelSha256)) {
    throw new Error('Invalid expected publisher label digest.');
  }
  return config;
}

function projectLabelRows(bytes) {
  const rows = parseJson(bytes);
  if (!Array.isArray(rows) || !rows.length) throw new Error('Expected a nonempty publisher alert array.');
  const labels = new Map();
  const alerts = [];
  for (const row of rows) {
    if (!record(row) || !text(row.Alert_ID) || !portablePath(row.File) || !text(row.Tool)
      || !text(row.RuleID) || !Number.isSafeInteger(row.Line) || row.Line < 1 || !LABELS.has(row.Verdict)) {
      throw new Error('Invalid publisher label or alert identity.');
    }
    if (labels.has(row.Alert_ID)) throw new Error(`Duplicate publisher ID: ${row.Alert_ID}`);
    labels.set(row.Alert_ID, row.Verdict);
    alerts.push({ id: row.Alert_ID, file: row.File, startLine: row.Line, endLine: row.Line,
      engine: row.Tool, ruleId: row.RuleID });
  }
  alerts.sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
  return { alerts, labels };
}

function gitSources(repo, { revision, sourcePrefix }) {
  const git = (...args) => execFileSync('git', ['--no-replace-objects', ...args], {
    cwd: repo, maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe']
  });
  try {
    if (git('rev-parse', '--verify', `${revision}^{commit}`).toString().trim() !== revision) {
      throw new Error('Expected a full commit ID.');
    }
  } catch {
    throw new Error('Pinned source revision is unavailable or does not identify a commit.');
  }
  const prefix = sourcePrefix ? `${sourcePrefix}/` : '';
  const tree = git('ls-tree', '-r', '-z', revision, '--', ...(sourcePrefix ? [`:(literal)${sourcePrefix}`] : []));
  const sources = new Map();
  const files = [];
  for (const entry of tree.toString('utf8').split('\0').filter(Boolean)) {
    const boundary = entry.indexOf('\t');
    const [mode, type, oid] = entry.slice(0, boundary).split(' ');
    const fullPath = entry.slice(boundary + 1);
    const file = fullPath.slice(prefix.length);
    if (type !== 'blob' || !/^100(?:644|755)$/.test(mode) || !fullPath.startsWith(prefix)
      || !portablePath(file) || !sourceExtension.test(file)) continue;
    const bytes = git('cat-file', 'blob', oid);
    files.push({ file, sha256: sha256Hex(bytes) });
    sources.set(file, bytes.toString('utf8'));
  }
  if (!files.length) throw new Error('Pinned source revision contains no eligible files at the configured prefix.');
  return { files, sources };
}

function fingerprintEvaluator() {
  const project = path.join(__dirname, '..');
  const out = path.join(project, 'out');
  const scripts = [__filename, require.resolve('./score_panel_evaluation.cjs')];
  const modules = fs.readdirSync(out, { recursive: true })
    .filter(file => file.endsWith('.js') && fs.statSync(path.join(out, file)).isFile())
    .map(file => path.join(out, file));
  const hashes = [...scripts, ...modules].map(file => {
    const bytes = fs.readFileSync(file, 'utf8').replace(/\r\n/g, '\n');
    return [path.relative(project, file).replace(/\\/g, '/'), sha256Hex(bytes)];
  }).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0);
  return shaJson(hashes);
}

function sourceDisposition(alert, sources) {
  const source = sources.get(alert.file);
  if (source === undefined) return 'missing_source';
  const lines = source.replace(/\r?\n$/, '').split(/\r?\n/);
  return alert.startLine > lines.length || !source.length ? 'invalid_location' : 'matched';
}

function predict(alerts, sources, config) {
  const mods = loadProductModules();
  const dispositions = [];
  const ready = [];
  for (const alert of alerts) {
    const location = sourceDisposition(alert, sources);
    const map = Object.hasOwn(config.ruleMap, alert.engine) ? config.ruleMap[alert.engine] : {};
    const cwe = Object.hasOwn(map, alert.ruleId) ? map[alert.ruleId] : null;
    const propertyPack = cwe
      ? mods.evidenceContract.classifyPropertyPack({ cwe, ruleId: alert.ruleId })
      : 'unsupported';
    const disposition = location !== 'matched' ? location : propertyPack === 'unsupported' ? 'unsupported' : 'eligible';
    dispositions.push({ ...alert, cwe, propertyPack, disposition });
    if (disposition === 'eligible') ready.push({ ...alert, cwe, propertyPack, repository: 'published/benchmark' });
  }
  const { byRepoSources, contextByRepo } = buildWorkspaceContexts(
    ready, { 'published/benchmark': Object.fromEntries(sources) }, mods);
  const prepared = buildCanonicalAlertInputs(ready, byRepoSources, mods, true);
  return {
    dispositions,
    current: runCurrentVulsDetectorArm(prepared, contextByRepo, mods, config.dataModel),
    contextOff: runCurrentVulsDetectorArm(prepared, new Map(), mods, config.dataModel)
  };
}

function summarize(predictions, labels, cutoffs) {
  const translated = new Map([...labels].map(([id, verdict]) => [id, { label: LABELS.get(verdict) }]));
  const { counts, rates, rankedIds, topKByAlert } = summarizeArmMetrics(predictions, translated, cutoffs);
  const fraction = (numerator, denominator, rate) => ({ numerator, denominator, rate });
  return {
    rankedIds,
    dependent: counts.humanInsufficientEvidence,
    binary: {
      eligible: counts.determinateHumanLabels,
      decisiveCoverage: fraction(counts.decisiveOnDeterminate, counts.determinateHumanLabels,
        rates.decisiveCoverageAmongDeterminate),
      judgedDecisivePrecision: fraction(counts.violationTP + counts.safetyTN, counts.decisiveOnDeterminate,
        rates.precisionAmongDecisive),
      unsafeRefutations: counts.unsafeRefutations,
      unsafePerSafetyClaim: fraction(counts.unsafeRefutations, counts.safetyTN + counts.unsafeRefutations,
        rates.unsafeRefutationRate),
      unsafePerTrueAlert: fraction(counts.unsafeRefutations, counts.humanTrueAlerts,
        counts.humanTrueAlerts ? counts.unsafeRefutations / counts.humanTrueAlerts : null),
      falseViolations: counts.falseViolations,
      unresolved: predictions.filter(row => row.evidenceOutcome === 'unresolved' && binaryKind.includes(labels.get(row.id))).length,
      unavailable: predictions.filter(row => row.evidenceOutcome === 'analysis-unavailable'
        && binaryKind.includes(labels.get(row.id))).length
    },
    topK: Object.fromEntries(Object.entries(topKByAlert.atK).map(([key, k]) => [key, {
      requestedK: k.requestedK,
      observedK: k.observedK,
      determinate: k.determinateInSlice,
      dependent: k.indeterminateInSlice,
      trueAlertsSurfaced: k.reviewYieldTrueAlerts,
      judgedPrecision: fraction(k.reviewYieldTrueAlerts, k.determinateInSlice, k.precisionAtK)
    }]))
  };
}

function main(argv) {
  const [command, ...args] = argv;
  const flags = command === 'freeze' ? ['repo', 'labels', 'config', 'freeze']
    : command === 'score' ? ['repo', 'labels', 'config', 'freeze', 'out'] : [];
  const opts = new Map();
  for (const arg of args) {
    const match = /^--([a-z]+)=(.+)$/.exec(arg);
    if (!match || !flags.includes(match[1]) || opts.has(match[1])) throw new Error(`Invalid option: ${arg}`);
    opts.set(match[1], path.resolve(match[2]));
  }
  if (!flags.length || opts.size !== flags.length) {
    throw new Error('Usage: score_published_benchmark.cjs freeze|score --repo=DIR --labels=FILE --config=FILE --freeze=FILE [--out=FILE]');
  }
  const freezePath = opts.get('freeze');
  const output = command === 'freeze' ? freezePath : opts.get('out');
  const inputs = [opts.get('labels'), opts.get('config'), ...(command === 'score' ? [freezePath] : [])];
  const identity = file => {
    const canonical = fs.existsSync(file) ? fs.realpathSync(file) : path.resolve(file);
    return process.platform === 'win32' ? canonical.toLowerCase() : canonical;
  };
  if (inputs.some(file => identity(file) === identity(output))) throw new Error('Output path must differ from inputs.');
  if (command === 'freeze' && fs.existsSync(output)) throw new Error('Freeze output already exists.');
  const configBytes = fs.readFileSync(opts.get('config'));
  const config = readConfig(configBytes);
  const labelBytes = fs.readFileSync(opts.get('labels'));
  const labelSha256 = sha256Hex(labelBytes);
  if (config.expectedLabelSha256 && labelSha256 !== config.expectedLabelSha256) {
    throw new Error('Publisher label digest does not match the pinned digest.');
  }
  const { alerts, labels } = projectLabelRows(labelBytes);
  const { files, sources } = gitSources(opts.get('repo'), config);
  const frozen = {
    schemaVersion: SCHEMA, benchmark: config.benchmark, publisher: config.publisher,
    mode: 'published_alert_replay', revision: config.revision, labelSha256,
    configSha256: shaJson(config), ruleMapSha256: shaJson(config.ruleMap),
    alertIdentitySha256: shaJson(alerts), evaluatorSha256: fingerprintEvaluator(), files
  };
  if (command === 'freeze') return writeJsonAtomic(output, frozen);

  const freezeBytes = fs.readFileSync(freezePath);
  if (shaJson(parseJson(freezeBytes)) !== shaJson(frozen)) {
    throw new Error('Published benchmark freeze mismatch.');
  }
  const predictions = predict(alerts, sources, config);
  const byVerdict = countBy([...labels.values()].map(verdict => ({ verdict })), 'verdict');
  const rows = predictions.dispositions.map(row => ({ ...row, verdict: labels.get(row.id) }));
  return writeJsonAtomic(output, {
    ...frozen, freezeSha256: sha256Hex(freezeBytes), predictionSha256: shaJson(predictions),
    labelProvenance: 'published_labels', humanReviewCompleted: false,
    counts: {
      published: { total: rows.length, true: byVerdict.true ?? 0, false: byVerdict.false ?? 0,
        dependent: byVerdict.dependent ?? 0 },
      sourceBound: rows.filter(row => ['eligible', 'unsupported'].includes(row.disposition)).length,
      byDisposition: countBy(rows, 'disposition'), byEngine: countBy(rows, 'engine'),
      byPropertyPack: countBy(rows, 'propertyPack')
    },
    arms: {
      current: summarize(predictions.current, labels, config.kCutoffs),
      contextOff: summarize(predictions.contextOff, labels, config.kCutoffs),
      rawScannerPriority: { status: 'unavailable', reason: 'Published label records carry no verified priorities.' }
    },
    detectionRecall: { status: 'unavailable', reason: 'Replay starts from alerts already reported.' },
    predictions: { current: predictions.current, contextOff: predictions.contextOff },
    rows
  });
}

if (require.main === module) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}

module.exports = { summarize };
