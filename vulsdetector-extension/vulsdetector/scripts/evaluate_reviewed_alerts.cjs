/* Score only already decisive, double-reviewed records; no labels are created. */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { adjudicateAlert, extractEnclosingFunctionContext } = require('../out/adjudication.js');
const { buildVulnerabilityEvidenceContract } = require('../out/evidenceContract.js');
const { lineRevision, validateSuppliedSinkAnchor } = require('../out/sinkAnchor.js');
const { normalizeCodeOutsideLiterals, positiveInt, sanitizeScannerSnippet } = require('../out/sarifMapping.js');
const { WorkspaceContext, enclosingFunctionName } = require('../out/workspaceContext.js');

const dataRoot = process.env.VULSDETECTOR_DATA_ROOT || path.resolve(__dirname, '..', '..', '..');
const SOURCE_EXTENSIONS = new Set(['.c', '.h', '.cc', '.cpp', '.cxx', '.hpp', '.hh', '.hxx', '.inc']);
const DATA_MODELS = ['unknown', 'ILP32', 'LP64', 'LLP64'];
const pinnedJulietIndexCache = new Map();

function sha256Buffer(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

function loadPinnedJulietIndex(rootDir = dataRoot) {
  const index = new Map();
  const candidates = [
    path.join(rootDir, 'juliet_codeql_pilot', 'source'),
    path.join(rootDir, 'archive', 'experiments', 'juliet_codeql_pilot', 'source')
  ];
  for (const baseDir of candidates) {
    if (!fs.existsSync(baseDir)) continue;
    const stack = [baseDir];
    while (stack.length) {
      const current = stack.pop();
      let entries = [];
      try { entries = fs.readdirSync(current, { withFileTypes: true }); } catch { continue; }
      for (const entry of entries) {
        const full = path.join(current, entry.name);
        if (entry.isDirectory()) {
          if (entry.name !== '.git') stack.push(full);
          continue;
        }
        if (!SOURCE_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) continue;
        try {
          const raw = fs.readFileSync(full);
          const text = raw.toString('utf8');
          const relPath = path.relative(baseDir, full).replace(/\\/g, '/');
          const hashes = new Set([
            sha256Buffer(raw),
            sha256Buffer(Buffer.from(text.replace(/\r\n?/g, '\n'), 'utf8')),
            sha256Buffer(Buffer.from(text.replace(/\r?\n/g, '\r\n'), 'utf8'))
          ]);
          for (const hash of hashes) {
            if (!index.has(hash)) index.set(hash, []);
            index.get(hash).push({ relPath, source: text });
          }
        } catch { /* unreadable source cannot satisfy pinned hash verification */ }
      }
    }
  }
  return index;
}

function getDefaultPinnedJulietIndex(rootDir = dataRoot) {
  const key = path.resolve(rootDir || dataRoot);
  if (!pinnedJulietIndexCache.has(key)) {
    pinnedJulietIndexCache.set(key, loadPinnedJulietIndex(key));
  }
  return pinnedJulietIndexCache.get(key);
}

function resolvePinnedSource(record, pinnedIndex, startLine, endLine, findingCode) {
  if (!(pinnedIndex instanceof Map) || pinnedIndex.size === 0) return undefined;
  const provenance = record?.provenance || {};
  const expectedSha = String(record?.sourceSha256 || provenance.source_sha256 || '').trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(expectedSha)) return undefined;
  const sourcePath = String(provenance.source_path || record?.file || '')
    .replace(/\\/g, '/')
    .replace(/^\.\/+/, '');
  if (!sourcePath) return undefined;
  const candidates = pinnedIndex.get(expectedSha);
  if (!candidates || candidates.length === 0) return undefined;
  const matched = candidates.filter(candidate =>
    candidate.relPath === sourcePath || candidate.relPath.endsWith(`/${sourcePath}`)
  );
  if (matched.length !== 1) return undefined;
  const sourceText = matched[0].source;
  const sourceLines = sourceText.replace(/\r\n?/g, '\n').split('\n');
  if (!Number.isInteger(startLine) || !Number.isInteger(endLine) || startLine < 1 || endLine < startLine || endLine > sourceLines.length) {
    return undefined;
  }
  const targetSlice = sourceLines.slice(startLine - 1, endLine).join('\n');
  if (!targetSlice.trim()) return undefined;
  if (findingCode) {
    const cleanFinding = findingCode.replace(/\r\n?/g, '\n').trim();
    const compactFinding = normalizeCodeOutsideLiterals(cleanFinding, 'compact');
    const compactTarget = normalizeCodeOutsideLiterals(targetSlice, 'compact');
    if (cleanFinding && !targetSlice.includes(cleanFinding) && (!compactFinding || !compactTarget.includes(compactFinding))) {
      return undefined;
    }
  }
  const fc = extractEnclosingFunctionContext(sourceText, startLine, endLine);
  if (!fc || !fc.source || !Number.isInteger(fc.startLine) || startLine < fc.startLine || endLine > fc.endLine) {
    return undefined;
  }
  return {
    code: fc.source,
    codeStartLine: fc.startLine,
    pinnedLineSlice: targetSlice,
    sourceSha256: expectedSha,
    currentSourceSha256: expectedSha
  };
}

function loadCheckoutMap(rootDir, enabled) {
  const checkoutByRecord = new Map();
  const manifestPath = path.join(rootDir, 'phase0', 'checkout_manifest.jsonl');
  if (enabled && fs.existsSync(manifestPath)) {
    for (const entry of fs.readFileSync(manifestPath, 'utf8').split(/\r?\n/).filter(Boolean).map(JSON.parse)) {
      const directory = path.join(rootDir, 'phase0', 'repos', entry.repo_dir, String(entry.commit).slice(0, 12));
      if (!fs.existsSync(path.join(directory, '.phase0_ok'))) continue;
      for (const id of entry.record_ids || []) checkoutByRecord.set(id, { id: entry.checkout_id, directory });
    }
  }
  return checkoutByRecord;
}

function readSources(directory) {
  const collected = [];
  const stack = [directory];
  while (stack.length) {
    const current = stack.pop();
    let entries = [];
    try { entries = fs.readdirSync(current, { withFileTypes: true }); } catch { continue; }
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) { if (entry.name !== '.git') stack.push(full); continue; }
      if (!SOURCE_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) continue;
      try {
        collected.push({ file: path.relative(directory, full).replace(/\\/g, '/'), source: fs.readFileSync(full, 'utf8') });
      } catch { /* an unreadable file must not lose the checkout */ }
    }
  }
  return collected;
}

function buildReviewedAlertInput(record, options = {}) {
  const provenance = record.provenance || {};
  const startLine = Number(provenance.start_line || record.startLine || 1);
  const startColumn = positiveInt(provenance.start_col ?? record.startColumn);
  const endColumn = positiveInt(provenance.end_col ?? record.endColumn);
  const scannerSnippet = sanitizeScannerSnippet(
    provenance.scanner_snippet ?? record.scannerSnippet ?? record.model_input?.scanner_snippet
  );
  const findingCode = record.model_input?.flagged_line ?? record.findingCode ?? '';
  let code = record.model_input?.context ?? record.reviewer_evidence?.vulnerable_context ?? record.expanded_context ?? record.code ?? '';
  let codeStartLine = provenance.code_start_line ?? record.codeStartLine;
  let endLine = Number(provenance.end_line ?? record.endLine ?? startLine);
  if (provenance.end_line === undefined && record.endLine === undefined && findingCode) {
    const normalizedFinding = findingCode.replace(/\r\n?/g, '\n').trim();
    const findingLines = normalizedFinding.split('\n');
    if (findingLines.length > 1 && Number.isInteger(startLine) && startLine >= 1) {
      const codeLines = code.replace(/\r\n?/g, '\n').split('\n');
      const offset = codeStartLine !== undefined ? startLine - Number(codeStartLine) : startLine - 1;
      if (offset >= 0 && offset + findingLines.length <= codeLines.length) {
        const candidate = codeLines.slice(offset, offset + findingLines.length).join('\n').trim();
        if (candidate.includes(normalizedFinding)) {
          endLine = startLine + findingLines.length - 1;
        }
      }
    }
  }
  const sourceSha256 = record.sourceSha256 || provenance.source_sha256 || undefined;
  let currentSourceSha256 = record.currentSourceSha256;
  let pinnedLineSlice;
  const pinnedAllowed = options.usePinnedSources !== false && options.pinnedSources !== null;
  if (pinnedAllowed && codeStartLine === undefined && record.code === undefined && sourceSha256) {
    const pinnedIndex = options.pinnedSources instanceof Map
      ? options.pinnedSources
      : getDefaultPinnedJulietIndex(options.dataRoot || dataRoot);
    const resolvedPinned = resolvePinnedSource(record, pinnedIndex, startLine, endLine, findingCode);
    if (resolvedPinned) {
      code = resolvedPinned.code;
      codeStartLine = resolvedPinned.codeStartLine;
      pinnedLineSlice = resolvedPinned.pinnedLineSlice;
      if (!currentSourceSha256) {
        currentSourceSha256 = resolvedPinned.currentSourceSha256;
      }
    }
  }
  const rawSinkRevision = record.sourceRevision
    || provenance.source_revision
    || (pinnedLineSlice ? lineRevision(pinnedLineSlice) : (findingCode ? lineRevision(findingCode) : undefined));
  const baseInput = {
    file: provenance.source_path || record.file || 'reviewed.c',
    startLine,
    endLine,
    ...(startColumn !== undefined ? { startColumn } : {}),
    ...(endColumn !== undefined ? { endColumn } : {}),
    ...(record.coordinateUnit ? { coordinateUnit: record.coordinateUnit } : {}),
    ...(codeStartLine !== undefined ? { codeStartLine } : {}),
    ...(scannerSnippet !== undefined ? { scannerSnippet } : {}),
    ...(rawSinkRevision ? { sourceRevision: rawSinkRevision, currentRevision: rawSinkRevision } : {}),
    ...(sourceSha256 ? { sourceSha256 } : {}),
    ...(currentSourceSha256 ? { currentSourceSha256 } : {}),
    ...(record.configurationId ? { configurationId: record.configurationId } : {}),
    cwe: (record.reported_cwes || record.reviewer_evidence?.dataset_cwes || [record.cwe || 'CWE-unknown'])[0],
    ruleId: record.rule_id || record.ruleId || 'reviewed/rule',
    engine: record.engine || 'semgrep',
    message: record.message,
    findingCode,
    code,
    pathNodes: record.analyzer_evidence?.nodes || record.path_nodes || record.pathNodes || [],
    corroboratingEngines: record.corroborating_engines || record.corroboratingEngines || [record.engine || 'semgrep'],
    ...(options.resolvedCapacities ? { resolvedCapacities: options.resolvedCapacities } : {}),
    ...(options.dataModel ? { dataModel: options.dataModel } : {})
  };
  if (record.sinkAnchor) {
    baseInput.sinkAnchor = record.sinkAnchor;
  }
  const sinkAnchor = validateSuppliedSinkAnchor(baseInput);
  return {
    ...baseInput,
    sinkAnchor
  };
}

function evaluateReviewedRecord(record, options = {}) {
  const context = options.context;
  const dataModel = options.dataModel || 'unknown';
  const base = buildReviewedAlertInput(record, {
    dataModel,
    pinnedSources: options.pinnedSources,
    usePinnedSources: options.usePinnedSources,
    dataRoot: options.dataRoot
  });
  const scope = enclosingFunctionName(base.code);
  const resolvedCapacities = options.resolvedCapacities !== undefined
    ? options.resolvedCapacities
    : (context ? context.capacityFactsForSink(base.findingCode, scope) : []);
  const input = {
    ...base,
    resolvedCapacities,
    dataModel
  };
  const adjudication = adjudicateAlert(input);
  const contractStarted = process.hrtime.bigint();
  const contract = buildVulnerabilityEvidenceContract(input, context);
  const contractDurationNs = process.hrtime.bigint() - contractStarted;
  return { input, adjudication, contract, contractDurationNs };
}

function main() {
  /*
   * Context resolution arm. Off by `VULSDETECTOR_CONTEXT_RESOLUTION=0`, so the
   * before/after is a rerun of this same script rather than a code change.
   *
   * Each record is scored against the repository it was actually reported in,
   * checked out at the commit the alert was produced from (phase0). Indexing any
   * other tree would resolve a capacity from the wrong revision.
   */
  const contextResolutionEnabled = process.env.VULSDETECTOR_CONTEXT_RESOLUTION !== '0';

  /*
   * Data-model arm. `--data-model=LP64` declares a target; omitting it leaves
   * `unknown`, which is the shipped default and behaves exactly as this script
   * did before the setting existed. Paired the same way as the context arms, so
   * any delta is attributable to the declaration rather than to a code change.
   */
  const dataModelArgument = process.argv.slice(2)
    .map(argument => /^--data-model=(.+)$/.exec(argument)?.[1])
    .find(Boolean);
  if (dataModelArgument && !DATA_MODELS.includes(dataModelArgument)) {
    console.error(`unknown data model '${dataModelArgument}'; expected one of ${DATA_MODELS.join(', ')}`);
    process.exit(2);
  }
  const dataModel = dataModelArgument || 'unknown';
  const checkoutByRecord = loadCheckoutMap(dataRoot, contextResolutionEnabled);
  const contextCache = new Map();
  function contextForRecord(recordId) {
    const checkout = checkoutByRecord.get(recordId);
    if (!checkout) return undefined;
    if (!contextCache.has(checkout.id)) {
      const context = new WorkspaceContext();
      context.build(readSources(checkout.directory));
      contextCache.set(checkout.id, context.isReady ? context : undefined);
    }
    return contextCache.get(checkout.id);
  }
  /* The calibration rounds were moved under archive/experiments/. Look in both
   * places rather than hard-coding one, so the evaluation keeps working wherever
   * the data currently lives. */
  const SOURCE_PARTS = [
    ['alert_calibration_round2', 'promoted_v2'],
    ['alert_calibration_round3', 'promoted'],
    ['counterexample_calibration_round1', 'promoted'],
    ['counterexample_calibration_round2', 'promoted'],
    ['counterexample_calibration_round3', 'promoted']
  ];
  const ROOTS = [dataRoot, path.join(dataRoot, 'archive', 'experiments')];
  const sources = SOURCE_PARTS
    .map(parts => ROOTS
      .map(root => path.join(root, ...parts, 'gold_double_reviewed.jsonl'))
      .find(fs.existsSync))
    .filter(Boolean);

  /* Refuse to report on nothing. Previously a moved data directory produced an
   * empty result file with `"sourceFiles": []` and every count at zero, which
   * reads as a finished evaluation rather than a broken one -- exactly the silent
   * zero this project keeps being caught by (PIPELINE_STATUS.md §9). */
  if (sources.length === 0) {
    console.error('No reviewed-alert gold files found. Looked under:');
    for (const root of ROOTS) { console.error(`  ${root}`); }
    process.exit(1);
  }
  if (sources.length < SOURCE_PARTS.length) {
    console.warn(`Warning: only ${sources.length} of ${SOURCE_PARTS.length} reviewed-alert gold files were found.`);
  }

  const recordsByIdentity = new Map();
  for (const file of sources) {
    for (const record of fs.readFileSync(file, 'utf8').split(/\r?\n/).filter(Boolean).map(JSON.parse)) {
      const identity = record.record_id || record.alert_id || record.review_id
        || JSON.stringify([record.engine, record.rule_id, record.provenance?.source_path, record.provenance?.start_line, record.model_input?.flagged_line]);
      if (!recordsByIdentity.has(identity)) recordsByIdentity.set(identity, record);
    }
  }
  const records = [...recordsByIdentity.values()];
  const pinnedSources = loadPinnedJulietIndex(dataRoot);
  const evaluationStarted = process.hrtime.bigint();
  let contractNanoseconds = 0n;
  const rows = records.filter(record => ['true_positive', 'false_positive'].includes(record.intrinsic_validity)).map(record => {
    const recordId = record.record_id || record.alert_id || record.review_id || '';
    const context = contextForRecord(recordId);
    const { input, adjudication: result, contract, contractDurationNs } = evaluateReviewedRecord(record, { context, dataModel, pinnedSources });
    contractNanoseconds += contractDurationNs;
    const resolvedCapacities = input.resolvedCapacities || [];
    return {
      id: recordId,
      contextIndexed: Boolean(context),
      resolvedCapacityCount: resolvedCapacities.length,
      resolvedCapacityCitations: resolvedCapacities.map(fact => fact.evidence).filter(Boolean),
      engine: record.engine,
      ruleId: record.rule_id,
      cwe: input.cwe,
      label: record.intrinsic_validity,
      tier: result.tier,
      score: result.score,
      evidenceOutcome: contract.outcome,
      propertyPack: contract.claim.propertyPack,
      evidenceContractId: contract.claim.id,
      evidenceSha256: contract.evidenceSha256,
      missingEvidence: contract.missingEvidence,
      condition: contract.condition,
      unsupportedConstructs: contract.coverage.unsupportedConstructs
    };
  });
  const summary = {};
  for (const row of rows) {
    const key = `${row.engine}:${row.label}`;
    const item = summary[key] || (summary[key] = { records: 0, averageScore: 0, tiers: {} });
    item.records++; item.averageScore += row.score; item.tiers[row.tier] = (item.tiers[row.tier] || 0) + 1;
  }
  for (const item of Object.values(summary)) item.averageScore = Number((item.averageScore / item.records).toFixed(3));
  const decisive = rows.filter(row => ['violation-supported', 'bounded-safety-evidenced'].includes(row.evidenceOutcome));
  const supported = rows.filter(row => row.evidenceOutcome === 'violation-supported');
  const safety = rows.filter(row => row.evidenceOutcome === 'bounded-safety-evidenced');
  const ratio = (numerator, denominator) => denominator ? numerator / denominator : null;
  const contractMetrics = {
    decisiveCoverage: ratio(decisive.length, rows.length),
    decisiveRecords: decisive.length,
    supportedRecords: supported.length,
    supportedPrecision: ratio(supported.filter(row => row.label === 'true_positive').length, supported.length),
    safetyEvidenceRecords: safety.length,
    safetyEvidencePrecision: ratio(safety.filter(row => row.label === 'false_positive').length, safety.length),
    unsafeRefutations: safety.filter(row => row.label === 'true_positive').length,
    unresolvedRecords: rows.filter(row => row.evidenceOutcome === 'unresolved').length,
    /*
     * Reported apart from decisive coverage on purpose. A condition is not a
     * verdict: it says one named question would settle the alert. Folding it into
     * decisiveCoverage would count an unanswered question as an answer.
     */
    conditionalRecords: rows.filter(row => row.condition).length,
    conditionalCoverage: ratio(rows.filter(row => row.condition).length, rows.length),
    unavailableRecords: rows.filter(row => row.evidenceOutcome === 'analysis-unavailable').length,
    byPropertyPack: {}
  };
  for (const row of rows) {
    const key = `${row.propertyPack}:${row.label}:${row.evidenceOutcome}`;
    contractMetrics.byPropertyPack[key] = (contractMetrics.byPropertyPack[key] || 0) + 1;
  }
  /*
   * Reported separately from the outcome metrics on purpose: how many records
   * could even be indexed bounds what resolution could possibly achieve, and a
   * decisive-coverage figure quoted without it would overstate the mechanism.
   */
  const resolution = {
    enabled: contextResolutionEnabled,
    recordsWithCheckout: rows.filter(row => row.contextIndexed).length,
    recordsWithoutCheckout: rows.filter(row => !row.contextIndexed).length,
    recordsWithResolvedCapacity: rows.filter(row => row.resolvedCapacityCount > 0).length,
    resolvedCapacityFacts: rows.reduce((total, row) => total + row.resolvedCapacityCount, 0),
    indexedCheckouts: contextCache.size
  };
  const report = {
    evaluatedAt: new Date().toISOString(),
    sourceFiles: sources.filter(fs.existsSync),
    contextResolution: resolution,
    dataModel,
    decisiveDoubleReviewedRecords: rows.length,
    latency: {
      evaluationDurationMs: Number(process.hrtime.bigint() - evaluationStarted) / 1e6,
      meanEvidenceContractMs: rows.length ? Number(contractNanoseconds) / 1e6 / rows.length : null
    },
    summary,
    contractMetrics,
    rows
  };
  /*
   * Both arms are written under their own name. A single fixed path meant the
   * second run of a paired comparison silently overwrote the first, so the delta
   * the pairing exists to measure could not be recovered afterwards. The legacy
   * path still carries the context-on arm, which is what accuracy:gate reads.
   */
  const { getResultsDir } = require('./lib/resultPaths.cjs');
  const resultsDirectory = getResultsDir();
  const armSuffix = (contextResolutionEnabled ? 'context-on' : 'context-off')
    + (dataModel === 'unknown' ? '' : `.${dataModel}`);
  fs.writeFileSync(path.join(resultsDirectory, `reviewed-alert-ranking.${armSuffix}.json`), JSON.stringify(report, null, 2) + '\n');
  // The legacy path is the default arm only. A declared model is an experiment,
  // and letting it overwrite the file `accuracy:gate` reads would silently make
  // the gate measure a configuration the product does not ship.
  if (contextResolutionEnabled && dataModel === 'unknown') {
    fs.writeFileSync(path.join(resultsDirectory, 'reviewed-alert-ranking.json'), JSON.stringify(report, null, 2) + '\n');
  }
  console.log(JSON.stringify(report, null, 2));

  /*
   * Soundness tripwire. A refutation of a true positive tells a developer that a
   * real vulnerability is safe, so it is the one failure this project cannot
   * trade for coverage: the run fails rather than recording the number. Precision
   * is checked the same way, and null precision (no decisive records) passes,
   * because deciding nothing is not a soundness failure.
   */
  const violations = [];
  if (contractMetrics.unsafeRefutations > 0) {
    violations.push(`${contractMetrics.unsafeRefutations} true positive(s) refuted as bounded-safety-evidenced`);
  }
  if (contractMetrics.supportedPrecision !== null && contractMetrics.supportedPrecision < 1) {
    violations.push(`supportedPrecision ${contractMetrics.supportedPrecision.toFixed(3)} below 1.0`);
  }
  if (contractMetrics.safetyEvidencePrecision !== null && contractMetrics.safetyEvidencePrecision < 1) {
    violations.push(`safetyEvidencePrecision ${contractMetrics.safetyEvidencePrecision.toFixed(3)} below 1.0`);
  }
  if (violations.length) {
    console.error(`\nreviewed-alert evaluation FAILED (${armSuffix} arm):`);
    for (const violation of violations) console.error(`  - ${violation}`);
    console.error('\nA decisive verdict must be earned by evidence. Return the offending case to abstention.');
    process.exit(1);
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  buildReviewedAlertInput,
  evaluateReviewedRecord,
  loadPinnedJulietIndex,
  resolvePinnedSource,
  sanitizeScannerSnippet
};
