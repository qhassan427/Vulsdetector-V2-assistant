#!/usr/bin/env node
'use strict';

/*
 * Paired panel evaluation on a fixed alert population.
 * Raw scanner priority, current ranking with workspace context off, and the
 * current workspace-enabled pipeline use the same alert and label IDs.
 * Git-version comparisons run separately on matched development fixtures.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { writeJsonAtomic } = require('./lib/probeRecord.cjs');
const { VALID_HUMAN_LABELS, ingestReviewForms } = require('./lib/panelReviews.cjs');
const {
  FreezeRequiredError, assertScannerSettings, assertStudyFinalCohort, inspectFrozenInputs, readJson,
  validateWorkspace, verifyFrozenImplementation, withFrozenImplementation
} = require('./lib/panelFreeze.cjs');

const projectRoot = path.resolve(__dirname, '..');

function loadProductModules(outDir = path.join(projectRoot, 'out')) {
  const required = [
    'adjudication.js',
    'evidenceContract.js',
    'findingRanking.js',
    'unresolvedRanking.js',
    'workspaceContext.js',
    'recallEvaluation.js'
  ];
  for (const mod of required) {
    if (!fs.existsSync(path.join(outDir, mod))) {
      throw new Error(`Missing compiled module out/${mod}. Run \`npm run compile-tests\` first.`);
    }
  }
  return {
    adjudication: require(path.join(outDir, 'adjudication.js')),
    evidenceContract: require(path.join(outDir, 'evidenceContract.js')),
    findingRanking: require(path.join(outDir, 'findingRanking.js')),
    unresolvedRanking: require(path.join(outDir, 'unresolvedRanking.js')),
    workspaceContext: require(path.join(outDir, 'workspaceContext.js')),
    recallEvaluation: require(path.join(outDir, 'recallEvaluation.js'))
  };
}

class LeakageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'LeakageError';
  }
}

class DuplicateAlertError extends Error {
  constructor(message) {
    super(message);
    this.name = 'DuplicateAlertError';
  }
}

class SplitOverlapError extends Error {
  constructor(message) {
    super(message);
    this.name = 'SplitOverlapError';
  }
}

const FORBIDDEN_INPUT_KEYS = new Set([
  'label',
  'groundtruth',
  'actuallabel',
  'humanlabel',
  'humanoutcome',
  'adjudication',
  'verdict',
  'istp',
  'cve',
  'cveid',
  'cves',
  'fixcommit',
  'fixrevision',
  'vulnerablerevision',
  'patchevidence',
  'patchsha256',
  'evidenceoutcome',
  'evidencecontract',
  'priorityscore',
  'prioritytier',
  'score',
  'tier',
  'oracle',
  'answer',
  'reviewed_label',
  'reviewedlabel',
  'reviewer_a',
  'reviewer_b'
]);

const DEFAULT_K_CUTOFFS = [5, 10, 15, 25, 50];

function sha256Text(text) {
  return crypto.createHash('sha256').update(String(text), 'utf8').digest('hex');
}

function normalizeRepoSlug(value) {
  return String(value || '').trim().toLowerCase().replace(/^https?:\/\/github\.com\//, '').replace(/\.git$/, '');
}

function assertNoLeakedFields(alerts) {
  if (!Array.isArray(alerts)) {
    throw new LeakageError('Input alerts must be an array.');
  }
  const inspect = (obj, trail) => {
    if (!obj || typeof obj !== 'object') return;
    if (Array.isArray(obj)) {
      obj.forEach((item, idx) => inspect(item, `${trail}[${idx}]`));
      return;
    }
    for (const [k, v] of Object.entries(obj)) {
      const normalized = k.toLowerCase();
      if (FORBIDDEN_INPUT_KEYS.has(normalized)) {
        throw new LeakageError(`Forbidden answer/tool-verdict field "${k}" present in input at ${trail}.${k}`);
      }
      inspect(v, `${trail}.${k}`);
    }
  };
  alerts.forEach((alert, idx) => inspect(alert, `alerts[${idx}]`));
}

function assertNoDuplicates(alerts) {
  const seenIds = new Set();
  const seenSites = new Set();
  const seenFingerprints = new Set();
  for (const alert of alerts) {
    const id = alert?.id;
    if (typeof id !== 'string' || !id || id !== id.trim()) {
      throw new DuplicateAlertError('Every canonical alert must have a non-empty id.');
    }
    if (seenIds.has(id)) {
      throw new DuplicateAlertError(`Duplicate alert id detected: ${id}`);
    }
    seenIds.add(id);

    const repo = normalizeRepoSlug(alert.repository || alert.repo);
    const file = String(alert.file || '').replace(/\\/g, '/');
    const startLine = Number(alert.startLine || 0);
    const ruleId = String(alert.ruleId || '');
    const siteKey = `${repo}|${file}|${startLine}|${ruleId}`;
    if (seenSites.has(siteKey)) {
      throw new DuplicateAlertError(`Duplicate canonical alert site detected: ${siteKey} (id=${id})`);
    }
    seenSites.add(siteKey);

    if (alert.contentFingerprint) {
      const fp = String(alert.contentFingerprint);
      if (seenFingerprints.has(fp)) {
        throw new DuplicateAlertError(`Duplicate contentFingerprint detected: ${fp} (id=${id})`);
      }
      seenFingerprints.add(fp);
    }
  }
}

function assertDisjointSplits(splitsMap, alerts = []) {
  // splitsMap: { development?: string[], calibration_pilot?: string[], held_out_final?: string[], prior?: string[] }
  const seenRepoBySplit = new Map();
  for (const [splitName, repos] of Object.entries(splitsMap || {})) {
    if (!Array.isArray(repos)) continue;
    for (const rawRepo of repos) {
      const repo = normalizeRepoSlug(rawRepo);
      if (!repo) continue;
      if (seenRepoBySplit.has(repo) && seenRepoBySplit.get(repo) !== splitName) {
        throw new SplitOverlapError(
          `Repository overlap detected across splits: "${repo}" appears in both "${seenRepoBySplit.get(repo)}" and "${splitName}".`
        );
      }
      seenRepoBySplit.set(repo, splitName);
    }
  }

  // Also ensure alert objects tagged with different splits never share a repository, id, or site key.
  const repoSplit = new Map();
  const idSplit = new Map();
  const siteSplit = new Map();
  for (const alert of alerts) {
    const split = alert.split || 'unspecified';
    if (split === 'unspecified') continue;
    const repo = normalizeRepoSlug(alert.repository || alert.repo);
    if (repo) {
      if (repoSplit.has(repo) && repoSplit.get(repo) !== split) {
        throw new SplitOverlapError(`Alert repository "${repo}" spans splits "${repoSplit.get(repo)}" and "${split}".`);
      }
      repoSplit.set(repo, split);
    }
    const id = String(alert.id || '');
    if (id) {
      if (idSplit.has(id) && idSplit.get(id) !== split) {
        throw new SplitOverlapError(`Alert id "${id}" spans splits "${idSplit.get(id)}" and "${split}".`);
      }
      idSplit.set(id, split);
    }
    const siteKey = `${repo}|${String(alert.file || '').replace(/\\/g, '/')}|${Number(alert.startLine || 0)}|${String(alert.ruleId || '')}`;
    if (siteSplit.has(siteKey) && siteSplit.get(siteKey) !== split) {
      throw new SplitOverlapError(`Alert site "${siteKey}" spans splits "${siteSplit.get(siteKey)}" and "${split}".`);
    }
    siteSplit.set(siteKey, split);
  }
}

function validateCohort(alerts, split, manifest) {
  if (!['development', 'calibration_pilot', 'held_out_final'].includes(split)) {
    throw new SplitOverlapError(`Unknown scoring split: ${split}.`);
  }
  const splits = manifest.splits ?? manifest;
  const repoMap = Object.fromEntries(Object.entries(splits).map(([name, cohort]) => [name,
    Array.isArray(cohort) ? cohort : Array.isArray(cohort?.repositories) ? cohort.repositories : undefined]));
  assertDisjointSplits(repoMap, alerts);
  const cohort = splits[split];
  const expected = cohort?.alertIds;
  const repos = repoMap[split] ? new Set(repoMap[split].map(normalizeRepoSlug)) : null;
  for (const alert of alerts) {
    if (alert.split !== split) throw new SplitOverlapError(`Alert ${alert.id} belongs to ${alert.split ?? 'no split'}, expected ${split}.`);
    if (repos && !repos.has(normalizeRepoSlug(alert.repository || alert.repo))) {
      throw new SplitOverlapError(`Repository for ${alert.id} is outside ${split}.`);
    }
  }
  if (split === 'held_out_final' && (manifest.schemaVersion !== 1 || !manifest.splits
    || !Array.isArray(expected) || !expected.length || !repos?.size
    || repos.size !== cohort.repositories.length || [...repos].some(repo => !/^[^/]+\/[^/]+$/.test(repo)))) {
    throw new FreezeRequiredError('Final scoring requires a version 1 split manifest with expected alertIds and repositories.');
  }
  if (expected !== undefined) {
    if (!Array.isArray(expected) || expected.some(id => typeof id !== 'string' || !id || id !== id.trim())) {
      throw new SplitOverlapError(`Invalid expected alertIds in ${split}.`);
    }
    const ids = new Set(expected);
    if (ids.size !== expected.length) throw new SplitOverlapError(`Duplicate expected alert ID in ${split}.`);
    const seen = new Set(alerts.map(alert => alert.id));
    const missing = expected.filter(id => !seen.has(id));
    const unexpected = [...seen].filter(id => !ids.has(id));
    if (missing.length || unexpected.length) {
      throw new SplitOverlapError(`Cohort ID mismatch in ${split}. Missing: ${missing.join(', ') || 'none'}. Unexpected: ${unexpected.join(', ') || 'none'}.`);
    }
    for (const [name, other] of Object.entries(splits)) {
      if (name !== split && Array.isArray(other?.alertIds) && other.alertIds.some(id => ids.has(id))) {
        throw new SplitOverlapError(`Alert IDs overlap between ${split} and ${name}.`);
      }
    }
  }
}

function validatedReviews(alerts, labels, split) {
  if (!Array.isArray(labels)) throw new Error('Labels input must be an array.');
  const alertIds = new Set(alerts.map(alert => alert.id));
  const seen = new Set();
  const completed = new Map();
  const scoreable = new Map();
  for (const entry of labels) {
    if (!alertIds.has(entry?.id)) throw new Error(`Unexpected label ID: ${entry?.id ?? 'missing'}.`);
    if (seen.has(entry.id)) throw new DuplicateAlertError(`Duplicate label id: ${entry.id}`);
    seen.add(entry.id);
    for (const field of ['label', 'reviewerA', 'reviewerB']) {
      if (entry[field] != null && !VALID_HUMAN_LABELS.has(entry[field])) {
        throw new Error(`Invalid ${field} "${entry[field]}" for ${entry.id}.`);
      }
    }
    if (entry.adjudicated != null && typeof entry.adjudicated !== 'boolean') {
      throw new Error(`Invalid adjudicated flag for ${entry.id}.`);
    }
    const dual = VALID_HUMAN_LABELS.has(entry.reviewerA) && VALID_HUMAN_LABELS.has(entry.reviewerB);
    const agree = dual && entry.reviewerA === entry.reviewerB;
    const hasFinal = VALID_HUMAN_LABELS.has(entry.label);
    const resolved = hasFinal && dual && (agree
      ? entry.label === entry.reviewerA && entry.adjudicated !== true
      : entry.adjudicated === true && typeof entry.adjudicatorRationale === 'string' && Boolean(entry.adjudicatorRationale.trim()));
    if (resolved) completed.set(entry.id, entry);
    if (resolved || (split !== 'held_out_final' && hasFinal && !entry.reviewerA && !entry.reviewerB)) scoreable.set(entry.id, entry);
  }
  const pendingIds = [...alertIds].filter(id => !completed.has(id));
  if (split === 'held_out_final' && pendingIds.length) {
    throw new FreezeRequiredError(`Final scoring has ${pendingIds.length} pending review(s): ${pendingIds.join(', ')}.`);
  }
  return { completed, scoreable, pendingIds };
}

// Exact Clopper-Pearson binomial confidence intervals via log-factorial CDF bisection.
function makeLogFactorials(n) {
  const arr = new Float64Array(n + 1);
  for (let i = 1; i <= n; i++) {
    arr[i] = arr[i - 1] + Math.log(i);
  }
  return arr;
}

function logBinomPmf(k, n, p, logFact) {
  if (p <= 0) return k === 0 ? 0 : -Infinity;
  if (p >= 1) return k === n ? 0 : -Infinity;
  return (logFact[n] - logFact[k] - logFact[n - k]) + k * Math.log(p) + (n - k) * Math.log(1 - p);
}

function binomUpperTail(k, n, p, logFact) {
  let sum = 0;
  for (let i = k; i <= n; i++) {
    sum += Math.exp(logBinomPmf(i, n, p, logFact));
  }
  return Math.min(1, sum);
}

function binomLowerTail(k, n, p, logFact) {
  let sum = 0;
  for (let i = 0; i <= k; i++) {
    sum += Math.exp(logBinomPmf(i, n, p, logFact));
  }
  return Math.min(1, sum);
}

function clopperPearsonInterval(successes, total, alpha = 0.05) {
  if (!Number.isInteger(total) || total <= 0) {
    return { count: successes, total: total || 0, rate: null, lower95: null, upper95: null };
  }
  const k = Math.max(0, Math.min(total, successes));
  const logFact = makeLogFactorials(total);
  const halfAlpha = alpha / 2;

  let lower = 0;
  if (k > 0) {
    let lo = 0;
    let hi = k / total;
    for (let iter = 0; iter < 64; iter++) {
      const mid = (lo + hi) / 2;
      if (binomUpperTail(k, total, mid, logFact) >= halfAlpha) {
        hi = mid;
      } else {
        lo = mid;
      }
    }
    lower = (lo + hi) / 2;
  }

  let upper = 1;
  if (k < total) {
    let lo = k / total;
    let hi = 1;
    for (let iter = 0; iter < 64; iter++) {
      const mid = (lo + hi) / 2;
      if (binomLowerTail(k, total, mid, logFact) >= halfAlpha) {
        lo = mid;
      } else {
        hi = mid;
      }
    }
    upper = (lo + hi) / 2;
  }

  return {
    count: k,
    total,
    rate: k / total,
    lower95: lower,
    upper95: upper
  };
}

function oneSidedUpperBound95(errors, total) {
  if (!Number.isInteger(total) || total <= 0) return null;
  const k = Math.max(0, Math.min(total, errors));
  if (k >= total) return 1;
  const logFact = makeLogFactorials(total);
  let lo = k / total;
  let hi = 1;
  for (let iter = 0; iter < 64; iter++) {
    const mid = (lo + hi) / 2;
    if (binomLowerTail(k, total, mid, logFact) >= 0.05) {
      lo = mid;
    } else {
      hi = mid;
    }
  }
  return (lo + hi) / 2;
}

function safeDiv(num, den) {
  if (!den || den <= 0) return null;
  return num / den;
}

function computeCohensKappa(pairs, classes) {
  if (!Array.isArray(pairs) || pairs.length === 0) return null;
  const n = pairs.length;
  const countsA = new Map();
  const countsB = new Map();
  let agree = 0;
  for (const [a, b] of pairs) {
    countsA.set(a, (countsA.get(a) || 0) + 1);
    countsB.set(b, (countsB.get(b) || 0) + 1);
    if (a === b) agree++;
  }
  const p0 = agree / n;
  let pe = 0;
  for (const cls of classes) {
    pe += ((countsA.get(cls) || 0) / n) * ((countsB.get(cls) || 0) / n);
  }
  if (Math.abs(1 - pe) < 1e-12) return null;
  return (p0 - pe) / (1 - pe);
}

function computeReviewerAgreement(labelEntries) {
  const withBoth = labelEntries.filter(
    e => VALID_HUMAN_LABELS.has(e.reviewerA) && VALID_HUMAN_LABELS.has(e.reviewerB)
  );
  const totalLabeled = labelEntries.filter(e => VALID_HUMAN_LABELS.has(e.label)).length;
  const indeterminateFinal = labelEntries.filter(e => e.label === 'insufficient_evidence').length;
  if (withBoth.length === 0) {
    return {
      dualReviewedCount: 0,
      rawAgreement: null,
      cohensKappa3Class: null,
      cohensKappaDeterminate: null,
      disagreements: null,
      adjudicatedDisagreements: null,
      unresolvedDisagreements: null,
      indeterminateCountA: 0,
      indeterminateCountB: 0,
      adjudicatedIndeterminateCount: indeterminateFinal,
      indeterminateRateA: null,
      indeterminateRateB: null,
      adjudicatedIndeterminateRate: safeDiv(indeterminateFinal, totalLabeled)
    };
  }
  const threeClassPairs = withBoth.map(e => [e.reviewerA, e.reviewerB]);
  const detPairs = withBoth
    .filter(e => e.reviewerA !== 'insufficient_evidence' && e.reviewerB !== 'insufficient_evidence')
    .map(e => [e.reviewerA, e.reviewerB]);
  const agreements = withBoth.filter(e => e.reviewerA === e.reviewerB).length;
  const disagreements = withBoth.length - agreements;
  const adjudicatedDisagreements = withBoth.filter(
    e => e.reviewerA !== e.reviewerB && VALID_HUMAN_LABELS.has(e.label) && e.adjudicated === true
  ).length;
  const unresolvedDisagreements = withBoth.filter(
    e => e.reviewerA !== e.reviewerB && (!VALID_HUMAN_LABELS.has(e.label) || e.adjudicated !== true)
  ).length;
  const indeterminateCountA = withBoth.filter(e => e.reviewerA === 'insufficient_evidence').length;
  const indeterminateCountB = withBoth.filter(e => e.reviewerB === 'insufficient_evidence').length;

  return {
    dualReviewedCount: withBoth.length,
    rawAgreement: agreements / withBoth.length,
    cohensKappa3Class: computeCohensKappa(threeClassPairs, ['true_alert', 'false_alarm', 'insufficient_evidence']),
    cohensKappaDeterminate: computeCohensKappa(detPairs, ['true_alert', 'false_alarm']),
    disagreements,
    adjudicatedDisagreements,
    unresolvedDisagreements,
    indeterminateCountA,
    indeterminateCountB,
    adjudicatedIndeterminateCount: indeterminateFinal,
    indeterminateRateA: indeterminateCountA / withBoth.length,
    indeterminateRateB: indeterminateCountB / withBoth.length,
    adjudicatedIndeterminateRate: safeDiv(indeterminateFinal, totalLabeled)
  };
}

function normalizeSeverityRank(severity) {
  const s = String(severity || '').trim().toUpperCase();
  if (s === 'ERROR' || s === 'CRITICAL' || s === 'HIGH') return 3;
  if (s === 'WARNING' || s === 'MEDIUM') return 2;
  return 1;
}

const RAW_CWE_WEIGHT = {
  'CWE-787': 10, 'CWE-416': 10, 'CWE-415': 9, 'CWE-120': 9, 'CWE-121': 9,
  'CWE-122': 9, 'CWE-134': 9, 'CWE-125': 8, 'CWE-119': 8, 'CWE-190': 7,
  'CWE-191': 7, 'CWE-476': 6, 'CWE-690': 6, 'CWE-401': 5, 'CWE-686': 5
};

function compareId(left, right) {
  return left.id < right.id ? -1 : Number(left.id > right.id);
}

function alertFamilyKey(alert) {
  const propertyPack = alert.propertyPack || String(alert.cwe || 'unknown').toUpperCase();
  return alert.familyKey || `${normalizeRepoSlug(alert.repository || alert.repo)}|${alert.file}|${alert.enclosingFunction || ''}|${propertyPack}`;
}

function runRawScannerPriorityArm(alerts, mods) {
  const { evidenceContract } = mods;
  const items = alerts.map(alert => {
    const sevRank = normalizeSeverityRank(alert.severity);
    const engines = Array.isArray(alert.corroboratingEngines) && alert.corroboratingEngines.length > 0
      ? new Set(alert.corroboratingEngines).size
      : 1;
    const cweUpper = String(alert.cwe || '').toUpperCase();
    const cweWeight = RAW_CWE_WEIGHT[cweUpper] || 3;
    const rawScore = Number(((sevRank * 0.25) + (Math.min(2, engines) - 1) * 0.15 + (cweWeight * 0.01)).toFixed(4));
    return {
      id: alert.id,
      repository: alert.repository || alert.repo || 'unknown',
      file: alert.file,
      startLine: alert.startLine,
      ruleId: alert.ruleId,
      cwe: cweUpper,
      propertyPack: evidenceContract.classifyPropertyPack({ cwe: cweUpper }),
      familyKey: alertFamilyKey(alert),
      evidenceOutcome: 'unresolved',
      reviewQueue: 'needs-review',
      hasCondition: false,
      priorityScore: rawScore,
      rawSeverityRank: sevRank,
      engineAgreement: engines,
      cweWeight
    };
  });

  items.sort((a, b) =>
    b.rawSeverityRank - a.rawSeverityRank
    || b.engineAgreement - a.engineAgreement
    || b.cweWeight - a.cweWeight
    || compareId(a, b)
  );
  return items;
}

function buildCanonicalAlertInputs(alerts, sourcesByRepo, mods, pinned = false) {
  const { adjudication, evidenceContract, workspaceContext } = mods;
  return alerts.map(alert => {
    const repoSlug = normalizeRepoSlug(alert.repository || alert.repo);
    const repoSource = sourcesByRepo.get(repoSlug)?.get(alert.file);
    const sourceText = typeof repoSource === 'string'
      ? repoSource
      : (typeof alert.sourceText === 'string' ? alert.sourceText : null);
    const extracted = sourceText ? adjudication.extractEnclosingFunctionContext(sourceText, alert.startLine, alert.endLine || alert.startLine) : null;
    const code = (!pinned && alert.code) || extracted?.source || alert.findingCode || '';
    const codeStartLine = !pinned && Number.isInteger(alert.codeStartLine)
      ? alert.codeStartLine
      : extracted?.startLine ?? Math.max(1, Number(alert.startLine || 1));
    const findingCode = (!pinned && alert.findingCode) || (sourceText
      ? sourceText.split(/\r?\n/).slice(Math.max(0, alert.startLine - 1), alert.endLine || alert.startLine).join('\n')
      : '');
    const baseInput = {
      id: alert.id,
      engine: alert.engine || 'semgrep',
      ruleId: alert.ruleId,
      cwe: String(alert.cwe || 'CWE-unknown').toUpperCase(),
      severity: alert.severity || 'WARNING',
      message: alert.message || '',
      file: alert.file,
      startLine: Number(alert.startLine || 1),
      endLine: Number(alert.endLine || alert.startLine || 1),
      startColumn: alert.startColumn,
      endColumn: alert.endColumn,
      code,
      codeStartLine,
      findingCode,
      scannerSnippet: (!pinned && alert.scannerSnippet) || findingCode,
      analyzerPathLength: Number(alert.analyzerPathLength || 1),
      corroboratingEngines: alert.corroboratingEngines,
      engineAgreement: Array.isArray(alert.corroboratingEngines) && alert.corroboratingEngines.length > 0
        ? new Set(alert.corroboratingEngines).size
        : Number(alert.engineAgreement || 1),
      sourceRevision: (!pinned && alert.sourceRevision) || evidenceContract.lineRevision?.(findingCode),
      currentRevision: (!pinned && alert.currentRevision) || evidenceContract.lineRevision?.(findingCode),
      sourceSha256: alert.sourceSha256 || (sourceText ? sha256Text(sourceText) : undefined),
      currentSourceSha256: alert.currentSourceSha256 || (sourceText ? sha256Text(sourceText) : undefined),
      confidence: alert.confidence,
      precision: alert.precision
    };
    const scope = workspaceContext.enclosingFunctionName(baseInput.code || '');
    return { alert, repoSlug, scope, baseInput };
  });
}

function runCurrentVulsDetectorArm(preparedInputs, contextByRepo, mods, dataModel) {
  const { evidenceContract, findingRanking, unresolvedRanking } = mods;
  const perRepoFindings = new Map();
  const metaById = new Map();

  for (const { alert, repoSlug, scope, baseInput } of preparedInputs) {
    const context = contextByRepo.get(repoSlug);
    const resolvedCapacities = context ? context.capacityFactsForSink(baseInput.findingCode, scope) : [];
    const contextualInput = {
      ...baseInput,
      resolvedCapacities
    };
    const contract = evidenceContract.buildVulnerabilityEvidenceContract(contextualInput, context);
    const findingObj = {
      ...contextualInput,
      rule: baseInput.ruleId,
      resolvedCapacities
    };
    if (!perRepoFindings.has(repoSlug)) perRepoFindings.set(repoSlug, []);
    perRepoFindings.get(repoSlug).push({ findingObj, alert, contract, resolvedCapacities, scope });
  }

  const allAssessedFindings = [];
  for (const [repoSlug, items] of perRepoFindings.entries()) {
    const context = contextByRepo.get(repoSlug);
    const rankedRepo = findingRanking.rankFindingsPure(
      items.map(i => i.findingObj),
      context,
      { configuredDataModel: () => dataModel }
    );
    const itemById = new Map(items.map(i => [i.alert.id, i]));
    for (const f of rankedRepo) {
      const info = itemById.get(f.id);
      const outcome = f.evidenceContract?.outcome || info.contract.outcome;
      const hasCondition = Boolean(f.evidenceContract?.condition || info.contract.condition);
      metaById.set(f.id, {
        id: f.id,
        repository: info.alert.repository || info.alert.repo || 'unknown',
        file: info.alert.file,
        startLine: info.alert.startLine,
        ruleId: info.alert.ruleId,
        cwe: f.cwe,
        propertyPack: info.contract.claim.propertyPack,
        familyKey: alertFamilyKey(info.alert),
        evidenceOutcome: outcome,
        reviewQueue: f.reviewQueue || findingRanking.reviewQueueForOutcome(outcome, hasCondition),
        hasCondition,
        priorityScore: f.priorityScore,
        resolvedCapacityCount: info.resolvedCapacities.length
      });
      allAssessedFindings.push(f);
    }
  }

  const queueOrder = {
    'violation-supported': 4,
    unresolved: 3,
    'analysis-unavailable': 2,
    'bounded-safety-evidenced': 1
  };
  const rankableOf = f => f.rankingFeatures?.rankableUnresolved || {
    conditionIfTrue: f.evidenceContract?.condition?.ifTrue,
    tier: f.likelihoodTier,
    establishedFactCount: f.evidenceContract?.facts?.length ?? 0,
    missingEvidence: f.evidenceContract?.missingEvidence,
    priorityScore: f.priorityScore,
    engineAgreement: f.evidencePacket?.engineAgreement ?? (f.corroboratingEngines?.length || 1)
  };
  allAssessedFindings.sort((left, right) => {
    const leftOutcome = left.evidenceContract?.outcome || 'unresolved';
    const rightOutcome = right.evidenceContract?.outcome || 'unresolved';
    const bucket = (queueOrder[rightOutcome] || 0) - (queueOrder[leftOutcome] || 0);
    if (bucket !== 0) return bucket;
    if (leftOutcome === 'unresolved') {
      const ladder = unresolvedRanking.compareUnresolved(rankableOf(left), rankableOf(right));
      if (ladder !== 0) return ladder;
    }
    const leftScore = Number.isFinite(left.priorityScore) ? (left.priorityScore || 0) : 0;
    const rightScore = Number.isFinite(right.priorityScore) ? (right.priorityScore || 0) : 0;
    return (rightScore - leftScore) || compareId(left, right);
  });

  return allAssessedFindings.map(f => metaById.get(f.id));
}

function computeTopKMetrics(rankedItems, labelsById, kCutoffs, familyMode = false) {
  const grouped = new Map();
  for (const item of rankedItems) {
    const key = familyMode ? item.familyKey : item.id;
    if (!grouped.has(key)) grouped.set(key, []);
    grouped.get(key).push(item);
  }
  const ordered = [...grouped.values()].map(members => {
    const labels = members.map(item => labelsById.get(item.id)?.label);
    // The first ranked member places its family in the queue. Truth and
    // unsafe refutations come from the labels of the whole selected family.
    const label = labels.includes('true_alert') ? 'true_alert'
      : labels.every(value => value === 'false_alarm') ? 'false_alarm'
        : labels.includes(undefined) ? undefined : 'insufficient_evidence';
    const unsafe = members.some(item => item.evidenceOutcome === 'bounded-safety-evidenced'
      && labelsById.get(item.id)?.label === 'true_alert');
    return { label, unsafe };
  });
  const totalTrueAlerts = ordered.filter(item => item.label === 'true_alert').length;
  let firstTrueRank = null;
  for (let i = 0; i < ordered.length; i++) {
    if (ordered[i].label === 'true_alert') {
      firstTrueRank = i + 1;
      break;
    }
  }

  const atK = {};
  for (const k of kCutoffs) {
    const slice = ordered.slice(0, Math.min(k, ordered.length));
    let tp = 0;
    let fp = 0;
    let indeterminate = 0;
    let pending = 0;
    let unsafeRefutations = 0;
    for (const item of slice) {
      const lbl = item.label;
      if (lbl === 'true_alert') {
        tp++;
        if (item.unsafe) unsafeRefutations++;
      } else if (lbl === 'false_alarm') {
        fp++;
      } else if (lbl === 'insufficient_evidence') {
        indeterminate++;
      } else {
        pending++;
      }
    }
    const determinateInSlice = tp + fp;
    atK[`k_${k}`] = {
      requestedK: k,
      observedK: slice.length,
      determinateInSlice,
      indeterminateInSlice: indeterminate,
      pendingInSlice: pending,
      reviewYieldTrueAlerts: tp,
      precisionAtK: safeDiv(tp, determinateInSlice),
      recallAtK: safeDiv(tp, totalTrueAlerts),
      unsafeRefutationsInSlice: unsafeRefutations
    };
  }

  return {
    unit: familyMode ? 'deduplicated_family' : 'alert',
    totalUnits: ordered.length,
    totalTrueAlerts,
    firstTrueAlertRank: firstTrueRank,
    mrr: firstTrueRank ? Number((1 / firstTrueRank).toFixed(4)) : null,
    atK
  };
}

function summarizeArmMetrics(rankedItems, labelsById, kCutoffs) {
  const totalAlerts = rankedItems.length;
  let humanTrueAlerts = 0;
  let humanFalseAlarms = 0;
  let humanInsufficient = 0;

  let violationSupported = 0;
  let violationTP = 0;
  let violationFP = 0;
  let violationOnInsufficient = 0;
  let violationOnUnreviewed = 0;

  let safetyEvidenced = 0;
  let safetyTN = 0;
  let safetyUnsafeRefutations = 0;
  let safetyOnInsufficient = 0;
  let safetyOnUnreviewed = 0;

  let unresolvedTotal = 0;
  let conditionalTotal = 0;
  let needsReviewTotal = 0;
  let unavailableTotal = 0;

  for (const item of rankedItems) {
    const lbl = labelsById.get(item.id)?.label;
    if (lbl === 'true_alert') humanTrueAlerts++;
    else if (lbl === 'false_alarm') humanFalseAlarms++;
    else if (lbl === 'insufficient_evidence') humanInsufficient++;

    if (item.evidenceOutcome === 'violation-supported') {
      violationSupported++;
      if (lbl === 'true_alert') violationTP++;
      else if (lbl === 'false_alarm') violationFP++;
      else if (lbl === 'insufficient_evidence') violationOnInsufficient++;
      else violationOnUnreviewed++;
    } else if (item.evidenceOutcome === 'bounded-safety-evidenced') {
      safetyEvidenced++;
      if (lbl === 'false_alarm') safetyTN++;
      else if (lbl === 'true_alert') safetyUnsafeRefutations++;
      else if (lbl === 'insufficient_evidence') safetyOnInsufficient++;
      else safetyOnUnreviewed++;
    } else if (item.evidenceOutcome === 'analysis-unavailable') {
      unavailableTotal++;
    } else {
      unresolvedTotal++;
      if (item.hasCondition) conditionalTotal++;
      else needsReviewTotal++;
    }
  }

  const determinateHumanTotal = humanTrueAlerts + humanFalseAlarms;
  const decisiveTotal = violationSupported + safetyEvidenced;
  const decisiveOnDeterminate = (violationTP + violationFP) + (safetyTN + safetyUnsafeRefutations);
  const correctDecisive = violationTP + safetyTN;

  const decisivePrecisionCI = clopperPearsonInterval(correctDecisive, decisiveOnDeterminate);
  const violationPrecisionCI = clopperPearsonInterval(violationTP, violationTP + violationFP);
  const safetyPrecisionCI = clopperPearsonInterval(safetyTN, safetyTN + safetyUnsafeRefutations);
  const unsafeRefutationRateCI = clopperPearsonInterval(safetyUnsafeRefutations, safetyTN + safetyUnsafeRefutations);

  return {
    counts: {
      totalAlerts,
      determinateHumanLabels: determinateHumanTotal,
      humanTrueAlerts,
      humanFalseAlarms,
      humanInsufficientEvidence: humanInsufficient,
      humanUnreviewed: totalAlerts - determinateHumanTotal - humanInsufficient,
      indeterminateRate: safeDiv(humanInsufficient, totalAlerts),
      decisiveAlerts: decisiveTotal,
      decisiveOnDeterminate,
      violationSupported,
      violationTP,
      falseViolations: violationFP,
      violationOnInsufficient,
      violationOnUnreviewed,
      boundedSafetyEvidenced: safetyEvidenced,
      safetyTN,
      unsafeRefutations: safetyUnsafeRefutations,
      safetyOnInsufficient,
      safetyOnUnreviewed,
      unresolvedTotal,
      conditionalTotal,
      needsReviewTotal,
      analysisUnavailableTotal: unavailableTotal
    },
    rates: {
      decisiveCoverage: safeDiv(decisiveTotal, totalAlerts),
      decisiveCoverageAmongDeterminate: safeDiv(decisiveOnDeterminate, determinateHumanTotal),
      conditionalShareAmongUnresolved: safeDiv(conditionalTotal, unresolvedTotal),
      precisionAmongDecisive: decisivePrecisionCI.rate,
      precisionAmongDecisiveCI95: decisivePrecisionCI,
      violationPrecision: violationPrecisionCI.rate,
      violationPrecisionCI95: violationPrecisionCI,
      safetyEvidencePrecision: safetyPrecisionCI.rate,
      safetyEvidencePrecisionCI95: safetyPrecisionCI,
      unsafeRefutationRate: unsafeRefutationRateCI.rate,
      unsafeRefutationUpper95Bound: oneSidedUpperBound95(safetyUnsafeRefutations, safetyTN + safetyUnsafeRefutations),
      trueAlertViolationRecall: safeDiv(violationTP, humanTrueAlerts),
      falseAlarmRefutationRate: safeDiv(safetyTN, humanFalseAlarms)
    },
    topKByAlert: computeTopKMetrics(rankedItems, labelsById, kCutoffs, false),
    topKByDeduplicatedFamily: computeTopKMetrics(rankedItems, labelsById, kCutoffs, true),
    rankedIds: rankedItems.map(i => i.id)
  };
}

function computeRecallSeparation(recallRecords, mods) {
  if (!Array.isArray(recallRecords) || recallRecords.length === 0) {
    return {
      evaluated: false,
      note: 'Detection recall is separated from alert triage; pass recall pairs separately to populate origin-region recall metrics.'
    };
  }
  const { recallEvaluation } = mods;
  const manifestSha256 = sha256Text(JSON.stringify(recallRecords.map(r => r.caseRecord || r)));
  const defaultCoverage = { discoveryComplete: true, scopedComplete: true };
  const baselineCases = recallRecords.map(r => ({
    caseRecord: r.caseRecord || r,
    observations: r.baselineObservations || [],
    coverage: r.baselineCoverage || defaultCoverage
  }));
  const candidateCases = recallRecords.map(r => ({
    caseRecord: r.caseRecord || r,
    observations: r.candidateObservations || [],
    coverage: r.candidateCoverage || defaultCoverage
  }));
  return {
    evaluated: true,
    note: 'Strictly separated detection-recall module (paired origin-region detection vs safe-variant false alarms).',
    comparison: recallEvaluation.compareCampaigns(
      { manifestSha256, cases: baselineCases },
      { manifestSha256, cases: candidateCases }
    )
  };
}

function buildWorkspaceContexts(alerts, workspaceSourcesByRepo, mods) {
  const { workspaceContext } = mods;
  const byRepoSources = new Map();
  if (workspaceSourcesByRepo && typeof workspaceSourcesByRepo === 'object') {
    for (const [rawRepo, filesMap] of Object.entries(workspaceSourcesByRepo)) {
      const repoSlug = normalizeRepoSlug(rawRepo);
      const map = new Map();
      if (filesMap && typeof filesMap === 'object') {
        for (const [relFile, sourceText] of Object.entries(filesMap)) {
          map.set(relFile.replace(/\\/g, '/'), String(sourceText));
        }
      }
      byRepoSources.set(repoSlug, map);
    }
  }

  for (const alert of alerts) {
    const repoSlug = normalizeRepoSlug(alert.repository || alert.repo);
    if (!byRepoSources.has(repoSlug)) byRepoSources.set(repoSlug, new Map());
    const map = byRepoSources.get(repoSlug);
    if (typeof alert.sourceText === 'string' && !map.has(alert.file)) {
      map.set(alert.file.replace(/\\/g, '/'), alert.sourceText);
    }
  }

  const contextByRepo = new Map();
  for (const [repoSlug, fileMap] of byRepoSources.entries()) {
    const ctx = new workspaceContext.WorkspaceContext();
    const entries = [...fileMap.entries()].map(([file, source]) => ({ file, source }));
    if (entries.length > 0) {
      ctx.build(entries);
    }
    contextByRepo.set(repoSlug, ctx);
  }
  return { byRepoSources, contextByRepo };
}

function validatePanel(options) {
  const { alerts, labels, splitsMap = {}, split = 'calibration_pilot' } = options;
  assertNoLeakedFields(alerts);
  assertNoDuplicates(alerts);
  validateCohort(alerts, split, splitsMap);
  return validatedReviews(alerts, labels, split);
}

function scorePanelEvaluation(options) {
  if (options.split === 'held_out_final') {
    throw new FreezeRequiredError('Use the CLI with verified frozen inputs for final scoring.');
  }
  return scoreValidatedPanel(options, validatePanel(options));
}

function scoreValidatedPanel(options, reviews, freeze = null, outDir) {
  const {
    alerts,
    labels,
    labelsMetadata = {},
    workspaceSourcesByRepo = {},
    recallRecords = [],
    split = 'calibration_pilot',
    simulated = false,
    kCutoffs = DEFAULT_K_CUTOFFS,
    dataModel = 'LP64'
  } = options;
  const labelsById = reviews.scoreable;

  const mods = loadProductModules(outDir);
  const { byRepoSources, contextByRepo } = buildWorkspaceContexts(alerts, workspaceSourcesByRepo, mods);
  const preparedInputs = buildCanonicalAlertInputs(alerts, byRepoSources, mods, Boolean(freeze));

  const rawItems = runRawScannerPriorityArm(alerts, mods);
  const contextOffItems = runCurrentVulsDetectorArm(preparedInputs, new Map(), mods, dataModel);
  const currentItems = runCurrentVulsDetectorArm(preparedInputs, contextByRepo, mods, dataModel);

  const arms = {
    raw_scanner_priority: summarizeArmMetrics(rawItems, labelsById, kCutoffs),
    context_off_ablation: summarizeArmMetrics(contextOffItems, labelsById, kCutoffs),
    current_vulsdetector: summarizeArmMetrics(currentItems, labelsById, kCutoffs)
  };

  const pairedDeltas = {
    currentVsRaw_PrecisionAtK25Delta:
      Number.isFinite(arms.current_vulsdetector.topKByAlert.atK.k_25?.precisionAtK) &&
      Number.isFinite(arms.raw_scanner_priority.topKByAlert.atK.k_25?.precisionAtK)
        ? Number((arms.current_vulsdetector.topKByAlert.atK.k_25.precisionAtK - arms.raw_scanner_priority.topKByAlert.atK.k_25.precisionAtK).toFixed(4))
        : null,
    currentVsContextOff_DecisiveCoverageDelta:
      arms.current_vulsdetector.rates.decisiveCoverage !== null &&
      arms.context_off_ablation.rates.decisiveCoverage !== null
        ? Number((arms.current_vulsdetector.rates.decisiveCoverage - arms.context_off_ablation.rates.decisiveCoverage).toFixed(4))
        : null,
    currentVsContextOff_UnsafeRefutationsDelta:
      arms.current_vulsdetector.counts.unsafeRefutations - arms.context_off_ablation.counts.unsafeRefutations
  };

  const humanReviewCompleted = !simulated && hasHumanProvenance(labelsMetadata, reviews);
  return {
    schemaVersion: 1,
    generatedAt: new Date().toISOString(),
    split,
    simulated: Boolean(simulated),
    humanReviewCompleted,
    reviewStatus: simulated ? 'simulated' : humanReviewCompleted ? 'human_review_completed' : 'pending_review',
    freeze,
    scoringSettings: { dataModel, kCutoffs },
    labelSummary: {
      totalLabeled: labelsById.size,
      matchedToInputAlerts: labelsById.size,
      completedReviews: reviews.completed.size,
      pendingReviews: reviews.pendingIds.length,
      reviewerAgreement: computeReviewerAgreement(labels.map(entry => ({
        ...entry, label: labelsById.get(entry.id)?.label, adjudicated: reviews.completed.has(entry.id) && entry.adjudicated
      })))
    },
    arms,
    pairedDeltas,
    detectionRecall: computeRecallSeparation(recallRecords, mods)
  };
}

function parseCliArgs(argv) {
  const opts = {};
  const paths = new Set(['alerts', 'labels', 'splits', 'workspace', 'scanner-settings', 'freeze-manifest', 'out',
    'reviewer-a', 'reviewer-b', 'adjudication']);
  const flags = ['simulated', 'create-freeze', 'verify-freeze', 'ingest-reviews', 'attest-independent-human-review'];
  for (const arg of argv) {
    const match = /^--([a-z-]+)(?:=(.+))?$/.exec(arg);
    const [, key, value] = match ?? [];
    if (key && Object.hasOwn(opts, key)) throw new Error(`Duplicate CLI flag: --${key}`);
    if (paths.has(key) && value) opts[key] = path.resolve(value);
    else if (key === 'split' && value) opts[key] = value;
    else if (flags.includes(key) && value === undefined) opts[key] = true;
    else throw new Error(`Unknown or incomplete CLI flag: ${arg}`);
  }
  return opts;
}

function outputIdentity(file) {
  const abs = fs.existsSync(file) ? fs.realpathSync(file) : file;
  return process.platform === 'win32' ? abs.toLowerCase() : abs;
}

function guardOutput(cli, paths) {
  if (cli.out && paths.some(file => file && outputIdentity(file) === outputIdentity(cli.out))) {
    throw new Error('Output path must differ from every input path.');
  }
}

function ingestCli(cli) {
  const keys = ['alerts', 'reviewer-a', 'reviewer-b', 'adjudication'];
  if (!keys.every(key => cli[key])) throw new Error('Review ingestion requires --alerts, --reviewer-a, --reviewer-b and --adjudication.');
  if (['labels', 'workspace', 'scanner-settings', 'freeze-manifest', 'create-freeze', 'verify-freeze'].some(key => cli[key])) {
    throw new Error('Review ingestion expects packet, split and form inputs.');
  }
  guardOutput(cli, [...keys.map(key => cli[key]), cli.splits]);
  const { data: packet } = readJson(cli.alerts);
  if (packet?.simulated === true && !cli.simulated) throw new Error('This synthetic packet requires --simulated.');
  const alerts = Array.isArray(packet) ? packet : packet?.alerts;
  assertNoLeakedFields(alerts);
  assertNoDuplicates(alerts);
  const split = cli.split || 'calibration_pilot';
  const splits = cli.splits ? readJson(cli.splits).data : {};
  validateCohort(alerts, split, splits);
  if (split === 'held_out_final' && !cli.simulated) assertStudyFinalCohort(alerts, splits);
  return ingestReviewForms({ alerts, reviewerA: cli['reviewer-a'], reviewerB: cli['reviewer-b'], adjudication: cli.adjudication,
    simulated: Boolean(cli.simulated), attest: Boolean(cli['attest-independent-human-review']) });
}

function hasHumanProvenance(metadata, reviews) {
  return metadata?.labelProvenance === 'independent_human_review' && metadata.labelsFrozen === true && Boolean(reviews.completed.size)
    && !reviews.pendingIds.length && metadata.schemaVersion === 1 && metadata.simulated === false
    && ['reviewerA', 'reviewerB', 'adjudication'].every(form => /^[0-9a-f]{64}$/.test(metadata.formSha256?.[form] ?? ''))
    && [...reviews.completed.values()].every(entry => entry.reviewerRecords?.a?.verdict === entry.reviewerA
      && entry.reviewerRecords?.b?.verdict === entry.reviewerB);
}

function runCli(cli) {
  if (cli['ingest-reviews']) return ingestCli(cli);
  if (['reviewer-a', 'reviewer-b', 'adjudication', 'attest-independent-human-review'].some(key => cli[key])) {
    throw new Error('Reviewer form options require --ingest-reviews.');
  }
  const creating = Boolean(cli['create-freeze']);
  const verifying = Boolean(cli['verify-freeze']);
  if (creating && (verifying || cli['freeze-manifest'])) throw new Error('Create a freeze with a new output path.');
  if (creating && cli.out && fs.existsSync(cli.out)) throw new Error('Freeze output already exists. Choose a new path.');
  if (!cli.alerts || !cli.labels) throw new Error('Provide --alerts=<json> and --labels=<json>. See the panel scoring runbook.');
  const inputPaths = { alerts: cli.alerts, labels: cli.labels, splits: cli.splits,
    workspace: cli.workspace, scannerSettings: cli['scanner-settings'], manifest: cli['freeze-manifest'] };
  guardOutput(cli, Object.values(inputPaths));
  const inputs = Object.fromEntries(Object.entries(inputPaths).filter(([, file]) => file).map(([key, file]) => [key, readJson(file)]));
  const alertsDoc = inputs.alerts.data;
  const labelsDoc = inputs.labels.data;
  const split = cli.split || 'calibration_pilot';
  const simulated = Boolean(cli.simulated);
  const options = {
    alerts: Array.isArray(alertsDoc) ? alertsDoc : alertsDoc?.alerts,
    labels: Array.isArray(labelsDoc) ? labelsDoc : labelsDoc?.labels,
    labelsMetadata: Array.isArray(labelsDoc) ? {} : labelsDoc,
    splitsMap: inputs.splits?.data ?? {},
    workspaceSourcesByRepo: alertsDoc?.workspaceSourcesByRepo ?? {},
    recallRecords: alertsDoc?.recallRecords ?? [],
    split, simulated
  };
  if ((options.labelsMetadata?.simulated === true || alertsDoc?.simulated === true) && !simulated) {
    throw new FreezeRequiredError('These simulated inputs require --simulated.');
  }
  const reviews = validatePanel(options);
  if (split === 'held_out_final' && !simulated) assertStudyFinalCohort(options.alerts, options.splitsMap);
  if (split !== 'held_out_final' && !creating && !verifying && !inputs.manifest) {
    if (inputs.workspace || inputs.scannerSettings) throw new Error('Sidecar inputs require freeze creation or verification.');
    return scoreValidatedPanel(options, reviews);
  }
  if (!creating && !inputs.manifest) throw new FreezeRequiredError('Final scoring requires --freeze-manifest.');
  if (!creating && !inputs.manifest.data) throw new FreezeRequiredError('Freeze manifest is empty.');
  if (options.labelsMetadata?.simulated !== simulated) {
    throw new FreezeRequiredError('Frozen labels must explicitly match the run simulation status.');
  }
  if (!reviews.completed.size || reviews.pendingIds.length) {
    throw new FreezeRequiredError('Freeze requires a nonempty cohort with completed reviews.');
  }
  if (!simulated && !hasHumanProvenance(options.labelsMetadata, reviews)) {
    throw new FreezeRequiredError('Frozen scoring requires complete independent human reviews and a label-freeze attestation.');
  }
  const frozen = inspectFrozenInputs(inputs, split, simulated, inputs.manifest?.data);
  if (alertsDoc?.workspaceSourcesByRepo) throw new FreezeRequiredError('Use the explicit frozen workspace snapshot.');
  const settings = inputs.scannerSettings.data;
  assertScannerSettings(settings);
  options.workspaceSourcesByRepo = validateWorkspace(options.alerts, inputs.workspace.data);
  options.kCutoffs = settings.kCutoffs;
  options.dataModel = settings.targetDataModel;
  return withFrozenImplementation(simulated, (outDir, identity) => {
    if (creating) return { ...frozen, ...identity };
    verifyFrozenImplementation(inputs.manifest.data, identity);
    const receipt = { ...frozen, ...identity, freezeManifestSha256: inputs.manifest.sha256 };
    if (verifying) return { status: 'freeze_verified', simulated, freeze: receipt };
    return scoreValidatedPanel(options, reviews, receipt, outDir);
  });
}

if (require.main === module) {
  try {
    const cli = parseCliArgs(process.argv.slice(2));
    const result = runCli(cli);
    if (cli.out) writeJsonAtomic(cli.out, result);
    else console.log(JSON.stringify(result, null, 2));
  } catch (error) {
    console.error(`${error.name}: ${error.message}`);
    if (error.stdout?.length) console.error(String(error.stdout));
    process.exitCode = 1;
  }
}

module.exports = {
  LeakageError,
  DuplicateAlertError,
  SplitOverlapError,
  FreezeRequiredError,
  FORBIDDEN_INPUT_KEYS,
  VALID_HUMAN_LABELS,
  assertNoLeakedFields,
  assertNoDuplicates,
  assertDisjointSplits,
  clopperPearsonInterval,
  oneSidedUpperBound95,
  computeCohensKappa,
  computeReviewerAgreement,
  scorePanelEvaluation,
  validatePanel,
  loadProductModules,
  buildCanonicalAlertInputs,
  buildWorkspaceContexts,
  runRawScannerPriorityArm,
  runCurrentVulsDetectorArm,
  alertFamilyKey,
  summarizeArmMetrics
};
