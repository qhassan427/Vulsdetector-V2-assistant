#!/usr/bin/env node
'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');

const projectRoot = path.resolve(__dirname, '..');
const defaultOutDir = path.join(projectRoot, 'evaluation', 'results', 'last-iteration');
const ALLOWED_EVIDENCE_OUTCOMES = new Set([
  'violation-supported',
  'bounded-safety-evidenced',
  'unresolved',
  'analysis-unavailable'
]);

function replayError(message, exitCode = 2) {
  const err = new Error(message);
  err.exitCode = exitCode;
  return err;
}

function hashFile(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function readJsonStrict(filePath, label) {
  if (!fs.existsSync(filePath)) {
    throw replayError(`required input missing (${label || path.basename(filePath)}): ${filePath}`);
  }
  let raw;
  try {
    raw = fs.readFileSync(filePath, 'utf8');
  } catch (error) {
    throw replayError(`unreadable input (${label || path.basename(filePath)}): ${filePath} (${error.message})`);
  }
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('expected JSON object');
    }
    return parsed;
  } catch (error) {
    throw replayError(`malformed JSON in ${filePath}: ${error.message}`);
  }
}

function writeTextAtomic(filePath, content) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tempPath = `${filePath}.tmp.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2)}`;
  try {
    fs.writeFileSync(tempPath, content, 'utf8');
    fs.renameSync(tempPath, filePath);
  } catch (error) {
    try { fs.rmSync(tempPath, { force: true }); } catch { /* ignore cleanup */ }
    throw error;
  }
}

function writeJsonAtomic(filePath, payload) {
  writeTextAtomic(filePath, JSON.stringify(payload, null, 2) + '\n');
}

function assertNonNegativeInt(value, name) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0) {
    throw replayError(`invalid integer metric: ${name} (got ${String(value)})`);
  }
}

function assertNonNegativeFinite(value, name) {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    throw replayError(`invalid numeric metric: ${name} (got ${String(value)})`);
  }
}

function assertProbability(value, name) {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > 1) {
    throw replayError(`invalid probability metric (expected number in [0, 1]): ${name} (got ${String(value)})`);
  }
}

function assertOutcomeKeysKnown(evidenceOutcomes, contextLabel) {
  if (!evidenceOutcomes || typeof evidenceOutcomes !== 'object' || Array.isArray(evidenceOutcomes)) {
    throw replayError(`invalid evidenceOutcomes map: ${contextLabel}`);
  }
  for (const [outcome, count] of Object.entries(evidenceOutcomes)) {
    if (!ALLOWED_EVIDENCE_OUTCOMES.has(outcome)) {
      throw replayError(`unknown evidenceOutcome '${outcome}' in ${contextLabel}`);
    }
    assertNonNegativeInt(count, `${contextLabel}.evidenceOutcomes[${outcome}]`);
  }
}

function scanMetrics(scan, tag, options = {}) {
  const { isLarge = false, unavailableReason } = options;
  if (!scan) {
    if (isLarge && unavailableReason) {
      if (typeof unavailableReason !== 'string' || !unavailableReason.trim()) {
        throw replayError('invalid unavailable reason for large scan');
      }
      return { unavailable: true, reason: unavailableReason.trim() };
    }
    return null;
  }
  if (!tag || typeof tag !== 'string' || !tag.trim()) {
    throw replayError(`invalid scan tag: ${String(tag)}`);
  }
  const s = scan.summary || {};
  const o = s.evidenceOutcomes;
  if (!s || typeof s !== 'object' || !o || typeof o !== 'object') {
    throw replayError(`invalid required scan summary: ${tag}`);
  }
  assertOutcomeKeysKnown(o, `${tag}.summary`);
  assertNonNegativeInt(s.findings, `${tag}.summary.findings`);
  assertProbability(s.decisiveEvidenceCoverage, `${tag}.summary.decisiveEvidenceCoverage`);
  assertNonNegativeInt(s.conditionalFindings, `${tag}.summary.conditionalFindings`);

  const violation = o['violation-supported'] ?? 0;
  const safety = o['bounded-safety-evidenced'] ?? 0;
  const unresolved = o.unresolved ?? 0;
  const unavailable = o['analysis-unavailable'] ?? 0;
  if (violation + safety + unresolved + unavailable !== s.findings) {
    throw replayError(
      `scan summary outcome counts do not reconcile with findings in ${tag}: `
      + `${violation} + ${safety} + ${unresolved} + ${unavailable} !== ${s.findings}`
    );
  }
  if (!isLarge && s.findings === 0) {
    throw replayError(`invalid empty unseen scan (0 findings): ${tag}`);
  }
  const expectedScanCoverage = s.findings > 0 ? (violation + safety) / s.findings : 0;
  if (Math.abs(s.decisiveEvidenceCoverage - expectedScanCoverage) > 1e-9) {
    throw replayError(
      `scan decisiveEvidenceCoverage (${s.decisiveEvidenceCoverage}) does not reconcile with `
      + `(violation + safety) / findings (${violation + safety} / ${s.findings} = ${expectedScanCoverage}) in ${tag}`
    );
  }

  const byPack = {};
  for (const [pack, count] of Object.entries(s.propertyPacks || {})) {
    assertNonNegativeInt(count, `${tag}.summary.propertyPacks[${pack}]`);
    byPack[pack] = count;
  }

  let repositories;
  if (scan.repositories !== undefined) {
    if (!Array.isArray(scan.repositories) || scan.repositories.length === 0) {
      throw replayError(`invalid repositories array in scan ${tag}`);
    }
    repositories = scan.repositories.map((repo, idx) => {
      if (!repo || typeof repo.repository !== 'string' || !repo.repository.trim()) {
        throw replayError(`malformed repository entry at index ${idx} in ${tag}`);
      }
      const ro = repo.evidenceOutcomes || {};
      assertOutcomeKeysKnown(ro, `${tag}.repositories[${repo.repository}]`);
      const rv = ro['violation-supported'] ?? 0;
      const rs = ro['bounded-safety-evidenced'] ?? 0;
      const ru = ro.unresolved ?? 0;
      const rx = ro['analysis-unavailable'] ?? 0;
      const rFindings = Array.isArray(repo.findings) ? repo.findings.length : (rv + rs + ru + rx);
      if (rv + rs + ru + rx !== rFindings) {
        throw replayError(
          `repository '${repo.repository}' outcomes do not reconcile with finding inventory in ${tag}: `
          + `${rv} + ${rs} + ${ru} + ${rx} !== ${rFindings}`
        );
      }
      assertNonNegativeInt(repo.sourceFiles, `${tag}.repositories[${repo.repository}].sourceFiles`);
      return {
        repository: repo.repository,
        origin: repo.origin || null,
        commit: repo.commit || null,
        sourceFiles: repo.sourceFiles,
        findings: rFindings,
        violation: rv,
        safety: rs,
        unresolved: ru,
        unavailable: rx
      };
    });

    const sumFindings = repositories.reduce((a, r) => a + r.findings, 0);
    const sumViolation = repositories.reduce((a, r) => a + r.violation, 0);
    const sumSafety = repositories.reduce((a, r) => a + r.safety, 0);
    const sumUnresolved = repositories.reduce((a, r) => a + r.unresolved, 0);
    const sumUnavailable = repositories.reduce((a, r) => a + r.unavailable, 0);
    if (
      sumFindings !== s.findings
      || sumViolation !== violation
      || sumSafety !== safety
      || sumUnresolved !== unresolved
      || sumUnavailable !== unavailable
    ) {
      throw replayError(`per-repository outcome totals do not reconcile with scan summary in ${tag}`);
    }
  }

  const base = {
    tag: tag.trim(),
    findings: s.findings,
    violation,
    safety,
    unresolved,
    unavailable,
    decisiveCoverage: s.decisiveEvidenceCoverage,
    conditionalFindings: s.conditionalFindings,
    ...(Number.isInteger(s.sourceFiles) ? { sourceFiles: s.sourceFiles } : {}),
    byPack,
    ...(repositories ? { repositories } : {})
  };

  if (isLarge || s.admission || s.wallClockMs !== undefined || s.maxRssBytes !== undefined) {
    if (!s.admission || typeof s.admission !== 'object') {
      if (isLarge) {
        throw replayError(`large scan ${tag} is missing required summary.admission metadata`);
      }
      return base;
    }
    assertNonNegativeInt(s.admission.admitted, `${tag}.summary.admission.admitted`);
    assertNonNegativeInt(s.admission.eligible, `${tag}.summary.admission.eligible`);
    if (s.admission.admitted > s.admission.eligible) {
      throw replayError(`invalid large admission: admitted (${s.admission.admitted}) > eligible (${s.admission.eligible})`);
    }
    if (typeof s.admission.truncated !== 'boolean') {
      throw replayError(`invalid large admission.truncated boolean in ${tag}`);
    }
    assertNonNegativeFinite(s.wallClockMs, `${tag}.summary.wallClockMs`);
    assertNonNegativeInt(s.maxRssBytes, `${tag}.summary.maxRssBytes`);
    return {
      ...base,
      admitted: s.admission.admitted,
      eligible: s.admission.eligible,
      truncated: s.admission.truncated,
      wallClockMs: s.wallClockMs,
      maxRssBytes: s.maxRssBytes,
      ...(s.memoryScope ? { memoryScope: s.memoryScope } : {})
    };
  }

  return base;
}

function normalizeRealAuditByPack(realAudit) {
  const byPack = {};
  const byPackOutcome = {};

  if (realAudit.byPackOutcome && typeof realAudit.byPackOutcome === 'object' && !Array.isArray(realAudit.byPackOutcome)) {
    for (const [pack, outcomes] of Object.entries(realAudit.byPackOutcome)) {
      if (!outcomes || typeof outcomes !== 'object' || Array.isArray(outcomes)) {
        throw replayError(`invalid realAudit.byPackOutcome[${pack}]`);
      }
      byPack[pack] = byPack[pack] || { applied: 0, survived: 0 };
      byPackOutcome[pack] = {};
      for (const [outcome, stat] of Object.entries(outcomes)) {
        if (!stat || typeof stat !== 'object') {
          throw replayError(`invalid realAudit.byPackOutcome[${pack}][${outcome}]`);
        }
        assertNonNegativeInt(stat.applied, `realAudit.byPackOutcome[${pack}][${outcome}].applied`);
        assertNonNegativeInt(stat.survived, `realAudit.byPackOutcome[${pack}][${outcome}].survived`);
        const held = stat.held !== undefined ? stat.held : (stat.applied - stat.survived);
        assertNonNegativeInt(held, `realAudit.byPackOutcome[${pack}][${outcome}].held`);
        if (held + stat.survived !== stat.applied) {
          throw replayError(`realAudit.byPackOutcome[${pack}][${outcome}] held + survived !== applied`);
        }
        byPackOutcome[pack][outcome] = { applied: stat.applied, survived: stat.survived, held };
        byPack[pack].applied += stat.applied;
        byPack[pack].survived += stat.survived;
      }
    }
  } else {
    for (const [name, stat] of Object.entries(realAudit.byOperator || {})) {
      if (!stat || typeof stat !== 'object') {
        throw replayError(`invalid realAudit.byOperator[${name}]`);
      }
      assertNonNegativeInt(stat.applied, `realAudit.byOperator[${name}].applied`);
      assertNonNegativeInt(stat.survived, `realAudit.byOperator[${name}].survived`);
      if (stat.survived > stat.applied) {
        throw replayError(`realAudit.byOperator[${name}].survived > applied`);
      }
      const pack = stat.pack || 'extent-range';
      const outcome = stat.outcome || 'bounded-safety-evidenced';
      byPack[pack] = byPack[pack] || { applied: 0, survived: 0 };
      byPack[pack].applied += stat.applied;
      byPack[pack].survived += stat.survived;

      byPackOutcome[pack] = byPackOutcome[pack] || {};
      const entry = byPackOutcome[pack][outcome] || (byPackOutcome[pack][outcome] = { applied: 0, survived: 0, held: 0 });
      entry.applied += stat.applied;
      entry.survived += stat.survived;
      entry.held += (stat.applied - stat.survived);
    }
  }

  return { byPack, byPackOutcome };
}

function validateMetrics(metrics) {
  if (!metrics || typeof metrics !== 'object' || Array.isArray(metrics)) {
    throw replayError('required metrics object missing');
  }
  if (!metrics.unseen || !metrics.reviewed || !metrics.soundness || !metrics.realAudit) {
    throw replayError('required metrics missing');
  }

  // Reviewed validation
  const r = metrics.reviewed;
  if (typeof r !== 'object' || Array.isArray(r)) {
    throw replayError('invalid metrics.reviewed');
  }
  for (const intKey of ['decisiveRecords', 'unsafeRefutations', 'unresolvedRecords', 'conditionalRecords']) {
    assertNonNegativeInt(r[intKey], `reviewed.${intKey}`);
  }
  for (const optIntKey of ['supportedRecords', 'safetyEvidenceRecords', 'unavailableRecords', 'totalRecords']) {
    if (r[optIntKey] !== undefined) {
      assertNonNegativeInt(r[optIntKey], `reviewed.${optIntKey}`);
    }
  }
  assertProbability(r.decisiveCoverage, 'reviewed.decisiveCoverage');
  if (r.supportedPrecision === null) {
    if (r.supportedRecords !== undefined && r.supportedRecords > 0) {
      throw replayError('reviewed.supportedPrecision cannot be null when supportedRecords > 0');
    }
  } else {
    assertProbability(r.supportedPrecision, 'reviewed.supportedPrecision');
  }
  if (r.safetyEvidencePrecision === null) {
    if (r.safetyEvidenceRecords !== undefined && r.safetyEvidenceRecords > 0) {
      throw replayError('reviewed.safetyEvidencePrecision cannot be null when safetyEvidenceRecords > 0');
    }
  } else {
    assertProbability(r.safetyEvidencePrecision, 'reviewed.safetyEvidencePrecision');
  }
  const reviewedTotal = r.decisiveRecords + r.unresolvedRecords + (r.unavailableRecords ?? 0);
  if (reviewedTotal <= 0) {
    throw replayError('invalid zero denominator in reviewed metrics');
  }
  if (r.totalRecords !== undefined && reviewedTotal !== r.totalRecords) {
    throw replayError(`reviewed outcome counts do not reconcile with totalRecords: ${reviewedTotal} !== ${r.totalRecords}`);
  }
  const expectedReviewedCoverage = r.decisiveRecords / reviewedTotal;
  if (Math.abs(r.decisiveCoverage - expectedReviewedCoverage) > 1e-9) {
    throw replayError(
      `reviewed.decisiveCoverage (${r.decisiveCoverage}) does not reconcile with decisiveRecords / totalRecords `
      + `(${r.decisiveRecords} / ${reviewedTotal} = ${expectedReviewedCoverage})`
    );
  }
  if (r.supportedRecords !== undefined && r.safetyEvidenceRecords !== undefined) {
    if (r.supportedRecords + r.safetyEvidenceRecords !== r.decisiveRecords) {
      throw replayError('reviewed supportedRecords + safetyEvidenceRecords !== decisiveRecords');
    }
    if (r.unsafeRefutations > r.safetyEvidenceRecords) {
      throw replayError('reviewed unsafeRefutations exceeds safetyEvidenceRecords');
    }
  }
  if (r.conditionalRecords > reviewedTotal) {
    throw replayError('reviewed conditionalRecords exceeds total reviewed records');
  }

  // Unseen validation
  const u = metrics.unseen;
  if (typeof u !== 'object' || Array.isArray(u) || typeof u.tag !== 'string' || !u.tag.trim()) {
    throw replayError('invalid metrics.unseen or missing scan tag');
  }
  for (const intKey of ['findings', 'violation', 'safety', 'unresolved', 'conditionalFindings']) {
    assertNonNegativeInt(u[intKey], `unseen.${intKey}`);
  }
  const unseenUnavail = u.unavailable ?? 0;
  assertNonNegativeInt(unseenUnavail, 'unseen.unavailable');
  assertProbability(u.decisiveCoverage, 'unseen.decisiveCoverage');
  if (u.findings <= 0) {
    throw replayError('invalid unseen denominator: findings must be > 0');
  }
  if (u.violation + u.safety + u.unresolved + unseenUnavail !== u.findings) {
    throw replayError(`unseen outcome counts do not reconcile with findings: ${u.violation} + ${u.safety} + ${u.unresolved} + ${unseenUnavail} !== ${u.findings}`);
  }
  const expectedUnseenCoverage = (u.violation + u.safety) / u.findings;
  if (Math.abs(u.decisiveCoverage - expectedUnseenCoverage) > 1e-9) {
    throw replayError(
      `unseen.decisiveCoverage (${u.decisiveCoverage}) does not reconcile with (violation + safety) / findings `
      + `(${u.violation + u.safety} / ${u.findings} = ${expectedUnseenCoverage})`
    );
  }
  if (u.conditionalFindings > u.findings) {
    throw replayError('unseen conditionalFindings exceeds findings');
  }
  if (u.repositories !== undefined) {
    if (!Array.isArray(u.repositories) || u.repositories.length === 0) {
      throw replayError('invalid unseen.repositories array');
    }
    let rf = 0, rv = 0, rs = 0, ru = 0, rx = 0;
    for (const repo of u.repositories) {
      if (!repo || typeof repo.repository !== 'string' || !repo.repository.trim()) {
        throw replayError('malformed unseen repository denominator entry');
      }
      for (const k of ['sourceFiles', 'findings', 'violation', 'safety', 'unresolved', 'unavailable']) {
        assertNonNegativeInt(repo[k], `unseen.repositories[${repo.repository}].${k}`);
      }
      if (repo.violation + repo.safety + repo.unresolved + repo.unavailable !== repo.findings) {
        throw replayError(`unseen repository ${repo.repository} outcomes do not reconcile with findings`);
      }
      rf += repo.findings;
      rv += repo.violation;
      rs += repo.safety;
      ru += repo.unresolved;
      rx += repo.unavailable;
    }
    if (rf !== u.findings || rv !== u.violation || rs !== u.safety || ru !== u.unresolved || rx !== unseenUnavail) {
      throw replayError('unseen repository sums do not reconcile with summary');
    }
  }

  // Optional large validation
  if (metrics.large !== null && metrics.large !== undefined) {
    const l = metrics.large;
    if (typeof l !== 'object' || Array.isArray(l)) {
      throw replayError('invalid metrics.large');
    }
    if (l.unavailable === true) {
      if (typeof l.reason !== 'string' || !l.reason.trim()) {
        throw replayError('metrics.large.unavailable=true requires non-empty reason');
      }
    } else {
      if (typeof l.tag !== 'string' || !l.tag.trim()) {
        throw replayError('invalid metrics.large.tag');
      }
      for (const intKey of ['admitted', 'eligible', 'findings', 'violation', 'safety', 'unresolved', 'maxRssBytes']) {
        assertNonNegativeInt(l[intKey], `large.${intKey}`);
      }
      if (l.admitted > l.eligible) {
        throw replayError(`invalid large admission: admitted (${l.admitted}) > eligible (${l.eligible})`);
      }
      if (typeof l.truncated !== 'boolean') {
        throw replayError('invalid metrics.large.truncated');
      }
      const lUnavail = l.unavailable ?? 0;
      assertNonNegativeInt(lUnavail, 'large.unavailable');
      if (l.violation + l.safety + l.unresolved + lUnavail !== l.findings) {
        throw replayError('large outcome counts do not reconcile with findings');
      }
      assertProbability(l.decisiveCoverage, 'large.decisiveCoverage');
      const expectedLargeCoverage = l.findings > 0 ? (l.violation + l.safety) / l.findings : 0;
      if (Math.abs(l.decisiveCoverage - expectedLargeCoverage) > 1e-9) {
        throw replayError(
          `large.decisiveCoverage (${l.decisiveCoverage}) does not reconcile with (violation + safety) / findings `
          + `(${l.violation + l.safety} / ${l.findings} = ${expectedLargeCoverage})`
        );
      }
      assertNonNegativeFinite(l.wallClockMs, 'large.wallClockMs');
      if (l.repositories !== undefined) {
        if (!Array.isArray(l.repositories) || l.repositories.length === 0) {
          throw replayError('invalid large.repositories');
        }
        let rf = 0, rv = 0, rs = 0, ru = 0, rx = 0;
        for (const repo of l.repositories) {
          for (const k of ['sourceFiles', 'findings', 'violation', 'safety', 'unresolved', 'unavailable']) {
            assertNonNegativeInt(repo[k], `large.repositories[${repo.repository}].${k}`);
          }
          if (repo.violation + repo.safety + repo.unresolved + repo.unavailable !== repo.findings) {
            throw replayError(`large repository ${repo.repository} outcomes do not reconcile`);
          }
          rf += repo.findings; rv += repo.violation; rs += repo.safety; ru += repo.unresolved; rx += repo.unavailable;
        }
        if (rf !== l.findings || rv !== l.violation || rs !== l.safety || ru !== l.unresolved || rx !== lUnavail) {
          throw replayError('large repository sums do not reconcile with summary');
        }
      }
    }
  }

  // Soundness validation
  const s = metrics.soundness;
  if (typeof s !== 'object' || Array.isArray(s)) {
    throw replayError('invalid metrics.soundness');
  }
  for (const intKey of ['held', 'soundnessFailures', 'recallRegressions', 'baseRegressions']) {
    assertNonNegativeInt(s[intKey], `soundness.${intKey}`);
  }
  if (s.notApplicable !== undefined) {
    assertNonNegativeInt(s.notApplicable, 'soundness.notApplicable');
  }
  if (s.held <= 0) {
    throw replayError('invalid empty soundness audit (held === 0)');
  }

  // Real audit validation
  const ra = metrics.realAudit;
  if (typeof ra !== 'object' || Array.isArray(ra)) {
    throw replayError('invalid metrics.realAudit');
  }
  for (const intKey of ['perturbations', 'held', 'survivingRefutations']) {
    assertNonNegativeInt(ra[intKey], `realAudit.${intKey}`);
  }
  if (ra.verdictsNotReproduced !== undefined) {
    assertNonNegativeInt(ra.verdictsNotReproduced, 'realAudit.verdictsNotReproduced');
  }
  if (ra.sourceUnreadable !== undefined) {
    assertNonNegativeInt(ra.sourceUnreadable, 'realAudit.sourceUnreadable');
  }
  if (ra.scan !== u.tag) {
    throw replayError(`real audit scan '${ra.scan}' does not match unseen scan tag '${u.tag}'`);
  }
  if (ra.perturbations <= 0) {
    throw replayError('invalid empty real-code audit (perturbations === 0)');
  }
  if (ra.held + ra.survivingRefutations !== ra.perturbations) {
    throw replayError(`realAudit held (${ra.held}) + survivingRefutations (${ra.survivingRefutations}) !== perturbations (${ra.perturbations})`);
  }
  if (ra.byPackOutcome !== undefined) {
    if (!ra.byPackOutcome || typeof ra.byPackOutcome !== 'object' || Array.isArray(ra.byPackOutcome)) {
      throw replayError('invalid realAudit.byPackOutcome');
    }
    let packEntries = 0;
    let sumApplied = 0;
    let sumSurvived = 0;
    let sumHeld = 0;
    for (const [pack, outcomes] of Object.entries(ra.byPackOutcome)) {
      if (!outcomes || typeof outcomes !== 'object') {
        throw replayError(`invalid realAudit.byPackOutcome[${pack}]`);
      }
      for (const [outcome, stat] of Object.entries(outcomes)) {
        assertNonNegativeInt(stat.applied, `realAudit.byPackOutcome[${pack}][${outcome}].applied`);
        assertNonNegativeInt(stat.survived, `realAudit.byPackOutcome[${pack}][${outcome}].survived`);
        assertNonNegativeInt(stat.held, `realAudit.byPackOutcome[${pack}][${outcome}].held`);
        if (stat.held + stat.survived !== stat.applied) {
          throw replayError(`realAudit.byPackOutcome[${pack}][${outcome}] held + survived !== applied`);
        }
        packEntries++;
        sumApplied += stat.applied;
        sumSurvived += stat.survived;
        sumHeld += stat.held;
      }
    }
    if (packEntries > 0 && (sumApplied !== ra.perturbations || sumSurvived !== ra.survivingRefutations || sumHeld !== ra.held)) {
      throw replayError(
        `realAudit.byPackOutcome totals do not reconcile with perturbations/held/survivingRefutations `
        + `(${sumApplied}/${sumHeld}/${sumSurvived} !== ${ra.perturbations}/${ra.held}/${ra.survivingRefutations})`
      );
    }
  }
}

function extractMetrics(inputs) {
  if (!inputs || typeof inputs !== 'object') {
    throw replayError('extractMetrics requires an input object');
  }
  const {
    label,
    reviewed,
    unseenScan,
    unseenTag,
    largeScan,
    largeTag,
    largeUnavailableReason,
    soundness,
    realAudit,
    git,
    sourceManifest
  } = inputs;

  if (!label || typeof label !== 'string' || !label.trim()) {
    throw replayError('missing required label');
  }
  if (!reviewed || !unseenScan || !soundness || !realAudit) {
    throw replayError('required inputs missing (reviewed, unseenScan, soundness, realAudit)');
  }

  const c = reviewed.contractMetrics;
  if (!c || typeof c !== 'object') {
    throw replayError('invalid reviewed.contractMetrics');
  }

  const reviewedObj = {
    decisiveCoverage: c.decisiveCoverage,
    decisiveRecords: c.decisiveRecords,
    ...(c.supportedRecords !== undefined ? { supportedRecords: c.supportedRecords } : {}),
    ...(c.safetyEvidenceRecords !== undefined ? { safetyEvidenceRecords: c.safetyEvidenceRecords } : {}),
    unavailableRecords: c.unavailableRecords ?? 0,
    ...(reviewed.decisiveDoubleReviewedRecords !== undefined ? { totalRecords: reviewed.decisiveDoubleReviewedRecords } : {}),
    supportedPrecision: c.supportedPrecision,
    safetyEvidencePrecision: c.safetyEvidencePrecision,
    unsafeRefutations: c.unsafeRefutations,
    unresolvedRecords: c.unresolvedRecords,
    conditionalRecords: c.conditionalRecords
  };

  const sSum = soundness.summary;
  if (!sSum || typeof sSum !== 'object') {
    throw replayError('invalid soundness.summary');
  }

  const { byPack, byPackOutcome } = normalizeRealAuditByPack(realAudit);

  const metrics = {
    schemaVersion: 1,
    label: label.trim(),
    generatedAt: new Date().toISOString(),
    git: git || { head: 'unknown', dirtyFiles: 0 },
    reviewed: reviewedObj,
    unseen: scanMetrics(unseenScan, unseenTag, { isLarge: false }),
    large: scanMetrics(largeScan, largeTag, { isLarge: true, unavailableReason: largeUnavailableReason }),
    soundness: {
      held: sSum.held,
      soundnessFailures: sSum.soundnessFailures,
      recallRegressions: sSum.recallRegressions,
      ...(sSum.notApplicable !== undefined ? { notApplicable: sSum.notApplicable } : {}),
      baseRegressions: sSum.baseRegressions
    },
    realAudit: {
      scan: realAudit.scan,
      perturbations: realAudit.perturbations,
      held: realAudit.held,
      survivingRefutations: realAudit.survivingRefutations,
      ...(realAudit.verdictsNotReproduced !== undefined ? { verdictsNotReproduced: realAudit.verdictsNotReproduced } : {}),
      ...(realAudit.sourceUnreadable !== undefined ? { sourceUnreadable: realAudit.sourceUnreadable } : {}),
      byPack,
      byPackOutcome
    },
    ...(sourceManifest ? { sourceManifest } : {})
  };

  validateMetrics(metrics);
  return metrics;
}

function flatten(prefix, value, out) {
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    for (const [k, v] of Object.entries(value)) {
      flatten(prefix ? `${prefix}.${k}` : k, v, out);
    }
  } else if (typeof value === 'number') {
    out[prefix] = value;
  }
  return out;
}

function compareMetrics(before, after) {
  validateMetrics(before);
  validateMetrics(after);
  const b = flatten('', {
    reviewed: before.reviewed,
    unseen: before.unseen,
    large: before.large && !before.large.unavailable ? before.large : null,
    soundness: before.soundness,
    realAudit: before.realAudit
  }, {});
  const a = flatten('', {
    reviewed: after.reviewed,
    unseen: after.unseen,
    large: after.large && !after.large.unavailable ? after.large : null,
    soundness: after.soundness,
    realAudit: after.realAudit
  }, {});

  const keys = [...new Set([...Object.keys(b), ...Object.keys(a)])].sort();
  const rows = keys.map(metric => ({
    metric,
    before: b[metric],
    after: a[metric],
    delta: a[metric] !== undefined && b[metric] !== undefined ? a[metric] - b[metric] : undefined
  }));

  const regressions = [];
  const val = (m, k) => m[k] ?? 0;
  if (val(a, 'reviewed.unsafeRefutations') > val(b, 'reviewed.unsafeRefutations')) {
    regressions.push(`reviewed.unsafeRefutations increased (${val(b, 'reviewed.unsafeRefutations')} -> ${val(a, 'reviewed.unsafeRefutations')})`);
  }
  for (const k of ['reviewed.supportedPrecision', 'reviewed.safetyEvidencePrecision']) {
    if (a[k] !== undefined && b[k] !== undefined && a[k] < b[k] - 1e-12) {
      regressions.push(`${k} decreased (${b[k]} -> ${a[k]})`);
    }
  }
  if (val(a, 'soundness.soundnessFailures') > 0) {
    regressions.push(`soundness.soundnessFailures > 0 (${val(a, 'soundness.soundnessFailures')})`);
  }
  if (val(a, 'realAudit.survivingRefutations') > 0) {
    regressions.push(`realAudit.survivingRefutations > 0 (${val(a, 'realAudit.survivingRefutations')})`);
  }
  if (val(b, 'reviewed.decisiveCoverage') - val(a, 'reviewed.decisiveCoverage') > 0.02 + 1e-12) {
    regressions.push(
      `reviewed.decisiveCoverage dropped by more than 0.02 (${val(b, 'reviewed.decisiveCoverage')} -> ${val(a, 'reviewed.decisiveCoverage')})`
    );
  }

  return { rows, regressions };
}

function renderMarkdown(cmp, labels) {
  const fmt = v => (v === undefined ? '—' : String(Math.round(v * 1000) / 1000));
  const lines = [
    `| metric | ${labels.before} | ${labels.after} | delta |`,
    '|---|---:|---:|---:|',
    ...cmp.rows.map(r => `| ${r.metric} | ${fmt(r.before)} | ${fmt(r.after)} | ${fmt(r.delta)} |`)
  ];
  lines.push('', cmp.regressions.length ? `**Regressions:** ${cmp.regressions.join('; ')}` : '**Regressions:** none');
  return lines.join('\n');
}

function gitInfo() {
  const head = execFileSync('git', ['-C', projectRoot, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  const branch = execFileSync('git', ['-C', projectRoot, 'rev-parse', '--abbrev-ref', 'HEAD'], { encoding: 'utf8' }).trim();
  const dirty = execFileSync('git', ['-C', projectRoot, 'status', '--porcelain'], { encoding: 'utf8' })
    .split(/\r?\n/)
    .filter(Boolean).length;
  return { head, branch, dirtyFiles: dirty };
}

function readPackageSettingsDefaults() {
  const pkgPath = path.join(projectRoot, 'package.json');
  const pkg = readJsonStrict(pkgPath, 'package.json');
  const props = pkg.contributes?.configuration?.properties || {};
  const pick = key => props[key]?.default;
  return {
    sourceAdmissionLimit: pick('vulsdetector.analysis.sourceAdmissionLimit'),
    targetDataModel: pick('vulsdetector.targetDataModel'),
    contextResolutionMaxFiles: pick('vulsdetector.contextResolutionMaxFiles'),
    enableContextResolution: pick('vulsdetector.enableContextResolution'),
    enableCppcheck: pick('vulsdetector.enableCppcheck'),
    enableCodeQL: pick('vulsdetector.enableCodeQL'),
    enableRepoCodeQL: pick('vulsdetector.enableRepoCodeQL'),
    rulesetSelection: pick('vulsdetector.rulesetSelection')
  };
}

function probeToolVersion(cmd, args) {
  try {
    const res = spawnSync(cmd, args, { encoding: 'utf8', timeout: 10000 });
    if (res.status !== 0) { return null; }
    return (res.stdout || res.stderr || '').trim().split(/\r?\n/)[0] || null;
  } catch {
    return null;
  }
}

function fileProvenance(filePath, generatedAt) {
  const st = fs.statSync(filePath);
  return {
    path: path.relative(projectRoot, filePath).replace(/\\/g, '/'),
    sha256: hashFile(filePath),
    bytes: st.size,
    generatedAt: generatedAt || null
  };
}

function resolveResultsDirectory(explicitResultsDir) {
  if (explicitResultsDir) {
    const resolved = path.resolve(explicitResultsDir);
    if (!fs.existsSync(resolved) || !fs.statSync(resolved).isDirectory()) {
      throw replayError(`results directory missing or not a directory: ${resolved}`);
    }
    return resolved;
  }
  const envDir = process.env.VULSDETECTOR_RESULTS_DIR && process.env.VULSDETECTOR_RESULTS_DIR.trim();
  if (envDir) {
    const resolved = path.resolve(envDir);
    if (!fs.existsSync(resolved) || !fs.statSync(resolved).isDirectory()) {
      throw replayError(`VULSDETECTOR_RESULTS_DIR does not exist: ${resolved}`);
    }
    return resolved;
  }
  return path.join(projectRoot, 'evaluation', 'results');
}

function validateManifest(manifest, loaded) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    throw replayError('malformed campaign manifest');
  }
  if (!manifest.steps || typeof manifest.steps !== 'object') {
    throw replayError('campaign manifest missing steps object');
  }
  if (manifest.gitHead && loaded.git?.head && manifest.gitHead !== loaded.git.head) {
    throw replayError(`campaign manifest gitHead mismatch: expected ${manifest.gitHead}, current ${loaded.git.head}`);
  }
  if (manifest.unseenTag && manifest.unseenTag !== loaded.unseenTag) {
    throw replayError(`campaign manifest unseenTag mismatch: expected ${manifest.unseenTag}, got ${loaded.unseenTag}`);
  }

  const requiredSteps = [
    { key: 'reviewed', filePath: loaded.files.reviewed, generatedAt: loaded.reviewed.evaluatedAt },
    { key: 'unseenScan', filePath: loaded.files.unseenScan, tag: loaded.unseenTag, generatedAt: loaded.unseenScan.generatedAt },
    { key: 'soundness', filePath: loaded.files.soundness, generatedAt: loaded.soundness.generatedAt },
    { key: 'realAudit', filePath: loaded.files.realAudit, tag: loaded.unseenTag, generatedAt: loaded.realAudit.generatedAt }
  ];

  for (const item of requiredSteps) {
    const step = manifest.steps[item.key];
    if (!step || typeof step !== 'object') {
      throw replayError(`campaign manifest missing required step '${item.key}'`);
    }
    if (step.status !== 'passed' && step.status !== 'ok') {
      throw replayError(`campaign manifest step '${item.key}' did not pass (status=${String(step.status)})`);
    }
    if (!step.sha256 || typeof step.sha256 !== 'string') {
      throw replayError(`campaign manifest step '${item.key}' missing sha256`);
    }
    const actualHash = hashFile(item.filePath);
    if (actualHash !== step.sha256) {
      throw replayError(`hash mismatch for '${item.key}': expected ${step.sha256}, actual ${actualHash}`);
    }
    if (step.path && path.resolve(projectRoot, step.path) !== path.resolve(item.filePath)) {
      throw replayError(`path mismatch for '${item.key}': expected ${step.path}, loaded ${item.filePath}`);
    }
    if (item.tag && step.tag && step.tag !== item.tag) {
      throw replayError(`tag mismatch for '${item.key}' in manifest: expected ${step.tag}, got ${item.tag}`);
    }
  }

  // Validate declared repository commits against loaded unseenScan repositories.
  const expectedUnseenRepos = manifest.repositories?.unseen;
  if (Array.isArray(expectedUnseenRepos) && Array.isArray(loaded.unseenScan.repositories)) {
    const byName = new Map(loaded.unseenScan.repositories.map(r => [r.repository, r]));
    for (const exp of expectedUnseenRepos) {
      const actual = byName.get(exp.repository);
      if (!actual) {
        throw replayError(`missing unseen repository '${exp.repository}' declared by campaign manifest`);
      }
      if (exp.commit && actual.commit !== exp.commit) {
        throw replayError(`unseen repository '${exp.repository}' commit mismatch: manifest=${exp.commit}, scan=${actual.commit}`);
      }
    }
  }

  // Large target provenance in campaign mode.
  if (loaded.largeScan) {
    const step = manifest.steps.largeScan;
    if (!step || (step.status !== 'passed' && step.status !== 'ok')) {
      throw replayError(`campaign manifest step 'largeScan' missing or did not pass`);
    }
    const actualHash = hashFile(loaded.files.largeScan);
    if (!step.sha256 || actualHash !== step.sha256) {
      throw replayError(`hash mismatch for 'largeScan': expected ${step.sha256}, actual ${actualHash}`);
    }
    if (step.tag && step.tag !== loaded.largeTag) {
      throw replayError(`largeScan tag mismatch in manifest: expected ${step.tag}, got ${loaded.largeTag}`);
    }
    if (step.path && path.resolve(projectRoot, step.path) !== path.resolve(loaded.files.largeScan)) {
      throw replayError(`path mismatch for 'largeScan': expected ${step.path}, loaded ${loaded.files.largeScan}`);
    }
    const expectedLargeRepos = manifest.repositories?.large;
    if (Array.isArray(expectedLargeRepos) && Array.isArray(loaded.largeScan.repositories)) {
      const byName = new Map(loaded.largeScan.repositories.map(r => [r.repository, r]));
      for (const exp of expectedLargeRepos) {
        const actual = byName.get(exp.repository);
        if (!actual) {
          throw replayError(`missing large repository '${exp.repository}' declared by campaign manifest`);
        }
        if (exp.commit && actual.commit !== exp.commit) {
          throw replayError(`large repository '${exp.repository}' commit mismatch: manifest=${exp.commit}, scan=${actual.commit}`);
        }
      }
    }
  } else {
    const lt = manifest.largeTarget;
    if (!lt || lt.status !== 'unavailable' || typeof lt.reason !== 'string' || !lt.reason.trim()) {
      throw replayError('campaign manifest without largeScan requires largeTarget.status="unavailable" with non-empty reason');
    }
    return { largeUnavailableReason: lt.reason.trim() };
  }

  return {};
}

function loadSources(optionsOrLabel, maybeUnseenTag, maybeLargeTag) {
  const opts = typeof optionsOrLabel === 'object' && optionsOrLabel !== null
    ? optionsOrLabel
    : { label: optionsOrLabel, unseenTag: maybeUnseenTag, largeTag: maybeLargeTag };

  const label = opts.label;
  const unseenTag = opts.unseenTag || 'unseen-c-v53-post12';
  const largeTag = opts.largeTag;
  const resultsDir = resolveResultsDirectory(opts.resultsDir);

  if (largeTag && opts.largeUnavailableReason) {
    throw replayError('cannot specify both --large and --unavailable-large');
  }

  const files = {
    reviewed: path.join(resultsDir, 'reviewed-alert-ranking.json'),
    unseenScan: path.join(resultsDir, `external-repository-scan-${unseenTag}.json`),
    largeScan: largeTag ? path.join(resultsDir, `external-repository-scan-${largeTag}.json`) : null,
    soundness: path.join(resultsDir, 'soundness-audit.json'),
    realAudit: path.join(resultsDir, 'real-findings-audit.json')
  };

  const reviewed = readJsonStrict(files.reviewed, 'reviewed-alert-ranking.json');
  const unseenScan = readJsonStrict(files.unseenScan, `external-repository-scan-${unseenTag}.json`);
  const largeScan = largeTag ? readJsonStrict(files.largeScan, `external-repository-scan-${largeTag}.json`) : null;
  const soundness = readJsonStrict(files.soundness, 'soundness-audit.json');
  const realAudit = readJsonStrict(files.realAudit, 'real-findings-audit.json');
  const git = gitInfo();

  let largeUnavailableReason = opts.largeUnavailableReason;
  let manifestProvenance = null;
  if (opts.manifestPath) {
    const manifestAbs = path.resolve(opts.manifestPath);
    const manifest = readJsonStrict(manifestAbs, 'campaign-manifest');
    const validated = validateManifest(manifest, {
      git,
      unseenTag,
      largeTag,
      reviewed,
      unseenScan,
      largeScan,
      soundness,
      realAudit,
      files
    });
    if (!largeUnavailableReason && validated.largeUnavailableReason) {
      largeUnavailableReason = validated.largeUnavailableReason;
    }
    manifestProvenance = {
      ...fileProvenance(manifestAbs, manifest.generatedAt),
      runId: manifest.runId || null
    };
  }

  const inputsProvenance = {
    reviewed: fileProvenance(files.reviewed, reviewed.evaluatedAt),
    unseenScan: fileProvenance(files.unseenScan, unseenScan.generatedAt),
    ...(files.largeScan && largeScan ? { largeScan: fileProvenance(files.largeScan, largeScan.generatedAt) } : {}),
    soundness: fileProvenance(files.soundness, soundness.generatedAt),
    realAudit: fileProvenance(files.realAudit, realAudit.generatedAt),
    ...(manifestProvenance ? { manifest: manifestProvenance } : {})
  };

  const settingsDefaults = readPackageSettingsDefaults();
  const sourceManifest = {
    inputs: inputsProvenance,
    historicalScanProvenance: {
      tag: unseenTag,
      generatedAt: unseenScan.generatedAt || null,
      startedAt: unseenScan.startedAt || null,
      tools: unseenScan.tools || null,
      selection: unseenScan.selection || null
    },
    repositories: {
      reviewedContext: reviewed.contextResolution || null,
      unseen: Array.isArray(unseenScan.repositories)
        ? unseenScan.repositories.map(r => ({
          repository: r.repository,
          origin: r.origin || null,
          commit: r.commit || null,
          sourceFiles: r.sourceFiles
        }))
        : [],
      realAudit: Array.isArray(realAudit.repositories) ? realAudit.repositories : [],
      large: largeScan && Array.isArray(largeScan.repositories)
        ? largeScan.repositories.map(r => ({
          repository: r.repository,
          origin: r.origin || null,
          commit: r.commit || null,
          sourceFiles: r.sourceFiles
        }))
        : (largeUnavailableReason ? { unavailable: true, reason: largeUnavailableReason } : null)
    },
    tools: {
      node: process.version,
      semgrep: probeToolVersion('semgrep', ['--version']),
      cppcheck: probeToolVersion('cppcheck', ['--version']),
      codeql: probeToolVersion('codeql', ['version', '--format=terse']),
      unseenScanDeclaredTools: unseenScan.tools || null,
      ...(largeScan?.tools ? { largeScanTools: largeScan.tools } : {})
    },
    settings: {
      ...settingsDefaults,
      reviewedDataModel: reviewed.dataModel || 'unknown',
      reviewedContextResolutionEnabled: reviewed.contextResolution?.enabled ?? null,
      unseenSourceFileCapPerRepository: unseenScan.selection?.sourceFileCapPerRepository ?? 250,
      ...(largeScan?.selection?.sourceFileCapPerRepository !== undefined
        ? { largeSourceFileCapPerRepository: largeScan.selection.sourceFileCapPerRepository }
        : {})
    }
  };

  return {
    label,
    unseenTag,
    largeTag,
    largeUnavailableReason,
    git,
    reviewed,
    unseenScan,
    largeScan,
    soundness,
    realAudit,
    sourceManifest
  };
}

function parseSingleValueFlag(argv, flagName) {
  const matches = [];
  for (const arg of argv) {
    if (arg === `--${flagName}`) {
      throw replayError(`--${flagName} requires a value: --${flagName}=<value>`);
    }
    if (arg.startsWith(`--${flagName}=`)) {
      const value = arg.slice(flagName.length + 3).trim();
      if (!value) {
        throw replayError(`invalid empty --${flagName}= value`);
      }
      matches.push(value);
    }
  }
  if (new Set(matches).size > 1) {
    throw replayError(`conflicting --${flagName} flags: ${matches.join(', ')}`);
  }
  if (matches.length > 1) {
    throw replayError(`duplicate --${flagName} flags`);
  }
  return matches[0];
}

function validateSafeLabel(label) {
  if (!label || typeof label !== 'string' || !label.trim()) {
    throw replayError('missing or empty label');
  }
  if (/[\\/]/.test(label) || label.includes('..') || !/^[A-Za-z0-9._-]+$/.test(label)) {
    throw replayError(`unsafe or invalid label '${label}'; allowed characters: [A-Za-z0-9._-]`);
  }
  return label;
}

function parseCliArgs(argv) {
  const command = argv[0];
  if (!command || command.startsWith('-')) {
    throw replayError('usage: last_iteration_replay.cjs <freeze|snapshot|compare> [options]');
  }
  const rest = argv.slice(1);
  const knownFlags = new Set(['label', 'unseen', 'large', 'unavailable-large', 'results-dir', 'out-dir', 'manifest', 'before', 'after', 'force', 'help']);
  for (const arg of rest) {
    if (arg === '--help' || arg === '-h') {
      throw replayError('usage: last_iteration_replay.cjs <freeze|snapshot|compare> [--unseen=<tag>] [--large=<tag>] [--results-dir=<dir>] [--out-dir=<dir>]');
    }
    if (!arg.startsWith('--')) {
      throw replayError(`unexpected positional argument: ${arg}`);
    }
    const name = arg.slice(2).split('=')[0];
    if (!knownFlags.has(name)) {
      throw replayError(`unknown flag: ${arg}`);
    }
  }

  return {
    command,
    label: parseSingleValueFlag(rest, 'label'),
    unseenTag: parseSingleValueFlag(rest, 'unseen') || 'unseen-c-v53-post12',
    largeTag: parseSingleValueFlag(rest, 'large'),
    largeUnavailableReason: parseSingleValueFlag(rest, 'unavailable-large'),
    resultsDir: parseSingleValueFlag(rest, 'results-dir'),
    outDir: path.resolve(parseSingleValueFlag(rest, 'out-dir') || defaultOutDir),
    manifestPath: parseSingleValueFlag(rest, 'manifest'),
    beforePath: parseSingleValueFlag(rest, 'before'),
    afterPath: parseSingleValueFlag(rest, 'after'),
    force: rest.includes('--force')
  };
}

function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  if (opts.command === 'freeze') {
    const target = path.join(opts.outDir, 'baseline.json');
    if (fs.existsSync(target) && !opts.force) {
      throw replayError(`${target} exists; pass --force to overwrite`);
    }
    const metrics = extractMetrics(loadSources({
      label: 'baseline',
      unseenTag: opts.unseenTag,
      largeTag: opts.largeTag,
      largeUnavailableReason: opts.largeUnavailableReason,
      resultsDir: opts.resultsDir,
      manifestPath: opts.manifestPath
    }));
    writeJsonAtomic(target, metrics);
    console.log(`baseline written to ${path.relative(projectRoot, target)}`);
    return 0;
  }

  if (opts.command === 'snapshot') {
    const label = validateSafeLabel(opts.label);
    const target = path.join(opts.outDir, `snapshot-${label}.json`);
    const metrics = extractMetrics(loadSources({
      label,
      unseenTag: opts.unseenTag,
      largeTag: opts.largeTag,
      largeUnavailableReason: opts.largeUnavailableReason,
      resultsDir: opts.resultsDir,
      manifestPath: opts.manifestPath
    }));
    writeJsonAtomic(target, metrics);
    console.log(`snapshot written to ${path.relative(projectRoot, target)}`);
    return 0;
  }

  if (opts.command === 'compare') {
    if (!opts.afterPath) {
      throw replayError('--after=<file> is required');
    }
    const beforeFile = path.resolve(opts.beforePath || path.join(opts.outDir, 'baseline.json'));
    const afterFile = path.resolve(opts.afterPath);
    const before = readJsonStrict(beforeFile, 'before-snapshot');
    const after = readJsonStrict(afterFile, 'after-snapshot');
    if (before.schemaVersion !== 1 || after.schemaVersion !== 1) {
      throw replayError('snapshot schemaVersion must equal 1');
    }
    const afterLabel = validateSafeLabel(after.label);
    const beforeLabel = typeof before.label === 'string' && before.label.trim() ? before.label.trim() : 'before';
    const cmp = compareMetrics(before, after);
    const md = renderMarkdown(cmp, { before: beforeLabel, after: afterLabel });
    const stem = path.join(opts.outDir, `compare-${afterLabel}`);
    writeJsonAtomic(`${stem}.json`, cmp);
    writeTextAtomic(`${stem}.md`, md + '\n');
    console.log(md);
    return cmp.regressions.length ? 1 : 0;
  }

  throw replayError(`unknown command '${opts.command}'; expected freeze|snapshot|compare`);
}

if (require.main === module) {
  try {
    process.exitCode = main();
  } catch (error) {
    console.error(`last_iteration_replay error: ${error.message}`);
    process.exitCode = error.exitCode || 2;
  }
}

module.exports = {
  extractMetrics,
  scanMetrics,
  compareMetrics,
  renderMarkdown,
  validateMetrics,
  validateManifest,
  loadSources,
  writeJsonAtomic,
  writeTextAtomic,
  hashFile
};
