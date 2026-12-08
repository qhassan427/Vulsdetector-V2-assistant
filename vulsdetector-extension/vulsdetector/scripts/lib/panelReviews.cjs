'use strict';

const fs = require('node:fs');
const { sha256 } = require('./panelFreeze.cjs');

const VALID_HUMAN_LABELS = new Set(['true_alert', 'false_alarm', 'insufficient_evidence']);
const site = {
  alert_id: alert => alert.id,
  repository: alert => alert.repository || alert.repo,
  file: alert => alert.file,
  start_line: alert => String(alert.startLine),
  cwe: alert => alert.cwe
};
const reviewerSite = { ...site, language: alert => alert.language, rule_id: alert => alert.ruleId, property_pack: alert => alert.propertyPack };
const STAMP_COLUMNS = ['rubric_version', 'source_card_sha256'];
const reviewerFields = ['verdict', 'confidence', 'evidence_lines', 'rationale', 'notes'];
const adjudicationFields = ['reviewer_a_verdict', 'reviewer_b_verdict', 'disagreement', 'final_verdict',
  'adjudicated_by_third_reviewer', 'adjudicator_rationale'];

function csvRows(bytes) {
  const text = bytes.toString('utf8').replace(/^\uFEFF/, '');
  const rows = [];
  let row = [];
  let field = '';
  let state = 'plain';
  const endField = () => {
    row.push(field);
    field = '';
    state = 'plain';
  };
  const endRow = () => {
    endField();
    if (row.length > 1 || row[0] !== '') rows.push(row);
    row = [];
  };
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (state === 'quoted') {
      if (ch === '"' && text[i + 1] === '"') {
        field += '"';
        i++;
      } else if (ch === '"') {
        state = 'closed';
      } else {
        field += ch;
      }
    } else if (ch === ',') {
      endField();
    } else if (ch === '\n' || ch === '\r') {
      endRow();
      if (ch === '\r' && text[i + 1] === '\n') i++;
    } else if (ch === '"' && state === 'plain' && field === '') {
      state = 'quoted';
    } else if (state === 'closed' || ch === '"') {
      throw new Error('Malformed quoted CSV field.');
    } else {
      field += ch;
    }
  }
  if (state === 'quoted') throw new Error('Unterminated quoted CSV field.');
  if (row.length || field || state === 'closed') endRow();
  return rows;
}

function readReviewForm(file, alerts, name, identity, fields) {
  const bytes = fs.readFileSync(file);
  const [header, ...rows] = csvRows(bytes);
  const required = [...Object.keys(identity), ...fields];
  // Calibration/held-out packets stamp blank forms with optional provenance columns.
  const core = header ? header.filter(key => !STAMP_COLUMNS.includes(key)) : header;
  if (!header || new Set(header).size !== header.length || core.length !== required.length
    || required.some(key => !core.includes(key))) {
    throw new Error(`Unexpected ${name} form columns.`);
  }
  const byId = new Map(alerts.map(alert => [alert.id, alert]));
  const records = new Map();
  for (const row of rows) {
    if (row.length !== header.length) throw new Error(`Malformed ${name} form row.`);
    const data = Object.fromEntries(header.map((key, i) => [key, row[i]]));
    const id = data.alert_id;
    const alert = byId.get(id);
    if (!alert || records.has(id)) throw new Error(`Unexpected or duplicate ID ${id} in ${name}.`);
    for (const [key, expected] of Object.entries(identity)) {
      if (data[key] !== expected(alert)) throw new Error(`Stale ${name} field ${key} for ${id}.`);
    }
    records.set(id, data);
  }
  if (records.size !== byId.size) throw new Error(`Missing alert IDs in ${name}.`);
  return { records, digest: sha256(bytes) };
}

function reviewerRecord(row, name) {
  const { verdict, confidence, evidence_lines: evidenceLines, rationale, notes } = row;
  if (!verdict) return null;
  if (!VALID_HUMAN_LABELS.has(verdict) || !['high', 'medium', 'low'].includes(confidence)
    || !evidenceLines.trim() || !rationale.trim()) {
    throw new Error(`Invalid or incomplete judgment in ${name} for ${row.alert_id}.`);
  }
  return { verdict, confidence, evidenceLines, rationale, notes };
}

function adjudicationRecord(row, a, b) {
  const id = row.alert_id;
  const { reviewer_a_verdict: copiedA, reviewer_b_verdict: copiedB, disagreement, final_verdict: label,
    adjudicated_by_third_reviewer: thirdReviewer, adjudicator_rationale: rationale } = row;
  if ((copiedA && copiedA !== a) || (copiedB && copiedB !== b)) throw new Error(`Adjudication reviewer verdict mismatch for ${id}.`);
  if (!['', 'true', 'false'].includes(disagreement) || !['', 'true', 'false'].includes(thirdReviewer)
    || (label && !VALID_HUMAN_LABELS.has(label))) {
    throw new Error(`Invalid adjudication values for ${id}.`);
  }
  const dual = Boolean(a && b);
  const differs = dual && a !== b;
  if ((disagreement && disagreement !== String(differs)) || (thirdReviewer === 'true' && !differs)
    || (label && (!dual || (!differs && label !== a)))) {
    throw new Error(`Adjudication conflicts with the independent judgments for ${id}.`);
  }
  const resolved = Boolean(label) && (differs
    ? disagreement === 'true' && thirdReviewer === 'true' && Boolean(rationale.trim()) && copiedA === a && copiedB === b
    : disagreement === 'false' && thirdReviewer === 'false');
  return { id, reviewerA: a, reviewerB: b, label: resolved ? label : null,
    adjudicated: resolved && differs, ...(resolved && differs ? { adjudicatorRationale: rationale } : {}) };
}

function ingestReviewForms({ alerts, reviewerA, reviewerB, adjudication, simulated, attest }) {
  if (simulated && attest) throw new Error('Synthetic forms cannot carry an independent-human-review attestation.');
  const a = readReviewForm(reviewerA, alerts, 'reviewer A', reviewerSite, reviewerFields);
  const b = readReviewForm(reviewerB, alerts, 'reviewer B', reviewerSite, reviewerFields);
  const adj = readReviewForm(adjudication, alerts, 'adjudication', site, adjudicationFields);
  const labels = alerts.map(({ id }) => {
    const aRecord = reviewerRecord(a.records.get(id), 'reviewer A');
    const bRecord = reviewerRecord(b.records.get(id), 'reviewer B');
    return { ...adjudicationRecord(adj.records.get(id), aRecord?.verdict ?? null, bRecord?.verdict ?? null),
      reviewerRecords: { a: aRecord, b: bRecord } };
  });
  const pendingReviews = labels.filter(entry => entry.label === null).length;
  if (attest && (!labels.length || pendingReviews)) throw new Error(`Cannot attest while ${pendingReviews} reviews are pending or the cohort is empty.`);
  return {
    schemaVersion: 1, simulated,
    labelsFrozen: Boolean(attest),
    labelProvenance: simulated ? 'synthetic_rehearsal' : attest ? 'independent_human_review' : 'review_pending_attestation',
    formSha256: { reviewerA: a.digest, reviewerB: b.digest, adjudication: adj.digest },
    completedReviews: labels.length - pendingReviews, pendingReviews, labels
  };
}

module.exports = { VALID_HUMAN_LABELS, ingestReviewForms };
