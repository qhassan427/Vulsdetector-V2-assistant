'use strict';
// Re-runs the golden capture in memory and diffs against committed goldens.
// Rebuild (npm run compile) is the caller's job.
const fs = require('fs');
const path = require('path');
const { captureAll, captureHeadlessRecall, root } = require('./harness.cjs');
const { captureVerification } = require('./verification.cjs');

function flatten(value, prefix, out) {
  if (value !== null && typeof value === 'object') {
    const entries = Array.isArray(value) ? value.map((v, i) => [`[${i}]`, v]) : Object.entries(value).map(([k, v]) => [`.${k}`, v]);
    if (entries.length === 0) { out.set(prefix || '$', Array.isArray(value) ? '[]' : '{}'); }
    for (const [k, v] of entries) { flatten(v, prefix + k, out); }
  } else {
    out.set(prefix || '$', JSON.stringify(value));
  }
  return out;
}

function diff(expected, actual) {
  // Phase 2 captured the extension-owned CodeQL suite with its checkout prefix.
  // Compare that one known path relative to the checked-out extension and keep
  // unexpected query specs and paths as written.
  const a = flatten(expected, '', new Map());
  const b = flatten(actual, '', new Map());
  const suiteKey = '.scanSummary.codeqlProfile.querySpecs[1]';
  const suite = 'vulsdetector-queries/cpp/codeql-suites/vulsdetector-cpp-security.qls';
  const portable = value => typeof value === 'string' ? JSON.parse(value).replace(/\\/g, '/') : '';
  const historic = portable(a.get(suiteKey));
  const current = portable(b.get(suiteKey));
  if (historic.endsWith(`/vulsdetector-extension/vulsdetector/${suite}`) &&
      current === path.join(root, suite).replace(/\\/g, '/')) {
    a.set(suiteKey, JSON.stringify(suite));
    b.set(suiteKey, JSON.stringify(suite));
  }
  const lines = [];
  for (const key of new Set([...a.keys(), ...b.keys()])) {
    if (a.get(key) !== b.get(key)) {
      lines.push(`  ${key}\n    golden: ${a.has(key) ? a.get(key) : '<missing>'}\n    actual: ${b.has(key) ? b.get(key) : '<missing>'}`);
    }
  }
  return lines;
}

(async () => {
  const actual = await captureAll();
  let failed = false;
  for (const [key, value] of Object.entries(actual)) {
    const name = key.replace(/[:.]/g, '_') + '.golden.json';
    const goldenPath = path.join(__dirname, name);
    if (!fs.existsSync(goldenPath)) { console.error(`MISSING golden ${name}`); failed = true; continue; }
    const golden = JSON.parse(fs.readFileSync(goldenPath, 'utf8'));
    const lines = diff(golden, JSON.parse(JSON.stringify(value)));
    if (lines.length) {
      failed = true;
      console.error(`GOLDEN MISMATCH ${name} (${lines.length} differences)`);
      console.error(lines.slice(0, 40).join('\n'));
      if (lines.length > 40) { console.error(`  ... ${lines.length - 40} more`); }
    } else {
      console.log(`golden ok: ${name} (${value.findingCount} findings)`);
    }
  }
  // Repair/patch verification: statuses, property discharge, certificate minting and validation.
  {
    const verification = JSON.parse(JSON.stringify(await captureVerification()));
    const goldenPath = path.join(__dirname, 'verification.golden.json');
    if (!fs.existsSync(goldenPath)) { console.error('MISSING golden verification.golden.json'); failed = true; }
    else {
      const lines = diff(JSON.parse(fs.readFileSync(goldenPath, 'utf8')), verification);
      if (lines.length) {
        failed = true;
        console.error(`GOLDEN MISMATCH verification.golden.json (${lines.length} differences)`);
        console.error(lines.slice(0, 40).join('\n'));
        if (lines.length > 40) { console.error(`  ... ${lines.length - 40} more`); }
      } else {
        console.log(`golden ok: verification.golden.json (${Object.keys(verification).length} cases)`);
      }
    }
  }
  // Headless parity: core runHeadlessScan on a plain Node host must equal the extension-path recall golden.
  // Normalised away (UI-owned, stamped by the extension after the core returns): summary.explainerLabel,
  // deepEvidence (CodeQL escalation status) and explainerError (explainer queue state) on every finding object, and the snapshot-store budget counters (the extension's store is process-wide and still holds entries from the earlier golden scans; a fresh headless host starts empty), and the UI message log.
  const recall = JSON.parse(fs.readFileSync(path.join(__dirname, 'scanRepositoryRecall.golden.json'), 'utf8'));
  const headless = JSON.parse(JSON.stringify(await captureHeadlessRecall()));
  const strip = value => { const copy = JSON.parse(JSON.stringify(value)); delete copy.messages; if (copy.scanSummary) { delete copy.scanSummary.explainerLabel; } const scrub = v => { if (Array.isArray(v)) { v.forEach(scrub); } else if (v && typeof v === 'object') { delete v.deepEvidence; delete v.explainerError; delete v.snapshotStoreEntries; delete v.snapshotStoreBytes; delete v.snapshotStoreEvictedCount; Object.values(v).forEach(scrub); } }; scrub(copy); return copy; };
  const lines = diff(strip(recall), strip(headless));
  if (lines.length) {
    failed = true;
    console.error(`HEADLESS MISMATCH vs scanRepositoryRecall.golden.json (${lines.length} differences)`);
    console.error(lines.slice(0, 40).join('\n'));
    if (lines.length > 40) { console.error(`  ... ${lines.length - 40} more`); }
  } else {
    console.log(`golden ok: headless runHeadlessScan == scanRepositoryRecall (${headless.findingCount} findings)`);
  }
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e && e.stack || e); process.exit(1); });
