'use strict';

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');

const projectRoot = path.resolve(__dirname, '..');
const replayScript = path.join(projectRoot, 'scripts', 'last_iteration_replay.cjs');

const {
  extractMetrics,
  compareMetrics,
  renderMarkdown,
  validateMetrics,
  hashFile
} = require('./last_iteration_replay.cjs');

function sha256(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function writeJson(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2) + '\n', 'utf8');
  return filePath;
}

function runReplay(args, envOverrides = {}) {
  return spawnSync(process.execPath, [replayScript, ...args], {
    cwd: projectRoot,
    encoding: 'utf8',
    env: {
      ...process.env,
      ...envOverrides
    }
  });
}

function combinedOutput(res) {
  return `${res.stdout || ''}\n${res.stderr || ''}`;
}

// --- 1. Core extractMetrics / compareMetrics / renderMarkdown tests ---

const reviewed = {
  evaluatedAt: '2026-11-16T15:00:00.000Z',
  decisiveDoubleReviewedRecords: 100,
  dataModel: 'unknown',
  contextResolution: { enabled: true, indexedCheckouts: 62, recordsWithCheckout: 90, resolvedCapacityFacts: 7 },
  contractMetrics: {
    decisiveCoverage: 0.36,
    decisiveRecords: 36,
    supportedRecords: 17,
    safetyEvidenceRecords: 19,
    supportedPrecision: 1,
    safetyEvidencePrecision: 1,
    unsafeRefutations: 0,
    unresolvedRecords: 64,
    conditionalRecords: 7,
    unavailableRecords: 0
  }
};

const unseenScan = {
  generatedAt: '2026-08-26T21:31:27.873Z',
  startedAt: '2026-08-26T21:01:51.662Z',
  selection: { sourceFileCapPerRepository: 250, seed: 20260728 },
  tools: { semgrep: '1.168.0', cppcheck: 'Cppcheck 2.21.0' },
  summary: {
    repositories: 3,
    sourceFiles: 319,
    findings: 1862,
    evidenceOutcomes: {
      unresolved: 1605,
      'bounded-safety-evidenced': 213,
      'violation-supported': 44
    },
    decisiveEvidenceCoverage: (44 + 213) / 1862,
    conditionalFindings: 275,
    propertyPacks: { 'extent-range': 1535, 'null-dereference': 55 }
  },
  repositories: [
    {
      repository: 'jansson',
      origin: 'https://github.com/akheron/jansson.git',
      commit: '851a2145e3256f2e67e5dfe24b0e456bf198b741',
      sourceFiles: 21,
      evidenceOutcomes: { unresolved: 84, 'bounded-safety-evidenced': 3 },
      findings: new Array(87).fill(null).map((_, idx) => ({
        evidenceOutcome: idx < 3 ? 'bounded-safety-evidenced' : 'unresolved'
      }))
    },
    {
      repository: 'libpng',
      origin: 'https://github.com/pnggroup/libpng.git',
      commit: 'd1d0abeffede1cc898ddc3d0e600839cf026d749',
      sourceFiles: 48,
      evidenceOutcomes: { unresolved: 269, 'bounded-safety-evidenced': 1 },
      findings: new Array(270).fill(null).map((_, idx) => ({
        evidenceOutcome: idx < 1 ? 'bounded-safety-evidenced' : 'unresolved'
      }))
    },
    {
      repository: 'toybox',
      origin: 'https://github.com/landley/toybox.git',
      commit: 'b7ec52ac35e075caffca5d330995d44e8dbfc8c3',
      sourceFiles: 250,
      evidenceOutcomes: { unresolved: 1252, 'bounded-safety-evidenced': 209, 'violation-supported': 44 },
      findings: new Array(1505).fill(null).map((_, idx) => ({
        evidenceOutcome: idx < 44 ? 'violation-supported' : idx < 253 ? 'bounded-safety-evidenced' : 'unresolved'
      }))
    }
  ]
};

const soundness = {
  generatedAt: '2026-11-16T15:00:01.000Z',
  summary: { held: 137, soundnessFailures: 0, recallRegressions: 0, notApplicable: 1117, baseRegressions: 0 }
};

const realAudit = {
  generatedAt: '2026-11-16T15:00:02.000Z',
  scan: 'unseen-c-v53-post12',
  repositories: [
    { repository: 'jansson', commit: '851a2145e3256f2e67e5dfe24b0e456bf198b741', sourceFileCount: 50, decisiveFindings: 3 },
    { repository: 'libpng', commit: 'd1d0abeffede1cc898ddc3d0e600839cf026d749', sourceFileCount: 102, decisiveFindings: 1 },
    { repository: 'toybox', commit: 'b7ec52ac35e075caffca5d330995d44e8dbfc8c3', sourceFileCount: 304, decisiveFindings: 209 }
  ],
  perturbations: 251,
  held: 251,
  survivingRefutations: 0,
  verdictsNotReproduced: 0,
  sourceUnreadable: 0,
  byOperator: {
    'widened-length-argument': { applied: 23, survived: 0 },
    'widened-sizeof-operand': { applied: 70, survived: 0 },
    'displaced-destination': { applied: 71, survived: 0 },
    'sizeof-to-offsetof': { applied: 70, survived: 0 },
    'source-read-claim': { applied: 17, survived: 0 }
  }
};

const git = { head: 'cd0a46c8b307603798562882268c21cf7bd08d1e', dirtyFiles: 0 };

const before = extractMetrics({
  label: 'baseline',
  reviewed,
  unseenScan,
  unseenTag: 'unseen-c-v53-post12',
  soundness,
  realAudit,
  git
});
assert.strictEqual(before.reviewed.decisiveCoverage, 0.36);
assert.strictEqual(before.unseen.violation, 44);
assert.strictEqual(before.unseen.unavailable, 0);
assert.strictEqual(before.unseen.repositories.length, 3);
assert.strictEqual(before.unseen.repositories[2].unavailable, 0);
assert.strictEqual(before.large, null);
assert.deepStrictEqual(before.realAudit.byPack['extent-range'], { applied: 251, survived: 0 });
assert.deepStrictEqual(before.realAudit.byPackOutcome['extent-range']['bounded-safety-evidenced'], {
  applied: 251,
  survived: 0,
  held: 251
});

const sameAfter = extractMetrics({
  label: 'after',
  reviewed,
  unseenScan,
  unseenTag: 'unseen-c-v53-post12',
  soundness,
  realAudit,
  git
});
assert.deepStrictEqual(compareMetrics(before, sameAfter).regressions, []);

// Regressions rejected properly.
const worse = extractMetrics({
  label: 'after',
  reviewed: {
    ...reviewed,
    contractMetrics: {
      ...reviewed.contractMetrics,
      unsafeRefutations: 1,
      supportedPrecision: 0.94,
      safetyEvidencePrecision: 0.95
    }
  },
  unseenScan,
  unseenTag: 'unseen-c-v53-post12',
  soundness: { summary: { ...soundness.summary, soundnessFailures: 1 } },
  realAudit: {
    ...realAudit,
    held: 249,
    survivingRefutations: 2,
    byOperator: {
      ...realAudit.byOperator,
      'widened-length-argument': { applied: 23, survived: 2 }
    }
  },
  git
});
const cmp = compareMetrics(before, worse);
assert.ok(cmp.regressions.some(r => /unsafeRefutations/.test(r)));
assert.ok(cmp.regressions.some(r => /supportedPrecision/.test(r)));
assert.ok(cmp.regressions.some(r => /safetyEvidencePrecision/.test(r)));
assert.ok(cmp.regressions.some(r => /soundnessFailures/.test(r)));
assert.ok(cmp.regressions.some(r => /survivingRefutations/.test(r)));
assert.match(renderMarkdown(cmp, { before: 'baseline', after: 'after' }), /\| reviewed\.unsafeRefutations \| 0 \| 1 \|/);

// Coverage tolerance <= 0.02 vs > 0.02 (with consistent numerator/denominator counts)
const slightlyLower = extractMetrics({
  label: 'after',
  reviewed: {
    ...reviewed,
    contractMetrics: {
      ...reviewed.contractMetrics,
      decisiveRecords: 35,
      safetyEvidenceRecords: 18,
      unresolvedRecords: 65,
      decisiveCoverage: 0.35
    }
  },
  unseenScan,
  unseenTag: 'unseen-c-v53-post12',
  soundness,
  realAudit,
  git
});
assert.deepStrictEqual(compareMetrics(before, slightlyLower).regressions, [], 'a 0.01 coverage drop is allowed');

const exactBoundaryLower = extractMetrics({
  label: 'after',
  reviewed: {
    ...reviewed,
    contractMetrics: {
      ...reviewed.contractMetrics,
      decisiveRecords: 34,
      safetyEvidenceRecords: 17,
      unresolvedRecords: 66,
      decisiveCoverage: 0.34
    }
  },
  unseenScan,
  unseenTag: 'unseen-c-v53-post12',
  soundness,
  realAudit,
  git
});
assert.deepStrictEqual(compareMetrics(before, exactBoundaryLower).regressions, [], 'exact 0.02 drop stays within bound despite float noise');

const tooMuchLower = extractMetrics({
  label: 'after',
  reviewed: {
    ...reviewed,
    contractMetrics: {
      ...reviewed.contractMetrics,
      decisiveRecords: 33,
      safetyEvidenceRecords: 16,
      unresolvedRecords: 67,
      decisiveCoverage: 0.33
    }
  },
  unseenScan,
  unseenTag: 'unseen-c-v53-post12',
  soundness,
  realAudit,
  git
});
assert.ok(compareMetrics(before, tooMuchLower).regressions.some(r => /decisiveCoverage/.test(r)));

// Reconcile decisiveCoverage against numerator/denominator counts (reviewed, unseen, large).
const staleReviewedRatio = {
  ...sameAfter,
  reviewed: {
    ...sameAfter.reviewed,
    decisiveRecords: 27,
    safetyEvidenceRecords: 10,
    unresolvedRecords: 73,
    decisiveCoverage: 0.36
  }
};
assert.throws(
  () => validateMetrics(staleReviewedRatio),
  /decisiveCoverage.*decisiveRecords|reconcile|match/i,
  'validateMetrics must reject reviewed.decisiveCoverage that contradicts 27/100'
);
assert.throws(
  () => compareMetrics(before, staleReviewedRatio),
  /decisiveCoverage.*decisiveRecords|reconcile|match/i,
  'compareMetrics must reject reviewed.decisiveCoverage that contradicts 27/100'
);
assert.throws(
  () => extractMetrics({
    label: 'bad-reviewed-ratio',
    reviewed: {
      ...reviewed,
      contractMetrics: {
        ...reviewed.contractMetrics,
        decisiveRecords: 27,
        safetyEvidenceRecords: 10,
        unresolvedRecords: 73,
        decisiveCoverage: 0.36
      }
    },
    unseenScan,
    unseenTag: 'unseen-c-v53-post12',
    soundness,
    realAudit,
    git
  }),
  /decisiveCoverage.*decisiveRecords|reconcile|match/i
);
const corrected27 = {
  ...staleReviewedRatio,
  reviewed: {
    ...staleReviewedRatio.reviewed,
    decisiveCoverage: 0.27
  }
};
assert.ok(compareMetrics(before, corrected27).regressions.some(r => /decisiveCoverage/.test(r)));

assert.throws(
  () => validateMetrics({
    ...sameAfter,
    unseen: {
      ...sameAfter.unseen,
      decisiveCoverage: 0.138
    }
  }),
  /decisiveCoverage.*findings|reconcile|match/i,
  'validateMetrics must reject unseen.decisiveCoverage deviating from (violation + safety) / findings'
);

assert.throws(
  () => extractMetrics({
    label: 'bad-large-ratio',
    reviewed,
    unseenScan,
    unseenTag: 'unseen-c-v53-post12',
    largeScan: {
      summary: {
        findings: 10,
        evidenceOutcomes: { unresolved: 8, 'violation-supported': 2 },
        decisiveEvidenceCoverage: 0.5,
        conditionalFindings: 0,
        admission: { admitted: 10, eligible: 10, truncated: false },
        wallClockMs: 500,
        maxRssBytes: 1024
      }
    },
    largeTag: 'large-bad-ratio',
    soundness,
    realAudit,
    git
  }),
  /decisiveCoverage.*findings|reconcile|match/i
);

// Missing inputs & malformed metrics fail.
for (const key of ['reviewed', 'unseenScan', 'soundness', 'realAudit']) {
  assert.throws(
    () => extractMetrics({ label: 'missing', reviewed, unseenScan, unseenTag: 'unseen-c-v53-post12', soundness, realAudit, git, [key]: null }),
    /required|missing|invalid/i
  );
}
assert.throws(() => compareMetrics(before, { ...sameAfter, unseen: null }), /required|missing|invalid/i);
assert.throws(() => compareMetrics(before, { ...sameAfter, soundness: {} }), /required|missing|invalid/i);
assert.throws(() => compareMetrics(before, { ...sameAfter, realAudit: { ...sameAfter.realAudit, survivingRefutations: NaN } }), /invalid/i);
assert.throws(() => compareMetrics(before, { ...sameAfter, realAudit: { ...sameAfter.realAudit, scan: 'old-tag' } }), /scan.*tag/i);

// Non-integer counts, out-of-range probabilities, zero denominators, reconciling mismatches fail.
assert.throws(
  () => extractMetrics({
    label: 'bad-int',
    reviewed: { contractMetrics: { ...reviewed.contractMetrics, decisiveRecords: 36.5 } },
    unseenScan,
    unseenTag: 'unseen-c-v53-post12',
    soundness,
    realAudit,
    git
  }),
  /integer|invalid/i
);
assert.throws(
  () => extractMetrics({
    label: 'bad-prob',
    reviewed: { contractMetrics: { ...reviewed.contractMetrics, decisiveCoverage: 1.05 } },
    unseenScan,
    unseenTag: 'unseen-c-v53-post12',
    soundness,
    realAudit,
    git
  }),
  /\[0,\s*1\]|probability|invalid/i
);
assert.throws(
  () => extractMetrics({
    label: 'bad-denom',
    reviewed: {
      decisiveDoubleReviewedRecords: 100,
      contractMetrics: { ...reviewed.contractMetrics, unresolvedRecords: 60 }
    },
    unseenScan,
    unseenTag: 'unseen-c-v53-post12',
    soundness,
    realAudit,
    git
  }),
  /reconcile|denominator|mismatch|total/i
);
assert.throws(
  () => extractMetrics({
    label: 'bad-unseen-sum',
    reviewed,
    unseenScan: {
      ...unseenScan,
      repositories: undefined,
      summary: { ...unseenScan.summary, findings: 9999 }
    },
    unseenTag: 'unseen-c-v53-post12',
    soundness,
    realAudit,
    git
  }),
  /reconcile|sum|mismatch/i
);
assert.throws(
  () => extractMetrics({
    label: 'bad-repo-sum',
    reviewed,
    unseenScan: {
      ...unseenScan,
      repositories: [
        {
          ...unseenScan.repositories[0],
          evidenceOutcomes: { unresolved: 80, 'bounded-safety-evidenced': 3, 'analysis-unavailable': 4 }
        },
        unseenScan.repositories[1],
        unseenScan.repositories[2]
      ]
    },
    unseenTag: 'unseen-c-v53-post12',
    soundness,
    realAudit,
    git
  }),
  /reconcile|mismatch|summary/i
);
assert.throws(
  () => extractMetrics({
    label: 'zero-audit',
    reviewed,
    unseenScan,
    unseenTag: 'unseen-c-v53-post12',
    soundness,
    realAudit: { ...realAudit, perturbations: 0, held: 0 },
    git
  }),
  /empty|perturbations|zero/i
);
assert.throws(
  () => extractMetrics({
    label: 'bad-large',
    reviewed,
    unseenScan,
    unseenTag: 'unseen-c-v53-post12',
    largeScan: {
      summary: {
        findings: 10,
        evidenceOutcomes: { unresolved: 10 },
        decisiveEvidenceCoverage: 0,
        conditionalFindings: 0,
        admission: { admitted: 20, eligible: 10, truncated: false },
        wallClockMs: 500,
        maxRssBytes: 1024
      }
    },
    largeTag: 'large-bad',
    soundness,
    realAudit,
    git
  }),
  /admitted|eligible|invalid/i
);

// Unavailable large representation is accepted cleanly.
const unavailableLarge = extractMetrics({
  label: 'unavail-large',
  reviewed,
  unseenScan,
  unseenTag: 'unseen-c-v53-post12',
  largeUnavailableReason: 'ffmpeg mirror offline',
  soundness,
  realAudit,
  git
});
assert.deepStrictEqual(unavailableLarge.large, { unavailable: true, reason: 'ffmpeg mirror offline' });

// Explicit byPackOutcome from realAudit is retained and validated.
const explicitByPackOutcome = extractMetrics({
  label: 'pack-outcome',
  reviewed,
  unseenScan,
  unseenTag: 'unseen-c-v53-post12',
  soundness,
  realAudit: {
    ...realAudit,
    perturbations: 256,
    held: 256,
    byPackOutcome: {
      'extent-range': { 'bounded-safety-evidenced': { applied: 251, survived: 0, held: 251 } },
      'null-dereference': { 'violation-supported': { applied: 5, survived: 0, held: 5 } }
    }
  },
  git
});
assert.strictEqual(explicitByPackOutcome.realAudit.byPackOutcome['null-dereference']['violation-supported'].held, 5);
assert.throws(
  () => extractMetrics({
    label: 'bad-pack-outcome',
    reviewed,
    unseenScan,
    unseenTag: 'unseen-c-v53-post12',
    soundness,
    realAudit: {
      ...realAudit,
      byPackOutcome: {
        'extent-range': { 'bounded-safety-evidenced': { applied: 10, survived: 0, held: 10 } }
      }
    },
    git
  }),
  /reconcile/i
);

console.log('  ok   core metric extraction, validation, and comparison checks');

// --- 2. CLI & provenance failure tests in temporary directories ---

const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-replay-test-'));
try {
  const resultsDir = path.join(tempRoot, 'results');
  const outDir = path.join(tempRoot, 'out');
  fs.mkdirSync(resultsDir, { recursive: true });
  fs.mkdirSync(outDir, { recursive: true });

  const revFile = writeJson(path.join(resultsDir, 'reviewed-alert-ranking.json'), reviewed);
  const unseenFile = writeJson(path.join(resultsDir, 'external-repository-scan-unseen-c-v53-post12.json'), unseenScan);
  const soundFile = writeJson(path.join(resultsDir, 'soundness-audit.json'), soundness);
  const auditFile = writeJson(path.join(resultsDir, 'real-findings-audit.json'), realAudit);
  const head = execFileSync('git', ['-C', projectRoot, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();

  // A. Freeze baseline without large target.
  const freezeRes = runReplay([
    'freeze',
    `--results-dir=${resultsDir}`,
    `--out-dir=${outDir}`
  ]);
  assert.strictEqual(freezeRes.status, 0, `freeze failed: ${combinedOutput(freezeRes)}`);
  const baselinePath = path.join(outDir, 'baseline.json');
  assert.ok(fs.existsSync(baselinePath), 'baseline.json must be written');
  const baselineJson = JSON.parse(fs.readFileSync(baselinePath, 'utf8'));
  assert.strictEqual(baselineJson.label, 'baseline');
  assert.strictEqual(baselineJson.large, null);
  assert.strictEqual(baselineJson.reviewed.unsafeRefutations, 0);
  assert.strictEqual(baselineJson.realAudit.perturbations, 251);
  assert.strictEqual(baselineJson.sourceManifest.inputs.reviewed.sha256, sha256(revFile));
  assert.strictEqual(baselineJson.sourceManifest.inputs.unseenScan.sha256, sha256(unseenFile));
  assert.strictEqual(baselineJson.sourceManifest.inputs.soundness.sha256, sha256(soundFile));
  assert.strictEqual(baselineJson.sourceManifest.inputs.realAudit.sha256, sha256(auditFile));
  assert.strictEqual(baselineJson.sourceManifest.historicalScanProvenance.tag, 'unseen-c-v53-post12');
  assert.strictEqual(hashFile(revFile), sha256(revFile));

  // B. Refuses overwrite without --force and preserves previous file.
  const priorBaselineBytes = fs.readFileSync(baselinePath, 'utf8');
  const freezeAgainRes = runReplay([
    'freeze',
    `--results-dir=${resultsDir}`,
    `--out-dir=${outDir}`
  ]);
  assert.strictEqual(freezeAgainRes.status, 2);
  assert.strictEqual(fs.readFileSync(baselinePath, 'utf8'), priorBaselineBytes);

  // C. Self-comparison passes exit 0 with Regressions: none.
  const selfCompareRes = runReplay([
    'compare',
    `--before=${baselinePath}`,
    `--after=${baselinePath}`,
    `--out-dir=${outDir}`
  ]);
  assert.strictEqual(selfCompareRes.status, 0, `self-compare failed: ${combinedOutput(selfCompareRes)}`);
  assert.match(selfCompareRes.stdout, /\*\*Regressions:\*\* none/);
  assert.ok(fs.existsSync(path.join(outDir, 'compare-baseline.json')));
  assert.ok(fs.existsSync(path.join(outDir, 'compare-baseline.md')));

  // D. Compare regression exits 1; malformed compare exits 2 and preserves previous compare artifact.
  const badSnapshot = writeJson(path.join(outDir, 'snapshot-bad-after.json'), worse);
  const regCompareRes = runReplay([
    'compare',
    `--before=${baselinePath}`,
    `--after=${badSnapshot}`,
    `--out-dir=${outDir}`
  ]);
  assert.strictEqual(regCompareRes.status, 1, 'regression comparison must exit 1');
  assert.match(regCompareRes.stdout, /\*\*Regressions:\*\*/);

  const sentinelComparePath = path.join(outDir, 'compare-baseline.json');
  const sentinelBeforeCorrupt = fs.readFileSync(sentinelComparePath, 'utf8');
  const corruptAfterPath = path.join(tempRoot, 'corrupt-after.json');
  fs.writeFileSync(corruptAfterPath, '{ malformed json', 'utf8');
  const corruptCompareRes = runReplay([
    'compare',
    `--before=${baselinePath}`,
    `--after=${corruptAfterPath}`,
    `--out-dir=${outDir}`
  ]);
  assert.strictEqual(corruptCompareRes.status, 2, 'malformed JSON snapshot must exit 2');
  assert.strictEqual(fs.readFileSync(sentinelComparePath, 'utf8'), sentinelBeforeCorrupt, 'failed compare must leave prior compare intact');

  // E. Pre-existing valid snapshot must survive failed snapshot runs (deleted unseen, missing requested large).
  const existingSnapPath = path.join(outDir, 'snapshot-protected.json');
  const initialSnapRes = runReplay([
    'snapshot',
    '--label=protected',
    '--unavailable-large=pending-selection',
    `--results-dir=${resultsDir}`,
    `--out-dir=${outDir}`
  ]);
  assert.strictEqual(initialSnapRes.status, 0, `initial snapshot failed: ${combinedOutput(initialSnapRes)}`);
  const protectedBytes = fs.readFileSync(existingSnapPath, 'utf8');

  // E1. Requested missing large file fails exit 2 and preserves prior valid snapshot.
  const missingLargeRes = runReplay([
    'snapshot',
    '--label=protected',
    '--large=large-missing-v99',
    `--results-dir=${resultsDir}`,
    `--out-dir=${outDir}`
  ]);
  assert.strictEqual(missingLargeRes.status, 2, 'requested missing --large must exit 2');
  assert.strictEqual(fs.readFileSync(existingSnapPath, 'utf8'), protectedBytes);

  // E2. Deleted unseen file in resultsDir fails exit 2 (never silently falls back to project evaluation/results).
  const unseenCopy = fs.readFileSync(unseenFile, 'utf8');
  fs.unlinkSync(unseenFile);
  const deletedUnseenRes = runReplay([
    'snapshot',
    '--label=protected',
    `--results-dir=${resultsDir}`,
    `--out-dir=${outDir}`
  ]);
  assert.strictEqual(deletedUnseenRes.status, 2, 'deleted unseen file must exit 2 without falling back');
  assert.strictEqual(fs.readFileSync(existingSnapPath, 'utf8'), protectedBytes);
  fs.writeFileSync(unseenFile, unseenCopy, 'utf8');

  // E3. Wrong scan tag in realAudit fails exit 2.
  const badTagResults = path.join(tempRoot, 'bad-tag-results');
  fs.mkdirSync(badTagResults, { recursive: true });
  writeJson(path.join(badTagResults, 'reviewed-alert-ranking.json'), reviewed);
  writeJson(path.join(badTagResults, 'external-repository-scan-unseen-c-v53-post12.json'), unseenScan);
  writeJson(path.join(badTagResults, 'soundness-audit.json'), soundness);
  writeJson(path.join(badTagResults, 'real-findings-audit.json'), { ...realAudit, scan: 'wrong-tag' });
  const badTagRes = runReplay([
    'snapshot',
    '--label=bad-tag',
    `--results-dir=${badTagResults}`,
    `--out-dir=${outDir}`
  ]);
  assert.strictEqual(badTagRes.status, 2, 'wrong realAudit scan tag must exit 2');
  assert.ok(!fs.existsSync(path.join(outDir, 'snapshot-bad-tag.json')));

  // F. Campaign manifest validation tests (--manifest).
  const largeScan = {
    generatedAt: '2026-11-16T15:10:00.000Z',
    selection: { sourceFileCapPerRepository: 10000 },
    summary: {
      repositories: 1,
      sourceFiles: 2200,
      findings: 120,
      evidenceOutcomes: { unresolved: 100, 'bounded-safety-evidenced': 15, 'violation-supported': 5 },
      decisiveEvidenceCoverage: 20 / 120,
      conditionalFindings: 12,
      propertyPacks: { 'extent-range': 120 },
      admission: { admitted: 2200, eligible: 2500, truncated: true },
      wallClockMs: 12345,
      maxRssBytes: 128 * 1024 * 1024
    },
    repositories: [
      {
        repository: 'ffmpeg',
        origin: 'https://git.ffmpeg.org/ffmpeg.git',
        commit: 'abcdef1234567890abcdef1234567890abcdef12',
        sourceFiles: 2200,
        evidenceOutcomes: { unresolved: 100, 'bounded-safety-evidenced': 15, 'violation-supported': 5 },
        findings: new Array(120).fill(null).map((_, idx) => ({
          evidenceOutcome: idx < 5 ? 'violation-supported' : idx < 20 ? 'bounded-safety-evidenced' : 'unresolved'
        }))
      }
    ]
  };
  const largeFile = writeJson(path.join(resultsDir, 'external-repository-scan-large-v1.json'), largeScan);

  const validManifest = {
    schemaVersion: 1,
    runId: 'campaign-test-001',
    gitHead: head,
    unseenTag: 'unseen-c-v53-post12',
    largeTag: 'large-v1',
    largeTarget: {
      status: 'selected',
      repository: 'ffmpeg',
      commit: 'abcdef1234567890abcdef1234567890abcdef12'
    },
    repositories: {
      unseen: unseenScan.repositories.map(r => ({ repository: r.repository, commit: r.commit })),
      large: [{ repository: 'ffmpeg', commit: 'abcdef1234567890abcdef1234567890abcdef12' }]
    },
    steps: {
      reviewed: { status: 'passed', path: path.relative(projectRoot, revFile), sha256: sha256(revFile) },
      unseenScan: { status: 'passed', tag: 'unseen-c-v53-post12', path: path.relative(projectRoot, unseenFile), sha256: sha256(unseenFile) },
      largeScan: { status: 'passed', tag: 'large-v1', path: path.relative(projectRoot, largeFile), sha256: sha256(largeFile) },
      soundness: { status: 'passed', path: path.relative(projectRoot, soundFile), sha256: sha256(soundFile) },
      realAudit: { status: 'passed', tag: 'unseen-c-v53-post12', path: path.relative(projectRoot, auditFile), sha256: sha256(auditFile) }
    }
  };
  const validManifestPath = writeJson(path.join(tempRoot, 'manifest-valid.json'), validManifest);

  const manifestSnapRes = runReplay([
    'snapshot',
    '--label=campaign-ok',
    '--unseen=unseen-c-v53-post12',
    '--large=large-v1',
    `--manifest=${validManifestPath}`,
    `--results-dir=${resultsDir}`,
    `--out-dir=${outDir}`
  ]);
  assert.strictEqual(manifestSnapRes.status, 0, `valid manifest snapshot failed: ${combinedOutput(manifestSnapRes)}`);
  const campaignSnap = JSON.parse(fs.readFileSync(path.join(outDir, 'snapshot-campaign-ok.json'), 'utf8'));
  assert.strictEqual(campaignSnap.large.tag, 'large-v1');
  assert.strictEqual(campaignSnap.large.admitted, 2200);
  assert.strictEqual(campaignSnap.large.eligible, 2500);
  assert.strictEqual(campaignSnap.large.truncated, true);
  assert.strictEqual(campaignSnap.large.unavailable, 0);

  // Changed hash rejected.
  const hashMismatchManifest = writeJson(path.join(tempRoot, 'manifest-bad-hash.json'), {
    ...validManifest,
    steps: {
      ...validManifest.steps,
      realAudit: { ...validManifest.steps.realAudit, sha256: '0'.repeat(64) }
    }
  });
  const badHashRes = runReplay([
    'snapshot',
    '--label=campaign-ok',
    '--unseen=unseen-c-v53-post12',
    '--large=large-v1',
    `--manifest=${hashMismatchManifest}`,
    `--results-dir=${resultsDir}`,
    `--out-dir=${outDir}`
  ]);
  assert.strictEqual(badHashRes.status, 2, 'hash mismatch against manifest must exit 2');

  // Stale/failed step rejected even when old file still exists on disk.
  const staleManifest = writeJson(path.join(tempRoot, 'manifest-stale-step.json'), {
    ...validManifest,
    steps: {
      ...validManifest.steps,
      unseenScan: { ...validManifest.steps.unseenScan, status: 'failed' }
    }
  });
  const staleRes = runReplay([
    'snapshot',
    '--label=stale-run',
    '--unseen=unseen-c-v53-post12',
    '--large=large-v1',
    `--manifest=${staleManifest}`,
    `--results-dir=${resultsDir}`,
    `--out-dir=${outDir}`
  ]);
  assert.strictEqual(staleRes.status, 2, 'failed step in manifest must exit 2 even if old output exists');
  assert.ok(!fs.existsSync(path.join(outDir, 'snapshot-stale-run.json')));

  // Wrong repo commit against manifest rejected.
  const wrongCommitManifest = writeJson(path.join(tempRoot, 'manifest-wrong-commit.json'), {
    ...validManifest,
    repositories: {
      ...validManifest.repositories,
      unseen: [
        { repository: 'jansson', commit: 'f'.repeat(40) },
        ...validManifest.repositories.unseen.slice(1)
      ]
    }
  });
  const wrongCommitRes = runReplay([
    'snapshot',
    '--label=wrong-commit',
    '--unseen=unseen-c-v53-post12',
    '--large=large-v1',
    `--manifest=${wrongCommitManifest}`,
    `--results-dir=${resultsDir}`,
    `--out-dir=${outDir}`
  ]);
  assert.strictEqual(wrongCommitRes.status, 2, 'repo commit mismatch against manifest must exit 2');
  assert.ok(!fs.existsSync(path.join(outDir, 'snapshot-wrong-commit.json')));

  // Unavailable large in manifest accepted when large omitted, rejected when omitted without unavailable reason.
  const unavailLargeManifest = writeJson(path.join(tempRoot, 'manifest-unavail-large.json'), {
    schemaVersion: 1,
    runId: 'campaign-test-002',
    gitHead: head,
    unseenTag: 'unseen-c-v53-post12',
    largeTarget: { status: 'unavailable', reason: 'large target offline in test' },
    repositories: { unseen: validManifest.repositories.unseen, large: null },
    steps: {
      reviewed: validManifest.steps.reviewed,
      unseenScan: validManifest.steps.unseenScan,
      soundness: validManifest.steps.soundness,
      realAudit: validManifest.steps.realAudit
    }
  });
  const unavailRes = runReplay([
    'snapshot',
    '--label=campaign-unavail-large',
    '--unseen=unseen-c-v53-post12',
    `--manifest=${unavailLargeManifest}`,
    `--results-dir=${resultsDir}`,
    `--out-dir=${outDir}`
  ]);
  assert.strictEqual(unavailRes.status, 0, `manifest with unavailable large failed: ${combinedOutput(unavailRes)}`);
  const unavailSnap = JSON.parse(fs.readFileSync(path.join(outDir, 'snapshot-campaign-unavail-large.json'), 'utf8'));
  assert.deepStrictEqual(unavailSnap.large, { unavailable: true, reason: 'large target offline in test' });

  const missingReasonManifest = writeJson(path.join(tempRoot, 'manifest-missing-large.json'), {
    ...unavailLargeManifest,
    largeTarget: { status: 'selected' }
  });
  const missingReasonRes = runReplay([
    'snapshot',
    '--label=campaign-missing-large',
    '--unseen=unseen-c-v53-post12',
    `--manifest=${missingReasonManifest}`,
    `--results-dir=${resultsDir}`,
    `--out-dir=${outDir}`
  ]);
  assert.strictEqual(missingReasonRes.status, 2, 'omitted large in manifest without status:unavailable must exit 2');

  console.log('  ok   CLI freeze, snapshot, compare, manifest provenance, and atomic write checks');
  console.log('\nlast iteration replay tests passed');
} finally {
  fs.rmSync(tempRoot, { recursive: true, force: true });
}
