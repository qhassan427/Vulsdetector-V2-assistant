'use strict';
const fs = require('fs');
const path = require('path');

const extensionRoot = path.resolve(__dirname, '..', '..');
const repoRoot = path.resolve(extensionRoot, '..', '..');
const historicalResultsDir = path.join(extensionRoot, 'evaluation', 'results');
const defaultIsolatedDir = path.join(repoRoot, 'task-evidence', 'isolated-runs');

function getResultsDir() {
  const envDir = process.env.VULSDETECTOR_RESULTS_DIR;
  if (envDir && typeof envDir === 'string' && envDir.trim().length > 0) {
    const resolved = path.resolve(envDir.trim());
    if (!fs.existsSync(resolved)) {
      fs.mkdirSync(resolved, { recursive: true });
    }
    return resolved;
  }
  // If explicitly requested via environment to update historical baseline files:
  if (process.env.VULSDETECTOR_WRITE_HISTORICAL_RESULTS === '1') {
    return historicalResultsDir;
  }
  // Default to isolated directory to preserve historical benchmarks unchanged per plan §P2.2
  if (!fs.existsSync(defaultIsolatedDir)) {
    fs.mkdirSync(defaultIsolatedDir, { recursive: true });
  }
  return defaultIsolatedDir;
}

function resolveResultPath(filename) {
  return path.join(getResultsDir(), filename);
}

module.exports = {
  getResultsDir,
  resolveResultPath,
  defaultResultsDir: defaultIsolatedDir,
  historicalResultsDir
};
