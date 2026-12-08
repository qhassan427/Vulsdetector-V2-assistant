#!/usr/bin/env node
'use strict';

const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const { readJson, sha256, assertScannerSettings, validateWorkspace, withFrozenImplementation, withProductBuild } = require('./lib/panelFreeze.cjs');
const { writeJsonAtomic } = require('./lib/probeRecord.cjs');
const { validatePanel, buildCanonicalAlertInputs, buildWorkspaceContexts, alertFamilyKey, summarizeArmMetrics } = require('./score_panel_evaluation.cjs');

const historicalSha = '51ab3ff2eee740420eb5e36d25c4cba4703e7329';
const currentRoot = path.resolve(__dirname, '..');
const rulesFile = 'rules/vulsdetector-semgrep-rules-v2.yaml';

function readRules(root) {
  const text = fs.readFileSync(path.join(root, rulesFile), 'utf8').replace(/\r\n?/g, '\n');
  const blocks = text.split(/(?=^ {2}- id: )/m).slice(1);
  const definitions = new Map(blocks.map(block => [/^ {2}- id: ([\w.-]+)\s*/.exec(block)[1],
    sha256(block.trimEnd())]));
  return { sha256: sha256(text), definitions };
}

function loadVersion(outDir) {
  return Object.fromEntries(['adjudication', 'evidenceContract', 'findingRanking', 'workspaceContext']
    .map(name => [name, require(path.join(outDir, name + '.js'))]));
}

function nativeArm(alerts, sources, outDir, settings, labels) {
  const mods = loadVersion(outDir);
  const { byRepoSources, contextByRepo } = buildWorkspaceContexts(alerts, sources, mods);
  const prepared = buildCanonicalAlertInputs(alerts, byRepoSources, mods, true);
  const nativeOrder = mods.findingRanking.rankFindingsPure(
    prepared.map(({ baseInput }) => ({ ...baseInput, rule: baseInput.ruleId })),
    contextByRepo.get(prepared[0].repoSlug),
    { configuredDataModel: () => settings.targetDataModel }
  );
  const byId = new Map(alerts.map(alert => [alert.id, alert]));
  const items = nativeOrder.map(finding => ({
    id: finding.id,
    familyKey: alertFamilyKey(byId.get(finding.id)),
    evidenceOutcome: finding.evidenceContract.outcome,
    hasCondition: Boolean(finding.evidenceContract.condition),
    priorityScore: finding.priorityScore
  }));
  return { ...summarizeArmMetrics(items, labels, settings.kCutoffs), outcomes: items };
}

function parseArgs(argv) {
  const keys = ['historical-worktree', 'alerts', 'labels', 'splits', 'workspace', 'scanner-settings', 'out'];
  const opts = {};
  for (const arg of argv) {
    const match = /^--([a-z-]+)=(.+)$/.exec(arg);
    if (!match || !keys.includes(match[1]) || Object.hasOwn(opts, match[1])) throw new Error(`Invalid flag: ${arg}`);
    opts[match[1]] = path.resolve(match[2]);
  }
  if (!keys.every(key => opts[key])) throw new Error(`Provide ${keys.map(key => '--' + key + '=<path>').join(' ')}.`);
  return opts;
}

function runComparison(opts) {
  const historical = path.join(opts['historical-worktree'], 'vulsdetector-extension', 'vulsdetector');
  const git = (...args) => execFileSync('git', args, { cwd: historical, encoding: 'utf8' }).trim();
  if (git('rev-parse', 'HEAD') !== historicalSha
    || git('status', '--porcelain', '--untracked-files=all', '--', 'src', 'rules', 'package.json', 'package-lock.json', 'tsconfig.json')) {
    throw new Error(`Use a clean, isolated historical worktree at ${historicalSha}.`);
  }
  const inputs = Object.fromEntries(['alerts', 'labels', 'splits', 'workspace', 'scanner-settings'].map(key => [key, readJson(opts[key])]));
  const { alerts } = inputs.alerts.data;
  if (!alerts?.length || new Set(alerts.map(alert => alert.repository)).size !== 1) {
    throw new Error('Use one nonempty development repository per native ranking comparison.');
  }
  const { scoreable, pendingIds } = validatePanel({
    alerts, labels: inputs.labels.data.labels, simulated: true, split: 'development', splitsMap: inputs.splits.data
  });
  if (pendingIds.length) throw new Error('Complete the synthetic development adjudications before comparing versions.');
  const settings = inputs['scanner-settings'].data;
  assertScannerSettings(settings);
  if (!settings.engines.semgrep) throw new Error('Provide the Semgrep settings for the matched rule inventory.');
  const workspace = inputs.workspace.data;
  const sources = validateWorkspace(alerts, workspace);
  const oldRules = readRules(historical);
  const newRules = readRules(currentRoot);
  const excluded = [];
  const matched = alerts.filter(alert => {
    const rule = String(alert.ruleId).replace(/^rules\./, '');
    const reason = alert.engine !== 'semgrep' || (alert.corroboratingEngines ?? []).some(engine => engine !== 'semgrep')
      ? 'Comparison is scoped to Semgrep observations without cross-engine corroboration'
      : !oldRules.definitions.has(rule) || oldRules.definitions.get(rule) !== newRules.definitions.get(rule)
        ? 'Rule missing or definition differs between the two checkouts' : null;
    if (reason) excluded.push({ id: alert.id, reason });
    return !reason;
  });
  const receipt = {
    schemaVersion: 1,
    status: matched.length ? 'development_comparison_completed' : 'no_comparable_alerts',
    simulated: true,
    split: 'development',
    scannerExecuted: false,
    inputSha256: Object.fromEntries(Object.entries(inputs).map(([key, value]) => [key, value.sha256])),
    scannerSettings: settings,
    workspace: Object.fromEntries(Object.entries(workspace.repositories).map(([repo, info]) =>
      [repo, { revision: info.revision, availability: info.availability, files: Object.keys(info.files).length }])),
    matchingPolicy: 'Fixed canonical alerts matched on repository, revision, file, line/column span, engine, rule and CWE. Both versions received the same snapshot and Semgrep observations. Native ranking retains input order for exact ties.',
    adapterSha256: sha256(fs.readFileSync(__filename, 'utf8').replace(/\r\n?/g, '\n')),
    matched: matched.map(({ id, repository, revision, file, startLine, endLine, startColumn, endColumn, engine, ruleId, cwe }) =>
      ({ id, repository, revision, file, startLine, endLine, startColumn, endColumn, engine, ruleId, cwe })),
    excluded
  };
  if (!matched.length) return receipt;
  return withFrozenImplementation(true, (currentOut, current) => withProductBuild(historical, (oldOut, built) => ({
    ...receipt,
    versions: {
      historical: { implementationSha: historicalSha, ...built, rulesSha256: oldRules.sha256,
        metrics: nativeArm(matched, sources, oldOut, settings, scoreable) },
      current: { ...current, rulesSha256: newRules.sha256,
        metrics: nativeArm(matched, sources, currentOut, settings, scoreable) }
    }
  })));
}

if (require.main === module) {
  try {
    const opts = parseArgs(process.argv.slice(2));
    if (Object.entries(opts).some(([key, value]) => key !== 'out' && opts.out === value)) throw new Error('Use a separate output path.');
    writeJsonAtomic(opts.out, runComparison(opts));
  } catch (error) {
    console.error(`${error.name}: ${error.message}`);
    if (error.stdout?.length) console.error(String(error.stdout));
    process.exitCode = 1;
  }
}
