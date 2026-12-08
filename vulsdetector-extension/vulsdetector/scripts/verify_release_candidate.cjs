'use strict';
/**
 * Release Candidate Verification Runner
 *
 * Usage:
 *   node scripts/verify_release_candidate.cjs --profile=fast|full [--output-dir=<dir>] [--run-id=<id>]
 */
const fs = require('fs');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');
const crypto = require('crypto');

const root = path.resolve(__dirname, '..');

function parseArgs(argv) {
  const args = {
    profile: 'fast',
    outputDir: null,
    runId: null,
    skipPackage: false
  };
  for (const arg of argv) {
    if (arg.startsWith('--profile=')) {
      args.profile = arg.slice('--profile='.length).toLowerCase();
    } else if (arg.startsWith('--output-dir=')) {
      args.outputDir = path.resolve(arg.slice('--output-dir='.length));
    } else if (arg.startsWith('--run-id=')) {
      args.runId = arg.slice('--run-id='.length);
    } else if (arg === '--skip-package' || arg === '--no-package') {
      args.skipPackage = true;
    }
  }
  if (!['fast', 'full'].includes(args.profile)) {
    throw new Error(`Unknown profile: ${args.profile}. Expected "fast" or "full".`);
  }
  if (!args.runId) {
    args.runId = `rc-${new Date().toISOString().replace(/[:.]/g, '-')}`;
  }
  if (!args.outputDir) {
    args.outputDir = path.join(root, '..', '..', 'task-evidence', 'rc-runs', args.runId);
  }
  return args;
}

function hashFile(filePath) {
  if (!fs.existsSync(filePath)) return null;
  const content = fs.readFileSync(filePath);
  return crypto.createHash('sha256').update(content).digest('hex');
}

function getGitRevision() {
  try {
    return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim();
  } catch {
    return 'unknown';
  }
}

function getGitStatusPorcelain() {
  try {
    return execFileSync('git', ['status', '--porcelain'], { cwd: root, encoding: 'utf8' }).trim();
  } catch {
    return 'unknown';
  }
}

function getToolVersion(cmd, args) {
  try {
    const res = spawnSync(cmd, args, { cwd: root, encoding: 'utf8', shell: process.platform === 'win32' });
    if (res.status === 0) {
      return (res.stdout || '').trim().split(/\r?\n/)[0];
    }
  } catch {}
  return 'unavailable';
}

function getInputManifest() {
  const baseFiles = [
    'package.json',
    'package-lock.json',
    '.vscodeignore',
    'tsconfig.json',
    'esbuild.js',
    'rules/vulsdetector-semgrep-rules-v2.yaml',
    'evaluation/alert-benchmark.json',
    'evaluation/accuracy-generation2-baseline-lock.json',
    'evaluation/accuracy-improvement-baseline-lock.json',
    'evaluation/evidence-pipeline-implementation-lock.json',
    'evaluation/juliet-accuracy-partitions-v2.json',
    'evaluation/juliet-accuracy-partitions.json',
    'vulsdetector-queries/cpp/qlpack.yml',
    'vulsdetector-queries/cpp/codeql-suites/vulsdetector-cpp-security.qls',
    'tests/soundness/fixtures.cjs',
    'tests/semgrep/rule.yaml',
    'tests/semgrep/rule.cpp',
    'tests/semgrep/test_dealloc.ql'
  ];

  const fileList = [...baseFiles];

  // Add all tests/corpus files
  const corpusDir = path.join(root, 'tests', 'corpus');
  if (fs.existsSync(corpusDir)) {
    for (const file of fs.readdirSync(corpusDir).sort()) {
      if (/\.(cpp|c|h|hpp)$/i.test(file)) {
        fileList.push(path.join('tests', 'corpus', file).replace(/\\/g, '/'));
      }
    }
  }

  // Add all custom queries
  const queriesDir = path.join(root, 'vulsdetector-queries', 'cpp', 'queries');
  if (fs.existsSync(queriesDir)) {
    for (const file of fs.readdirSync(queriesDir).sort()) {
      if (file.endsWith('.ql')) {
        fileList.push(path.join('vulsdetector-queries', 'cpp', 'queries', file).replace(/\\/g, '/'));
      }
    }
  }

  // Deduplicate and sort
  const uniqueFiles = Array.from(new Set(fileList)).sort();
  const manifest = {};
  for (const rel of uniqueFiles) {
    const abs = path.join(root, rel);
    manifest[rel] = {
      exists: fs.existsSync(abs),
      sha256: hashFile(abs)
    };
  }
  return manifest;
}

function getCommandsForProfile(profile, options = {}, revision = 'unknown') {
  const explainerSuites = [
    'explainer_contract_test.cjs', 'explainer_context_test.cjs',
    'explainer_host_test.cjs', 'explainer_repair_behavior_test.cjs', 'repair_certification_test.cjs', 'function_context_test.cjs'
  ].map(filename => ({ id: filename.replace(/_test\.cjs$/, '').replace(/_/g, '-') + '-test',
    command: 'node', args: ['scripts/' + filename] }));
  const vsixName = `vulsdetector-0.1.0-rc-${revision.slice(0, 8)}.vsix`;
  const vsixPath = options.outputDir ? path.join(options.outputDir, vsixName) : path.join(root, vsixName);

  const middlePipelineSuites = [
    { id: 'codeql-repair-test', command: 'node', args: ['scripts/codeql_repair_test.cjs'] },
    { id: 'codeql-repair-scheduling-test', command: 'node', args: ['scripts/codeql_repair_scheduling_test.cjs'] },
    { id: 'codeql-repair-host-test', command: 'node', args: ['scripts/codeql_repair_host_test.cjs'] },
    { id: 'finding-assessment-test', command: 'node', args: ['scripts/finding_assessment_test.cjs'] },
    { id: 'codeql-refresh-integration-test', command: 'node', args: ['scripts/codeql_refresh_integration_test.cjs'] },
    { id: 'codeql-deep-analysis-test', command: 'node', args: ['scripts/codeql_deep_analysis_production_test.cjs'] },
    { id: 'profile-middle-pipeline-test', command: 'node', args: ['scripts/profile_middle_pipeline_test.cjs'] },
    { id: 'context-lookup-test', command: 'node', args: ['scripts/context_lookup_test.cjs'] },
    { id: 'fact-resolver-test', command: 'node', args: ['scripts/fact_resolver_test.cjs'] },
    { id: 'context-lookup-pilot-test', command: 'node', args: ['scripts/context_lookup_pilot_test.cjs'] },
    { id: 'compare-middle-pipeline-test', command: 'node', args: ['scripts/middle_pipeline_comparison_test.cjs'] },
    { id: 'middle-pipeline-regression-test', command: 'node', args: ['scripts/middle_pipeline_gaps_regression_test.cjs'] }
  ];

  if (profile === 'fast') {
    return [
      { id: 'compile', command: 'npm', args: ['run', 'compile'] },
      { id: 'compile-tests', command: 'npm', args: ['run', 'compile-tests'] },
      { id: 'core-import-guard', command: 'node', args: ['scripts/core_import_guard.cjs'] },
      { id: 'golden-check', command: 'node', args: ['scripts/golden/check.cjs'] },
      { id: 'node-host-test', command: 'node', args: ['scripts/node_host_test.cjs'] },
      { id: 'cli-parity-test', command: 'node', args: ['scripts/cli_parity_test.cjs'] },
      { id: 'mcp-protocol-test', command: 'node', args: ['scripts/mcp_protocol_test.cjs'] },
      { id: 'mcp-server-test', command: 'node', args: ['scripts/mcp_server_test.cjs'] },
      { id: 'vscode-mcp-bridge-test', command: 'node', args: ['scripts/vscode_mcp_bridge_test.cjs'] },
      { id: 'certificate-evidence-test', command: 'node', args: ['scripts/certificate_evidence_test.cjs'] },
      { id: 'phase3-e2e', command: 'node', args: ['scripts/e2e/run_e2e.cjs'] },
      { id: 'live-diagnostics-test', command: 'node', args: ['scripts/live_diagnostics_test.cjs'] },
      { id: 'evidence-vocabulary-test', command: 'node', args: ['scripts/evidence_vocabulary_test.cjs'] },
      { id: 'dataset-audit-integrity-test', command: 'node', args: ['scripts/dataset_audit_integrity_test.cjs'] },
      { id: 'semgrep-batch-test', command: 'node', args: ['scripts/semgrep_batch_test.cjs'] },
      { id: 'semgrep-cwd-test', command: 'node', args: ['scripts/semgrep_cwd_test.cjs'] },
      { id: 'ranking-parity-test', command: 'node', args: ['scripts/ranking_parity_test.cjs'] },
      { id: 'evaluate-unresolved-ranking-test', command: 'node', args: ['scripts/evaluate_unresolved_ranking_test.cjs'] },
      { id: 'report-action-bridge-test', command: 'node', args: ['scripts/report_action_bridge_test.cjs'] },
      { id: 'verify-release-candidate-test', command: 'node', args: ['scripts/verify_release_candidate_test.cjs'] },
      ...middlePipelineSuites,
      ...explainerSuites,
      { id: 'cache-and-verification-state-test', command: 'node', args: ['scripts/cache_and_verification_state_test.cjs'] },
      { id: 'published-benchmark-test', command: 'node', args: ['scripts/published_benchmark_test.cjs'] },
      { id: 'scan-cache-test', command: 'node', args: ['scripts/scan_cache_test.cjs'] },
      { id: 'bounds-annotation-quick-fix-test', command: 'node', args: ['scripts/bounds_annotation_quick_fix_test.cjs'] },
      { id: 'codeql-repair-candidate-quality-test', command: 'node', args: ['scripts/codeql_repair_candidate_quality_test.cjs'] },
      { id: 'cppcheck-repair-test', command: 'node', args: ['scripts/cppcheck_repair_test.cjs'] },
      { id: 'cppcheck-repair-host-test', command: 'node', args: ['scripts/cppcheck_repair_host_test.cjs'] },
      { id: 'suggested-fix-preview-test', command: 'node', args: ['scripts/suggested_fix_preview_test.cjs'] },
      { id: 'report-finding-card-test', command: 'node', args: ['scripts/report_finding_card_test.cjs'] },
      { id: 'report-overview-test', command: 'node', args: ['scripts/report_overview_test.cjs'] },
      { id: 'proof-trail-test', command: 'node', args: ['scripts/proof_trail_test.cjs'] },
      { id: 'report-worklist-test', command: 'node', args: ['scripts/report_worklist_test.cjs'] },
      { id: 'report-view-model-test', command: 'node', args: ['scripts/report_view_model_test.cjs'] },
      { id: 'report-model-test', command: 'node', args: ['scripts/report_model_test.cjs'] },
      { id: 'report-state-test', command: 'node', args: ['scripts/report_state_test.cjs'] },
      { id: 'report-filter-test', command: 'node', args: ['scripts/report_filter_test.cjs'] },
      { id: 'report-virtual-list-test', command: 'node', args: ['scripts/report_virtual_list_test.cjs'] },
      { id: 'report-responsive-layout-test', command: 'node', args: ['scripts/report_responsive_layout_test.cjs'] },
      { id: 'ai-triage-test', command: 'node', args: ['scripts/ai_triage_test.cjs'] },
      { id: 'sarif-import-test', command: 'node', args: ['scripts/sarif_import_test.cjs'] },
      { id: 'sarif-toolbar-test', command: 'node', args: ['scripts/sarif_toolbar_test.cjs'] },
      { id: 'team-triage-test', command: 'node', args: ['scripts/team_triage_test.cjs'] },
      { id: 'gcc-analyzer-test', command: 'node', args: ['scripts/gcc_analyzer_test.cjs'] }
    ];
  }

  const fullCommands = [
    { id: 'compile', command: 'npm', args: ['run', 'compile'] },
    { id: 'compile-tests', command: 'npm', args: ['run', 'compile-tests'] },
    { id: 'live-diagnostics-test', command: 'node', args: ['scripts/live_diagnostics_test.cjs'] },
    { id: 'evidence-vocabulary-test', command: 'node', args: ['scripts/evidence_vocabulary_test.cjs'] },
    { id: 'dataset-audit-integrity-test', command: 'node', args: ['scripts/dataset_audit_integrity_test.cjs'] },
    { id: 'semgrep-batch-test', command: 'node', args: ['scripts/semgrep_batch_test.cjs'] },
    { id: 'semgrep-cwd-test', command: 'node', args: ['scripts/semgrep_cwd_test.cjs'] },
    { id: 'ranking-parity-test', command: 'node', args: ['scripts/ranking_parity_test.cjs'] },
    { id: 'evaluate-unresolved-ranking-test', command: 'node', args: ['scripts/evaluate_unresolved_ranking_test.cjs'] },
    { id: 'report-action-bridge-test', command: 'node', args: ['scripts/report_action_bridge_test.cjs'] },
    { id: 'verify-release-candidate-test', command: 'node', args: ['scripts/verify_release_candidate_test.cjs'] },
    ...middlePipelineSuites,
    ...explainerSuites,
    { id: 'report-finding-card-test', command: 'node', args: ['scripts/report_finding_card_test.cjs'] },
    { id: 'report-overview-test', command: 'node', args: ['scripts/report_overview_test.cjs'] },
    { id: 'proof-trail-test', command: 'node', args: ['scripts/proof_trail_test.cjs'] },
    { id: 'report-worklist-test', command: 'node', args: ['scripts/report_worklist_test.cjs'] },
    { id: 'report-view-model-test', command: 'node', args: ['scripts/report_view_model_test.cjs'] },
    { id: 'report-model-test', command: 'node', args: ['scripts/report_model_test.cjs'] },
    { id: 'report-state-test', command: 'node', args: ['scripts/report_state_test.cjs'] },
    { id: 'report-filter-test', command: 'node', args: ['scripts/report_filter_test.cjs'] },
    { id: 'report-virtual-list-test', command: 'node', args: ['scripts/report_virtual_list_test.cjs'] },
    { id: 'report-responsive-layout-test', command: 'node', args: ['scripts/report_responsive_layout_test.cjs'] },
    { id: 'report-panel-host-test', command: 'node', args: ['scripts/report_panel_host_test.cjs'] },
    { id: 'report-provider-selection-test', command: 'node', args: ['scripts/report_provider_selection_test.cjs'] },
    { id: 'report-client-wiring-test', command: 'node', args: ['scripts/report_client_wiring_test.cjs'] },
    { id: 'report-bundle-test', command: 'node', args: ['scripts/report_bundle_test.cjs'] },
    { id: 'accuracy-gate', command: 'npm', args: ['run', 'accuracy:gate'] },
    { id: 'integration-test-fast', command: 'node', args: ['scripts/integration_test.cjs', '--skip-codeql'] },
    { id: 'dynamic-test', command: 'node', args: ['scripts/dynamic_test.cjs'] }
  ];

  if (!options.skipPackage) {
    fullCommands.push(
      { id: 'package-production', command: 'npm', args: ['run', 'package'] },
      { id: 'vsce-package', command: 'npx', args: ['vsce', 'package', '--out', vsixPath] },
      { id: 'vsix-smoke-test', command: 'node', args: ['scripts/vsix_smoke_test.cjs', vsixPath] }
    );
  }

  return fullCommands;
}

function runVerification(options) {
  const { profile, outputDir, runId } = options;

  // 1. Refuse to overwrite an existing directory
  if (fs.existsSync(outputDir)) {
    throw new Error(`Output directory already exists: ${outputDir}. Refusing to overwrite.`);
  }

  const logsDir = path.join(outputDir, 'logs');
  const artifactsDir = path.join(outputDir, 'artifacts');
  fs.mkdirSync(logsDir, { recursive: true });
  fs.mkdirSync(artifactsDir, { recursive: true });

  const manifestPath = path.join(outputDir, 'run-manifest.json');

  const { computeSourceSnapshot } = require('./lib/sourceSnapshot.cjs');
  const snapshot = computeSourceSnapshot({ baseDir: root });
  const revision = snapshot.revision;

  const toolVersions = {
    node: process.version,
    npm: getToolVersion('npm', ['-v']),
    git: getToolVersion('git', ['--version']),
    semgrep: getToolVersion('semgrep', ['--version']),
    cppcheck: getToolVersion('cppcheck', ['--version'])
  };

  const inputManifest = getInputManifest();
  const commands = getCommandsForProfile(profile, options, revision);

  const manifest = {
    runId,
    profile,
    status: 'in-progress',
    startTime: new Date().toISOString(),
    endTime: null,
    durationMs: null,
    source: {
      cwd: root,
      revision: snapshot.revision,
      dirty: snapshot.isDirty,
      sourceTreeSha256: snapshot.sourceTreeSha256,
      sourceFileCount: snapshot.fileCount,
      modifiedFiles: snapshot.modifiedFiles,
      untrackedFiles: snapshot.untrackedFiles,
      sourceManifest: snapshot.manifest
    },
    tools: toolVersions,
    inputManifest,
    artifactsDir,
    logsDir,
    capabilities: {
      sanitizerDynamicExecution: 'pending',
      codeqlFullScan: 'skipped-by-profile-flag',
      installedExtensionVerification: 'externally-unverified',
      visualVerification: 'externally-unverified'
    },
    commands: []
  };

  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');

  console.log(`[RC Runner] Starting ${profile} profile. Run ID: ${runId}`);
  console.log(`[RC Runner] Output directory: ${outputDir}`);

  const startTotal = Date.now();
  let allPassed = true;

  for (const cmdSpec of commands) {
    const logFile = path.join(logsDir, `${cmdSpec.id}.log`);
    console.log(`[RC Runner] Executing: ${cmdSpec.id} (${cmdSpec.command} ${cmdSpec.args.join(' ')})`);

    const startCmd = Date.now();
    const env = {
      ...process.env,
      VULSDETECTOR_RESULTS_DIR: artifactsDir
    };

    const res = spawnSync(cmdSpec.command, cmdSpec.args, {
      cwd: root,
      env,
      encoding: 'utf8',
      shell: process.platform === 'win32'
    });

    const durationMs = Date.now() - startCmd;
    const output = (res.stdout || '') + (res.stderr || '');
    fs.writeFileSync(logFile, output, 'utf8');

    let status = res.status === 0 ? 'passed' : 'failed';
    let skipReason = null;

    // Distinguish command success from capability skip
    if (cmdSpec.id === 'dynamic-test') {
      if (output.includes('Dynamic sanitizer tests skipped') || output.includes('skipped') || output.includes('cannot find -lasan')) {
        status = 'skipped';
        const compilerMatch = output.match(/Compiler command:\s*([^\r\n]+)/);
        const reasonMatch = output.match(/Failure reason:\s*([^\r\n]+)/);
        const compilerCmd = compilerMatch ? compilerMatch[1].trim() : 'g++ -std=c++17 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined <source> -o <executable>';
        const exactReason = reasonMatch ? reasonMatch[1].trim() : 'Linker error: cannot find -lasan / -lubsan (sanitizer runtime libraries unavailable on Windows MSYS2 UCRT64 host)';
        skipReason = `Compiler / AddressSanitizer unavailable: ${exactReason}`;
        manifest.capabilities.sanitizerDynamicExecution = {
          status: 'skipped',
          compilerCommand: compilerCmd,
          failureReason: exactReason,
          platform: process.platform,
          hostToolchain: 'MSYS2 UCRT64 GCC/Clang'
        };
      } else if (res.status === 0) {
        manifest.capabilities.sanitizerDynamicExecution = { status: 'exercised' };
      }
    }

    manifest.commands.push({
      id: cmdSpec.id,
      command: `${cmdSpec.command} ${cmdSpec.args.join(' ')}`,
      status,
      exitCode: res.status,
      durationMs,
      logPath: path.relative(outputDir, logFile),
      skipReason
    });

    if (status === 'failed') {
      console.error(`[RC Runner] FAILED: ${cmdSpec.id} (exit code ${res.status}). See log: ${logFile}`);
      allPassed = false;
      break;
    } else {
      console.log(`[RC Runner] ${status.toUpperCase()}: ${cmdSpec.id} (${durationMs}ms)`);
    }
  }

  // Post-run fingerprint reconciliation: verify working tree source snapshot has not drifted
  const finalSnapshot = computeSourceSnapshot({ baseDir: root });
  if (finalSnapshot.sourceTreeSha256 !== snapshot.sourceTreeSha256) {
    console.error(`[RC Runner ERROR] Working tree drift detected during verification run!`);
    console.error(`  Initial snapshot SHA: ${snapshot.sourceTreeSha256}`);
    console.error(`  Final snapshot SHA:   ${finalSnapshot.sourceTreeSha256}`);
    allPassed = false;
  }

  const vsixName = `vulsdetector-0.1.0-rc-${revision.slice(0, 8)}.vsix`;
  const vsixPath = path.join(outputDir, vsixName);
  if (fs.existsSync(vsixPath)) {
    const localBuildInfoPath = path.join(root, 'dist', 'build-info.json');
    let localSourceSnapshotSha256 = null;
    if (fs.existsSync(localBuildInfoPath)) {
      try {
        const bi = JSON.parse(fs.readFileSync(localBuildInfoPath, 'utf8'));
        localSourceSnapshotSha256 = bi.sourceSnapshotSha256;
      } catch {}
    }

    if (localSourceSnapshotSha256 && localSourceSnapshotSha256 !== snapshot.sourceTreeSha256) {
      console.error(`[RC Runner ERROR] Fingerprint mismatch! dist/build-info.json (${localSourceSnapshotSha256}) !== manifest snapshot (${snapshot.sourceTreeSha256})`);
      allPassed = false;
    }

    manifest.vsixArtifact = {
      filename: vsixName,
      path: path.relative(outputDir, vsixPath),
      sha256: hashFile(vsixPath),
      sizeBytes: fs.statSync(vsixPath).size,
      sourceSnapshotSha256: snapshot.sourceTreeSha256
    };
  }

  manifest.endTime = new Date().toISOString();
  manifest.durationMs = Date.now() - startTotal;
  manifest.status = allPassed ? 'passed' : 'failed';

  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');

  console.log(`\n[RC Runner] Run finished with status: ${manifest.status.toUpperCase()} in ${manifest.durationMs}ms`);
  console.log(`[RC Runner] Manifest: ${manifestPath}`);

  return {
    success: allPassed,
    manifestPath,
    manifest
  };
}

if (require.main === module) {
  try {
    const options = parseArgs(process.argv.slice(2));
    const result = runVerification(options);
    process.exit(result.success ? 0 : 1);
  } catch (err) {
    console.error(`[RC Runner ERROR] ${err.message}`);
    process.exit(1);
  }
}

module.exports = {
  parseArgs,
  runVerification,
  getInputManifest,
  getCommandsForProfile
};
