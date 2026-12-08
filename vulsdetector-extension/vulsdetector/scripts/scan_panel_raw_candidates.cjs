#!/usr/bin/env node
'use strict';

/*
 * Reproducible raw defensive scanner for panel study candidate preparation.
 *
 * Strictly executes pinned Semgrep + Cppcheck directly on source trees and maps
 * CWEs purely against study-protocol.json's 6 property packs.
 * NEVER imports or invokes VulsDetector adjudication, evidence contract, or ranking modules.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const projectRoot = path.resolve(__dirname, '..');
const SEMGREP_RULES = path.join(projectRoot, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
const PROTOCOL_PATH = path.join(projectRoot, 'evaluation', 'panel-evaluation', 'study-protocol.json');

const HELD_OUT_REPO_SPECS = [
  { name: 'SDL_image', slug: 'libsdl-org/SDL_image', url: 'https://github.com/libsdl-org/SDL_image.git', commit: '0ccb3db669b3a3b217fd01682b5c9924bc574fda' },
  { name: 'SDL_ttf', slug: 'libsdl-org/SDL_ttf', url: 'https://github.com/libsdl-org/SDL_ttf.git', commit: '4063008d4dd36fe1f23cab46249b45e21c901278' },
  { name: 'recastnavigation', slug: 'recastnavigation/recastnavigation', url: 'https://github.com/recastnavigation/recastnavigation.git', commit: '9f4ce64458dfae86e1239c525ddc219c4e9e06f1' },
  { name: 'czmq', slug: 'zeromq/czmq', url: 'https://github.com/zeromq/czmq.git', commit: '549762f7d003ed881d0c528ce097d0115ca90c2f' },
  { name: 'libyaml', slug: 'yaml/libyaml', url: 'https://github.com/yaml/libyaml.git', commit: '1ebd83d894d4fc476a23977e85a2164c28aadf6b' },
  { name: 'libsodium', slug: 'jedisct1/libsodium', url: 'https://github.com/jedisct1/libsodium.git', commit: '8524e1f3129409416e66cb27c921d44fb70b4c87' },
  { name: 'zip', slug: 'kuba--/zip', url: 'https://github.com/kuba--/zip.git', commit: '36eb729fc9d8674c9575fdc8a84972dcdb995bd7' },
  { name: 'libcbor', slug: 'PJK/libcbor', url: 'https://github.com/PJK/libcbor.git', commit: 'cf5bd4bd293ce730b9455fa9cd822166c3dc4599' }
];

function buildPackLookup() {
  const protocol = JSON.parse(fs.readFileSync(PROTOCOL_PATH, 'utf8'));
  const map = new Map();
  for (const [pack, cwes] of Object.entries(protocol.supportedPropertyPacks || {})) {
    for (const cwe of cwes) map.set(cwe.toUpperCase(), pack);
  }
  return map;
}

function normalizeCwe(raw) {
  if (!raw) return 'UNKNOWN';
  const text = Array.isArray(raw) ? raw.join(' ') : String(raw);
  const m = text.match(/CWE-(\d+)/i) || text.match(/\b(\d{2,4})\b/);
  return m ? `CWE-${m[1]}` : 'UNKNOWN';
}

function collectEligibleFiles(repoDir) {
  const files = [];
  const skipDirs = new Set(['.git', 'build', 'test', 'tests', 'testing', 'examples', 'example', 'sample', 'samples', 'vendor', 'third_party', 'external', 'doc', 'docs', 'po']);
  const walk = dir => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name.startsWith('.')) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!skipDirs.has(entry.name.toLowerCase())) walk(full);
      } else if (/\.(c|cc|cpp|cxx|h|hh|hpp|hxx)$/i.test(entry.name)) {
        files.push(path.relative(repoDir, full).replace(/\\/g, '/'));
      }
    }
  };
  walk(repoDir);
  return files.sort();
}

function resolveToolBinary(name, envVar, fallback) {
  if (process.env[envVar]) return process.env[envVar];
  return fallback || name;
}

function runSemgrepRaw(repoName, repoDir, files, packLookup, semgrepBin) {
  const out = [];
  if (files.length === 0) return out;
  const raw = execFileSync(semgrepBin, ['--config', SEMGREP_RULES, '--json', '--quiet', ...files], {
    cwd: repoDir,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024
  });
  const parsed = JSON.parse(raw);
  for (const r of parsed.results || []) {
    const cwe = normalizeCwe(r.extra?.metadata?.cwe || r.check_id);
    const ruleId = String(r.check_id || '').replace(/^.*rules\./, 'rules.');
    out.push({
      repo: repoName,
      engine: 'semgrep',
      ruleId,
      cwe,
      pack: packLookup.get(cwe) || 'unsupported',
      severity: String(r.extra?.severity || 'WARNING'),
      file: String(r.path || '').replace(/\\/g, '/'),
      startLine: Number(r.start?.line || 1),
      startCol: Number(r.start?.col || 1),
      endLine: Number(r.end?.line || r.start?.line || 1),
      endCol: Number(r.end?.col || r.start?.col || 1),
      message: String(r.extra?.message || '')
    });
  }
  return out;
}

function runCppcheckRaw(repoName, repoDir, files, packLookup, cppcheckBin) {
  const os = require('os');
  const out = [];
  if (files.length === 0) return { findings: out, timedOut: false };
  const tmpSarif = path.join(os.tmpdir(), `cppcheck-panel-${repoName}-${process.pid}-${Date.now()}.sarif`);
  let timedOut = false;
  try {
    execFileSync(cppcheckBin, [
      '--enable=warning',
      '--inconclusive',
      '--check-level=normal',
      '--inline-suppr',
      '--output-format=sarif',
      `--output-file=${tmpSarif}`,
      '--quiet',
      ...files
    ], {
      cwd: repoDir,
      encoding: 'utf8',
      timeout: 60000,
      maxBuffer: 64 * 1024 * 1024,
      stdio: ['ignore', 'ignore', 'pipe']
    });
  } catch (err) {
    timedOut = Boolean(err.killed);
    if (!fs.existsSync(tmpSarif)) return { findings: out, timedOut };
  }
  const sarif = fs.existsSync(tmpSarif) ? JSON.parse(fs.readFileSync(tmpSarif, 'utf8') || '{"runs":[]}') : { runs: [] };
  try { fs.unlinkSync(tmpSarif); } catch (_) {}
  for (const run of sarif.runs || []) {
    const ruleCwe = new Map();
    for (const rule of run.tool?.driver?.rules || []) {
      const cweProp = rule.properties?.cwe
        || (Array.isArray(rule.properties?.tags) ? rule.properties.tags.join(' ') : '')
        || (rule.relationships || []).map(rel => rel.target?.id).join(' ');
      if (cweProp) ruleCwe.set(rule.id, normalizeCwe(cweProp));
    }
    for (const res of run.results || []) {
      const loc = res.locations?.[0]?.physicalLocation;
      if (!loc?.artifactLocation?.uri) continue;
      const rel = String(loc.artifactLocation.uri).replace(/^file:\/\//, '').replace(/\\/g, '/');
      const ruleId = String(res.ruleId || '');
      const cwe = ruleCwe.get(ruleId) || normalizeCwe(res.properties?.cwe);
      out.push({
        repo: repoName,
        engine: 'cppcheck',
        ruleId,
        cwe,
        pack: packLookup.get(cwe) || 'unsupported',
        severity: String(res.level || 'warning'),
        file: rel,
        startLine: Number(loc.region?.startLine || 1),
        startCol: Number(loc.region?.startColumn || 1),
        endLine: Number(loc.region?.endLine || loc.region?.startLine || 1),
        endCol: Number(loc.region?.endColumn || loc.region?.startColumn || 1),
        message: String(res.message?.text || '')
      });
    }
  }
  return { findings: out, timedOut };
}

function sha256File(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath, 'utf8'), 'utf8').digest('hex');
}

function parseArgs(argv) {
  const opts = {
    reposDir: path.join(projectRoot, '.vulsdetector-tmp', 'panel-eval'),
    outDir: path.join(projectRoot, '.vulsdetector-tmp', 'panel-eval-raw'),
    repos: HELD_OUT_REPO_SPECS.map(r => r.name),
    cloneMissing: false
  };
  for (const arg of argv) {
    if (arg.startsWith('--repos-dir=')) opts.reposDir = path.resolve(arg.slice('--repos-dir='.length));
    else if (arg.startsWith('--out-dir=')) opts.outDir = path.resolve(arg.slice('--out-dir='.length));
    else if (arg.startsWith('--repos=')) opts.repos = arg.slice('--repos='.length).split(',').map(s => s.trim()).filter(Boolean);
    else if (arg === '--clone-missing') opts.cloneMissing = true;
    else throw new Error(`Unknown CLI flag: ${arg}`);
  }
  return opts;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const packLookup = buildPackLookup();
  const semgrepBin = resolveToolBinary('semgrep', 'SEMGREP_BIN', process.env.VULSDETECTOR_SEMGREP_BIN || 'semgrep');
  const cppcheckBin = resolveToolBinary('cppcheck', 'CPPCHECK_BIN', process.env.VULSDETECTOR_CPPCHECK_BIN || 'cppcheck');
  fs.mkdirSync(opts.reposDir, { recursive: true });
  fs.mkdirSync(opts.outDir, { recursive: true });

  const receipt = {
    schemaVersion: 1,
    semgrepVersion: execFileSync(semgrepBin, ['--version'], { encoding: 'utf8' }).trim(),
    cppcheckVersion: execFileSync(cppcheckBin, ['--version'], { encoding: 'utf8' }).trim(),
    semgrepRulesSha256: sha256File(SEMGREP_RULES),
    protocolSha256: sha256File(PROTOCOL_PATH),
    repositories: {}
  };

  for (const name of opts.repos) {
    const spec = HELD_OUT_REPO_SPECS.find(r => r.name === name);
    if (!spec) throw new Error(`Unknown held-out repository spec: ${name}`);
    const repoDir = path.join(opts.reposDir, spec.name);
    if (!fs.existsSync(repoDir)) {
      if (!opts.cloneMissing) {
        throw new Error(`Repository checkout missing at ${repoDir}. Pass --clone-missing or clone pinned commit ${spec.commit}.`);
      }
      execFileSync('git', ['clone', '--depth=1', spec.url, repoDir], { stdio: 'inherit' });
      execFileSync('git', ['-C', repoDir, 'fetch', '--depth=1', 'origin', spec.commit], { stdio: 'inherit' });
      execFileSync('git', ['-C', repoDir, 'checkout', '--detach', spec.commit], { stdio: 'inherit' });
    }
    const rev = execFileSync('git', ['-C', repoDir, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    if (rev !== spec.commit) {
      throw new Error(`Pinned revision mismatch for ${spec.slug}: expected ${spec.commit}, got ${rev}`);
    }
    const files = collectEligibleFiles(repoDir);
    const semFindings = runSemgrepRaw(spec.name, repoDir, files, packLookup, semgrepBin);
    const cppRes = runCppcheckRaw(spec.name, repoDir, files, packLookup, cppcheckBin);
    const combined = [...semFindings, ...cppRes.findings];
    const outPath = path.join(opts.outDir, `${spec.name}.raw-findings.json`);
    fs.writeFileSync(outPath, JSON.stringify(combined, null, 2) + '\n');
    receipt.repositories[spec.slug] = {
      revision: rev,
      eligibleFilesScanned: files.length,
      rawTotal: combined.length,
      semgrepFindings: semFindings.length,
      cppcheckFindings: cppRes.findings.length,
      cppcheckTimedOut: cppRes.timedOut,
      rawJsonSha256: sha256File(outPath)
    };
  }
  console.log(JSON.stringify(receipt, null, 2));
}

if (require.main === module) {
  main();
}
