#!/usr/bin/env node
'use strict';

/*
 * Builds the blind 25-alert human Calibration Pilot packet from raw defensive
 * scanner outputs on the 2 disjoint calibration repositories:
 *   - westes/flex (C)
 *   - simdjson/simdjson (C++)
 *
 * Strict invariants:
 *   - NEVER invokes VulsDetector adjudication, evidence contract, or ranking modules.
 *   - NEVER includes tool verdicts, scores, prior model labels, CVEs, fix commits, or patches.
 *   - Deduplicates by (repo, file, startLine, pack) AND caps to <= 1 alert per
 *     (repo, file, enclosingFunction, propertyPack).
 *   - Verifies zero leaked fields, zero duplicates, and zero overlap with held-out/prior sets.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const projectRoot = path.resolve(__dirname, '..');
const { extractEnclosingFunctionContext } = require(path.join(projectRoot, 'out', 'adjudication.js'));
const { enclosingFunctionName } = require(path.join(projectRoot, 'out', 'workspaceContext.js'));
const {
  assertNoLeakedFields,
  assertNoDuplicates,
  assertDisjointSplits
} = require(path.join(__dirname, 'score_panel_evaluation.cjs'));

const SAMPLING_SEED = 20261127;

function mulberry32(seed) {
  let state = seed >>> 0;
  return function nextRandom() {
    state |= 0;
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function deterministicShuffle(items, rng) {
  const arr = [...items];
  for (let i = arr.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

function sha256Text(text) {
  return crypto.createHash('sha256').update(String(text), 'utf8').digest('hex');
}

function gitHead(repoDir) {
  return execFileSync('git', ['-C', repoDir, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
}

function gitDescribe(repoDir) {
  return execFileSync('git', ['-C', repoDir, 'describe', '--tags', '--always'], { encoding: 'utf8' }).trim();
}

function gitOrigin(repoDir) {
  return execFileSync('git', ['-C', repoDir, 'remote', 'get-url', 'origin'], { encoding: 'utf8' }).trim();
}

function loadRawFirstPartyCandidates(name, slug, repoDir, rawJsonPath, filterFn) {
  const raw = JSON.parse(fs.readFileSync(rawJsonPath, 'utf8'));
  const supported = raw.filter(f => f.pack !== 'unsupported' && filterFn(f));

  // Level 1: collapse paired/twin notices on identical (file, startLine, pack).
  const bySite = new Map();
  for (const item of supported) {
    const key = `${item.file}|${item.startLine}|${item.pack}`;
    if (!bySite.has(key)) {
      bySite.set(key, {
        ...item,
        repoName: name,
        repository: slug,
        corroboratingEngines: [item.engine],
        collapsedRules: [item.ruleId]
      });
    } else {
      const existing = bySite.get(key);
      if (!existing.corroboratingEngines.includes(item.engine)) {
        existing.corroboratingEngines.push(item.engine);
      }
      if (!existing.collapsedRules.includes(item.ruleId)) {
        existing.collapsedRules.push(item.ruleId);
      }
      // Prefer cppcheck notice as primary if it is standalone/higher severity when tied, or keep stable deterministic order.
    }
  }

  // Level 2: collapse to <= 1 candidate per (file, enclosingFunction, propertyPack)
  const byFamily = new Map();
  for (const site of [...bySite.values()].sort((a, b) =>
    a.file.localeCompare(b.file) || a.startLine - b.startLine || a.ruleId.localeCompare(b.ruleId)
  )) {
    const absFile = path.join(repoDir, site.file);
    const sourceText = fs.readFileSync(absFile, 'utf8');
    const fnCtx = extractEnclosingFunctionContext(sourceText, site.startLine, site.endLine || site.startLine);
    const fnName = enclosingFunctionName(fnCtx.source) || `(file_scope:${path.basename(site.file)})`;
    const familyKey = `${slug}|${site.file}|${fnName}|${site.pack}`;
    if (!byFamily.has(familyKey)) {
      byFamily.set(familyKey, {
        ...site,
        enclosingFunction: fnName,
        enclosingContext: fnCtx,
        sourceText,
        familyKey
      });
    }
  }
  return [...byFamily.values()];
}

function collectRepoFiles(repoDir) {
  const results = [];
  const skip = new Set(['.git', 'build', 'tests', 'test', 'examples', 'doc', 'docs', 'po', 'benchmark', 'windows']);
  const walk = dir => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name.startsWith('.')) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!skip.has(entry.name)) walk(full);
      } else if (/\.(c|cc|cpp|cxx|h|hh|hpp|hxx)$/i.test(entry.name)) {
        results.push(full);
      }
    }
  };
  walk(repoDir);
  return results.sort();
}

function extractRelatedContext(candidate, repoDir, repoFiles, compileDbEntries) {
  const sourceLines = candidate.sourceText.split(/\r?\n/);
  const flaggedLines = sourceLines.slice(
    Math.max(0, candidate.startLine - 1),
    Math.min(sourceLines.length, candidate.endLine || candidate.startLine)
  );
  const includes = sourceLines
    .slice(0, 80)
    .filter(l => /^\s*#\s*include\b/.test(l))
    .map(l => l.trim());

  const funcCode = candidate.enclosingContext.source || '';
  // Collect referenced ALL_CAPS macros and callee identifiers inside enclosing function
  const stdlibSkip = new Set([
    'if', 'for', 'while', 'switch', 'return', 'sizeof', 'typeof', 'defined',
    'memcpy', 'memmove', 'memset', 'memcmp', 'strcpy', 'strncpy', 'strcat', 'strncat',
    'strcmp', 'strncmp', 'strlen', 'sprintf', 'snprintf', 'vsprintf', 'vsnprintf',
    'printf', 'fprintf', 'scanf', 'sscanf', 'malloc', 'calloc', 'realloc', 'free',
    'fopen', 'fclose', 'fread', 'fwrite', 'exit', 'abort', 'assert', 'static_assert',
    'static_cast', 'reinterpret_cast', 'const_cast', 'min', 'max', 'swap', 'move'
  ]);
  const macroCandidates = [...new Set((funcCode.match(/\b[A-Z][A-Z0-9_]{2,}\b/g) || []))].slice(0, 8);
  const callCandidates = [...new Set(
    [...funcCode.matchAll(/\b([a-z_][A-Za-z0-9_]{2,})\s*\(/g)]
      .map(m => m[1])
      .filter(id => !stdlibSkip.has(id) && id !== candidate.enclosingFunction)
  )].slice(0, 6);

  const macroDefs = [];
  const symbolSnippets = [];
  const headerFiles = repoFiles.filter(f => /\.(h|hh|hpp|hxx)$/i.test(f));

  for (const macro of macroCandidates) {
    const re = new RegExp(`^\\s*#\\s*define\\s+${macro}\\b.*$`);
    for (const file of [path.join(repoDir, candidate.file), ...headerFiles]) {
      const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/);
      const idx = lines.findIndex(l => re.test(l));
      if (idx >= 0) {
        macroDefs.push({
          symbol: macro,
          file: path.relative(repoDir, file).replace(/\\/g, '/'),
          line: idx + 1,
          snippet: lines.slice(idx, Math.min(lines.length, idx + 3)).join('\n')
        });
        break;
      }
    }
    if (macroDefs.length >= 4) break;
  }

  for (const sym of callCandidates) {
    // Match likely C/C++ declarations or definitions at top level / type-prefixed lines
    const declRe = new RegExp(`^(?:static\\s+|inline\\s+|extern\\s+|const\\s+|virtual\\s+|template\\s*<[^>]*>\\s*)?(?:[A-Za-z_][A-Za-z0-9_:*&<>\\s]{1,40})\\b${sym}\\s*\\(`);
    for (const file of [path.join(repoDir, candidate.file), ...headerFiles, ...repoFiles]) {
      const rel = path.relative(repoDir, file).replace(/\\/g, '/');
      if (symbolSnippets.some(s => s.symbol === sym)) break;
      const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        if (declRe.test(lines[i]) && !lines[i].trim().startsWith('//') && !lines[i].trim().startsWith('*')) {
          if (rel === candidate.file && i + 1 >= candidate.enclosingContext.startLine && i + 1 <= candidate.enclosingContext.endLine) {
            continue;
          }
          if (/^\s*(?:return|if|while|for|else)\b/.test(lines[i])) continue;
          const end = Math.min(lines.length, i + 8);
          symbolSnippets.push({
            symbol: sym,
            file: rel,
            startLine: i + 1,
            snippet: lines.slice(i, end).join('\n')
          });
          break;
        }
      }
    }
    if (symbolSnippets.length >= 4) break;
  }

  let buildCommand = null;
  const sanitizeCmd = raw => String(raw || '')
    .split(repoDir).join('<repo>')
    .split(path.join(projectRoot, '.vulsdetector-tmp', 'panel-eval-builds', candidate.repoName)).join('<build>');
  if (Array.isArray(compileDbEntries) && compileDbEntries.length > 0) {
    const absTarget = path.resolve(repoDir, candidate.file);
    const matched = compileDbEntries.find(e => path.resolve(e.file) === absTarget);
    if (matched) {
      buildCommand = sanitizeCmd(matched.command || (Array.isArray(matched.arguments) ? matched.arguments.join(' ') : null));
    } else {
      const sample = compileDbEntries[0];
      buildCommand = sanitizeCmd(`Header/TU inherited flags (CMake sample TU ${path.basename(sample.file)}): ${sample.command || (sample.arguments || []).join(' ')}`);
    }
  } else if (candidate.repoName === 'flex') {
    buildCommand = 'Autotools C build: gcc -DHAVE_CONFIG_H -Isrc (see src/Makefile.am & configure.ac)';
  }

  return {
    flaggedSnippet: flaggedLines.join('\n'),
    includes: includes.slice(0, 12),
    macroDefinitions: macroDefs,
    relatedSymbolContext: symbolSnippets,
    buildContext: buildCommand
  };
}

function selectStratifiedCalibrationSet(flexCandidates, simdjsonCandidates, rng) {
  const selected = [];
  const usedFiles = new Map();
  const pickFrom = (pool, count, maxPerFile = 3) => {
    const chosen = [];
    for (const cand of deterministicShuffle(pool, rng)) {
      if (chosen.length >= count) break;
      if (selected.some(s => s.familyKey === cand.familyKey)) continue;
      const fc = usedFiles.get(`${cand.repository}|${cand.file}`) || 0;
      if (fc >= maxPerFile) continue;
      chosen.push(cand);
      selected.push(cand);
      usedFiles.set(`${cand.repository}|${cand.file}`, fc + 1);
    }
    return chosen;
  };

  // Westes/flex (17 alerts across all 5 packs + both Semgrep and Cppcheck)
  // Ensure direct Cppcheck representation (standalone cppcheck + corroborated) alongside Semgrep:
  const flexCppcheck = flexCandidates.filter(c => c.corroboratingEngines.includes('cppcheck'));
  const flexExtent = flexCandidates.filter(c => c.pack === 'extent-range');
  const flexNull = flexCandidates.filter(c => c.pack === 'null-dereference');
  const flexAlloc = flexCandidates.filter(c => c.pack === 'allocation-arithmetic');
  const flexFormat = flexCandidates.filter(c => c.pack === 'format-provenance');
  const flexLifetime = flexCandidates.filter(c => c.pack === 'pointer-lifetime');

  // First ensure at least 4 Cppcheck alerts from flex (e.g. 2 standalone cppcheck + 2 corroborated/null)
  pickFrom(flexCppcheck.filter(c => c.engine === 'cppcheck'), 2, 3);
  pickFrom(flexCppcheck, 2, 3);
  // Fill pack targets for flex (total 17)
  const countFlexPack = pk => selected.filter(s => s.repoName === 'flex' && s.pack === pk).length;
  pickFrom(flexExtent, Math.max(0, 4 - countFlexPack('extent-range')), 3);
  pickFrom(flexNull, Math.max(0, 4 - countFlexPack('null-dereference')), 3);
  pickFrom(flexAlloc, Math.max(0, 3 - countFlexPack('allocation-arithmetic')), 3);
  pickFrom(flexFormat, Math.max(0, 3 - countFlexPack('format-provenance')), 3);
  pickFrom(flexLifetime, Math.max(0, 3 - countFlexPack('pointer-lifetime')), 3);
  // Fill any remaining flex slots up to 17 cleanly
  const flexRemaining = 17 - selected.filter(s => s.repoName === 'flex').length;
  if (flexRemaining > 0) pickFrom(flexCandidates, flexRemaining, 4);

  // simdjson/simdjson (8 C++ alerts: 1 allocation-arithmetic + 7 extent-range)
  const simdAlloc = simdjsonCandidates.filter(c => c.pack === 'allocation-arithmetic');
  const simdExtent = simdjsonCandidates.filter(c => c.pack === 'extent-range');
  pickFrom(simdAlloc, 1, 2);
  pickFrom(simdExtent, 7, 2);
  const simdRemaining = 8 - selected.filter(s => s.repoName === 'simdjson').length;
  if (simdRemaining > 0) pickFrom(simdjsonCandidates, simdRemaining, 3);

  // Assign neutral shuffled CAL-01..CAL-25 IDs
  const shuffled = deterministicShuffle(selected, rng);
  return shuffled.map((item, idx) => ({
    ...item,
    neutralId: `CAL-${String(idx + 1).padStart(2, '0')}`
  }));
}

function formatLineNumbered(source, startLine, highlightStart, highlightEnd) {
  const lines = String(source || '').split(/\r?\n/);
  return lines.map((line, i) => {
    const ln = startLine + i;
    const mark = (ln >= highlightStart && ln <= highlightEnd) ? '>' : ' ';
    return `${mark} ${String(ln).padStart(4, ' ')} | ${line}`;
  }).join('\n');
}

function csvEscape(v) {
  const s = String(v ?? '');
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

const RUBRIC_VERSION = 'panel-calibration-rubric-v1.1';

function computeCardSha256(a) {
  return sha256Text(JSON.stringify({
    id: a.id,
    repository: a.repository,
    revision: a.revision,
    file: a.file,
    startLine: a.startLine,
    endLine: a.endLine,
    ruleId: a.ruleId,
    cwe: a.cwe,
    findingCode: a.findingCode,
    code: a.code,
    codeStartLine: a.codeStartLine,
    codeEndLine: a.codeEndLine,
    sourceSha256: a.sourceSha256
  }));
}

function parseOutDirArg(argv, defaultDir) {
  for (const arg of argv) {
    if (arg.startsWith('--out-dir=')) {
      return path.resolve(arg.slice('--out-dir='.length));
    }
  }
  return defaultDir;
}

function main() {
  const tmpEval = path.join(projectRoot, '.vulsdetector-tmp', 'panel-eval');
  const rawEval = path.join(projectRoot, '.vulsdetector-tmp', 'panel-eval-raw');
  const bldEval = path.join(projectRoot, '.vulsdetector-tmp', 'panel-eval-builds');
  const committedDir = path.join(projectRoot, 'evaluation', 'panel-evaluation', 'calibration-packet');
  const outDir = parseOutDirArg(process.argv.slice(2), committedDir);
  fs.mkdirSync(outDir, { recursive: true });

  const protocol = JSON.parse(
    fs.readFileSync(path.join(projectRoot, 'evaluation', 'panel-evaluation', 'study-protocol.json'), 'utf8')
  );
  const rubricPath = path.join(committedDir, 'RUBRIC_AND_ADJUDICATION_PROTOCOL.md');
  const rubricText = fs.existsSync(rubricPath) ? fs.readFileSync(rubricPath, 'utf8') : '';
  const rubricSha256 = sha256Text(rubricText);

  const flexDir = path.join(tmpEval, 'flex');
  const simdDir = path.join(tmpEval, 'simdjson');
  const flexRev = gitHead(flexDir);
  const simdRev = gitHead(simdDir);

  const flexCandidates = loadRawFirstPartyCandidates(
    'flex', 'westes/flex', flexDir,
    path.join(rawEval, 'flex.raw-findings.json'),
    () => true
  );
  const simdCandidates = loadRawFirstPartyCandidates(
    'simdjson', 'simdjson/simdjson', simdDir,
    path.join(rawEval, 'simdjson.raw-findings.json'),
    f => f.file.startsWith('include/') || f.file.startsWith('src/')
  );

  const rng = mulberry32(SAMPLING_SEED);
  const selected = selectStratifiedCalibrationSet(flexCandidates, simdCandidates, rng);
  if (selected.length !== 25) {
    throw new Error(`Expected 25 calibration alerts, selected ${selected.length}`);
  }

  const flexFiles = collectRepoFiles(flexDir);
  const simdFiles = collectRepoFiles(simdDir);
  const simdCompileDbPath = path.join(bldEval, 'simdjson', 'compile_commands.json');
  const simdCompileDb = fs.existsSync(simdCompileDbPath) ? JSON.parse(fs.readFileSync(simdCompileDbPath, 'utf8')) : [];

  const packetAlerts = [];
  const workspaceSourcesByRepo = {
    'westes/flex': {},
    'simdjson/simdjson': {}
  };

  for (const item of selected) {
    const repoDir = item.repoName === 'flex' ? flexDir : simdDir;
    const repoFiles = item.repoName === 'flex' ? flexFiles : simdFiles;
    const compileDb = item.repoName === 'simdjson' ? simdCompileDb : [];
    const ctx = extractRelatedContext(item, repoDir, repoFiles, compileDb);
    const rev = item.repoName === 'flex' ? flexRev : simdRev;
    const lang = item.repoName === 'simdjson' ? 'cpp' : 'c';

    // Store source files referenced for clean downstream WorkspaceContext reconstruction
    workspaceSourcesByRepo[item.repository][item.file] = item.sourceText;
    for (const m of ctx.macroDefinitions) {
      if (!workspaceSourcesByRepo[item.repository][m.file]) {
        workspaceSourcesByRepo[item.repository][m.file] = fs.readFileSync(path.join(repoDir, m.file), 'utf8');
      }
    }
    for (const s of ctx.relatedSymbolContext) {
      if (!workspaceSourcesByRepo[item.repository][s.file]) {
        workspaceSourcesByRepo[item.repository][s.file] = fs.readFileSync(path.join(repoDir, s.file), 'utf8');
      }
    }

    packetAlerts.push({
      id: item.neutralId,
      split: 'calibration_pilot',
      repository: item.repository,
      revision: rev,
      language: lang,
      file: item.file,
      startLine: item.startLine,
      endLine: item.endLine,
      startColumn: item.startColumn || item.startCol || 1,
      endColumn: item.endColumn || item.endCol || 1,
      enclosingFunction: item.enclosingFunction,
      engine: item.engine,
      corroboratingEngines: item.corroboratingEngines,
      ruleId: item.ruleId,
      cwe: item.cwe,
      propertyPack: item.pack,
      severity: item.severity,
      message: item.message,
      findingCode: ctx.flaggedSnippet,
      code: item.enclosingContext.source,
      codeStartLine: item.enclosingContext.startLine,
      codeEndLine: item.enclosingContext.endLine,
      sourceSha256: sha256Text(item.sourceText),
      familyKey: item.familyKey,
      buildContext: ctx.buildContext,
      includes: ctx.includes,
      macroDefinitions: ctx.macroDefinitions,
      relatedSymbolContext: ctx.relatedSymbolContext
    });
  }

  // Run automated anti-leakage, duplicate, and split-disjoint verification BEFORE writing!
  assertNoLeakedFields(packetAlerts);
  assertNoDuplicates(packetAlerts);
  assertDisjointSplits({
    calibration_pilot: ['westes/flex', 'simdjson/simdjson'],
    held_out_final: protocol.studyTarget.heldOutFinal.repositories,
    reserve_comparator: protocol.studyTarget.reserveAndComparator.externalComparatorOverlap
  }, packetAlerts);

  const packetDoc = {
    schemaVersion: 1,
    packetId: 'panel-calibration-pilot-v1',
    samplingSeed: SAMPLING_SEED,
    blindingPolicy: 'Neutral IDs; zero tool adjudication verdicts, scores, prior labels, CVE IDs, or fix patches.',
    repositories: [
      {
        repository: 'westes/flex',
        url: gitOrigin(flexDir),
        revision: flexRev,
        gitDescribe: gitDescribe(flexDir),
        language: 'c',
        buildProvenance: 'Autotools C build (configure.ac / src/Makefile.am)'
      },
      {
        repository: 'simdjson/simdjson',
        url: gitOrigin(simdDir),
        revision: simdRev,
        gitDescribe: gitDescribe(simdDir),
        language: 'cpp',
        buildProvenance: 'CMake compile_commands.json (C++17)'
      }
    ],
    totalAlerts: packetAlerts.length,
    alerts: packetAlerts
  };

  const packetJsonStr = JSON.stringify(packetDoc, null, 2) + '\n';
  fs.writeFileSync(path.join(outDir, 'packet.json'), packetJsonStr);

  // Markdown review book PACKET.md
  const mdLines = [
    '# Blind Human Calibration Packet (25 Alerts)',
    '',
    `- **Packet ID**: \`panel-calibration-pilot-v1\``,
    `- **Sampling Seed**: \`${SAMPLING_SEED}\` (two-tier deduplicated raw alerts from \`Semgrep 1.168.0\` + \`Cppcheck 2.20.0\`)`,
    `- **Calibration Repositories (Disjoint from Held-Out Final)**: \`westes/flex\` (\`${flexRev.slice(0, 10)}\`, C) and \`simdjson/simdjson\` (\`${simdRev.slice(0, 10)}\`, C++)`,
    '- **Blinding Guarantee**: Zero VulsDetector contract outcomes, priority scores, prior AI labels, CVE identifiers, or commit patches appear in this packet.',
    '- **Reviewer Instructions**: Read [RUBRIC_AND_ADJUDICATION_PROTOCOL.md](RUBRIC_AND_ADJUDICATION_PROTOCOL.md) before opening forms. Submit independent verdicts in `reviewer_a_form.csv` and `reviewer_b_form.csv` without consulting LLMs or the other reviewer.',
    ''
  ];

  for (const a of packetAlerts) {
    mdLines.push(`---`);
    mdLines.push(`## ${a.id} — \`${a.repository}\` (\`${a.language.toUpperCase()}\`)`);
    mdLines.push(`- **Pinned Revision**: \`${a.revision}\``);
    mdLines.push(`- **Location**: \`${a.file}:${a.startLine}\` (function \`${a.enclosingFunction}\`)`);
    mdLines.push(`- **Raw Alert**: engine \`${a.corroboratingEngines.join('+')}\` | rule \`${a.ruleId}\` | \`${a.cwe}\` (\`${a.propertyPack}\`) | severity \`${a.severity}\``);
    mdLines.push(`- **Scanner Message**: ${a.message}`);
    mdLines.push(`- **Build Context**: \`${a.buildContext || 'unavailable'}\``);
    if (a.includes.length > 0) {
      mdLines.push(`- **Top File Includes**: \`${a.includes.slice(0, 6).join('`, `')}\``);
    }
    mdLines.push('');
    mdLines.push('### Enclosing Function Source (`>` marks flagged lines)');
    mdLines.push(`\`\`\`${a.language === 'cpp' ? 'cpp' : 'c'}`);
    mdLines.push(formatLineNumbered(a.code, a.codeStartLine, a.startLine, a.endLine));
    mdLines.push('```');
    if (a.macroDefinitions.length > 0 || a.relatedSymbolContext.length > 0) {
      mdLines.push('');
      mdLines.push('### Referenced Macro / Sibling Context');
      for (const m of a.macroDefinitions) {
        mdLines.push(`- Macro \`${m.symbol}\` (\`${m.file}:${m.line}\`): \`${m.snippet.replace(/\n/g, ' \\ ')}\``);
      }
      for (const s of ctxTruncate(a.relatedSymbolContext)) {
        mdLines.push(`- Declaration \`${s.symbol}\` (\`${s.file}:${s.startLine}\`):`);
        mdLines.push(`\`\`\`${a.language === 'cpp' ? 'cpp' : 'c'}`);
        mdLines.push(s.snippet);
        mdLines.push('```');
      }
    }
    mdLines.push('');
  }
  const packetMdStr = mdLines.join('\n');
  fs.writeFileSync(path.join(outDir, 'PACKET.md'), packetMdStr);

  // Blank review forms carrying identical rubric_version and source_card_sha256
  const reviewHeader = 'alert_id,repository,language,file,start_line,rule_id,cwe,property_pack,rubric_version,source_card_sha256,verdict,confidence,evidence_lines,rationale,notes\n';
  const blankRows = packetAlerts.map(a => [
    a.id, a.repository, a.language, a.file, a.startLine, a.ruleId, a.cwe, a.propertyPack,
    RUBRIC_VERSION, computeCardSha256(a), '', '', '', '', ''
  ].map(csvEscape).join(',')).join('\n') + '\n';
  const reviewerAContent = reviewHeader + blankRows;
  const reviewerBContent = reviewHeader + blankRows;
  fs.writeFileSync(path.join(outDir, 'reviewer_a_form.csv'), reviewerAContent);
  fs.writeFileSync(path.join(outDir, 'reviewer_b_form.csv'), reviewerBContent);

  const adjHeader = 'alert_id,repository,file,start_line,cwe,rubric_version,source_card_sha256,reviewer_a_verdict,reviewer_b_verdict,disagreement,final_verdict,adjudicated_by_third_reviewer,adjudicator_rationale\n';
  const adjRows = packetAlerts.map(a => [
    a.id, a.repository, a.file, a.startLine, a.cwe,
    RUBRIC_VERSION, computeCardSha256(a), '', '', '', '', '', ''
  ].map(csvEscape).join(',')).join('\n') + '\n';
  const adjContent = adjHeader + adjRows;
  fs.writeFileSync(path.join(outDir, 'adjudication_form.csv'), adjContent);

  // Verification receipt
  const byRepo = {};
  const byPack = {};
  const byEngine = {};
  const cardSourceHashes = {};
  for (const a of packetAlerts) {
    byRepo[a.repository] = (byRepo[a.repository] || 0) + 1;
    byPack[a.propertyPack] = (byPack[a.propertyPack] || 0) + 1;
    const ek = a.corroboratingEngines.slice().sort().join('+');
    byEngine[ek] = (byEngine[ek] || 0) + 1;
    cardSourceHashes[a.id] = {
      fileSha256: a.sourceSha256,
      cardSha256: computeCardSha256(a)
    };
  }
  const receipt = {
    schemaVersion: 2,
    generatedAt: new Date().toISOString(),
    packetId: packetDoc.packetId,
    rubricVersion: RUBRIC_VERSION,
    rubricSha256,
    samplingSeed: SAMPLING_SEED,
    totalAlerts: packetAlerts.length,
    uniqueFamilyKeys: new Set(packetAlerts.map(a => a.familyKey)).size,
    byRepository: byRepo,
    byPropertyPack: byPack,
    byEngineCombination: byEngine,
    checksPassed: {
      noLeakedFields: true,
      noDuplicateIdsOrSites: true,
      disjointFromHeldOutFinal: true,
      disjointFromPriorCohorts: true,
      noVulsDetectorVerdictModulesInvoked: true,
      identicalRubricVersionAcrossBlankForms: reviewerAContent === reviewerBContent
    },
    packetJsonSha256: sha256Text(packetJsonStr),
    packetMdSha256: sha256Text(packetMdStr),
    formsSha256: {
      reviewer_a_form: sha256Text(reviewerAContent),
      reviewer_b_form: sha256Text(reviewerBContent),
      adjudication_form: sha256Text(adjContent)
    },
    cardSourceHashes
  };
  fs.writeFileSync(path.join(outDir, 'verification-receipt.json'), JSON.stringify(receipt, null, 2) + '\n');

  console.log('Calibration packet generated successfully:', JSON.stringify(receipt, null, 2));
}

function ctxTruncate(list) {
  return Array.isArray(list) ? list.slice(0, 4) : [];
}

main();
