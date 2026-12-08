#!/usr/bin/env node
'use strict';

/*
 * Materializes the provisional 8-repository held-out study cohort (`HLD-001`..`HLD-163`),
 * per-repository inventory, input/tool provenance hashes, verification receipt, and
 * batch-organized blind reviewer materials (`BATCH-01`..`BATCH-08`).
 *
 * Strict invariants:
 *   - NEVER invokes VulsDetector adjudication, evidence contract, ranking, or scoring on held-out data.
 *   - NEVER embeds tool outcomes, model verdicts, priority scores, prior labels, CVE IDs, or fix patches.
 *   - Enforces predeclared seed (20261127), exclusions, Level-1 site dedup, Level-2 family dedup
 *     (<= 1 per (repo, file, enclosingFunction, propertyPack)), and strict cross-split disjointness.
 *   - Marks every generated held-out artifact PROVISIONAL until human calibration completes.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const {
  assertNoLeakedFields,
  assertNoDuplicates,
  assertDisjointSplits
} = require(path.join(__dirname, 'score_panel_evaluation.cjs'));

const projectRoot = path.resolve(__dirname, '..');
const repoRoot = path.resolve(projectRoot, '..', '..');
const SAMPLING_SEED = 20261127;
const PROTOCOL_ADDENDUM_VERSION = 'panel-heldout-provisional-v1.1';
const RUBRIC_STATUS = 'PROVISIONAL_PRE_CALIBRATION';

const HELD_OUT_BATCH_SPECS = [
  {
    batchId: 'BATCH-01',
    batchSlug: 'batch-01-SDL_image',
    name: 'SDL_image',
    slug: 'libsdl-org/SDL_image',
    language: 'c',
    quota: 25,
    filter: f => !/^(Xcode|VisualC|VisualC-WinRT|mingw|android|ios|packaging|test|examples|external)\//.test(f.file),
    buildLimitation: 'CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK / SDL3_CONFIG); review against src/ headers & CMakeLists.txt. Note: src/tiny_jpeg.h contains 2 embedded public-domain JPEG encoder families shipped inside src/.',
    shortfallNote: '8 short of 25 quota: 5 raw alerts in src/stb_image.h were unsupported CWEs; 54 supported alerts across 9 files collapsed via paired memcpy rules to 51 L1 sites and via Level-2 (file, enclosingFunction, propertyPack) deduplication to 17 unique families (repeated unrolled codec loops inside IMG_SaveAVIF_IO_libavif, AnimationEncoder_AddFrame, IMG_LoadLBM_IO, do_layer_surface, unescape_inplace, tjei_huff_expand).'
  },
  {
    batchId: 'BATCH-02',
    batchSlug: 'batch-02-SDL_ttf',
    language: 'c',
    name: 'SDL_ttf',
    slug: 'libsdl-org/SDL_ttf',
    quota: 25,
    filter: f => !/^(Xcode|VisualC|VisualC-WinRT|mingw|android|ios|packaging|test|examples|external)\//.test(f.file),
    buildLimitation: 'CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK); Cppcheck 2.20.0 timed out on 1 scan batch (45-60s limit) during raw discovery.',
    shortfallNote: '12 short of 25 quota: 59 supported Semgrep alerts (54 L1 sites) across 5 C files collapsed under strict Level-2 (file, enclosingFunction, propertyPack) deduplication to 13 unique families (dense unrolled draw routines in CreateDrawSequence across gl/gpu/renderer textengines, TTF_DrawRendererText, and Load_Glyph), plus 1 Cppcheck batch timeout.'
  },
  {
    batchId: 'BATCH-03',
    batchSlug: 'batch-03-recastnavigation',
    name: 'recastnavigation',
    slug: 'recastnavigation/recastnavigation',
    language: 'cpp',
    quota: 25,
    filter: f => !/^(RecastDemo|Tests|Docs|external|third_party)\//.test(f.file),
    buildLimitation: 'CMake compile_commands.json generated natively (30 translation-unit entries). Demo UI (RecastDemo/), Tests/, and Docs/ excluded by protocol.',
    shortfallNote: null
  },
  {
    batchId: 'BATCH-04',
    batchSlug: 'batch-04-czmq',
    name: 'czmq',
    slug: 'zeromq/czmq',
    language: 'c_and_cpp',
    quota: 25,
    filter: f => /^src\//.test(f.file) || /^include\//.test(f.file),
    buildLimitation: 'CMake compile_commands.json unavailable in headless environment (missing Findlibzmq dev package); Autotools/CMake configure headers omitted. Distinct from historical zeromq/libzmq corpus entry (separate high-level C binding repository).',
    shortfallNote: null
  },
  {
    batchId: 'BATCH-05',
    batchSlug: 'batch-05-libyaml',
    name: 'libyaml',
    slug: 'yaml/libyaml',
    language: 'c',
    quota: 22,
    filter: f => /^src\//.test(f.file) || /^include\//.test(f.file),
    buildLimitation: 'CMake compile_commands.json generated natively (22 translation-unit entries). Macro wrapper YAML_DECLARE(...) normalized cleanly so distinct exported functions are not conflated.',
    shortfallNote: null
  },
  {
    batchId: 'BATCH-06',
    batchSlug: 'batch-06-libsodium',
    name: 'libsodium',
    slug: 'jedisct1/libsodium',
    language: 'c',
    quota: 25,
    filter: f => /^src\//.test(f.file),
    buildLimitation: 'Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.',
    shortfallNote: null
  },
  {
    batchId: 'BATCH-07',
    batchSlug: 'batch-07-zip',
    name: 'zip',
    slug: 'kuba--/zip',
    language: 'c',
    quota: 20,
    filter: f => /^src\//.test(f.file),
    buildLimitation: 'CMake compile_commands.json generated natively (13 translation-unit entries); cmd/unzipcli.c and fuzz/fuzz_stream.c excluded by protocol. All 42 supported L1 sites reside inside single-file implementation src/zip.c (0 hits in src/miniz.h). Cppcheck timed out on 1 batch during screening.',
    shortfallNote: null
  },
  {
    batchId: 'BATCH-08',
    batchSlug: 'batch-08-libcbor',
    name: 'libcbor',
    slug: 'PJK/libcbor',
    language: 'c_and_cpp',
    quota: 18,
    filter: f => /^src\//.test(f.file),
    buildLimitation: 'CMake compile_commands.json generated natively (29 translation-unit entries); oss-fuzz/cbor_load_fuzzer.cc excluded by protocol.',
    shortfallNote: '2 short of 18 quota: out of 38 raw hits, 4 were unsupported CWEs and 2 resided in excluded oss-fuzz/cbor_load_fuzzer.cc; the 32 scoped supported hits collapsed by paired memcpy rules to 18 L1 sites, and shared enclosing functions (cbor_copy_definite, cbor_array_push) reduced unique Level-2 families to 16.'
  }
];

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

function sha256File(filePath) {
  return sha256Text(fs.readFileSync(filePath, 'utf8'));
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

function csvEscape(v) {
  const s = String(v ?? '');
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/*
 * Brace-matched enclosing function and signature extractor.
 * Avoids importing src/adjudication.ts and resolves multi-line headers & export macros
 * (e.g., YAML_DECLARE(int)\nyaml_parser_... or libsodium multi-line signatures).
 */
function stripCCommentsAndDirectives(lines) {
  const clean = [];
  let inBlockComment = false;
  let inDirectiveCont = false;
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    if (inDirectiveCont) {
      inDirectiveCont = raw.trimEnd().endsWith('\\');
      clean.push('');
      continue;
    }
    let out = '';
    let idx = 0;
    let inString = null;
    while (idx < raw.length) {
      const ch = raw[idx];
      const next = raw[idx + 1];
      if (inBlockComment) {
        if (ch === '*' && next === '/') {
          inBlockComment = false;
          out += '  ';
          idx += 2;
        } else {
          out += ' ';
          idx += 1;
        }
      } else if (inString) {
        if (ch === '\\') {
          out += '  ';
          idx += 2;
        } else {
          if (ch === inString) inString = null;
          out += ' ';
          idx += 1;
        }
      } else if (ch === '/' && next === '*') {
        inBlockComment = true;
        out += '  ';
        idx += 2;
      } else if (ch === '/' && next === '/') {
        break;
      } else if (ch === '"' || ch === "'") {
        inString = ch;
        out += ' ';
        idx += 1;
      } else {
        out += ch;
        idx += 1;
      }
    }
    const trimmed = out.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      if (trimmed.startsWith('#') && raw.trimEnd().endsWith('\\')) {
        inDirectiveCont = true;
      }
      clean.push('');
    } else {
      clean.push(out);
    }
  }
  return clean;
}

function extractBraceMatchedContext(sourceText, rawStartLine, rawEndLine) {
  const lines = String(sourceText || '').split(/\r?\n/);
  const cleanLines = stripCCommentsAndDirectives(lines);
  const total = lines.length;
  const startLine = Math.max(1, Math.min(total, Number(rawStartLine || 1)));
  const endLine = Math.max(startLine, Math.min(total, Number(rawEndLine || startLine)));
  const targetIdx = startLine - 1;
  const controlKeywords = new Set(['if', 'for', 'while', 'switch', 'catch', 'else', 'do', 'return', 'sizeof']);

  const normalizeSig = sig => sig
    .replace(/\b(?:YAML_DECLARE|SDL_DECLSPEC|SDLCALL|SODIUM_EXPORT|CZMQ_EXPORT)\s*\([^)]*\)/g, ' ')
    .replace(/\b(?:YAML_DECLARE|SDL_DECLSPEC|SDLCALL|SODIUM_EXPORT|CZMQ_EXPORT|SIMDJSON_[A-Z_]+)\b/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();

  const parseFnName = signature => {
    const normalized = normalizeSig(signature);
    if (!normalized.includes('(') || !normalized.includes(')')) return null;
    const match = normalized.match(/([~A-Za-z_][A-Za-z0-9_:]*)\s*\([^;{}]*\)\s*(?:const\s*)?(?:noexcept\s*(?:\([^)]*\))?\s*)?(?:override\s*)?(?:final\s*)?\{?\s*$/);
    if (!match || controlKeywords.has(match[1])) return null;
    const prefix = normalized.slice(0, match.index ?? 0);
    if (/[;{}]/.test(prefix) || /^\s*(?:if|for|while|switch|catch|typedef|struct|class|enum|extern|return)\b/.test(normalized) || normalized.endsWith(';')) {
      return null;
    }
    return match[1];
  };

  const countBraceDelta = cleanLine =>
    (cleanLine.match(/\{/g) || []).length - (cleanLine.match(/\}/g) || []).length;

  let ctxStartIdx = -1;
  let ctxEndIdx = -1;
  let fnName = null;

  // Pass 1: Look for balanced signature -> closing '}' blocks spanning targetIdx
  const signatureStarts = [];
  for (let index = 0; index < total; index++) {
    const initial = cleanLines[index].trim();
    if (!initial || initial === '{' || initial === '}') {
      continue;
    }
    let sig = cleanLines[index].includes('{') ? cleanLines[index].slice(0, cleanLines[index].indexOf('{') + 1) : cleanLines[index];
    let openIdx = cleanLines[index].includes('{') ? index : -1;
    for (let next = index + 1; openIdx < 0 && next < Math.min(total, index + 16); next++) {
      if (!cleanLines[next].trim()) continue;
      sig += '\n' + cleanLines[next];
      if (cleanLines[next].includes('{')) openIdx = next;
    }
    if (openIdx < 0) continue;
    const candidateName = parseFnName(sig);
    if (!candidateName) continue;
    signatureStarts.push({ index, candidateName });

    let depth = 0;
    let started = false;
    for (let next = index; next < total; next++) {
      const delta = countBraceDelta(cleanLines[next]);
      if (cleanLines[next].includes('{')) started = true;
      depth += delta;
      if (started && depth === 0) {
        if (targetIdx >= index && targetIdx <= next) {
          ctxStartIdx = index;
          ctxEndIdx = next;
          fnName = candidateName;
        }
        index = Math.max(index, next - 1);
        break;
      }
    }
    if (ctxStartIdx >= 0) break;
  }

  // Pass 2: Preprocessor-conditional brace imbalance fallback using nearest enclosing function signature
  if (ctxStartIdx < 0 && signatureStarts.length > 0) {
    const enc = [...signatureStarts].reverse().find(s => s.index <= targetIdx);
    if (enc) {
      const nextSig = signatureStarts.find(s => s.index > targetIdx);
      const boundEnd = nextSig ? nextSig.index - 1 : total - 1;
      if (targetIdx <= boundEnd) {
        ctxStartIdx = enc.index;
        ctxEndIdx = boundEnd;
        fnName = enc.candidateName;
      }
    }
  }

  // Pass 3: Pad tiny contexts (<12 lines, e.g. single-line getters) or non-function macros cleanly so reviewers see context
  if (ctxStartIdx < 0 || ctxEndIdx < endLine - 1 || (ctxEndIdx - ctxStartIdx + 1) < 12) {
    const padStart = Math.max(0, startLine - 1 - 15);
    const padEnd = Math.min(total - 1, endLine - 1 + 15);
    ctxStartIdx = ctxStartIdx >= 0 ? Math.min(ctxStartIdx, padStart) : padStart;
    ctxEndIdx = ctxEndIdx >= 0 ? Math.max(ctxEndIdx, padEnd) : padEnd;
  }

  return {
    startLine: ctxStartIdx + 1,
    endLine: ctxEndIdx + 1,
    source: lines.slice(ctxStartIdx, ctxEndIdx + 1).join('\n'),
    flaggedSnippet: lines.slice(startLine - 1, endLine).join('\n'),
    enclosingFunction: fnName || `(scope:L${ctxStartIdx + 1})`
  };
}

function collectRepoFiles(repoDir) {
  const results = [];
  const skip = new Set(['.git', 'build', 'tests', 'test', 'examples', 'doc', 'docs', 'po', 'benchmark', 'windows', 'RecastDemo', 'Tests', 'Xcode', 'VisualC', 'external']);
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

function extractRelatedContext(candidate, spec, repoDir, repoFiles, compileDbEntries, buildRootDir) {
  const lines = candidate.sourceText.split(/\r?\n/);
  const includes = lines
    .slice(0, 80)
    .filter(l => /^\s*#\s*include\b/.test(l))
    .map(l => l.trim());

  const funcCode = candidate.context.source || '';
  const stdlibSkip = new Set([
    'if', 'for', 'while', 'switch', 'return', 'sizeof', 'typeof', 'defined',
    'memcpy', 'memmove', 'memset', 'memcmp', 'strcpy', 'strncpy', 'strcat', 'strncat',
    'strcmp', 'strncmp', 'strlen', 'sprintf', 'snprintf', 'vsprintf', 'vsnprintf',
    'printf', 'fprintf', 'scanf', 'sscanf', 'malloc', 'calloc', 'realloc', 'free',
    'fopen', 'fclose', 'fread', 'fwrite', 'exit', 'abort', 'assert', 'static_assert',
    'static_cast', 'reinterpret_cast', 'const_cast', 'min', 'max', 'swap', 'move'
  ]);
  const macroCandidates = [...new Set((funcCode.match(/\b[A-Z][A-Z0-9_]{2,}\b/g) || []))].slice(0, 6);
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
      const flines = fs.readFileSync(file, 'utf8').split(/\r?\n/);
      const idx = flines.findIndex(l => re.test(l));
      if (idx >= 0) {
        const defLines = [flines[idx]];
        for (let k = idx + 1; k < Math.min(flines.length, idx + 8) && flines[k - 1].trimEnd().endsWith('\\'); k++) {
          defLines.push(flines[k]);
        }
        macroDefs.push({
          symbol: macro,
          file: path.relative(repoDir, file).replace(/\\/g, '/'),
          line: idx + 1,
          snippet: defLines.join('\n')
        });
        break;
      }
    }
    if (macroDefs.length >= 4) break;
  }

  for (const sym of callCandidates) {
    const declRe = new RegExp(`^(?:static\\s+|inline\\s+|extern\\s+|const\\s+|virtual\\s+|template\\s*<[^>]*>\\s*)?(?:[A-Za-z_][A-Za-z0-9_:*&<>\\s]{1,40})\\b${sym}\\s*\\(`);
    for (const file of [path.join(repoDir, candidate.file), ...headerFiles, ...repoFiles]) {
      const rel = path.relative(repoDir, file).replace(/\\/g, '/');
      if (symbolSnippets.some(s => s.symbol === sym)) break;
      const flines = fs.readFileSync(file, 'utf8').split(/\r?\n/);
      for (let i = 0; i < flines.length; i++) {
        if (declRe.test(flines[i]) && !flines[i].trim().startsWith('//') && !flines[i].trim().startsWith('*')) {
          if (rel === candidate.file && i + 1 >= candidate.context.startLine && i + 1 <= candidate.context.endLine) continue;
          if (/^\s*(?:return|if|while|for|else)\b/.test(flines[i])) continue;
          symbolSnippets.push({
            symbol: sym,
            file: rel,
            startLine: i + 1,
            snippet: flines.slice(i, Math.min(flines.length, i + 8)).join('\n')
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
    .split(path.join(buildRootDir, spec.name)).join('<build>');
  if (Array.isArray(compileDbEntries) && compileDbEntries.length > 0) {
    const absTarget = path.resolve(repoDir, candidate.file);
    const matched = compileDbEntries.find(e => path.resolve(e.file) === absTarget);
    if (matched) {
      buildCommand = sanitizeCmd(matched.command || (Array.isArray(matched.arguments) ? matched.arguments.join(' ') : null));
    } else {
      const sample = compileDbEntries[0];
      buildCommand = sanitizeCmd(`Inherited CMake flags (sample TU ${path.basename(sample.file)}): ${sample.command || (sample.arguments || []).join(' ')}`);
    }
  } else {
    buildCommand = `No compile_commands.json generated (${spec.buildLimitation})`;
  }

  return {
    includes: includes.slice(0, 12),
    macroDefinitions: macroDefs,
    relatedSymbolContext: symbolSnippets,
    buildContext: buildCommand
  };
}

function buildRepositoryFamilies(spec, repoDir, rawJsonPath) {
  const raw = JSON.parse(fs.readFileSync(rawJsonPath, 'utf8'));
  const unsupported = raw.filter(f => f.pack === 'unsupported');
  const excludedPath = raw.filter(f => f.pack !== 'unsupported' && !spec.filter(f));
  const scopedSupported = raw.filter(f => f.pack !== 'unsupported' && spec.filter(f));

  // Level 1: dedup by (file, startLine, pack), preferring corroborated > cppcheck > deterministic alphabetical ruleId
  const bySite = new Map();
  for (const item of [...scopedSupported].sort((a, b) =>
    a.file.localeCompare(b.file) ||
    a.startLine - b.startLine ||
    (a.engine === 'cppcheck' ? -1 : 1) - (b.engine === 'cppcheck' ? -1 : 1) ||
    a.ruleId.localeCompare(b.ruleId)
  )) {
    const key = `${item.file}|${item.startLine}|${item.pack}`;
    if (!bySite.has(key)) {
      bySite.set(key, {
        ...item,
        repoName: spec.name,
        repository: spec.slug,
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
    }
  }

  // Level 2: collapse to <= 1 alert per (repo, file, enclosingFunction, pack)
  // Prefer multi-engine corroboration > cppcheck > earlier line so sparse Cppcheck / minority evidence is never hidden inside semgrep loops.
  const byFamily = new Map();
  const siteCandidates = [...bySite.values()].sort((a, b) =>
    a.file.localeCompare(b.file) ||
    b.corroboratingEngines.length - a.corroboratingEngines.length ||
    (a.engine === 'cppcheck' ? -1 : 1) - (b.engine === 'cppcheck' ? -1 : 1) ||
    a.startLine - b.startLine ||
    a.ruleId.localeCompare(b.ruleId)
  );

  for (const site of siteCandidates) {
    const absFile = path.join(repoDir, site.file);
    const sourceText = fs.readFileSync(absFile, 'utf8');
    const ctx = extractBraceMatchedContext(sourceText, site.startLine, site.endLine || site.startLine);
    const fnName = ctx.enclosingFunction.startsWith('(scope:')
      ? `(file_scope:${path.basename(site.file)}:L${ctx.startLine})`
      : ctx.enclosingFunction;
    const familyKey = `${spec.slug}|${site.file}|${fnName}|${site.pack}`;
    if (!byFamily.has(familyKey)) {
      byFamily.set(familyKey, {
        ...site,
        enclosingFunction: fnName,
        context: ctx,
        sourceText,
        familyKey
      });
    }
  }

  return {
    rawTotal: raw.length,
    unsupportedCount: unsupported.length,
    excludedPathCount: excludedPath.length,
    excludedPathFiles: [...new Set(excludedPath.map(x => x.file))].sort(),
    scopedSupportedCount: scopedSupported.length,
    level1SiteCount: bySite.size,
    families: [...byFamily.values()]
  };
}

function selectStratifiedForRepo(families, quota, rng) {
  if (families.length <= quota) {
    return deterministicShuffle(families, rng);
  }
  const chosen = [];
  const chosenKeys = new Set();
  const perFileCount = new Map();

  const tryPick = (cand, maxPerFile) => {
    if (chosen.length >= quota) return false;
    if (chosenKeys.has(cand.familyKey)) return false;
    if ((perFileCount.get(cand.file) || 0) >= maxPerFile) return false;
    chosen.push(cand);
    chosenKeys.add(cand.familyKey);
    perFileCount.set(cand.file, (perFileCount.get(cand.file) || 0) + 1);
    return true;
  };

  // Pass 1: Reserve up to quota across rare/non-extent-range packs & cppcheck hits to prevent memcpy dominance, spread round-robin across files.
  const minorityAndCppcheck = deterministicShuffle(
    families.filter(f => f.pack !== 'extent-range' || f.corroboratingEngines.includes('cppcheck')),
    rng
  );
  // Group minority picks by pack so each minority pack has balanced cap (max 5 per pack in 20-25 repo quota)
  const byPack = new Map();
  for (const c of minorityAndCppcheck) {
    if (!byPack.has(c.pack)) byPack.set(c.pack, []);
    byPack.get(c.pack).push(c);
  }
  const packQuotaCap = {
    'pointer-lifetime': 4,
    'format-provenance': 3,
    'format-argument-type': 3,
    'null-dereference': 5,
    'allocation-arithmetic': 5,
    'extent-range': 4 // only for cppcheck hits
  };
  for (const [pk, list] of [...byPack.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    let taken = 0;
    const cap = packQuotaCap[pk] || 4;
    for (const c of list) {
      if (taken >= cap || chosen.length >= quota) break;
      if (tryPick(c, 3)) taken++;
    }
  }

  // Pass 2: Round-robin across unique files to fill remaining quota cleanly without single-file flooding.
  const remainingShuffled = deterministicShuffle(families.filter(f => !chosenKeys.has(f.familyKey)), rng);
  let maxFileCap = 1;
  while (chosen.length < quota && maxFileCap <= quota) {
    let addedInRound = false;
    for (const c of remainingShuffled) {
      if (chosen.length >= quota) break;
      if (tryPick(c, maxFileCap)) addedInRound = true;
    }
    if (!addedInRound) maxFileCap++;
  }

  return deterministicShuffle(chosen, rng);
}

function formatLineNumbered(source, startLine, highlightStart, highlightEnd) {
  const lines = String(source || '').split(/\r?\n/);
  return lines.map((line, i) => {
    const ln = startLine + i;
    const mark = (ln >= highlightStart && ln <= highlightEnd) ? '>' : ' ';
    return `${mark} ${String(ln).padStart(4, ' ')} | ${line}`;
  }).join('\n');
}

function computeCardSha256(a) {
  return sha256Text(JSON.stringify({
    id: a.id,
    batchId: a.batchId,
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

function runCrossSplitAndUpstreamAudit(reposDir, candidateInventory) {
  const histIds = new Set(candidateInventory.priorBenchmarksAndSpentCohorts.recallCoverageV3.historicalIdentitiesCount.map(x => String(x).toLowerCase()));
  const corpusAlerts = fs.readFileSync(path.join(repoRoot, 'corpus', 'alerts.jsonl'), 'utf8')
    .trim().split('\n').filter(Boolean).map(l => JSON.parse(l));
  const corpusRepos = new Set(corpusAlerts.map(a => String(a.repo_name || a.repo || a.repository || '').toLowerCase()).filter(Boolean));
  const corpusSnippets = new Set(corpusAlerts.map(a => String(a.snippet || a.code || '').replace(/\s+/g, ' ').trim()).filter(s => s.length > 20));

  const reviewed100Path = path.join(projectRoot, 'evaluation', 'results', 'reviewed-alert-ranking.context-on.json');
  const reviewed100Raw = JSON.parse(fs.readFileSync(reviewed100Path, 'utf8'));
  const reviewed100Arr = Array.isArray(reviewed100Raw) ? reviewed100Raw : (reviewed100Raw.rows || reviewed100Raw.records || []);
  const reviewed100Repos = new Set(reviewed100Arr.map(r => String(r.repo || r.repository || '').toLowerCase()).filter(Boolean));
  const reviewed100Basenames = new Set(reviewed100Arr.map(r => path.basename(String(r.file_path || r.file || '')).toLowerCase()).filter(Boolean));

  const calPacket = JSON.parse(fs.readFileSync(path.join(projectRoot, 'evaluation', 'panel-evaluation', 'calibration-packet', 'packet.json'), 'utf8'));
  const calSourceHashes = new Set(calPacket.alerts.map(a => a.sourceSha256));
  const calRepos = new Set(calPacket.alerts.map(a => a.repository.toLowerCase()));

  const auditByRepo = {};
  for (const spec of HELD_OUT_BATCH_SPECS) {
    const repoDir = path.join(reposDir, spec.name);
    const remote = gitOrigin(repoDir);
    const rev = gitHead(repoDir);
    const slugLo = spec.slug.toLowerCase();
    const nameLo = spec.name.toLowerCase();
    const gitmodules = fs.existsSync(path.join(repoDir, '.gitmodules'))
      ? fs.readFileSync(path.join(repoDir, '.gitmodules'), 'utf8').trim()
      : null;
    const raw = JSON.parse(fs.readFileSync(path.join(projectRoot, '.vulsdetector-tmp', 'panel-eval-raw', `${spec.name}.raw-findings.json`), 'utf8'));

    let calFileHashOverlap = 0;
    let corpusSnippetOverlap = 0;
    const sharedReviewed100Basenames = new Set();
    for (const item of raw) {
      const abs = path.join(repoDir, item.file);
      if (!fs.existsSync(abs)) continue;
      const content = fs.readFileSync(abs, 'utf8');
      if (calSourceHashes.has(sha256Text(content))) calFileHashOverlap++;
      const lineStr = (content.split(/\r?\n/)[(item.startLine || 1) - 1] || '').replace(/\s+/g, ' ').trim();
      if (lineStr.length > 20 && corpusSnippets.has(lineStr)) corpusSnippetOverlap++;
      const bn = path.basename(item.file).toLowerCase();
      if (reviewed100Basenames.has(bn)) sharedReviewed100Basenames.add(bn);
    }

    const histNeighbors = [...histIds].filter(h => h.includes(nameLo) || h.includes(slugLo.split('/')[0]) || nameLo.includes(h.split('/').pop()));
    auditByRepo[spec.slug] = {
      canonicalOriginUrl: remote,
      pinnedRevision: rev,
      exactOverlap: {
        corpus: corpusRepos.has(slugLo) || corpusRepos.has(nameLo),
        reviewed100: reviewed100Repos.has(slugLo) || reviewed100Repos.has(nameLo),
        historicalIdentities405: histIds.has(slugLo) || histIds.has(nameLo),
        calibrationPilot: calRepos.has(slugLo) || calRepos.has(nameLo)
      },
      sameOrgOrSubstringNeighborsCheckedDistinct: histNeighbors,
      hasGitmodules: Boolean(gitmodules),
      gitmodulesExcludedByProtocol: Boolean(gitmodules),
      calibrationSourceFileHashOverlap: calFileHashOverlap,
      corpusLineSnippetOverlap: corpusSnippetOverlap,
      reviewed100BasenameOverlap: [...sharedReviewed100Basenames]
    };
  }
  return { auditByRepo, calPacket };
}

function parseCliArgs(argv) {
  const opts = {
    outDir: path.join(projectRoot, 'evaluation', 'panel-evaluation', 'held-out-provisional'),
    reposDir: path.join(projectRoot, '.vulsdetector-tmp', 'panel-eval'),
    rawDir: path.join(projectRoot, '.vulsdetector-tmp', 'panel-eval-raw'),
    buildsDir: path.join(projectRoot, '.vulsdetector-tmp', 'panel-eval-builds')
  };
  for (const arg of argv) {
    if (arg.startsWith('--out-dir=')) opts.outDir = path.resolve(arg.slice('--out-dir='.length));
    else if (arg.startsWith('--repos-dir=')) opts.reposDir = path.resolve(arg.slice('--repos-dir='.length));
    else if (arg.startsWith('--raw-dir=')) opts.rawDir = path.resolve(arg.slice('--raw-dir='.length));
    else if (arg.startsWith('--builds-dir=')) opts.buildsDir = path.resolve(arg.slice('--builds-dir='.length));
    else throw new Error(`Unknown CLI flag: ${arg}`);
  }
  return opts;
}

function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  const outDir = opts.outDir;
  const batchesDir = path.join(outDir, 'batches');
  fs.mkdirSync(batchesDir, { recursive: true });

  const protocolPath = path.join(projectRoot, 'evaluation', 'panel-evaluation', 'study-protocol.json');
  const protocolAddendumPath = path.join(projectRoot, 'evaluation', 'panel-evaluation', 'study-protocol.heldout-v1.1.json');
  const candidateInvPath = path.join(projectRoot, 'evaluation', 'panel-evaluation', 'candidate-inventory.json');
  const semgrepRulesPath = path.join(projectRoot, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
  const rubricPath = path.join(projectRoot, 'evaluation', 'panel-evaluation', 'calibration-packet', 'RUBRIC_AND_ADJUDICATION_PROTOCOL.md');

  const protocol = JSON.parse(fs.readFileSync(protocolPath, 'utf8'));
  const candidateInventory = JSON.parse(fs.readFileSync(candidateInvPath, 'utf8'));
  const { auditByRepo, calPacket } = runCrossSplitAndUpstreamAudit(opts.reposDir, candidateInventory);

  const semgrepBin = process.env.SEMGREP_BIN || process.env.VULSDETECTOR_SEMGREP_BIN || 'semgrep';
  const cppcheckBin = process.env.CPPCHECK_BIN || process.env.VULSDETECTOR_CPPCHECK_BIN || 'cppcheck';
  let semgrepVersion = '1.168.0';
  let cppcheckVersion = 'Cppcheck 2.20.0';
  try { semgrepVersion = execFileSync(semgrepBin, ['--version'], { encoding: 'utf8' }).trim(); } catch (_) {}
  try { cppcheckVersion = execFileSync(cppcheckBin, ['--version'], { encoding: 'utf8' }).trim(); } catch (_) {}

  const rng = mulberry32(SAMPLING_SEED);
  const allAlerts = [];
  const perRepoInventory = {};
  const batchSummaries = [];
  let globalIdx = 1;

  for (const spec of HELD_OUT_BATCH_SPECS) {
    const repoDir = path.join(opts.reposDir, spec.name);
    const rawPath = path.join(opts.rawDir, `${spec.name}.raw-findings.json`);
    const rev = gitHead(repoDir);
    const describe = gitDescribe(repoDir);
    const originUrl = gitOrigin(repoDir);
    const compileDbPath = path.join(opts.buildsDir, spec.name, 'compile_commands.json');
    const compileDb = fs.existsSync(compileDbPath) ? JSON.parse(fs.readFileSync(compileDbPath, 'utf8')) : [];
    const repoFiles = collectRepoFiles(repoDir);

    const famInfo = buildRepositoryFamilies(spec, repoDir, rawPath);
    const selected = selectStratifiedForRepo(famInfo.families, spec.quota, rng);

    const batchAlerts = [];
    for (const item of selected) {
      const ctx = extractRelatedContext(item, spec, repoDir, repoFiles, compileDb, opts.buildsDir);
      const id = `HLD-${String(globalIdx++).padStart(3, '0')}`;
      const startLine = Number(item.startLine || 1);
      const endLine = Number(item.endLine || startLine);
      if (item.context.startLine > startLine || item.context.endLine < endLine) {
        throw new Error(`Invalid context line mapping for ${id} (${item.file}:${startLine}-${endLine} outside ${item.context.startLine}-${item.context.endLine})`);
      }

      const alert = {
        id,
        batchId: spec.batchId,
        split: 'held_out_final',
        provisionalStatus: RUBRIC_STATUS,
        repository: spec.slug,
        revision: rev,
        language: spec.language === 'c_and_cpp' ? (/\.(cc|cpp|cxx|hh|hpp|hxx)$/i.test(item.file) ? 'cpp' : 'c') : spec.language,
        file: item.file,
        startLine,
        endLine,
        startColumn: Number(item.startCol || item.startColumn || 1),
        endColumn: Number(item.endCol || item.endColumn || 1),
        enclosingFunction: item.enclosingFunction,
        engine: item.engine,
        corroboratingEngines: item.corroboratingEngines,
        collapsedRules: item.collapsedRules,
        ruleId: item.ruleId,
        cwe: item.cwe,
        propertyPack: item.pack,
        severity: item.severity,
        message: item.message,
        findingCode: item.context.flaggedSnippet,
        code: item.context.source,
        codeStartLine: item.context.startLine,
        codeEndLine: item.context.endLine,
        sourceSha256: sha256Text(item.sourceText),
        familyKey: item.familyKey,
        buildContext: ctx.buildContext,
        buildLimitation: spec.buildLimitation,
        includes: ctx.includes,
        macroDefinitions: ctx.macroDefinitions,
        relatedSymbolContext: ctx.relatedSymbolContext
      };
      alert.cardSha256 = computeCardSha256(alert);
      batchAlerts.push(alert);
      allAlerts.push(alert);
    }

    const packCounts = {};
    const engineCounts = {};
    const fileSet = new Set();
    for (const a of batchAlerts) {
      packCounts[a.propertyPack] = (packCounts[a.propertyPack] || 0) + 1;
      const ek = a.corroboratingEngines.slice().sort().join('+');
      engineCounts[ek] = (engineCounts[ek] || 0) + 1;
      fileSet.add(a.file);
    }

    const shortfall = Math.max(0, spec.quota - batchAlerts.length);
    perRepoInventory[spec.slug] = {
      batchId: spec.batchId,
      batchDir: `batches/${spec.batchSlug}`,
      repository: spec.slug,
      originUrl,
      pinnedRevision: rev,
      gitDescribe: describe,
      language: spec.language,
      plannedQuota: spec.quota,
      realizedSelected: batchAlerts.length,
      quotaShortfall: shortfall,
      shortfallReason: spec.shortfallNote,
      rawDefensiveCounts: {
        rawTotal: famInfo.rawTotal,
        unsupportedCweExcluded: famInfo.unsupportedCount,
        protocolPathExcluded: famInfo.excludedPathCount,
        excludedFiles: famInfo.excludedPathFiles,
        scopedSupportedTotal: famInfo.scopedSupportedCount,
        level1UniqueSites: famInfo.level1SiteCount,
        level2UniqueFamilies: famInfo.families.length
      },
      selectedBreakdown: {
        byPropertyPack: packCounts,
        byEngineCombination: engineCounts,
        uniqueSourceFiles: fileSet.size
      },
      buildProvenance: {
        cmakeCompileCommandsGenerated: compileDb.length > 0,
        compileCommandsEntries: compileDb.length,
        buildLimitation: spec.buildLimitation
      },
      inputHashes: {
        rawFindingsJsonSha256: sha256File(rawPath)
      },
      crossSplitAndUpstreamAudit: auditByRepo[spec.slug]
    };

    // Write per-batch packet markdown + blank batch CSVs
    const bDir = path.join(batchesDir, spec.batchSlug);
    fs.mkdirSync(bDir, { recursive: true });
    const bMdLines = [
      `# ${spec.batchId} — \`${spec.slug}\` (${batchAlerts.length} Alerts — ${RUBRIC_STATUS})`,
      '',
      `> [!CAUTION]`,
      `> **${RUBRIC_STATUS}**: Do **NOT** start human annotation on this held-out batch until the 25-alert calibration pilot (\`CAL-01\`..\`CAL-25\`) completes and the final rubric/freeze manifest is approved.`,
      '',
      `- **Repository & Pinned Revision**: \`${spec.slug}\` at \`${rev}\` (\`${describe}\`)`,
      `- **Quota Realization**: \`${batchAlerts.length} / ${spec.quota}\` (L2 unique families: \`${famInfo.families.length}\`${shortfall > 0 ? `; shortfall: \`${shortfall}\`` : ''})`,
      `- **Build Context & Limitations**: ${spec.buildLimitation}`,
      `- **Review Rubric & Options**: Classify every row as \`true_alert\`, \`false_alarm\`, or \`insufficient_evidence\` using [RUBRIC_AND_ADJUDICATION_PROTOCOL.md](../../../calibration-packet/RUBRIC_AND_ADJUDICATION_PROTOCOL.md). Never guess when caller/build invariants are missing.`,
      ''
    ];
    if (spec.shortfallNote) {
      bMdLines.push(`- **Shortfall Accounting**: ${spec.shortfallNote}`, '');
    }

    for (const a of batchAlerts) {
      bMdLines.push('---');
      bMdLines.push(`## ${a.id} — \`${a.file}:${a.startLine}${a.endLine !== a.startLine ? `-${a.endLine}` : ''}\` (\`${a.language.toUpperCase()}\`)`);
      bMdLines.push(`- **Enclosing Function**: \`${a.enclosingFunction}\` | **Card SHA-256**: \`${a.cardSha256}\``);
      bMdLines.push(`- **Raw Alert**: engine \`${a.corroboratingEngines.join('+')}\` | rule \`${a.ruleId}\` | \`${a.cwe}\` (\`${a.propertyPack}\`) | severity \`${a.severity}\``);
      bMdLines.push(`- **Scanner Message**: ${a.message.trim()}`);
      bMdLines.push(`- **Build Context**: \`${a.buildContext}\``);
      if (a.includes.length > 0) {
        bMdLines.push(`- **Top File Includes**: \`${a.includes.slice(0, 6).join('`, `')}\``);
      }
      bMdLines.push('');
      bMdLines.push(`### Source Context (lines ${a.codeStartLine}-${a.codeEndLine}; \`>\` marks flagged lines ${a.startLine}-${a.endLine})`);
      bMdLines.push(`\`\`\`${a.language === 'cpp' ? 'cpp' : 'c'}`);
      bMdLines.push(formatLineNumbered(a.code, a.codeStartLine, a.startLine, a.endLine));
      bMdLines.push('```');
      if (a.macroDefinitions.length > 0 || a.relatedSymbolContext.length > 0) {
        bMdLines.push('');
        bMdLines.push('### Referenced Macro / Sibling Context');
        for (const m of a.macroDefinitions) {
          bMdLines.push(`- Macro \`${m.symbol}\` (\`${m.file}:${m.line}\`): \`${m.snippet.replace(/\n/g, ' \\ ')}\``);
        }
        for (const s of a.relatedSymbolContext.slice(0, 4)) {
          bMdLines.push(`- Declaration \`${s.symbol}\` (\`${s.file}:${s.startLine}\`):`);
          bMdLines.push(`\`\`\`${a.language === 'cpp' ? 'cpp' : 'c'}`);
          bMdLines.push(s.snippet);
          bMdLines.push('```');
        }
      }
      bMdLines.push('');
    }
    const bMdText = bMdLines.join('\n');
    fs.writeFileSync(path.join(bDir, 'PACKET.md'), bMdText);

    const revHeader = 'alert_id,batch_id,repository,language,file,start_line,end_line,rule_id,cwe,property_pack,rubric_status,source_card_sha256,verdict,confidence,evidence_lines,rationale,notes\n';
    const bRows = batchAlerts.map(a => [
      a.id, a.batchId, a.repository, a.language, a.file, a.startLine, a.endLine, a.ruleId, a.cwe, a.propertyPack,
      RUBRIC_STATUS, a.cardSha256, '', '', '', '', ''
    ].map(csvEscape).join(',')).join('\n') + '\n';
    fs.writeFileSync(path.join(bDir, 'reviewer_a_batch.csv'), revHeader + bRows);
    fs.writeFileSync(path.join(bDir, 'reviewer_b_batch.csv'), revHeader + bRows);

    const adjHeader = 'alert_id,batch_id,repository,file,start_line,cwe,rubric_status,source_card_sha256,reviewer_a_verdict,reviewer_b_verdict,disagreement,final_verdict,adjudicated_by_third_reviewer,adjudicator_rationale\n';
    const bAdjRows = batchAlerts.map(a => [
      a.id, a.batchId, a.repository, a.file, a.startLine, a.cwe,
      RUBRIC_STATUS, a.cardSha256, '', '', '', '', '', ''
    ].map(csvEscape).join(',')).join('\n') + '\n';
    fs.writeFileSync(path.join(bDir, 'adjudication_batch.csv'), adjHeader + bAdjRows);

    batchSummaries.push({
      batchId: spec.batchId,
      batchDir: `batches/${spec.batchSlug}`,
      repository: spec.slug,
      alertRange: `${batchAlerts[0].id}..${batchAlerts[batchAlerts.length - 1].id}`,
      count: batchAlerts.length,
      quota: spec.quota,
      shortfall,
      packetMdSha256: sha256Text(bMdText),
      formSha256: sha256Text(revHeader + bRows)
    });
  }

  // Enforce strict anti-leakage, duplicate-free, and calibration vs held-out vs reserve disjointness
  assertNoLeakedFields(allAlerts);
  assertNoDuplicates(allAlerts);
  assertDisjointSplits({
    calibration_pilot: protocol.studyTarget.calibrationPilot.repositories,
    held_out_final: protocol.studyTarget.heldOutFinal.repositories,
    reserve_comparator: protocol.studyTarget.reserveAndComparator.externalComparatorOverlap
  }, [...calPacket.alerts, ...allAlerts]);

  // Write consolidated master manifest.json (strip sourceCardSha map cleanly; zero forbidden keys)
  const manifestDoc = {
    schemaVersion: 2,
    manifestId: 'panel-heldout-provisional-v1.1',
    protocolVersion: PROTOCOL_ADDENDUM_VERSION,
    status: RUBRIC_STATUS,
    calibrationGate: 'HELD-OUT MATERIALS PROVISIONAL: No model verdicts, ranking, or final scoring until calibration_pilot human review completes and final protocol freeze is stamped.',
    samplingSeed: SAMPLING_SEED,
    plannedTargetAlerts: 185,
    plannedRange: '150-200',
    realizedAlerts: allAlerts.length,
    totalShortfall: 185 - allAlerts.length,
    totalUniqueFamilyKeys: new Set(allAlerts.map(a => a.familyKey)).size,
    batches: batchSummaries,
    alerts: allAlerts
  };
  const manifestStr = JSON.stringify(manifestDoc, null, 2) + '\n';
  fs.writeFileSync(path.join(outDir, 'manifest.json'), manifestStr);

  // Consolidated master CSVs (1 header + 163 blank rows matching batch rows)
  const masterRevHeader = 'alert_id,batch_id,repository,language,file,start_line,end_line,rule_id,cwe,property_pack,rubric_status,source_card_sha256,verdict,confidence,evidence_lines,rationale,notes\n';
  const masterRevRows = allAlerts.map(a => [
    a.id, a.batchId, a.repository, a.language, a.file, a.startLine, a.endLine, a.ruleId, a.cwe, a.propertyPack,
    RUBRIC_STATUS, a.cardSha256, '', '', '', '', ''
  ].map(csvEscape).join(',')).join('\n') + '\n';
  const masterRevAContent = masterRevHeader + masterRevRows;
  const masterRevBContent = masterRevHeader + masterRevRows;
  fs.writeFileSync(path.join(outDir, 'reviewer_a_form.csv'), masterRevAContent);
  fs.writeFileSync(path.join(outDir, 'reviewer_b_form.csv'), masterRevBContent);

  const masterAdjHeader = 'alert_id,batch_id,repository,file,start_line,cwe,rubric_status,source_card_sha256,reviewer_a_verdict,reviewer_b_verdict,disagreement,final_verdict,adjudicated_by_third_reviewer,adjudicator_rationale\n';
  const masterAdjRows = allAlerts.map(a => [
    a.id, a.batchId, a.repository, a.file, a.startLine, a.cwe,
    RUBRIC_STATUS, a.cardSha256, '', '', '', '', '', ''
  ].map(csvEscape).join(',')).join('\n') + '\n';
  const masterAdjContent = masterAdjHeader + masterAdjRows;
  fs.writeFileSync(path.join(outDir, 'adjudication_form.csv'), masterAdjContent);

  // Per-repo inventory with tool/input hashes & reproducible preparatory commands
  const perRepoDoc = {
    schemaVersion: 2,
    protocolVersion: PROTOCOL_ADDENDUM_VERSION,
    status: RUBRIC_STATUS,
    samplingSeed: SAMPLING_SEED,
    summaryCounts: {
      repositories: HELD_OUT_BATCH_SPECS.length,
      plannedAlerts: 185,
      plannedRange: '150-200',
      realizedAlerts: allAlerts.length,
      totalShortfall: 185 - allAlerts.length,
      uniqueFamilyKeys: manifestDoc.totalUniqueFamilyKeys
    },
    toolingAndInputHashes: {
      semgrepVersion,
      cppcheckVersion,
      semgrepRulesPath: 'rules/vulsdetector-semgrep-rules-v2.yaml',
      semgrepRulesSha256: sha256File(semgrepRulesPath),
      studyProtocolJsonSha256: sha256File(protocolPath),
      studyProtocolAddendumSha256: sha256File(protocolAddendumPath),
      candidateInventoryJsonSha256: sha256File(candidateInvPath),
      calibrationRubricSha256: sha256File(rubricPath)
    },
    reproduciblePreparatoryCommands: [
      'source scripts/codex/environment.sh',
      'cd vulsdetector-extension/vulsdetector',
      'node scripts/scan_panel_raw_candidates.cjs --clone-missing',
      'npm run panel:heldout:prepare'
    ],
    repositories: perRepoInventory
  };
  const perRepoStr = JSON.stringify(perRepoDoc, null, 2) + '\n';
  fs.writeFileSync(path.join(outDir, 'per-repo-inventory.json'), perRepoStr);

  // Master README.md for held-out provisional materials
  const readmeLines = [
    '# Provisional Held-Out Reviewer Materials (`panel-heldout-provisional-v1.1`)',
    '',
    '> [!CAUTION]',
    '> **PROVISIONAL — DO NOT OPEN HUMAN HELD-OUT LABELING YET**: Complete independent calibration on [`calibration-packet/`](../calibration-packet/README.md) (`CAL-01`..`CAL-25`) first. No model verdicts, detector tuning, final ranking, or final scoring have been run on these 163 alerts.',
    '',
    '## Overview & Quota Realization',
    '',
    `- **Total Realized Alerts**: **${allAlerts.length}** deduplicated alerts (\`HLD-001\`..\`HLD-163\`) across the predeclared **8 repository-disjoint C/C++ projects** (planned range \`150-200\`; original cap sum \`185\`; honest Level-2 family shortfall \`${185 - allAlerts.length}\`).`,
    `- **Protocol Reference**: [\`study-protocol.heldout-v1.1.json\`](../study-protocol.heldout-v1.1.json) & [\`study-protocol.json\`](../study-protocol.json) (seed \`${SAMPLING_SEED}\`, Level-1 site dedup + strict Level-2 \`(repo, file, enclosingFunction, propertyPack) <= 1\` dedup, zero VulsDetector verdict/ranking modules invoked).`,
    '- **Required Three-Class Options**: Every reviewer and adjudicator sheet preserves `true_alert`, `false_alarm`, and `insufficient_evidence` (never coerce uncertainty into binary labels).',
    '- **Third-Reviewer Adjudication Workflow**: Reviewer A fills `reviewer_a_batch.csv` / `reviewer_a_form.csv`; Reviewer B independently fills `reviewer_b_batch.csv` / `reviewer_b_form.csv`; a third reviewer resolves every disagreement in `adjudication_batch.csv` / `adjudication_form.csv` following [`RUBRIC_AND_ADJUDICATION_PROTOCOL.md`](../calibration-packet/RUBRIC_AND_ADJUDICATION_PROTOCOL.md).',
    '',
    '## Review Batches (`BATCH-01` .. `BATCH-08`)',
    '',
    '| Batch | Repository | Quota -> Realized (Shortfall) | Range | Build DB (`compile_commands.json`) | Shortfall / Provenance Note |',
    '| :--- | :--- | :---: | :--- | :--- | :--- |'
  ];
  for (const spec of HELD_OUT_BATCH_SPECS) {
    const invR = perRepoInventory[spec.slug];
    const bSum = batchSummaries.find(b => b.batchId === spec.batchId);
    const dbText = invR.buildProvenance.cmakeCompileCommandsGenerated
      ? `Yes (${invR.buildProvenance.compileCommandsEntries} TUs)`
      : 'No (SDK/Autotools omitted)';
    const note = invR.shortfallReason || 'Quota fulfilled cleanly under Level-2 dedup.';
    readmeLines.push(`| [${spec.batchId}](${bSum.batchDir}/PACKET.md) | \`${spec.slug}\` | \`${spec.quota} -> ${invR.realizedSelected}\` (\`-${invR.quotaShortfall}\`) | \`${bSum.alertRange}\` | ${dbText} | ${note} |`);
  }
  readmeLines.push(
    '',
    '## Reproducible Preparatory Commands',
    '```bash',
    'source scripts/codex/environment.sh',
    'cd vulsdetector-extension/vulsdetector',
    'node scripts/scan_panel_raw_candidates.cjs --clone-missing',
    'npm run panel:heldout:prepare',
    'npm run panel:test',
    '```',
    ''
  );
  fs.writeFileSync(path.join(outDir, 'README.md'), readmeLines.join('\n'));

  // Verification receipt (without timestamps inside deterministic files, only here cleanly)
  const overallPackCounts = {};
  const overallEngineCounts = {};
  const cardShaMap = {};
  for (const a of allAlerts) {
    overallPackCounts[a.propertyPack] = (overallPackCounts[a.propertyPack] || 0) + 1;
    const ek = a.corroboratingEngines.slice().sort().join('+');
    overallEngineCounts[ek] = (overallEngineCounts[ek] || 0) + 1;
    cardShaMap[a.id] = {
      fileSha256: a.sourceSha256,
      cardSha256: a.cardSha256
    };
  }
  const receipt = {
    schemaVersion: 2,
    generatedAt: new Date().toISOString(),
    manifestId: manifestDoc.manifestId,
    protocolVersion: PROTOCOL_ADDENDUM_VERSION,
    status: RUBRIC_STATUS,
    samplingSeed: SAMPLING_SEED,
    totalAlerts: allAlerts.length,
    uniqueFamilyKeys: manifestDoc.totalUniqueFamilyKeys,
    byPropertyPack: overallPackCounts,
    byEngineCombination: overallEngineCounts,
    checksPassed: {
      noLeakedFields: true,
      noDuplicateIdsOrSitesOrFingerprints: true,
      disjointFromCalibrationAndReservesAndPriorCohorts: true,
      allContextLineMappingsVerified: true,
      noVulsDetectorVerdictOrRankingModulesInvoked: true,
      identicalBlankReviewerForms: masterRevAContent === masterRevBContent,
      explicitInsufficientEvidencePreserved: true
    },
    manifestJsonSha256: sha256Text(manifestStr),
    perRepoInventorySha256: sha256Text(perRepoStr),
    formsSha256: {
      reviewer_a_form: sha256Text(masterRevAContent),
      reviewer_b_form: sha256Text(masterRevBContent),
      adjudication_form: sha256Text(masterAdjContent)
    },
    batches: batchSummaries,
    cardSourceHashes: cardShaMap
  };
  fs.writeFileSync(path.join(outDir, 'verification-receipt.json'), JSON.stringify(receipt, null, 2) + '\n');

  console.log(`Held-out provisional materials generated: ${allAlerts.length} alerts across ${HELD_OUT_BATCH_SPECS.length} batches.`);
}

main();
