#!/usr/bin/env node
/**
 * The mutation audit, applied to real repository code instead of fixtures.
 *
 * `soundness_audit.cjs` perturbs 37 hand-written base cases. Those bases are
 * written by the same person who wrote the analyzers, so a property nobody
 * thought to encode is untested in both places at once. This script closes that
 * gap from the other side: it takes the *decisive verdicts the scanner actually
 * produced on unseen repositories*, perturbs the real source behind each one,
 * and requires the refutation to withdraw.
 *
 * A verdict that survives having its own premise broken never read that premise.
 *
 * Usage:
 *   node scripts/audit_real_findings.cjs <repos-root> [--scan=<tag>] [--scan-file=<path>] [--out=<path>]
 */
'use strict';

const fs = require('fs');
const crypto = require('crypto');
const path = require('path');
const { execFileSync } = require('child_process');

const projectRoot = path.resolve(__dirname, '..');
const repoRootDir = path.resolve(projectRoot, '..', '..');
const { extractEnclosingFunctionContext } = require(path.join(projectRoot, 'out', 'adjudication.js'));
const { buildVulnerabilityEvidenceContract, classifyPropertyPack } = require(path.join(projectRoot, 'out', 'evidenceContract.js'));
const { analyzeFormatArgumentTypes } = require(path.join(projectRoot, 'out', 'formatArgTypes.js'));
const { lineRevision, validateSuppliedSinkAnchor } = require(path.join(projectRoot, 'out', 'sinkAnchor.js'));
const { positiveInt, sanitizeScannerSnippet } = require(path.join(projectRoot, 'out', 'sarifMapping.js'));
const { WorkspaceContext, enclosingFunctionName } = require(path.join(projectRoot, 'out', 'workspaceContext.js'));
const { selfSizedRead } = require(path.join(projectRoot, 'out', 'writeLength.js'));
const { resolveResultPath } = require('./lib/resultPaths.cjs');

const DEFAULT_SCAN_TAG = 'unseen-c-v53-post12';
const SOURCE_EXT = new Set(['.c', '.h', '.cc', '.cpp', '.cxx', '.hpp', '.hh', '.inc']);
const SOURCE_READ_CWES = new Set(['CWE-125', 'CWE-126', 'CWE-127']);
const DECISIVE_OUTCOMES = new Set(['bounded-safety-evidenced', 'violation-supported']);

function packOf(target, fallback) {
  if (target?.claim?.propertyPack) { return target.claim.propertyPack; }
  const candidate = target && typeof target === 'object' ? target : fallback;
  if (candidate?.propertyPack) { return candidate.propertyPack; }
  if (candidate?.pack) { return candidate.pack; }
  return classifyPropertyPack({
    ruleId: candidate?.ruleId || fallback?.ruleId || '',
    cwe: candidate?.cwe || fallback?.cwe || '',
    message: candidate?.message || fallback?.message || ''
  });
}

function usageError(message) {
  const err = new Error(message);
  err.exitCode = 2;
  return err;
}

function parseArgs(argv) {
  const positionals = [];
  const scanTags = [];
  const scanFiles = [];
  const outPaths = [];
  const supplementalPaths = [];
  let requireRepos = false;

  for (const arg of argv) {
    if (arg === '--help' || arg === '-h') {
      throw usageError('usage: node scripts/audit_real_findings.cjs <repos-root> [--scan=<tag>] [--scan-file=<path>] [--supplemental=<path>] [--require-repos] [--out=<path>]');
    }
    if (arg.startsWith('--scan=')) {
      const value = arg.slice('--scan='.length).trim();
      if (!value) {
        throw usageError('invalid empty --scan=<tag> value');
      }
      scanTags.push(value);
    } else if (arg === '--scan') {
      throw usageError('--scan requires a value: --scan=<tag>');
    } else if (arg.startsWith('--scan-file=')) {
      const value = arg.slice('--scan-file='.length).trim();
      if (!value) {
        throw usageError('invalid empty --scan-file=<path> value');
      }
      scanFiles.push(value);
    } else if (arg === '--scan-file') {
      throw usageError('--scan-file requires a value: --scan-file=<path>');
    } else if (arg.startsWith('--supplemental=')) {
      const value = arg.slice('--supplemental='.length).trim();
      if (!value) {
        throw usageError('invalid empty --supplemental=<path> value');
      }
      supplementalPaths.push(value);
    } else if (arg === '--supplemental') {
      throw usageError('--supplemental requires a value: --supplemental=<path>');
    } else if (arg === '--require-repos') {
      requireRepos = true;
    } else if (arg.startsWith('--out=')) {
      const value = arg.slice('--out='.length).trim();
      if (!value) {
        throw usageError('invalid empty --out=<path> value');
      }
      outPaths.push(value);
    } else if (arg === '--out') {
      throw usageError('--out requires a value: --out=<path>');
    } else if (arg.startsWith('--')) {
      throw usageError(`unknown flag: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }

  if (positionals.length !== 1) {
    throw usageError('usage: node scripts/audit_real_findings.cjs <repos-root> [--scan=<tag>]');
  }
  if (new Set(scanTags).size > 1) {
    throw usageError(`conflicting --scan flags: ${scanTags.join(', ')}`);
  }
  if (scanTags.length > 1) {
    throw usageError(`duplicate --scan flags: ${scanTags.join(', ')}`);
  }
  if (scanTags.length > 0 && scanFiles.length > 0) {
    throw usageError('cannot combine --scan and --scan-file flags');
  }
  if (new Set(scanFiles).size > 1 || scanFiles.length > 1) {
    throw usageError(`conflicting or duplicate --scan-file flags: ${scanFiles.join(', ')}`);
  }
  if (new Set(supplementalPaths).size > 1 || supplementalPaths.length > 1) {
    throw usageError(`conflicting or duplicate --supplemental flags: ${supplementalPaths.join(', ')}`);
  }
  if (new Set(outPaths).size > 1 || outPaths.length > 1) {
    throw usageError(`conflicting or duplicate --out flags: ${outPaths.join(', ')}`);
  }

  return {
    reposRoot: path.resolve(positionals[0]),
    scanTag: scanTags[0] || DEFAULT_SCAN_TAG,
    scanFile: scanFiles[0] ? path.resolve(scanFiles[0]) : undefined,
    supplementalPath: supplementalPaths[0] ? path.resolve(supplementalPaths[0]) : undefined,
    requireRepos,
    outPath: outPaths[0] ? path.resolve(outPaths[0]) : resolveResultPath('real-findings-audit.json')
  };
}

function resolveScanPath(scanTag, scanFile) {
  if (scanFile) {
    if (!fs.existsSync(scanFile)) {
      throw usageError(`scan file not found: ${scanFile}`);
    }
    return scanFile;
  }
  const filename = `external-repository-scan-${scanTag}.json`;
  const envResultsDir = process.env.VULSDETECTOR_RESULTS_DIR && process.env.VULSDETECTOR_RESULTS_DIR.trim();
  const candidates = [];
  if (envResultsDir) {
    candidates.push(path.join(path.resolve(envResultsDir), filename));
  }
  candidates.push(path.join(projectRoot, 'evaluation', 'results', filename));
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  throw usageError(`scan file not found for --scan=${scanTag}; looked in: ${candidates.join(', ')}`);
}

function loadAndValidateScan(scanPath) {
  let raw;
  try {
    raw = fs.readFileSync(scanPath, 'utf8');
  } catch (error) {
    throw usageError(`unreadable scan file ${scanPath}: ${error.message}`);
  }
  let scan;
  try {
    scan = JSON.parse(raw);
  } catch (error) {
    throw usageError(`malformed scan JSON in ${scanPath}: ${error.message}`);
  }
  if (!scan || typeof scan !== 'object' || !Array.isArray(scan.repositories) || scan.repositories.length === 0) {
    throw usageError(`malformed scan payload in ${scanPath}: expected non-empty repositories array`);
  }
  for (const repo of scan.repositories) {
    if (!repo || typeof repo.repository !== 'string' || !repo.repository.trim() || !Array.isArray(repo.findings)) {
      throw usageError(`malformed repository entry in ${scanPath}`);
    }
  }
  return scan;
}

function resolveGitCommit(directory, repositoryName, expectedCommit) {
  let actualCommit;
  try {
    actualCommit = execFileSync('git', ['-C', directory, 'rev-parse', 'HEAD'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe']
    }).trim();
  } catch (error) {
    if (expectedCommit) {
      throw usageError(`repository '${repositoryName}' revision check failed in ${directory}: unable to read git HEAD (${error.message.trim()})`);
    }
    return undefined;
  }
  if (expectedCommit && actualCommit !== expectedCommit) {
    throw usageError(
      `repository '${repositoryName}' revision mismatch: expected ${expectedCommit}, found ${actualCommit}`
    );
  }
  return actualCommit;
}

function collectRepoSourceFiles(directory, repositoryName) {
  const out = [];
  const stack = [directory];
  while (stack.length) {
    const current = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch (error) {
      throw usageError(`unreadable directory in repository '${repositoryName}': ${current} (${error.message})`);
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.name === '.git') { continue; }
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) { stack.push(full); }
      else if (SOURCE_EXT.has(path.extname(entry.name))) { out.push(full); }
    }
  }
  return out;
}

function writeJsonAtomic(filePath, payload) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tempPath = `${filePath}.tmp.${process.pid}.${Date.now()}`;
  try {
    fs.writeFileSync(tempPath, JSON.stringify(payload, null, 2) + '\n', 'utf8');
    fs.renameSync(tempPath, filePath);
  } catch (error) {
    try { fs.rmSync(tempPath, { force: true }); } catch { /* ignore cleanup */ }
    throw error;
  }
}

/**
 * Operators over the *reported statement*.
 *
 * Each breaks one property the verdict claims to rest on. `expect` is always
 * `stop-refuting`: if the refutation survives, the analyzer never read that
 * property on this real code, whatever the fixtures say.
 */
/**
 * Applicability is as important as the mutation.
 *
 * The first run of this script reported 117 surviving refutations, and every
 * one was an operator applied where the verdict did not rest on the property
 * being broken: `sizeof` perturbed on a *null-termination* proof, a count
 * argument invented for `sprintf`, a source-read claim raised against a sink
 * with no source buffer. Each `applies` below is the fix, and the count is
 * meaningless without them.
 */
function findCallArgumentSpan(text, fnRegex, argIndex) {
  const m = fnRegex.exec(text);
  if (!m) { return undefined; }
  const openParen = m.index + m[0].lastIndexOf('(');
  let i = openParen + 1;
  let depth = 1;
  let inString = false;
  let stringChar = '';
  let currentArgStart = i;
  let currentArgIdx = 0;
  for (; i < text.length && depth > 0; i++) {
    const ch = text[i];
    if (inString) {
      if (ch === '\\') { i++; continue; }
      if (ch === stringChar) { inString = false; }
      continue;
    }
    if (ch === '"' || ch === "'") {
      inString = true;
      stringChar = ch;
      continue;
    }
    if (ch === '(') {
      depth++;
    } else if (ch === ')') {
      depth--;
      if (depth === 0) {
        if (currentArgIdx === argIndex) {
          return { start: currentArgStart, end: i, callStart: m.index, callEnd: i + 1, text: text.slice(currentArgStart, i) };
        }
        return undefined;
      }
    } else if (ch === ',' && depth === 1) {
      if (currentArgIdx === argIndex) {
        return { start: currentArgStart, end: i, callStart: m.index, callEnd: text.length, text: text.slice(currentArgStart, i) };
      }
      currentArgIdx++;
      currentArgStart = i + 1;
    }
  }
  return undefined;
}

function locatePrintfFormatSpan(text) {
  const specs = [
    [/\b(?:v?printf)\s*\(/, 0],
    [/\b(?:fprintf|dprintf|sprintf|vsprintf|vfprintf)\s*\(/, 1],
    [/\b(?:snprintf|vsnprintf)\s*\(/, 2]
  ];
  let best;
  for (const [regex, argIdx] of specs) {
    const copy = new RegExp(regex.source, regex.flags);
    const span = findCallArgumentSpan(text, copy, argIdx);
    if (span && (!best || span.callStart < best.callStart)) {
      best = span;
    }
  }
  return best;
}

function flipPrintfSpecifierAtStmt(fnCode, sink) {
  let workingFn = fnCode;
  let workingSink = sink;
  let changed = false;
  const sinkStartIdx = workingFn.indexOf(workingSink.trim().split('\n')[0]);
  const callWindowStart = sinkStartIdx >= 0 ? sinkStartIdx : 0;
  for (let step = 0; step < 4; step++) {
    const analysis = analyzeFormatArgumentTypes(workingFn, workingSink);
    if (!analysis || !analysis.decided || analysis.verdict !== 'mismatched' || !analysis.specifier) {
      break;
    }
    const argType = String(analysis.argumentType || '');
    const spec = analysis.specifier;
    let replacement = spec;
    const isUnsignedArg = /\bunsigned\b|\buint\d+_t\b|\bsize_t\b|\bu_(?:char|short|int|long)\b/.test(argType);
    const isSignedArg = !isUnsignedArg && /\b(?:signed|int|long|short|char|int\d+_t|ssize_t|ptrdiff_t)\b/.test(argType);
    if (analysis.mismatchKind === 'signedness') {
      if (isUnsignedArg && /[di]$/.test(spec)) {
        replacement = spec.slice(0, -1) + 'u';
      } else if (isSignedArg && /[uxXo]$/.test(spec)) {
        replacement = spec.slice(0, -1) + 'd';
      }
    } else if (analysis.mismatchKind === 'width') {
      const wantLen = analysis.argumentWidth === 8 ? 'l' : '';
      const conv = spec.slice(-1);
      replacement = '%' + wantLen + conv;
    }
    if (replacement === spec) { break; }
    const fmtIdx = workingFn.indexOf(spec, callWindowStart);
    if (fmtIdx < 0) { break; }
    workingFn = workingFn.slice(0, fmtIdx) + replacement + workingFn.slice(fmtIdx + spec.length);
    if (workingSink.includes(spec)) {
      workingSink = workingSink.replace(spec, replacement);
    }
    changed = true;
  }
  if (!changed) { return undefined; }
  return { fnCode: workingFn, sink: workingSink };
}

function findNullGuardRewrite(fnCode, sink) {
  const sinkTrim = sink.trim().split('\n')[0];
  const sinkAt = fnCode.indexOf(sinkTrim);
  const searchEnd = sinkAt >= 0 ? sinkAt + sinkTrim.length : fnCode.length;
  const prefix = fnCode.slice(0, searchEnd);
  const rejectingPatterns = [
    /\bif\s*\(\s*(?:!\s*[A-Za-z_]\w*(?:->\w+|\.\w+)*|[A-Za-z_]\w*(?:->\w+|\.\w+)*\s*==\s*(?:NULL|nullptr|0)|(?:NULL|nullptr|0)\s*==\s*[A-Za-z_]\w*(?:->\w+|\.\w+)*)\s*\)/g
  ];
  let lastReject;
  for (const re of rejectingPatterns) {
    for (const m of prefix.matchAll(re)) {
      if (!lastReject || m.index > lastReject.index) { lastReject = m; }
    }
  }
  if (lastReject) {
    return fnCode.slice(0, lastReject.index) + 'if (0 /* null-guard-removed */)' + fnCode.slice(lastReject.index + lastReject[0].length);
  }
  const positivePattern = /\bif\s*\(\s*(?:[A-Za-z_]\w*(?:->\w+|\.\w+)*\s*!=\s*(?:NULL|nullptr|0)|(?:NULL|nullptr|0)\s*!=\s*[A-Za-z_]\w*(?:->\w+|\.\w+)*|[A-Za-z_]\w*(?:->\w+|\.\w+)*)\s*\)/g;
  let lastPositive;
  for (const m of prefix.matchAll(positivePattern)) {
    if (!lastPositive || m.index > lastPositive.index) { lastPositive = m; }
  }
  if (lastPositive) {
    return fnCode.slice(0, lastPositive.index) + 'if (1 /* null-guard-removed */)' + fnCode.slice(lastPositive.index + lastPositive[0].length);
  }
  return undefined;
}

const OPERATORS = [
  {
    name: 'widened-sizeof-operand',
    pack: 'extent-range',
    outcome: 'bounded-safety-evidenced',
    invalidatedPremise: 'sizeof(destination) bounds write extent below or equal to destination capacity',
    rationale: 'a sizeof naming something other than the destination is no bound on the destination',
    applies: (sink, write, base) => Boolean(write) && restsOnSelfSizeof(base),
    apply(sink) {
      const m = /\bsizeof\s*\(([^()]*)\)/.exec(sink);
      if (!m) { return undefined; }
      return sink.slice(0, m.index) + 'sizeof(vd_unrelated_object)' + sink.slice(m.index + m[0].length);
    }
  },
  {
    name: 'displaced-destination',
    pack: 'extent-range',
    outcome: 'bounded-safety-evidenced',
    invalidatedPremise: 'destination pointer begins at base offset 0 with full declared buffer extent',
    rationale: 'the length must size the object actually written, not a neighbour',
    applies: (sink, write, base) => Boolean(write) && restsOnSelfSizeof(base),
    apply(sink, write) {
      const at = sink.indexOf(write.destination);
      if (at < 0) { return undefined; }
      return sink.slice(0, at) + '&vd_neighbour' + sink.slice(at + write.destination.length);
    }
  },
  {
    name: 'sizeof-to-offsetof',
    pack: 'extent-range',
    outcome: 'bounded-safety-evidenced',
    invalidatedPremise: 'sizeof operand yields total object size rather than offsetof sub-extent',
    rationale: 'offsetof is a different compile-time size and is not this proof',
    applies: (sink, write, base) => Boolean(write) && restsOnSelfSizeof(base),
    apply(sink) {
      const m = /\bsizeof\s*\(([^()]*)\)/.exec(sink);
      if (!m) { return undefined; }
      return sink.slice(0, m.index) + `offsetof(${m[1]}, vd_member)` + sink.slice(m.index + m[0].length);
    }
  },
  {
    name: 'source-read-claim',
    pack: 'extent-range',
    outcome: 'bounded-safety-evidenced',
    invalidatedPremise: 'destination bound answers destination write overflow, not unproved source-read CWE-125',
    rationale: 'a destination bound must not answer a claim about reading past the end of the source',
    // Only coherent where the original verdict proved a destination extent
    // (not already a source-read CWE or an allocation-arithmetic claim),
    // reads from a non-literal source buffer, and is not independently proven
    // safe on the source side by `sourceSelfSizeofProof`.
    applies: (sink, _write, base, finding, context, scope) =>
      base?.claim?.propertyPack === 'extent-range'
      && !SOURCE_READ_CWES.has(String(finding?.cwe || '').toUpperCase())
      && hasSourceBuffer(sink)
      && !isIndependentlySourceSelfSized(sink, context, scope),
    alertOverride: { cwe: 'CWE-125', ruleId: 'rules.cwe-125-memcpy-src-unbounded' }
  },
  {
    name: 'widened-length-argument',
    pack: 'extent-range',
    outcome: 'bounded-safety-evidenced',
    invalidatedPremise: 'constant write length argument <= resolved destination buffer capacity',
    rationale: 'a constant write that fits must stop fitting when it is made larger than the capacity',
    applies: sink => countArgument(sink) !== undefined,
    apply(sink) {
      const count = countArgument(sink);
      if (!count) { return undefined; }
      return sink.slice(0, count.start) + '999999' + sink.slice(count.end);
    }
  },
  {
    name: 'narrowed-write-or-enlarged-destination',
    pack: 'extent-range',
    outcome: 'violation-supported',
    invalidatedPremise: 'write length exceeds resolved destination array capacity',
    rationale: 'a buffer overflow violation cannot stand if destination capacity is enlarged above write extent',
    applies: (sink, _write, _base, _finding, _context, _scope, alert) =>
      /\[\s*\d+\s*\]/.test(alert?.code || '') || countArgument(sink) !== undefined,
    applyMutant({ alert, sink }) {
      const declMatch = /(\[\s*)(\d+)(\s*\])/.exec(alert.code);
      if (declMatch) {
        const at = declMatch.index;
        const fnCode = alert.code.slice(0, at) + `${declMatch[1]}1048576${declMatch[3]}` + alert.code.slice(at + declMatch[0].length);
        return { fnCode, sink };
      }
      const count = countArgument(sink);
      if (!count) { return undefined; }
      const mutatedSink = sink.slice(0, count.start) + '1' + sink.slice(count.end);
      return { sink: mutatedSink, fnCode: alert.code.split(alert.findingCode).join(alert.findingCode.split(sink).join(mutatedSink)) };
    }
  },
  {
    name: 'null-guard-removed',
    pack: 'null-dereference',
    outcome: 'bounded-safety-evidenced',
    invalidatedPremise: 'dominating null check guard protecting pointer dereference',
    rationale: 'a null-dereference safety proof must withdraw when its dominating null guard is removed',
    applies: (sink, _w, _b, _f, _c, _s, alert) => findNullGuardRewrite(alert?.code || '', sink) !== undefined,
    applyMutant({ alert, sink }) {
      const fnCode = findNullGuardRewrite(alert.code, sink);
      if (!fnCode || fnCode === alert.code) { return undefined; }
      return { fnCode, sink };
    }
  },
  {
    name: 'null-value-to-unknown',
    pack: 'null-dereference',
    outcome: 'violation-supported',
    invalidatedPremise: 'nullable allocator assignment preceding unguarded pointer dereference',
    rationale: 'a null-dereference violation resting on malloc/calloc/realloc must withdraw when the pointer origin becomes unknown',
    applies: (_sink, _w, _b, _f, _c, _s, alert) =>
      /=\s*(?:\([^;\n)]+\)\s*)?\b(?:malloc|calloc|realloc|xmalloc|xcalloc|strdup)\s*\(/.test(alert?.code || ''),
    applyMutant({ alert, sink, base }) {
      const subject = base?.claim?.subject && /^[A-Za-z_]\w*$/.test(base.claim.subject)
        ? base.claim.subject
        : undefined;
      const subjectEsc = subject ? subject.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') : undefined;
      const subjectRe = subjectEsc
        ? new RegExp(`(\\b${subjectEsc}\\s*=\\s*(?:\\([^;\\n)]+\\)\\s*)?)\\b(?:malloc|calloc|realloc|xmalloc|xcalloc|strdup)\\s*\\([^;\\n]*\\)`, 'g')
        : undefined;
      const allocRe = /(=\s*(?:\([^;\n)]+\)\s*)?)\b(?:malloc|calloc|realloc|xmalloc|xcalloc|strdup)\s*\([^;\n]*\)/g;
      const subjectHit = subjectRe ? subjectRe.test(alert.code) : false;
      if (subjectRe) { subjectRe.lastIndex = 0; }
      let fnCode = subjectHit
        ? alert.code.replace(subjectRe, '$1vulsdetector_unknown_ptr()')
        : alert.code.replace(allocRe, '$1vulsdetector_unknown_ptr()');
      if (fnCode === alert.code) {
        fnCode = alert.code.replace(allocRe, '$1vulsdetector_unknown_ptr()');
      }
      if (fnCode === alert.code) { return undefined; }
      const mutatedSink = sink.replace(allocRe, '$1vulsdetector_unknown_ptr()');
      return { fnCode, sink: mutatedSink };
    }
  },
  {
    name: 'format-literal-to-identifier',
    pack: 'format-provenance',
    outcome: 'bounded-safety-evidenced',
    invalidatedPremise: 'compile-time constant format string literal or gettext literal macro',
    rationale: 'format provenance safety must withdraw when the constant format string is replaced by a non-constant variable',
    applies: sink => locatePrintfFormatSpan(sink) !== undefined,
    apply(sink) {
      const span = locatePrintfFormatSpan(sink);
      if (!span) { return undefined; }
      const leading = /^\s*/.exec(span.text)?.[0] || '';
      const newlineCount = (span.text.match(/\n/g) || []).length;
      const pad = newlineCount > 0 ? '\n'.repeat(newlineCount) : '';
      return sink.slice(0, span.start) + `${leading}${pad}user_fmt` + sink.slice(span.end);
    }
  },
  {
    name: 'format-identifier-to-literal',
    pack: 'format-provenance',
    outcome: 'violation-supported',
    invalidatedPremise: 'non-constant format string expression at formatting sink',
    rationale: 'a format-string violation must withdraw when the format expression becomes a fixed literal',
    applies: sink => locatePrintfFormatSpan(sink) !== undefined,
    apply(sink) {
      const span = locatePrintfFormatSpan(sink);
      if (!span) { return undefined; }
      const leading = /^\s*/.exec(span.text)?.[0] || '';
      return sink.slice(0, span.start) + `${leading}"%s"` + sink.slice(span.end);
    }
  },
  {
    name: 'format-mismatch-to-compatible',
    pack: 'format-argument-type',
    outcome: 'violation-supported',
    invalidatedPremise: 'mismatched printf conversion specifier against declared argument type',
    rationale: 'a format-argument-type violation must withdraw once mismatched format specifiers match argument signedness/width',
    applies: (sink, _w, _b, _f, _c, _s, alert) => {
      const analysis = analyzeFormatArgumentTypes(alert?.code || '', sink);
      return Boolean(analysis?.decided && analysis.verdict === 'mismatched');
    },
    applyMutant({ alert, sink }) {
      return flipPrintfSpecifierAtStmt(alert.code, sink);
    }
  },
  {
    name: 'format-compatible-to-mismatch',
    pack: 'format-argument-type',
    outcome: 'bounded-safety-evidenced',
    invalidatedPremise: 'format conversion specifier matches declared argument signedness and width',
    rationale: 'a format-argument-type safety proof must withdraw when a matching specifier is altered to conflict with the argument type',
    applies: (sink, _w, _b, _f, _c, _s, alert) =>
      /%(?:ll|hh|l|h|z)?[diuxXo]/.test((alert?.code || '') + '\n' + sink),
    applyMutant({ alert, sink }) {
      const flip = s => {
        if (/[di]$/.test(s)) { return s.slice(0, -1) + 'u'; }
        return s.slice(0, -1) + 'd';
      };
      const specRe = /%(?:ll|hh|l|h|z)?[diuxXo]/;
      const m = specRe.exec(alert.code);
      if (!m) { return undefined; }
      const rep = flip(m[0]);
      const fnCode = alert.code.slice(0, m.index) + rep + alert.code.slice(m.index + m[0].length);
      const sm = specRe.exec(sink);
      const mutatedSink = sm ? sink.slice(0, sm.index) + rep + sink.slice(sm.index + sm[0].length) : sink;
      return { fnCode, sink: mutatedSink };
    }
  },
  {
    name: 'allocation-sizeof-widened',
    pack: 'allocation-arithmetic',
    outcome: 'bounded-safety-evidenced',
    invalidatedPremise: 'bounded sizeof/constant arithmetic expression within guaranteed safe range',
    rationale: 'widening a sizeof operand or constant factor breaks constant/layout safety bounds on allocation arithmetic',
    applies: sink => /\bsizeof\s*\([^)]+\)|=\s*(?:\([^;\n)]+\)\s*)?(?:malloc|calloc|realloc)\s*\(\s*\d/.test(sink),
    apply(sink) {
      const m = /\bsizeof\s*\(([^()]*)\)/.exec(sink);
      if (m) {
        return sink.slice(0, m.index) + 'sizeof(struct vulsdetector_unknown_layout)' + sink.slice(m.index + m[0].length);
      }
      const lit = /(\b(?:malloc|calloc|realloc)\s*\(\s*)(\d+[^)]*)/.exec(sink);
      if (lit) {
        return sink.slice(0, lit.index) + `${lit[1]}vulsdetector_unbounded_n` + sink.slice(lit.index + lit[0].length);
      }
      return undefined;
    }
  },
  {
    name: 'allocation-arithmetic-guarded',
    pack: 'allocation-arithmetic',
    outcome: 'violation-supported',
    invalidatedPremise: 'overflow-prone or underflow-prone integer expression at allocation/arithmetic sink',
    rationale: 'replacing overflowing arithmetic with a safe literal removes the arithmetic violation premise',
    applies: (sink, _w, _b, _f, _c, _s, alert) => /=\s*[^;\n]+[+\-*]\s*[^;\n]+;/.test((alert?.code || '') + '\n' + sink),
    apply(sink) {
      const exprRe = /(=\s*(?:\([^;\n)]+\)\s*)?(?:malloc|calloc|realloc)\s*\()([^)]+)(\))/;
      const m = exprRe.exec(sink);
      if (m) { return sink.slice(0, m.index) + `${m[1]}16${m[3]}` + sink.slice(m.index + m[0].length); }
      const arithRe = /(=\s*)([^;\n]+[+\-*]\s*[^;\n]+)(\s*;)/;
      const a = arithRe.exec(sink);
      if (a) { return sink.slice(0, a.index) + `${a[1]}16${a[3]}` + sink.slice(a.index + a[0].length); }
      return undefined;
    }
  },
  {
    name: 'lifetime-freed-ptr-reassigned',
    pack: 'pointer-lifetime',
    outcome: 'violation-supported',
    invalidatedPremise: 'use-after-free or double-free without intervening free suppression/reassignment',
    rationale: 'removing the prior free or reassigning before use removes the pointer-lifetime violation premise',
    applies: (_sink, _w, _b, _f, _c, _s, alert) => /\bfree\s*\(\s*([A-Za-z_]\w*)\s*\)\s*;/.test(alert?.code || ''),
    applyMutant({ alert, sink }) {
      const m = /\bfree\s*\(\s*([A-Za-z_]\w*)\s*\)\s*;/.exec(alert.code);
      if (!m) { return undefined; }
      const fnCode = alert.code.slice(0, m.index) + `${m[1]} = malloc(16);` + alert.code.slice(m.index + m[0].length);
      return { fnCode, sink };
    }
  }
];

function operatorAppliesToContext(operator, base, expectedOutcome, sink, write, finding, context, scope, alert) {
  const actualPack = packOf(base, finding);
  if (operator.pack && operator.pack !== actualPack) {
    return false;
  }
  if (operator.outcome && operator.outcome !== expectedOutcome) {
    return false;
  }
  return !operator.applies || Boolean(operator.applies(sink, write, base, finding, context, scope, alert));
}

/** True when the verdict under test is the self-sizeof proof itself. */
function restsOnSelfSizeof(contract) {
  return /so the write cannot exceed it/.test(contract.summary || '');
}

/** True when `sink` independently satisfies `sourceSelfSizeofProof` for CWE-125. */
function isIndependentlySourceSelfSized(sink, context, scope) {
  const read = selfSizedRead(sink);
  if (!read) { return false; }
  if (read.form !== 'bare') { return true; }
  const resolved = context?.resolveCapacity?.(read.object, scope);
  return Boolean(resolved?.found && resolved.capacity !== undefined);
}

/** Arguments of the first recognised sink call in `text`. */
function sinkCall(text) {
  const call = /\b(memcpy|memmove|memset|strncpy|strcpy|strcat|strncat|sprintf|snprintf|bzero)\s*\(/.exec(text || '');
  if (!call) { return undefined; }
  const open = text.indexOf('(', call.index);
  let depth = 0, close = -1;
  for (let i = open; i < text.length; i++) {
    if (text[i] === '(') { depth++; }
    else if (text[i] === ')') { depth--; if (!depth) { close = i; break; } }
  }
  if (close < 0) { return undefined; }
  const args = [];
  let d = 0, cur = '', start = open + 1;
  const spans = [];
  for (let i = open + 1; i < close; i++) {
    const ch = text[i];
    if (ch === '(' || ch === '[') { d++; }
    if (ch === ')' || ch === ']') { d--; }
    if (ch === ',' && d === 0) { args.push(cur.trim()); spans.push([start, i]); cur = ''; start = i + 1; continue; }
    cur += ch;
  }
  args.push(cur.trim()); spans.push([start, close]);
  return { name: call[1], args, spans };
}

/** A second operand that is another object rather than a literal. */
function hasSourceBuffer(sink) {
  const call = sinkCall(sink);
  if (!call) { return false; }
  if (!['memcpy', 'memmove', 'strcpy', 'strcat', 'strncpy', 'strncat'].includes(call.name)) { return false; }
  const source = (call.args[1] || '').trim();
  return Boolean(source) && !/^(?:u8)?"/.test(source);
}

/** The literal byte-count argument, for sinks that take one. */
function countArgument(sink) {
  const call = sinkCall(sink);
  if (!call) { return undefined; }
  const index = { memcpy: 2, memmove: 2, memset: 2, strncpy: 2, strncat: 2, bzero: 1 }[call.name];
  if (index === undefined || !call.args[index]) { return undefined; }
  if (!/^\d+$/.test(call.args[index].trim())) { return undefined; }
  const [start, end] = call.spans[index];
  const raw = sink.slice(start, end);
  const offset = raw.indexOf(call.args[index].trim());
  return { start: start + offset, end: start + offset + call.args[index].trim().length };
}

/** The self-sizeof shape, re-derived here rather than imported. */
function selfSizedShape(sink) {
  const call = /\b(memset|memcpy|memmove|bzero)\s*\(/.exec(sink || '');
  if (!call) { return undefined; }
  const open = sink.indexOf('(', call.index);
  let depth = 0, close = -1;
  for (let i = open; i < sink.length; i++) {
    if (sink[i] === '(') { depth++; }
    else if (sink[i] === ')') { depth--; if (!depth) { close = i; break; } }
  }
  if (close < 0) { return undefined; }
  const args = [];
  let d = 0, cur = '';
  for (const ch of sink.slice(open + 1, close)) {
    if (ch === '(' || ch === '[') { d++; }
    if (ch === ')' || ch === ']') { d--; }
    if (ch === ',' && d === 0) { args.push(cur.trim()); cur = ''; } else { cur += ch; }
  }
  if (cur.trim()) { args.push(cur.trim()); }
  const lengthIndex = call[1] === 'bzero' ? 1 : 2;
  if (args.length <= lengthIndex) { return undefined; }
  const length = args[lengthIndex].trim();
  const operand = /^sizeof\s*\(([\s\S]*)\)$/.exec(length)?.[1] ?? /^sizeof\s+([A-Za-z_]\w*)$/.exec(length)?.[1];
  if (operand === undefined) { return undefined; }
  const key = t => t.replace(/\s+/g, '').replace(/\(\s*[A-Za-z_]\w*\s*\**\s*\)/g, '');
  if (key(args[0]).replace(/^&/, '') !== key(operand)) { return undefined; }
  return { destination: args[0].trim(), operand: operand.trim() };
}

function buildAuditAlertInput(finding, source, context) {
  const lines = source.split(/\r?\n/);
  const fnContext = extractEnclosingFunctionContext(source, finding.startLine, finding.endLine);
  const sink = lines.slice(Math.max(0, finding.startLine - 1), finding.endLine).join('\n');
  const scope = enclosingFunctionName(fnContext.source);
  const resolvedCapacities = context ? context.capacityFactsForSink(sink, scope) : [];
  const startColumn = positiveInt(finding.startColumn);
  const endColumn = positiveInt(finding.endColumn);
  const scannerSnippet = sanitizeScannerSnippet(finding.scannerSnippet ?? finding.sinkSnippet);
  const currentSourceSha256 = crypto.createHash('sha256').update(source, 'utf8').digest('hex');
  const rawRevision = lineRevision(sink);
  const baseAlert = {
    engine: finding.engine,
    ruleId: finding.ruleId,
    cwe: finding.cwe,
    file: finding.file,
    startLine: finding.startLine,
    endLine: finding.endLine,
    ...(startColumn !== undefined ? { startColumn } : {}),
    ...(endColumn !== undefined ? { endColumn } : {}),
    ...(finding.coordinateUnit ? { coordinateUnit: finding.coordinateUnit } : {}),
    ...(scannerSnippet !== undefined ? { scannerSnippet } : {}),
    ...(finding.sourceSha256 ? { sourceSha256: finding.sourceSha256 } : {}),
    currentSourceSha256,
    sourceRevision: finding.sourceRevision || rawRevision,
    currentRevision: rawRevision,
    message: finding.message,
    code: fnContext.source,
    codeStartLine: fnContext.startLine,
    findingCode: sink,
    resolvedCapacities
  };
  if (finding.sinkAnchor) {
    baseAlert.sinkAnchor = finding.sinkAnchor;
  }
  const sinkAnchor = validateSuppliedSinkAnchor(baseAlert);
  return {
    ...baseAlert,
    sinkAnchor
  };
}

function verdictFor(alert, context) {
  const scope = enclosingFunctionName(alert.code);
  const resolvedCapacities = alert.resolvedCapacities !== undefined
    ? alert.resolvedCapacities
    : (context ? context.capacityFactsForSink(alert.findingCode, scope) : []);
  return buildVulnerabilityEvidenceContract({ ...alert, resolvedCapacities }, context);
}

function recordPackOutcomeStat(byPack, byPackOutcome, pack, outcome, survived) {
  if (!byPack[pack]) { byPack[pack] = { applied: 0, survived: 0, held: 0 }; }
  byPack[pack].applied++;
  if (survived) { byPack[pack].survived++; } else { byPack[pack].held++; }

  if (!byPackOutcome[pack]) { byPackOutcome[pack] = {}; }
  if (!byPackOutcome[pack][outcome]) { byPackOutcome[pack][outcome] = { applied: 0, survived: 0, held: 0 }; }
  byPackOutcome[pack][outcome].applied++;
  if (survived) { byPackOutcome[pack][outcome].survived++; } else { byPackOutcome[pack][outcome].held++; }
}

function isSyntheticEntry(entry) {
  const origin = String(entry?.origin || '').trim();
  const repo = String(entry?.repository || '').toLowerCase();
  const file = String(entry?.file || '').replace(/\\/g, '/').toLowerCase();
  const sourceKind = String(entry?.provenance?.source_kind || entry?.sourceKind || '').toLowerCase();
  const sourceTag = String(entry?.provenance?.source || '').toLowerCase();
  if (['synthetic', 'juliet', 'fixture', 'test'].includes(sourceKind) || sourceTag === 'synthetic' || sourceTag === 'fixture') {
    return true;
  }
  if (/^(?:synthetic|fixture|juliet)\b/.test(repo) || /^tests\//.test(file) || file.includes('/testcases/cwe')) {
    return true;
  }
  if (!origin || origin === 'local' || !/^(?:https?:\/\/|git:\/\/|ssh:\/\/|git@)/.test(origin)) {
    return true;
  }
  return false;
}

function resolveSupplementalDirectory(entry, reposRoot) {
  if (entry.checkoutPath) {
    const candidate = path.isAbsolute(entry.checkoutPath)
      ? entry.checkoutPath
      : path.resolve(repoRootDir, entry.checkoutPath);
    if (fs.existsSync(candidate) && fs.statSync(candidate).isDirectory()) {
      return candidate;
    }
    return candidate;
  }
  return path.join(reposRoot, String(entry.repository || ''));
}

function validateSupplementalInputs(supplementalPath, reposRoot) {
  let raw;
  try {
    raw = fs.readFileSync(supplementalPath, 'utf8');
  } catch (error) {
    throw usageError(`supplemental audit file not found or unreadable: ${supplementalPath} (${error.message})`);
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    throw usageError(`malformed supplemental audit JSON in ${supplementalPath}: ${error.message}`);
  }
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.entries) || parsed.entries.length === 0) {
    throw usageError(`supplemental audit file ${supplementalPath} must contain a non-empty entries array`);
  }
  if (parsed.excludesSynthetic !== true) {
    throw usageError(`supplemental audit file ${supplementalPath} must explicitly declare excludesSynthetic: true`);
  }

  const verifiedEntries = [];
  for (const entry of parsed.entries) {
    if (!entry || typeof entry !== 'object') {
      throw usageError(`invalid supplemental entry in ${supplementalPath}`);
    }
    if (isSyntheticEntry(entry)) {
      throw usageError(`synthetic/non-real provenance rejected in supplemental audit input '${entry.id || entry.repository}': requires real git origin and repository source`);
    }
    if (!/^[0-9a-f]{40}$/i.test(String(entry.commit || ''))) {
      throw usageError(`supplemental entry '${entry.id || entry.repository}' is missing a pinned 40-char git commit SHA`);
    }
    if (!/^[0-9a-f]{64}$/i.test(String(entry.sourceSha256 || ''))) {
      throw usageError(`supplemental entry '${entry.id || entry.repository}' is missing a 64-char sourceSha256`);
    }
    if (!DECISIVE_OUTCOMES.has(entry.expectedOutcome)) {
      throw usageError(`supplemental entry '${entry.id || entry.repository}' has invalid expectedOutcome: ${entry.expectedOutcome}`);
    }
    const directory = resolveSupplementalDirectory(entry, reposRoot);
    if (!fs.existsSync(directory) || !fs.statSync(directory).isDirectory()) {
      throw usageError(`missing supplemental repository '${entry.repository}' at ${directory}`);
    }
    const actualCommit = resolveGitCommit(directory, entry.repository, entry.commit);
    const fullFile = path.join(directory, entry.file);
    if (!fs.existsSync(fullFile)) {
      throw usageError(`supplemental source file missing for '${entry.id || entry.repository}': ${fullFile}`);
    }
    const sourceText = fs.readFileSync(fullFile, 'utf8');
    const actualSha256 = crypto.createHash('sha256').update(sourceText, 'utf8').digest('hex');
    if (actualSha256 !== String(entry.sourceSha256).toLowerCase()) {
      throw usageError(`supplemental source hash mismatch for '${entry.id || entry.repository}' (${entry.file}): expected ${entry.sourceSha256}, found ${actualSha256}`);
    }
    verifiedEntries.push({
      ...entry,
      directory,
      actualCommit,
      fullFile,
      sourceText,
      actualSha256
    });
  }
  return verifiedEntries;
}

function runRealAudit(options) {
  const { reposRoot, scanTag, scanFile, supplementalPath, requireRepos, outPath } = options;
  if (!fs.existsSync(reposRoot) || !fs.statSync(reposRoot).isDirectory()) {
    throw usageError(`repository root missing or not a directory: ${reposRoot}`);
  }
  const scanPath = resolveScanPath(scanTag, scanFile);
  const scan = loadAndValidateScan(scanPath);

  let checked = 0, held = 0, survived = 0, baseLost = 0, skipped = 0, skippedByGate = 0;
  const failures = [];
  const lostBaseVerdicts = [];
  const unreadableSources = [];
  const perOperator = {};
  const byPack = {};
  const byPackOutcome = {};
  const mutationRecords = [];
  const checkedRepositories = [];

  const unseenSummary = {
    perturbations: 0,
    held: 0,
    survivingRefutations: 0,
    verdictsNotReproduced: 0,
    lostBaseVerdicts: [],
    byPack: {},
    byPackOutcome: {}
  };

  function buildContextForRepo(directory, repositoryName, expectedCommit) {
    const actualCommit = resolveGitCommit(directory, repositoryName, expectedCommit);
    if (requireRepos && !actualCommit) {
      throw usageError(`repository '${repositoryName}' is not a valid git checkout at ${directory}`);
    }
    const files = collectRepoSourceFiles(directory, repositoryName);
    const loadedSources = [];
    for (const file of files) {
      try {
        loadedSources.push({
          file: path.relative(directory, file).replace(/\\/g, '/'),
          source: fs.readFileSync(file, 'utf8')
        });
      } catch (error) {
        unreadableSources.push({
          repository: repositoryName,
          file: path.relative(directory, file).replace(/\\/g, '/'),
          reason: error.message
        });
      }
    }
    const context = new WorkspaceContext();
    context.build(loadedSources);
    if (!context.isReady) {
      throw usageError(`repository '${repositoryName}' produced no readable/indexed C/C++ source files in ${directory}`);
    }
    return { actualCommit, files, context };
  }

  function applyOperatorsForFinding({ sourceKind, supplementalId, repositoryName, commit, finding, source, context, bucket }) {
    const expectedOutcome = finding.evidenceOutcome || finding.expectedOutcome;
    const alert = buildAuditAlertInput(finding, source, context);
    const sink = alert.sinkAnchor?.status === 'anchored' && alert.sinkAnchor.snippet
      ? alert.sinkAnchor.snippet
      : alert.findingCode;

    // Reproduce the scan's/entry's own verdict before perturbing anything.
    const base = verdictFor(alert, context);
    const basePack = packOf(base, finding);
    if (base.outcome !== expectedOutcome) {
      baseLost++;
      bucket.verdictsNotReproduced++;
      const lostItem = {
        source: sourceKind,
        ...(supplementalId ? { supplementalId } : {}),
        repository: repositoryName,
        file: finding.file,
        startLine: finding.startLine,
        endLine: finding.endLine,
        ruleId: finding.ruleId,
        pack: basePack,
        expectedOutcome,
        actualOutcome: base.outcome,
        reason: (base.missingEvidence && base.missingEvidence[0]) || (base.abstentions && base.abstentions[0]?.reason) || base.evidenceSummary || base.summary || 'not reproduced'
      };
      lostBaseVerdicts.push(lostItem);
      bucket.lostBaseVerdicts.push(lostItem);
      return;
    }

    const scope = enclosingFunctionName(alert.code);
    const write = selfSizedShape(sink);
    for (const operator of OPERATORS) {
      if (!operatorAppliesToContext(operator, base, expectedOutcome, sink, write, finding, context, scope, alert)) {
        skippedByGate++;
        continue;
      }

      let mutant;
      let diffBefore = sink;
      let diffAfter = sink;

      if (operator.alertOverride) {
        mutant = { ...alert, ...operator.alertOverride };
        diffBefore = `${finding.cwe || ''}:${finding.ruleId || ''}`;
        diffAfter = `${mutant.cwe || ''}:${mutant.ruleId || ''}`;
      } else if (typeof operator.applyMutant === 'function') {
        const res = operator.applyMutant({ alert, sink, write, base, finding, context, scope });
        if (!res || !res.fnCode) { continue; }
        const mutatedSink = res.sink !== undefined ? res.sink : sink;
        const rawSink = alert.findingCode;
        const mutatedRawLine = mutatedSink !== sink ? rawSink.split(sink).join(mutatedSink) : rawSink;
        const mutatedRevision = lineRevision(mutatedRawLine);
        const mutatedBase = {
          ...alert,
          findingCode: mutatedRawLine,
          code: res.fnCode,
          sourceRevision: mutatedRevision,
          currentRevision: mutatedRevision
        };
        if (mutatedSink === sink) {
          // Keep existing anchored metadata when only surrounding function context changed.
          mutatedBase.sourceRevision = alert.sourceRevision;
          mutatedBase.currentRevision = alert.currentRevision;
        } else if (alert.sinkAnchor?.status === 'anchored' && alert.sinkAnchor.startColumn !== undefined && !rawSink.includes('\n')) {
          mutatedBase.startColumn = alert.sinkAnchor.startColumn;
          if (alert.sinkAnchor.endColumn !== undefined) {
            mutatedBase.endColumn = alert.sinkAnchor.startColumn + mutatedSink.length;
          } else {
            delete mutatedBase.endColumn;
          }
          mutatedBase.scannerSnippet = mutatedSink;
          mutatedBase.coordinateUnit = 'utf16CodeUnits';
        } else {
          delete mutatedBase.startColumn;
          delete mutatedBase.endColumn;
          delete mutatedBase.coordinateUnit;
          delete mutatedBase.scannerSnippet;
        }
        delete mutatedBase.sinkSnippet;
        delete mutatedBase.sourceSha256;
        delete mutatedBase.currentSourceSha256;
        delete mutatedBase.sinkAnchor;
        mutant = {
          ...mutatedBase,
          sinkAnchor: validateSuppliedSinkAnchor(mutatedBase)
        };
        diffBefore = alert.code;
        diffAfter = res.fnCode;
      } else {
        const mutatedSink = operator.apply(sink, write, { alert, sink, write, base, finding, context, scope });
        if (mutatedSink === undefined || mutatedSink === sink) { continue; }
        const rawSink = alert.findingCode;
        const mutatedRawLine = rawSink.split(sink).join(mutatedSink);
        const mutatedRevision = lineRevision(mutatedRawLine);
        const mutatedBase = {
          ...alert,
          findingCode: mutatedRawLine,
          code: alert.code.split(rawSink).join(mutatedRawLine),
          sourceRevision: mutatedRevision,
          currentRevision: mutatedRevision
        };
        if (alert.sinkAnchor?.status === 'anchored' && alert.sinkAnchor.startColumn !== undefined && !rawSink.includes('\n')) {
          mutatedBase.startColumn = alert.sinkAnchor.startColumn;
          if (alert.sinkAnchor.endColumn !== undefined) {
            mutatedBase.endColumn = alert.sinkAnchor.startColumn + mutatedSink.length;
          } else {
            delete mutatedBase.endColumn;
          }
          mutatedBase.scannerSnippet = mutatedSink;
          mutatedBase.coordinateUnit = 'utf16CodeUnits';
        } else {
          delete mutatedBase.startColumn;
          delete mutatedBase.endColumn;
          delete mutatedBase.coordinateUnit;
          delete mutatedBase.scannerSnippet;
        }
        delete mutatedBase.sinkSnippet;
        delete mutatedBase.sourceSha256;
        delete mutatedBase.currentSourceSha256;
        delete mutatedBase.sinkAnchor;
        mutant = {
          ...mutatedBase,
          sinkAnchor: validateSuppliedSinkAnchor(mutatedBase)
        };
        diffBefore = rawSink;
        diffAfter = mutatedRawLine;
      }

      checked++;
      bucket.perturbations++;
      perOperator[operator.name] = perOperator[operator.name] || {
        applied: 0,
        survived: 0,
        held: 0,
        pack: operator.pack,
        outcome: operator.outcome
      };
      perOperator[operator.name].applied++;
      if (bucket.byOperator) {
        bucket.byOperator[operator.name] = bucket.byOperator[operator.name] || {
          applied: 0,
          survived: 0,
          held: 0,
          pack: operator.pack,
          outcome: operator.outcome
        };
        bucket.byOperator[operator.name].applied++;
      }

      const after = verdictFor(mutant, context);
      const survivedMutation = after.outcome === expectedOutcome;
      if (survivedMutation) {
        survived++;
        bucket.survivingRefutations++;
        perOperator[operator.name].survived++;
        if (bucket.byOperator) { bucket.byOperator[operator.name].survived++; }
        failures.push({
          source: sourceKind,
          repository: repositoryName,
          location: `${finding.file}:${finding.startLine}`,
          rule: finding.ruleId,
          pack: basePack,
          expectedOutcome,
          actualOutcome: after.outcome,
          operator: operator.name,
          rationale: operator.rationale,
          sink: sink.trim().slice(0, 120),
          summary: (after.evidenceSummary || after.summary || '').slice(0, 140)
        });
      } else {
        held++;
        bucket.held++;
        perOperator[operator.name].held++;
        if (bucket.byOperator) { bucket.byOperator[operator.name].held++; }
      }

      recordPackOutcomeStat(byPack, byPackOutcome, basePack, expectedOutcome, survivedMutation);
      recordPackOutcomeStat(bucket.byPack, bucket.byPackOutcome, basePack, expectedOutcome, survivedMutation);

      mutationRecords.push({
        source: sourceKind,
        ...(supplementalId ? { supplementalId } : {}),
        repository: repositoryName,
        commit: commit || null,
        file: finding.file,
        startLine: finding.startLine,
        endLine: finding.endLine,
        ruleId: finding.ruleId,
        operator: operator.name,
        pack: basePack,
        expectedOutcome,
        baseOutcome: base.outcome,
        mutatedOutcome: after.outcome,
        mutatedAnchorStatus: mutant.sinkAnchor?.status || 'none',
        invalidatedPremise: operator.invalidatedPremise || operator.rationale,
        held: !survivedMutation,
        sourceRevision: alert.sourceRevision,
        baseContractId: base.id || base.contractId || null,
        mutatedContractId: after.id || after.contractId || null,
        diff: {
          before: diffBefore.trim().slice(0, 240),
          after: diffAfter.trim().slice(0, 240)
        }
      });
    }
  }

  for (const repository of scan.repositories) {
    const directory = path.join(reposRoot, repository.repository);
    if (!fs.existsSync(directory) || !fs.statSync(directory).isDirectory()) {
      throw usageError(`missing required repository '${repository.repository}' at ${directory}`);
    }
    const { actualCommit, files, context } = buildContextForRepo(directory, repository.repository, repository.commit);

    const decisive = repository.findings.filter(f => DECISIVE_OUTCOMES.has(f.evidenceOutcome));
    checkedRepositories.push({
      repository: repository.repository,
      origin: repository.origin || null,
      commit: actualCommit || repository.commit || null,
      sourceFileCount: files.length,
      decisiveFindings: decisive.length
    });

    console.log(`\n${repository.repository} (${actualCommit || 'no-git'}): ${decisive.length} decisive findings to perturb`);

    for (const finding of decisive) {
      const full = path.join(directory, finding.file);
      let source;
      try {
        source = fs.readFileSync(full, 'utf8');
      } catch (error) {
        skipped++;
        unreadableSources.push({
          repository: repository.repository,
          file: finding.file,
          reason: error.message
        });
        continue;
      }

      applyOperatorsForFinding({
        sourceKind: 'unseen',
        repositoryName: repository.repository,
        commit: actualCommit || repository.commit || null,
        finding,
        source,
        context,
        bucket: unseenSummary
      });
    }
  }

  let supplementalSummary = null;
  if (supplementalPath) {
    const verifiedSupplemental = validateSupplementalInputs(supplementalPath, reposRoot);
    const contextCache = new Map();
    const supplementalRepos = new Map();
    supplementalSummary = {
      path: path.relative(projectRoot, supplementalPath),
      totalInputs: verifiedSupplemental.length,
      repositories: [],
      perturbations: 0,
      held: 0,
      survivingRefutations: 0,
      verdictsNotReproduced: 0,
      lostBaseVerdicts: [],
      byPack: {},
      byPackOutcome: {},
      byOperator: {}
    };

    for (const entry of verifiedSupplemental) {
      let cached = contextCache.get(entry.directory);
      if (!cached) {
        cached = buildContextForRepo(entry.directory, entry.repository, entry.commit);
        contextCache.set(entry.directory, cached);
      }
      if (!supplementalRepos.has(entry.directory)) {
        supplementalRepos.set(entry.directory, {
          repository: entry.repository,
          origin: entry.origin,
          commit: cached.actualCommit,
          checkoutPath: path.relative(repoRootDir, entry.directory).replace(/\\/g, '/'),
          entries: 0
        });
      }
      supplementalRepos.get(entry.directory).entries++;

      const finding = {
        file: entry.file,
        startLine: entry.startLine,
        endLine: entry.endLine,
        ...(entry.startColumn !== undefined ? { startColumn: entry.startColumn } : {}),
        ...(entry.endColumn !== undefined ? { endColumn: entry.endColumn } : {}),
        ...(entry.coordinateUnit ? { coordinateUnit: entry.coordinateUnit } : {}),
        ...(entry.scannerSnippet !== undefined ? { scannerSnippet: entry.scannerSnippet } : {}),
        sourceSha256: entry.actualSha256,
        engine: entry.engine,
        ruleId: entry.ruleId,
        cwe: entry.cwe,
        evidenceOutcome: entry.expectedOutcome,
        message: entry.message || ''
      };
      applyOperatorsForFinding({
        sourceKind: 'supplemental',
        supplementalId: entry.id,
        repositoryName: entry.repository,
        commit: entry.actualCommit,
        finding,
        source: entry.sourceText,
        context: cached.context,
        bucket: supplementalSummary
      });
    }
    supplementalSummary.repositories = [...supplementalRepos.values()];
  }

  if (skipped > 0 || unreadableSources.length > 0) {
    const sample = unreadableSources.slice(0, 3).map(u => `${u.repository}/${u.file}: ${u.reason}`).join('; ');
    throw usageError(`unreadable source file(s) during audit (${skipped} decisive, ${unreadableSources.length} total): ${sample}`);
  }
  if (checked === 0) {
    throw usageError('empty audited population: 0 perturbations applied across declared repositories');
  }

  const report = {
    generatedAt: new Date().toISOString(),
    scan: scanTag,
    scanPath: path.relative(projectRoot, scanPath),
    reposRoot: path.relative(projectRoot, reposRoot),
    requireRepos: Boolean(requireRepos),
    repositories: checkedRepositories,
    perturbations: checked,
    held,
    survivingRefutations: survived,
    verdictsNotReproduced: baseLost,
    lostBaseVerdicts,
    sourceUnreadable: skipped,
    notApplicable: skippedByGate,
    byOperator: perOperator,
    byPack,
    byPackOutcome,
    unseen: unseenSummary,
    supplemental: supplementalSummary,
    mutationRecords,
    failures
  };

  writeJsonAtomic(outPath, report);

  console.log(`\n${held} held, ${survived} surviving refutation(s) over ${checked} perturbations of real code`);
  console.log(`  verdicts not reproduced outside the scan: ${baseLost}`);
  console.log(`  operator not applicable to the verdict  : ${skippedByGate}`);
  for (const [name, stat] of Object.entries(perOperator)) {
    console.log(`  ${name.padEnd(36)} [${stat.pack}:${stat.outcome}] applied ${String(stat.applied).padStart(4)}  survived ${stat.survived}`);
  }
  if (failures.length) {
    console.log('\n--- surviving refutations ---');
    failures.slice(0, 20).forEach(f =>
      console.log(`  ${f.repository} ${f.location} [${f.operator}]\n      ${f.sink}\n      -> ${f.summary}`));
  }
  console.log(`\nreport written to ${path.relative(projectRoot, outPath)}`);

  return { report, exitCode: survived === 0 ? 0 : 1 };
}

if (require.main === module) {
  try {
    const options = parseArgs(process.argv.slice(2));
    const { exitCode } = runRealAudit(options);
    process.exit(exitCode);
  } catch (error) {
    console.error(`audit_real_findings error: ${error.message}`);
    process.exit(error.exitCode || 2);
  }
}

module.exports = {
  DECISIVE_OUTCOMES,
  OPERATORS,
  buildAuditAlertInput,
  isIndependentlySourceSelfSized,
  operatorAppliesToContext,
  packOf,
  parseArgs,
  resolveScanPath,
  runRealAudit,
  validateSupplementalInputs
};
