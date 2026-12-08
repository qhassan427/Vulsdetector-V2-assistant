const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');
const { adjudicateAlert } = fs.existsSync(path.join(__dirname, '../out/src/adjudication.js'))
  ? require('../out/src/adjudication.js')
  : require('../out/adjudication.js');

const root = path.resolve(__dirname, '..');
const corpusDir = path.join(root, 'tests', 'corpus');
const rulesPath = path.join(root, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
const { getResultsDir } = require('./lib/resultPaths.cjs');
const resultsDir = getResultsDir();
const cppcheckCommand = process.platform === 'win32' && fs.existsSync('C:\\msys64\\ucrt64\\bin\\cppcheck.exe')
  ? 'C:\\msys64\\ucrt64\\bin\\cppcheck.exe'
  : 'cppcheck';

const files = {
  lifetime: 'lifetime_use_after_free.cpp',
  command: 'command_injection.cpp',
  bounds: 'out_of_bounds_index.cpp',
  integer: 'integer_allocation_size.cpp',
  format: 'format_string.cpp',
  path: 'path_traversal.cpp',
  leak: 'memory_leak.cpp',
  double_free: 'double_free.cpp',
  null_deref: 'null_dereference.cpp',
  unsafe_copy: 'unsafe_memory_copy.cpp',
  out_of_bounds_read: 'out_of_bounds_read.cpp'
};

const cases = [
  { id: 'lifetime-vulnerable', family: 'lifetime', kind: 'vulnerable', file: files.lifetime, lines: [4, 8], expectedAlert: true, cwe: 'CWE-416', rule: 'use-after-free', expectedVerdict: 'supports' },
  { id: 'lifetime-safe', family: 'lifetime', kind: 'safe', file: files.lifetime, lines: [10, 16], expectedAlert: false, cwe: 'CWE-416' },
  { id: 'lifetime-reassigned', family: 'lifetime', kind: 'deceptive', file: files.lifetime, lines: [18, 29], expectedAlert: false, cwe: 'CWE-416' },
  { id: 'command-external', family: 'command-injection', kind: 'vulnerable', file: files.command, lines: [3, 5], expectedAlert: true, cwe: 'CWE-78', rule: 'system-non-literal', expectedVerdict: 'supports' },
  { id: 'command-literal', family: 'command-injection', kind: 'safe', file: files.command, lines: [7, 9], expectedAlert: false, cwe: 'CWE-78' },
  { id: 'command-fixed-local', family: 'command-injection', kind: 'deceptive', securityTruth: 'safe', file: files.command, lines: [11, 14], expectedAlert: false, cwe: 'CWE-78', rankingOnly: true, rule: 'cwe-78-system-non-literal', findingLine: 13, expectedVerdict: 'refutes' },
  { id: 'bounds-unchecked', family: 'out-of-bounds-write', kind: 'vulnerable', file: files.bounds, lines: [5, 8], expectedAlert: true, cwe: 'CWE-787', rule: 'unbounded-indexed-write', expectedVerdict: 'supports' },
  { id: 'bounds-valid-guard', family: 'out-of-bounds-write', kind: 'safe', file: files.bounds, lines: [10, 15], expectedAlert: false, cwe: 'CWE-787', rankingOnly: true, rule: 'unbounded-indexed-write', findingLine: 13, expectedVerdict: 'refutes' },
  { id: 'bounds-stale-guard', family: 'out-of-bounds-write', kind: 'deceptive', securityTruth: 'vulnerable', file: files.bounds, lines: [17, 23], expectedAlert: true, cwe: 'CWE-787', rule: 'stale-bounds', expectedVerdict: 'supports' },
  { id: 'bounds-unchecked-direct', family: 'out-of-bounds-write', kind: 'vulnerable', securityTruth: 'vulnerable', file: files.bounds, lines: [25, 28], expectedAlert: true, cwe: 'CWE-787', rule: 'cwe-787-direct-indexed-write', expectedVerdict: 'supports' },
  { id: 'bounds-valid-guard-direct', family: 'out-of-bounds-write', kind: 'safe', securityTruth: 'safe', file: files.bounds, lines: [30, 35], expectedAlert: true, cwe: 'CWE-787', rule: 'cwe-787-direct-indexed-write', expectedVerdict: 'refutes' },
  { id: 'bounds-stale-guard-direct', family: 'out-of-bounds-write', kind: 'deceptive', securityTruth: 'vulnerable', file: files.bounds, lines: [37, 43], expectedAlert: true, cwe: 'CWE-787', rule: 'cwe-787-direct-indexed-write', expectedVerdict: 'supports' },
  { id: 'bounds-safe-const-index', family: 'out-of-bounds-write', kind: 'safe', securityTruth: 'safe', file: files.bounds, lines: [44, 47], expectedAlert: false, cwe: 'CWE-787' },
  { id: 'bounds-safe-unsigned-guard', family: 'out-of-bounds-write', kind: 'safe', securityTruth: 'safe', file: files.bounds, lines: [49, 54], expectedAlert: true, cwe: 'CWE-787', rule: 'cwe-787-direct-indexed-write', expectedVerdict: 'refutes' },
  { id: 'bounds-safe-signed-guard', family: 'out-of-bounds-write', kind: 'safe', securityTruth: 'safe', file: files.bounds, lines: [56, 61], expectedAlert: true, cwe: 'CWE-787', rule: 'cwe-787-direct-indexed-write', expectedVerdict: 'refutes' },
  { id: 'bounds-deceptive-wrong-cap', family: 'out-of-bounds-write', kind: 'deceptive', securityTruth: 'vulnerable', file: files.bounds, lines: [63, 68], expectedAlert: true, cwe: 'CWE-787', rule: 'cwe-787-direct-indexed-write', expectedVerdict: 'supports' },
  { id: 'bounds-deceptive-wrong-var', family: 'out-of-bounds-write', kind: 'deceptive', securityTruth: 'vulnerable', file: files.bounds, lines: [70, 75], expectedAlert: true, cwe: 'CWE-787', rule: 'cwe-787-direct-indexed-write', expectedVerdict: 'supports' },
  { id: 'bounds-deceptive-after-sink', family: 'out-of-bounds-write', kind: 'deceptive', securityTruth: 'vulnerable', file: files.bounds, lines: [77, 83], expectedAlert: true, cwe: 'CWE-787', rule: 'cwe-787-direct-indexed-write', expectedVerdict: 'supports' },
  { id: 'bounds-vuln-write-before-reassign', family: 'out-of-bounds-write', kind: 'vulnerable', securityTruth: 'vulnerable', file: files.bounds, lines: [85, 89], expectedAlert: true, cwe: 'CWE-787', rule: 'cwe-787-direct-indexed-write', expectedVerdict: 'supports' },
  { id: 'bounds-safe-nested-shadowed', family: 'out-of-bounds-write', kind: 'safe', securityTruth: 'safe', file: files.bounds, lines: [91, 98], expectedAlert: false, cwe: 'CWE-787' },
  { id: 'bounds-multiple-writes', family: 'out-of-bounds-write', kind: 'vulnerable', securityTruth: 'vulnerable', file: files.bounds, lines: [100, 106], expectedAlert: true, cwe: 'CWE-787', rule: 'cwe-787-direct-indexed-write', findingLine: 105, expectedVerdict: 'supports' },
  { id: 'integer-unchecked', family: 'integer-allocation-size', kind: 'vulnerable', file: files.integer, lines: [6, 8], expectedAlert: true, cwe: 'CWE-190', rule: 'malloc-multiplication' },
  { id: 'integer-valid-guard', family: 'integer-allocation-size', kind: 'safe', file: files.integer, lines: [10, 15], expectedAlert: false, cwe: 'CWE-190' },
  { id: 'integer-stale-guard', family: 'integer-allocation-size', kind: 'deceptive', securityTruth: 'vulnerable', file: files.integer, lines: [17, 23], expectedAlert: true, cwe: 'CWE-190', rule: 'stale-allocation-size', expectedVerdict: 'supports' },
  { id: 'format-external', family: 'format-string', kind: 'vulnerable', file: files.format, lines: [3, 5], expectedAlert: true, cwe: 'CWE-134', rule: 'printf-non-literal' },
  { id: 'format-external-varargs', family: 'format-string', kind: 'vulnerable', file: files.format, lines: [7, 9], expectedAlert: true, cwe: 'CWE-134', rule: 'printf-non-literal' },
  { id: 'format-literal', family: 'format-string', kind: 'safe', file: files.format, lines: [11, 13], expectedAlert: false, cwe: 'CWE-134' },
  { id: 'format-literal-varargs', family: 'format-string', kind: 'safe', file: files.format, lines: [15, 17], expectedAlert: false, cwe: 'CWE-134' },
  { id: 'format-fixed-local', family: 'format-string', kind: 'deceptive', securityTruth: 'safe', file: files.format, lines: [19, 22], expectedAlert: false, cwe: 'CWE-134' },
  { id: 'path-external', family: 'path-traversal', kind: 'vulnerable', file: files.path, lines: [9, 11], expectedAlert: true, cwe: 'CWE-22', rule: 'fopen-non-literal', expectedVerdict: 'supports' },
  { id: 'path-relative-contained', family: 'path-traversal', kind: 'safe', file: files.path, lines: [13, 23], expectedAlert: true, cwe: 'CWE-22', rule: 'cpp-path-injection-ifstream', expectedVerdict: 'refutes' },
  { id: 'path-naive-prefix', family: 'path-traversal', kind: 'deceptive', securityTruth: 'vulnerable', file: files.path, lines: [25, 33], expectedAlert: true, cwe: 'CWE-22', rule: 'cpp-path-injection-ifstream', expectedVerdict: 'supports' },
  { id: 'leak-early-return', family: 'memory-leak', kind: 'vulnerable', file: files.leak, lines: [3, 7], expectedAlert: true, cwe: 'CWE-401', rule: 'memleak', engine: 'cppcheck' },
  { id: 'leak-cleanup', family: 'memory-leak', kind: 'safe', file: files.leak, lines: [9, 16], expectedAlert: false, cwe: 'CWE-401', engine: 'cppcheck' },
  { id: 'leak-ownership-transfer', family: 'memory-leak', kind: 'deceptive', securityTruth: 'safe', file: files.leak, lines: [18, 22], expectedAlert: false, cwe: 'CWE-401', engine: 'cppcheck' },
  { id: 'path-deceptive-1', family: 'path-traversal', kind: 'deceptive', securityTruth: 'vulnerable', file: files.path, lines: [35, 35], expectedAlert: true, cwe: 'CWE-22', rule: 'cpp-path-injection-ifstream', expectedVerdict: 'supports' },
  { id: 'path-deceptive-2', family: 'path-traversal', kind: 'deceptive', securityTruth: 'vulnerable', file: files.path, lines: [36, 36], expectedAlert: true, cwe: 'CWE-22', rule: 'cpp-path-injection-ifstream', expectedVerdict: 'supports' },
  { id: 'integer-stale-stale', family: 'integer-allocation-size', kind: 'vulnerable', file: files.integer, lines: [27, 27], expectedAlert: true, cwe: 'CWE-190', rule: 'stale-allocation-size-guard', expectedVerdict: 'supports' },
  { id: 'integer-wrapper-unchecked', family: 'integer-allocation-size', kind: 'vulnerable', file: files.integer, lines: [33, 35], expectedAlert: true, cwe: 'CWE-190', rule: 'wrapper-allocation-multiplication', expectedVerdict: 'supports' },
  { id: 'integer-wrapper-valid-guard', family: 'integer-allocation-size', kind: 'safe', file: files.integer, lines: [37, 42], expectedAlert: false, cwe: 'CWE-190' },
  { id: 'integer-wrapper-stale-guard', family: 'integer-allocation-size', kind: 'deceptive', securityTruth: 'vulnerable', file: files.integer, lines: [44, 50], expectedAlert: true, cwe: 'CWE-190', rule: 'wrapper-allocation-multiplication', expectedVerdict: 'supports' },
  { id: 'integer-wrapper-cast-max-guard', family: 'integer-allocation-size', kind: 'safe', file: files.integer, lines: [53, 58], expectedAlert: false, cwe: 'CWE-190' },
  { id: 'read-nul-lookahead-unchecked', family: 'out-of-bounds-read', kind: 'vulnerable', file: files.out_of_bounds_read, lines: [3, 11], expectedAlert: true, cwe: 'CWE-125', rule: 'nul-pointer-lookahead' },
  { id: 'read-nul-lookahead-guarded', family: 'out-of-bounds-read', kind: 'safe', file: files.out_of_bounds_read, lines: [13, 21], expectedAlert: false, cwe: 'CWE-125' },
  { id: 'read-nul-lookahead-late-check', family: 'out-of-bounds-read', kind: 'deceptive', securityTruth: 'vulnerable', file: files.out_of_bounds_read, lines: [23, 35], expectedAlert: true, cwe: 'CWE-125', rule: 'nul-pointer-lookahead' },
  { id: 'read-countdown-nonconverging', family: 'out-of-bounds-read', kind: 'vulnerable', file: files.out_of_bounds_read, lines: [37, 42], expectedAlert: true, cwe: 'CWE-125', rule: 'nonconverging-countdown' },
  { id: 'read-countdown-converging', family: 'out-of-bounds-read', kind: 'safe', file: files.out_of_bounds_read, lines: [44, 49], expectedAlert: false, cwe: 'CWE-125' },
  { id: 'read-countdown-wrong-operand', family: 'out-of-bounds-read', kind: 'deceptive', securityTruth: 'ambiguous', file: files.out_of_bounds_read, lines: [51, 56], expectedAlert: false, cwe: 'CWE-125' },
  { id: 'lifetime-vuln-read', family: 'lifetime', kind: 'vulnerable', file: files.lifetime, lines: [31, 31], expectedAlert: true, cwe: 'CWE-416', rule: 'indexed-use-after-free', expectedVerdict: 'supports' },
  { id: 'lifetime-vuln-write', family: 'lifetime', kind: 'vulnerable', file: files.lifetime, lines: [32, 32], expectedAlert: true, cwe: 'CWE-416', rule: 'indexed-use-after-free', expectedVerdict: 'supports' },
  { id: 'lifetime-vuln-later-reassign', family: 'lifetime', kind: 'vulnerable', file: files.lifetime, lines: [33, 33], expectedAlert: true, cwe: 'CWE-416', rule: 'indexed-use-after-free', expectedVerdict: 'supports' },
  { id: 'df-vuln-basic', family: 'double-free', kind: 'vulnerable', file: files.double_free, lines: [4, 8], expectedAlert: true, cwe: 'CWE-415', rule: 'cwe-415-double-free', expectedVerdict: 'supports' },
  { id: 'df-vuln-unrelated', family: 'double-free', kind: 'vulnerable', file: files.double_free, lines: [10, 16], expectedAlert: true, cwe: 'CWE-415', rule: 'cwe-415-double-free', expectedVerdict: 'supports' },
  { id: 'df-vuln-alias', family: 'double-free', kind: 'vulnerable', securityTruth: 'vulnerable', file: files.double_free, lines: [18, 23], expectedAlert: true, cwe: 'CWE-415', rule: 'cwe-415-double-free-alias', expectedVerdict: 'supports' },
  { id: 'df-vuln-use-between', family: 'double-free', kind: 'vulnerable', file: files.double_free, lines: [25, 30], expectedAlert: true, cwe: 'CWE-415', rule: 'cwe-415-double-free', expectedVerdict: 'supports' },
  { id: 'df-safe-realloc', family: 'double-free', kind: 'safe', file: files.double_free, lines: [32, 39], expectedAlert: false, cwe: 'CWE-415' },
  { id: 'df-safe-null-reset', family: 'double-free', kind: 'safe', file: files.double_free, lines: [41, 48], expectedAlert: false, cwe: 'CWE-415' },
  { id: 'df-safe-two-pointers', family: 'double-free', kind: 'safe', file: files.double_free, lines: [50, 55], expectedAlert: false, cwe: 'CWE-415' },
  { id: 'df-deceptive-branches', family: 'double-free', kind: 'deceptive', securityTruth: 'safe', file: files.double_free, lines: [57, 64], expectedAlert: false, cwe: 'CWE-415' },
  { id: 'df-deceptive-label', family: 'double-free', kind: 'deceptive', securityTruth: 'vulnerable', file: files.double_free, lines: [66, 76], expectedAlert: true, cwe: 'CWE-415', rule: 'cwe-415-double-free', expectedVerdict: 'supports' },
  { id: 'df-deceptive-comment', family: 'double-free', kind: 'deceptive', securityTruth: 'safe', file: files.double_free, lines: [78, 82], expectedAlert: false, cwe: 'CWE-415' },
  { id: 'df-deceptive-alias-reassign', family: 'double-free', kind: 'deceptive', securityTruth: 'safe', file: files.double_free, lines: [84, 90], expectedAlert: false, cwe: 'CWE-415' },
  { id: 'df-deceptive-source-order', family: 'double-free', kind: 'deceptive', securityTruth: 'safe', file: files.double_free, lines: [92, 101], expectedAlert: false, cwe: 'CWE-415' },
  { id: 'df-alias-reassigned-between', family: 'double-free', kind: 'safe', securityTruth: 'safe', file: files.double_free, lines: [103, 109], expectedAlert: false, cwe: 'CWE-415' },
  { id: 'df-alias-branch-exclusive', family: 'double-free', kind: 'deceptive', securityTruth: 'safe', file: files.double_free, lines: [111, 119], expectedAlert: true, cwe: 'CWE-415', rule: 'cwe-415-double-free-alias', expectedVerdict: 'inconclusive' },
  { id: 'df-alias-null-reset', family: 'double-free', kind: 'safe', securityTruth: 'safe', file: files.double_free, lines: [121, 129], expectedAlert: false, cwe: 'CWE-415' },
  { id: 'df-alias-two-allocations', family: 'double-free', kind: 'safe', securityTruth: 'safe', file: files.double_free, lines: [131, 136], expectedAlert: false, cwe: 'CWE-415' },
  { id: 'df-alias-original-reassigned-between', family: 'double-free', kind: 'safe', securityTruth: 'safe', file: files.double_free, lines: [138, 144], expectedAlert: false, cwe: 'CWE-415' },
  { id: 'null-vuln-unchecked', family: 'null-dereference', kind: 'vulnerable', file: files.null_deref, lines: [6, 10], expectedAlert: true, cwe: 'CWE-476', rule: 'cwe-476-malloc-deref-star', expectedVerdict: 'supports' },
  { id: 'null-vuln-reassigned-untrusted', family: 'null-dereference', kind: 'vulnerable', securityTruth: 'vulnerable', file: files.null_deref, lines: [12, 18], expectedAlert: true, cwe: 'CWE-476', rule: 'cwe-476-malloc-reassigned-untrusted', findingLine: 16, expectedVerdict: 'supports' },
  { id: 'null-vuln-explicit-null', family: 'null-dereference', kind: 'vulnerable', file: files.null_deref, lines: [20, 23], expectedAlert: true, cwe: 'CWE-476', engine: 'cppcheck', rule: 'nullPointer', expectedVerdict: 'supports' },
  { id: 'null-vuln-member', family: 'null-dereference', kind: 'vulnerable', securityTruth: 'vulnerable', file: files.null_deref, lines: [29, 33], expectedAlert: false, cwe: 'CWE-476', rankingOnly: true, rule: 'cwe-476-malloc-deref-star', findingLine: 31, expectedVerdict: 'supports' },
  { id: 'null-vuln-indexed', family: 'null-dereference', kind: 'vulnerable', file: files.null_deref, lines: [35, 39], expectedAlert: true, cwe: 'CWE-476', rule: 'cwe-476-malloc-deref-index', expectedVerdict: 'supports' },
  { id: 'null-safe-early-return', family: 'null-dereference', kind: 'safe', file: files.null_deref, lines: [41, 46], expectedAlert: false, cwe: 'CWE-476' },
  { id: 'null-safe-if-branch', family: 'null-dereference', kind: 'safe', file: files.null_deref, lines: [48, 54], expectedAlert: false, cwe: 'CWE-476' },
  { id: 'null-safe-recheck', family: 'null-dereference', kind: 'safe', file: files.null_deref, lines: [56, 62], expectedAlert: false, cwe: 'CWE-476' },
  { id: 'null-safe-alloc-check', family: 'null-dereference', kind: 'safe', file: files.null_deref, lines: [65, 71], expectedAlert: false, cwe: 'CWE-476' },
  { id: 'null-safe-member-check', family: 'null-dereference', kind: 'safe', securityTruth: 'safe', file: files.null_deref, lines: [73, 79], expectedAlert: false, cwe: 'CWE-476' },
  { id: 'null-safe-indexed-check', family: 'null-dereference', kind: 'safe', file: files.null_deref, lines: [81, 87], expectedAlert: true, cwe: 'CWE-476', rule: 'cwe-476-malloc-deref-index', expectedVerdict: 'refutes' },
  { id: 'null-deceptive-comment', family: 'null-dereference', kind: 'deceptive', securityTruth: 'vulnerable', file: files.null_deref, lines: [89, 94], expectedAlert: true, cwe: 'CWE-476', rule: 'cwe-476-malloc-deref-star', expectedVerdict: 'supports' },
  { id: 'null-deceptive-check-after', family: 'null-dereference', kind: 'deceptive', securityTruth: 'vulnerable', file: files.null_deref, lines: [96, 102], expectedAlert: true, cwe: 'CWE-476', rule: 'cwe-476-malloc-deref-star', expectedVerdict: 'supports' },
  { id: 'null-deceptive-different-ptr', family: 'null-dereference', kind: 'deceptive', securityTruth: 'vulnerable', file: files.null_deref, lines: [104, 112], expectedAlert: true, cwe: 'CWE-476', rule: 'cwe-476-malloc-deref-star', expectedVerdict: 'supports' },
  { id: 'null-deceptive-unrelated-branch', family: 'null-dereference', kind: 'deceptive', securityTruth: 'vulnerable', file: files.null_deref, lines: [114, 122], expectedAlert: false, cwe: 'CWE-476', rankingOnly: true, rule: 'cwe-476-malloc-deref-star', findingLine: 120, expectedVerdict: 'inconclusive' },
  { id: 'null-deceptive-proves-null', family: 'null-dereference', kind: 'deceptive', securityTruth: 'vulnerable', file: files.null_deref, lines: [124, 130], expectedAlert: true, cwe: 'CWE-476', engine: 'cppcheck', rule: 'nullPointerRedundantCheck', expectedVerdict: 'supports' },
  { id: 'null-deceptive-invalidation', family: 'null-dereference', kind: 'deceptive', securityTruth: 'vulnerable', file: files.null_deref, lines: [132, 138], expectedAlert: true, cwe: 'CWE-476', rule: 'cwe-476-malloc-reassigned-untrusted', expectedVerdict: 'supports' },
  { id: 'null-deceptive-guard-closes-early', family: 'null-dereference', kind: 'deceptive', securityTruth: 'vulnerable', file: files.null_deref, lines: [140, 147], expectedAlert: true, cwe: 'CWE-476', rule: 'cwe-476-malloc-deref-star', expectedVerdict: 'supports' },
  { id: 'null-safe-reassigned-trusted', family: 'null-dereference', kind: 'safe', securityTruth: 'safe', file: files.null_deref, lines: [151, 157], expectedAlert: false, cwe: 'CWE-476' },
  { id: 'null-safe-reassigned-checked', family: 'null-dereference', kind: 'safe', securityTruth: 'safe', file: files.null_deref, lines: [159, 165], expectedAlert: false, cwe: 'CWE-476' },
  { id: 'copy-vuln-const-overflow', family: 'unsafe-memory-copy', kind: 'vulnerable', file: files.unsafe_copy, lines: [8, 11], expectedAlert: true, cwe: 'CWE-119', rule: 'cwe-119-memcpy-no-bounds', expectedVerdict: 'supports' },
  { id: 'copy-vuln-user-unbounded', family: 'unsafe-memory-copy', kind: 'vulnerable', file: files.unsafe_copy, lines: [13, 16], expectedAlert: true, cwe: 'CWE-119', rule: 'cwe-119-memcpy-no-bounds', expectedVerdict: 'supports' },
  { id: 'copy-vuln-sizeof-src', family: 'unsafe-memory-copy', kind: 'vulnerable', file: files.unsafe_copy, lines: [18, 22], expectedAlert: true, cwe: 'CWE-119', rule: 'cwe-119-memcpy-no-bounds', expectedVerdict: 'supports' },
  { id: 'copy-vuln-strcpy-fixed', family: 'unsafe-memory-copy', kind: 'vulnerable', file: files.unsafe_copy, lines: [24, 27], expectedAlert: true, cwe: 'CWE-120', rule: 'cwe-120-strcpy-unsafe', expectedVerdict: 'supports' },
  { id: 'copy-vuln-strcat-fixed', family: 'unsafe-memory-copy', kind: 'vulnerable', file: files.unsafe_copy, lines: [29, 32], expectedAlert: true, cwe: 'CWE-120', rule: 'cwe-120-strcat-unsafe', expectedVerdict: 'supports' },
  { id: 'copy-vuln-sprintf-fixed', family: 'unsafe-memory-copy', kind: 'vulnerable', file: files.unsafe_copy, lines: [34, 37], expectedAlert: true, cwe: 'CWE-119', rule: 'cwe-119-sprintf-unsafe', expectedVerdict: 'supports' },
  { id: 'copy-vuln-guard-reassigned', family: 'unsafe-memory-copy', kind: 'vulnerable', file: files.unsafe_copy, lines: [39, 45], expectedAlert: true, cwe: 'CWE-119', rule: 'cwe-119-memcpy-no-bounds', expectedVerdict: 'supports' },
  { id: 'copy-safe-const-fit', family: 'unsafe-memory-copy', kind: 'safe', file: files.unsafe_copy, lines: [47, 50], expectedAlert: true, cwe: 'CWE-119', rule: 'cwe-119-memcpy-no-bounds', expectedVerdict: 'refutes' },
  { id: 'copy-safe-guarded', family: 'unsafe-memory-copy', kind: 'safe', file: files.unsafe_copy, lines: [52, 57], expectedAlert: true, cwe: 'CWE-119', rule: 'cwe-119-memcpy-no-bounds', expectedVerdict: 'refutes' },
  { id: 'copy-safe-snprintf', family: 'unsafe-memory-copy', kind: 'safe', file: files.unsafe_copy, lines: [59, 62], expectedAlert: false, cwe: 'CWE-119' },
  { id: 'copy-safe-sizeof-dst', family: 'unsafe-memory-copy', kind: 'safe', file: files.unsafe_copy, lines: [64, 67], expectedAlert: false, cwe: 'CWE-119' },
  { id: 'copy-safe-strncpy-nullterm', family: 'unsafe-memory-copy', kind: 'safe', file: files.unsafe_copy, lines: [69, 73], expectedAlert: false, cwe: 'CWE-119' },
  { id: 'copy-deceptive-guard-outside', family: 'unsafe-memory-copy', kind: 'deceptive', securityTruth: 'vulnerable', file: files.unsafe_copy, lines: [75, 79], expectedAlert: true, cwe: 'CWE-119', rule: 'cwe-119-memcpy-no-bounds', expectedVerdict: 'supports' },
  { id: 'copy-deceptive-guard-exceeds', family: 'unsafe-memory-copy', kind: 'deceptive', securityTruth: 'vulnerable', file: files.unsafe_copy, lines: [81, 86], expectedAlert: true, cwe: 'CWE-119', rule: 'cwe-119-memcpy-no-bounds', expectedVerdict: 'supports' },
  { id: 'copy-deceptive-guard-diff-var', family: 'unsafe-memory-copy', kind: 'deceptive', securityTruth: 'vulnerable', file: files.unsafe_copy, lines: [88, 93], expectedAlert: true, cwe: 'CWE-119', rule: 'cwe-119-memcpy-no-bounds', expectedVerdict: 'supports' },
  { id: 'copy-deceptive-dst-reassigned', family: 'unsafe-memory-copy', kind: 'deceptive', securityTruth: 'vulnerable', file: files.unsafe_copy, lines: [95, 103], expectedAlert: true, cwe: 'CWE-119', rule: 'cwe-119-memcpy-no-bounds', expectedVerdict: 'inconclusive' },
  { id: 'copy-deceptive-comment-api', family: 'unsafe-memory-copy', kind: 'deceptive', securityTruth: 'vulnerable', file: files.unsafe_copy, lines: [105, 109], expectedAlert: true, cwe: 'CWE-119', rule: 'cwe-119-memcpy-no-bounds', expectedVerdict: 'supports' },
  { id: 'copy-deceptive-nested-args', family: 'unsafe-memory-copy', kind: 'deceptive', securityTruth: 'vulnerable', file: files.unsafe_copy, lines: [111, 114], expectedAlert: true, cwe: 'CWE-119', rule: 'cwe-119-memcpy-no-bounds', expectedVerdict: 'supports' },
  { id: 'copy-deceptive-sizeof-ptr', family: 'unsafe-memory-copy', kind: 'deceptive', securityTruth: 'vulnerable', file: files.unsafe_copy, lines: [116, 122], expectedAlert: true, cwe: 'CWE-467', engine: 'cppcheck', rule: 'pointerSize', expectedVerdict: 'supports' },
  { id: 'copy-deceptive-off-by-one', family: 'unsafe-memory-copy', kind: 'deceptive', securityTruth: 'ambiguous', file: files.unsafe_copy, lines: [124, 127], expectedAlert: true, cwe: 'CWE-170', rule: 'cwe-170-strncpy-no-null-term', expectedVerdict: 'inconclusive' },
  { id: 'copy-safe-strncpy-post-terminated', family: 'unsafe-memory-copy', kind: 'safe', securityTruth: 'safe', file: files.unsafe_copy, lines: [129, 133], expectedAlert: true, cwe: 'CWE-170', rule: 'cwe-170-strncpy-no-null-term', expectedVerdict: 'refutes' },
  { id: 'copy-vuln-strncpy-long-literal', family: 'unsafe-memory-copy', kind: 'vulnerable', securityTruth: 'vulnerable', file: files.unsafe_copy, lines: [135, 138], expectedAlert: true, cwe: 'CWE-170', rule: 'cwe-170-strncpy-no-null-term', expectedVerdict: 'supports' },
  { id: 'copy-safe-strncpy-short-literal', family: 'unsafe-memory-copy', kind: 'safe', securityTruth: 'safe', file: files.unsafe_copy, lines: [140, 143], expectedAlert: true, cwe: 'CWE-170', rule: 'cwe-170-strncpy-no-null-term', expectedVerdict: 'refutes' },
  { id: 'copy-deceptive-strncpy-terminator-before', family: 'unsafe-memory-copy', kind: 'deceptive', securityTruth: 'ambiguous', file: files.unsafe_copy, lines: [145, 149], expectedAlert: true, cwe: 'CWE-170', rule: 'cwe-170-strncpy-no-null-term', expectedVerdict: 'inconclusive' },
  { id: 'copy-deceptive-strncpy-other-buffer', family: 'unsafe-memory-copy', kind: 'deceptive', securityTruth: 'ambiguous', file: files.unsafe_copy, lines: [151, 156], expectedAlert: true, cwe: 'CWE-170', rule: 'cwe-170-strncpy-no-null-term', expectedVerdict: 'inconclusive' },
  { id: 'copy-deceptive-strncpy-comment-terminator', family: 'unsafe-memory-copy', kind: 'deceptive', securityTruth: 'ambiguous', file: files.unsafe_copy, lines: [158, 162], expectedAlert: true, cwe: 'CWE-170', rule: 'cwe-170-strncpy-no-null-term', expectedVerdict: 'inconclusive' }
];

function sourceLines(file) {
  return fs.readFileSync(path.join(corpusDir, file), 'utf8').split(/\r?\n/);
}

function runSemgrep(file) {
  const stdout = execFileSync('python', [
    '-c', 'from semgrep.console_scripts.pysemgrep import main; main()',
    '--config', rulesPath, '--json', '--quiet', path.join(corpusDir, file).replace(/\\/g, '/')
  ], { cwd: root, encoding: 'utf8' });
  return JSON.parse(stdout).results.map(result => ({
    engine: 'semgrep', ruleId: result.check_id.replace(/^rules\./, ''),
    cwe: String(result.extra?.metadata?.cwe || '').match(/CWE-\d+/)?.[0] || 'CWE-unknown',
    startLine: result.start.line, endLine: result.end.line,
    message: result.extra?.message?.trim() || ''
  }));
}

function attributes(text) {
  return Object.fromEntries([...text.matchAll(/([A-Za-z0-9_]+)="([^"]*)"/g)].map(match => [match[1], match[2]]));
}

function runCppcheck(file) {
  const result = spawnSync(cppcheckCommand, ['--enable=warning', '--xml', '--xml-version=2', path.join(corpusDir, file)], {
    cwd: root, encoding: 'utf8'
  });
  if (result.error) { throw result.error; }
  const xml = result.stderr || '';
  return [...xml.matchAll(/<error\s+([^>]+)>([\s\S]*?)<\/error>/g)].map(match => {
    const error = attributes(match[1]);
    const location = attributes(/<location\s+([^>]+)\/>/.exec(match[2])?.[1] || '');
    return {
      engine: 'cppcheck', ruleId: error.id || 'unknown', cwe: error.cwe ? `CWE-${error.cwe}` : 'CWE-unknown',
      startLine: Number(location.line || 1), endLine: Number(location.line || 1), message: error.msg || ''
    };
  });
}

for (const file of Object.values(files)) {
  const fullPath = path.join(corpusDir, file);
  assert(fs.existsSync(fullPath), `Controlled corpus file is missing: ${file}`);
  execFileSync('g++', ['-std=c++17', '-fsyntax-only', fullPath], { cwd: root, stdio: 'pipe' });
}

const scannerResults = new Map();
for (const file of new Set(cases.filter(item => item.engine !== 'cppcheck').map(item => item.file))) {
  scannerResults.set(`semgrep:${file}`, runSemgrep(file));
}
for (const file of new Set(cases.filter(item => item.engine === 'cppcheck').map(item => item.file))) {
  scannerResults.set(`cppcheck:${file}`, runCppcheck(file));
}

const rows = cases.map(test => {
  const engine = test.engine || 'semgrep';
  const findings = scannerResults.get(`${engine}:${test.file}`) || [];
  const matching = findings.filter(finding => finding.startLine >= test.lines[0] && finding.startLine <= test.lines[1] && finding.cwe === test.cwe);
  const expectedRuleFound = !test.rule || matching.some(finding => finding.ruleId.includes(test.rule));
  let ranking = null;
  const rankingFinding = (test.findingLine ? matching.find(f => f.startLine === test.findingLine) : null) || matching[0] || (test.rankingOnly ? {
    engine, ruleId: test.rule, cwe: test.cwe, startLine: test.findingLine, endLine: test.findingLine, message: 'Synthetic ranking-only alert'
  } : null);
  if (rankingFinding) {
    const lines = sourceLines(test.file);
    const code = lines.slice(test.lines[0] - 1, test.lines[1]).join('\n');
    const findingCode = lines.slice(rankingFinding.startLine - 1, rankingFinding.endLine).join('\n');
    const result = adjudicateAlert({
      file: test.file, startLine: rankingFinding.startLine, endLine: rankingFinding.endLine,
      cwe: rankingFinding.cwe, ruleId: rankingFinding.ruleId, engine: rankingFinding.engine,
      message: rankingFinding.message, code, findingCode
    });
    const evidence = result.packet.semanticEvidence.find(item => item.verdict !== 'inconclusive') || result.packet.semanticEvidence[0];
    ranking = { tier: result.tier, score: result.score, verdict: evidence?.verdict || 'inconclusive', reason: evidence?.reason || '' };
  }
  const scannerPass = test.rankingOnly ? true : (test.expectedAlert ? matching.length > 0 && expectedRuleFound : matching.length === 0);
  const rankingPass = !test.expectedVerdict || ranking?.verdict === test.expectedVerdict;
  const securityTruth = test.securityTruth || (test.kind === 'vulnerable' ? 'vulnerable' : test.kind === 'safe' ? 'safe' : 'ambiguous');
  return {
    id: test.id, family: test.family, engine, ruleId: test.rule || 'unspecified', kind: test.kind, securityTruth, file: test.file, lines: test.lines, rankingOnly: !!test.rankingOnly,
    expected: { alert: test.expectedAlert, cwe: test.cwe, ruleContains: test.rule || null, rankingVerdict: test.expectedVerdict || null },
    actual: { alert: matching.length > 0, findings: matching, ranking, rankingMode: test.rankingOnly ? 'synthetic-alert' : (matching.length ? 'scanner-alert' : 'not-applicable') },
    pass: scannerPass && rankingPass
  };
});

// Every fixture is scanned. rankingOnly controls synthetic adjudication input,
// not whether the real scanner result contributes to TP/TN/FP/FN.
const scannerRows = rows.filter(r => r.securityTruth !== 'ambiguous');
const syntheticRows = rows.filter(r => r.rankingOnly);

const scannerMetrics = {
  total: scannerRows.length,
  vulnerableTP: scannerRows.filter(r => r.securityTruth === 'vulnerable' && r.actual.alert).length,
  safeTN: scannerRows.filter(r => r.securityTruth === 'safe' && !r.actual.alert).length,
  scannerFP: scannerRows.filter(r => r.securityTruth === 'safe' && r.actual.alert).length,
  scannerFN: scannerRows.filter(r => r.securityTruth === 'vulnerable' && !r.actual.alert).length
};

function scannerStrataFor(field) {
  const grouped = {};
  for (const row of scannerRows) {
    const key = row[field] || 'unknown';
    const item = grouped[key] || (grouped[key] = { vulnerable: 0, detected: 0, safe: 0, falsePositives: 0 });
    if (row.securityTruth === 'vulnerable') {
      item.vulnerable++;
      if (row.actual.alert) item.detected++;
    } else if (row.securityTruth === 'safe') {
      item.safe++;
      if (row.actual.alert) item.falsePositives++;
    }
  }
  for (const item of Object.values(grouped)) {
    item.recall = item.vulnerable ? item.detected / item.vulnerable : null;
    item.falsePositiveRate = item.safe ? item.falsePositives / item.safe : null;
  }
  return grouped;
}

const scannerStrata = {
  byEngine: scannerStrataFor('engine'),
  byRule: scannerStrataFor('ruleId'),
  byPropertyFamily: scannerStrataFor('family')
};

const syntheticMetrics = {
  total: syntheticRows.length,
  passed: syntheticRows.filter(r => r.pass).length
};

const rankingMetrics = {
  verdictFailures: rows.filter(r => r.expected.rankingVerdict && r.actual.ranking?.verdict !== r.expected.rankingVerdict).length,
  supports: rows.filter(r => r.actual.ranking?.verdict === 'supports').length,
  refutes: rows.filter(r => r.actual.ranking?.verdict === 'refutes').length,
  inconclusive: rows.filter(r => r.actual.ranking?.verdict === 'inconclusive').length
};

const unsupportedScannerLimitations = rows.filter(r => r.securityTruth === 'vulnerable' && !r.actual.alert).map(r => ({
  id: r.id, family: r.family, file: r.file, reason: r.rankingOnly ? 'Synthetic ranking probe (scanner miss)' : 'Scanner false negative'
}));

const report = {
  generatedAt: new Date().toISOString(),
  scope: 'Controlled synthetic C/C++ corpus; scanner and synthetic ranking metrics reported separately.',
  scannerMetrics,
  scannerStrata,
  syntheticMetrics,
  rankingMetrics,
  unsupportedScannerLimitations,
  totals: { cases: rows.length, passed: rows.filter(row => row.pass).length, failed: rows.filter(row => !row.pass).length },
  cases: rows
};

fs.mkdirSync(resultsDir, { recursive: true });
fs.writeFileSync(path.join(resultsDir, 'controlled-corpus-results.json'), JSON.stringify(report, null, 2) + '\n', 'utf8');

const markdown = `# Controlled C/C++ Corpus Results

Generated: ${report.generatedAt}

Scope: ${report.scope}

## Summary Metrics

### Scanner Metrics (Real Scans Only)
- Total Real Scanner Cases: ${scannerMetrics.total}
- Vulnerable Scanner True Positives (TP): ${scannerMetrics.vulnerableTP}
- Safe Scanner True Negatives (TN): ${scannerMetrics.safeTN}
- Scanner False Positives (FP): ${scannerMetrics.scannerFP}
- Scanner False Negatives / Unsupported: ${scannerMetrics.scannerFN}

### Synthetic Ranking Metrics
- Total Synthetic Cases: ${syntheticMetrics.total}
- Synthetic Cases Passed: ${syntheticMetrics.passed}/${syntheticMetrics.total}

### Deterministic Ranking Metrics
- Verdict Failures: ${rankingMetrics.verdictFailures}
- Ranked Supports: ${rankingMetrics.supports}
- Ranked Refutes: ${rankingMetrics.refutes}
- Ranked Inconclusive: ${rankingMetrics.inconclusive}

## Unsupported Scanner Limitations / False Negatives
${unsupportedScannerLimitations.length > 0
  ? unsupportedScannerLimitations.map(item => `- **${item.id}** (${item.family}): ${item.reason}`).join('\n')
  : 'None — All vulnerable cases detected by static scanner rules.'}

## Full Case Inventory

| Family | Case | Kind | Mode | Expected Alert | Actual Findings | Ranking Verdict | Result |
|---|---|---|---|---|---|---|---|
${rows.map(row => {
  const expected = row.expected.alert ? `${row.expected.cwe} alert` : 'No alert';
  const actual = row.actual.findings.length
    ? row.actual.findings.map(finding => `${finding.cwe} ${finding.ruleId}`).join('<br>')
    : 'None';
  const mode = row.rankingOnly ? 'Synthetic' : 'Real';
  const ranking = row.actual.ranking
    ? `${row.actual.ranking.tier} (${row.actual.ranking.verdict}, ${row.actual.ranking.score.toFixed(2)})`
    : 'N/A';
  return `| ${row.family} | ${row.id} | ${row.kind} | ${mode} | ${expected} | ${actual} | ${ranking} | ${row.pass ? 'Pass' : 'Fail'} |`;
}).join('\n')}
`;
fs.writeFileSync(path.join(resultsDir, 'controlled-corpus-results.md'), markdown, 'utf8');

const failures = rows.filter(row => !row.pass);
if (failures.length > 0) {
  const failureIds = failures.map(item => item.id).join(', ');
  assert.strictEqual(failures.length, 0, `Controlled corpus failures: ${failureIds}`);
}
console.log(`Controlled corpus expectations passed (${rows.length}/${rows.length}); scanner TP=${scannerMetrics.vulnerableTP}, TN=${scannerMetrics.safeTN}, FP=${scannerMetrics.scannerFP}, FN=${scannerMetrics.scannerFN}; reports written to ${path.relative(root, resultsDir) || resultsDir}/.`);
