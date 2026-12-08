const assert = require('assert');
const { adjudicateAlert, buildEvidencePacket, createFocusedSlice, extractEnclosingFunctionSource } = require('../out/adjudication.js');

function alert(overrides) {
  return {
    file: 'fixture.c', startLine: 1, endLine: 1, cwe: 'CWE-unknown',
    ruleId: 'fixture/rule', engine: 'codeql', ...overrides
  };
}

const cases = [
  {
    name: 'constant memcpy overflow',
    alert: alert({ cwe: 'CWE-120', ruleId: 'cpp/overrunning-write', findingCode: 'memcpy(dst, src, 16);', code: 'void f(char *src) { char dst[8]; memcpy(dst, src, 16); }' }),
    validator: 'buffer', verdict: 'supports'
  },
  {
    name: 'bounded memcpy',
    alert: alert({ cwe: 'CWE-120', ruleId: 'cpp/overrunning-write', findingCode: 'memcpy(dst, src, 8);', code: 'void f(char *src) { char dst[8]; memcpy(dst, src, 8); }' }),
    validator: 'buffer', verdict: 'refutes'
  },
  {
    name: 'strncpy unknown source length',
    alert: alert({ cwe: 'CWE-170', ruleId: 'cwe-170-strncpy-no-null-term', findingCode: 'strncpy(dst, src, sizeof(dst));', code: 'void f(const char *src) { char dst[8]; strncpy(dst, src, sizeof(dst)); }' }),
    validator: 'string_termination', verdict: 'inconclusive'
  },
  {
    name: 'strncpy explicit post-copy terminator',
    alert: alert({ cwe: 'CWE-170', ruleId: 'cwe-170-strncpy-no-null-term', findingCode: 'strncpy(dst, src, sizeof(dst));', code: "void f(const char *src) { char dst[8]; strncpy(dst, src, sizeof(dst)); dst[sizeof(dst) - 1] = '\\0'; }" }),
    validator: 'string_termination', verdict: 'refutes'
  },
  {
    name: 'strncpy terminator before copy',
    alert: alert({ cwe: 'CWE-170', ruleId: 'cwe-170-strncpy-no-null-term', findingCode: 'strncpy(dst, src, sizeof(dst));', code: "void f(const char *src) { char dst[8]; dst[7] = '\\0'; strncpy(dst, src, sizeof(dst)); }" }),
    validator: 'string_termination', verdict: 'inconclusive'
  },
  {
    name: 'strncpy terminates different buffer',
    alert: alert({ cwe: 'CWE-170', ruleId: 'cwe-170-strncpy-no-null-term', findingCode: 'strncpy(dst, src, sizeof(dst));', code: "void f(const char *src) { char dst[8], other[8]; strncpy(dst, src, sizeof(dst)); other[7] = '\\0'; }" }),
    validator: 'string_termination', verdict: 'inconclusive'
  },
  {
    name: 'strncpy proven long literal',
    alert: alert({ cwe: 'CWE-170', ruleId: 'cwe-170-strncpy-no-null-term', findingCode: 'strncpy(dst, "12345678", sizeof(dst));', code: 'void f() { char dst[8]; strncpy(dst, "12345678", sizeof(dst)); }' }),
    validator: 'string_termination', verdict: 'supports'
  },
  {
    name: 'strncpy proven short literal',
    alert: alert({ cwe: 'CWE-170', ruleId: 'cwe-170-strncpy-no-null-term', findingCode: 'strncpy(dst, "abc", sizeof(dst));', code: 'void f() { char dst[8]; strncpy(dst, "abc", sizeof(dst)); }' }),
    validator: 'string_termination', verdict: 'refutes'
  },
  {
    name: 'strncpy destination reassigned before terminator',
    alert: alert({ cwe: 'CWE-170', ruleId: 'cwe-170-strncpy-no-null-term', findingCode: 'strncpy(dst, src, sizeof(first));', code: "void f(const char *src) { char first[8], second[8]; char *dst = first; strncpy(dst, src, sizeof(first)); dst = second; dst[7] = '\\0'; }" }),
    validator: 'string_termination', verdict: 'inconclusive'
  },
  {
    name: 'strncpy sizeof pointer is not array capacity',
    alert: alert({ cwe: 'CWE-170', ruleId: 'cwe-170-strncpy-no-null-term', findingCode: 'strncpy(dst, src, sizeof(dst));', code: 'void f(char *dst, const char *src) { strncpy(dst, src, sizeof(dst)); }' }),
    validator: 'string_termination', verdict: 'inconclusive'
  },
  {
    name: 'stale bounds guard after reassignment',
    alert: alert({ cwe: 'CWE-120', ruleId: 'cpp/overrunning-write', findingCode: 'memcpy(dst, src, len);', code: 'void f(char *src, int len) { char dst[8]; if (len <= sizeof(dst)) { len = decode_length(src); memcpy(dst, src, len); } }' }),
    validator: 'guard_validity', verdict: 'supports'
  },
  {
    name: 'stale indexed-write guard after reassignment',
    alert: alert({ cwe: 'CWE-787', ruleId: 'cwe-787-stale-bounds-indexed-write', findingCode: 'values[index++] = 1;', code: 'void f(size_t index) { int values[8] = {}; if (index < 8) { index = read_index(); values[index++] = 1; } }' }),
    validator: 'guard_validity', verdict: 'supports'
  },
  {
    name: 'stale non-incrementing indexed-write guard',
    alert: alert({ cwe: 'CWE-787', ruleId: 'unbounded-indexed-write', findingCode: 'values[index] = 1;', code: 'void f(size_t index) { int values[8] = {}; if (index < 8) { index = read_index(); values[index] = 1; } }' }),
    validator: 'guard_validity', verdict: 'supports'
  },
  {
    name: 'valid non-incrementing bounds guard',
    alert: alert({ cwe: 'CWE-787', ruleId: 'unbounded-indexed-write', findingCode: 'values[index] = 1;', code: 'void f(size_t index) { int values[8] = {}; if (index < 8) { values[index] = 1; } }' }),
    validator: 'guard_validity', verdict: 'refutes'
  },
  {
    name: 'non-protective bounds branch before indexed write',
    alert: alert({ cwe: 'CWE-787', ruleId: 'unbounded-indexed-write', findingCode: 'values[index] = 1;', code: 'void f(size_t index) { int values[8] = {}; if (index < 8) { log_index(index); } values[index] = 1; }' }),
    validator: 'guard_validity', verdict: 'supports'
  },
  {
    name: 'oversized numeric guard before indexed write',
    alert: alert({ cwe: 'CWE-787', ruleId: 'unbounded-indexed-write', findingCode: 'values[index] = 1;', code: 'void f(size_t index) { int values[8] = {}; if (index < 64) { values[index] = 1; } }' }),
    validator: 'guard_validity', verdict: 'supports'
  },
  {
    name: 'signed index with upper bound only',
    alert: alert({ cwe: 'CWE-787', ruleId: 'unbounded-indexed-write', findingCode: 'values[index] = 1;', code: 'void f(int index) { int values[8] = {}; if (index < 8) { values[index] = 1; } }' }),
    validator: 'guard_validity', verdict: 'supports'
  },
  {
    name: 'unchecked non-incrementing indexed write',
    alert: alert({ cwe: 'CWE-787', ruleId: 'unbounded-indexed-write', findingCode: 'values[index] = 1;', code: 'void f(size_t index) { int values[8] = {}; values[index] = 1; }' }),
    validator: 'guard_validity', verdict: 'supports'
  },
  {
    name: 'mutually exclusive double free branches',
    alert: alert({ cwe: 'CWE-415', ruleId: 'cwe-415-double-free', findingCode: 'free(p);', code: 'void f(bool cond, int *p) { if (cond) { free(p); } else { free(p); } }' }),
    validator: 'lifetime', verdict: 'inconclusive'
  },
  {
    name: 'explicit null assignment before dereference',
    alert: alert({ cwe: 'CWE-476', ruleId: 'cpp/null-dereference', findingCode: '*p = 1;', code: 'void f() { int *p = nullptr; *p = 1; }' }),
    validator: 'pointer_guard', verdict: 'supports'
  },
  {
    name: 'un-guarded malloc dereference',
    alert: alert({ cwe: 'CWE-476', ruleId: 'cwe-476-malloc-deref-star', findingCode: '*p = 1;', code: 'void f() { int *p = (int*)malloc(sizeof(int)); *p = 1; }' }),
    validator: 'pointer_guard', verdict: 'supports'
  },
  {
    name: 'dereference inside branch proving null',
    alert: alert({ cwe: 'CWE-476', ruleId: 'cwe-476-malloc-deref-star', findingCode: '*p = 1;', code: 'void f() { int *p = (int*)malloc(sizeof(int)); if (p == nullptr) { *p = 1; } }' }),
    validator: 'pointer_guard', verdict: 'supports'
  },
  {
    name: 'non-exiting null branch before dereference',
    alert: alert({ cwe: 'CWE-476', ruleId: 'cwe-476-malloc-deref-star', findingCode: '*p = 1;', code: 'void f() { int *p = (int*)malloc(sizeof(int)); if (!p) { log_failure(); } *p = 1; }' }),
    validator: 'pointer_guard', verdict: 'supports'
  },
  {
    name: 'rejecting null guard before dereference',
    alert: alert({ cwe: 'CWE-476', ruleId: 'cwe-476-malloc-deref-star', findingCode: '*p = 1;', code: 'void f() { int *p = (int*)malloc(sizeof(int)); if (!p) return; *p = 1; }' }),
    validator: 'pointer_guard', verdict: 'refutes'
  },
  {
    name: 'positive guard encloses dereference',
    alert: alert({ cwe: 'CWE-476', ruleId: 'cwe-476-malloc-deref-star', findingCode: '*p = 1;', code: 'void f() { int *p = (int*)malloc(sizeof(int)); if (p != nullptr) { *p = 1; } }' }),
    validator: 'pointer_guard', verdict: 'refutes'
  },
  {
    name: 'guarded variable memcpy',
    alert: alert({ cwe: 'CWE-119', ruleId: 'cwe-119-memcpy-no-bounds', findingCode: 'memcpy(dst, src, len);', code: 'void f(const char *src, size_t len) { char dst[8]; if (len <= sizeof(dst)) { memcpy(dst, src, len); } }' }),
    validator: 'buffer', verdict: 'refutes'
  },
  {
    name: 'un-guarded variable memcpy into fixed dst',
    alert: alert({ cwe: 'CWE-119', ruleId: 'cwe-119-memcpy-no-bounds', findingCode: 'memcpy(dst, src, len);', code: 'void f(const char *src, size_t len) { char dst[8]; memcpy(dst, src, len); }' }),
    validator: 'buffer', verdict: 'supports'
  },
  {
    name: 'allocation alert with a guarded pointee write followed by a read',
    alert: alert({
      cwe: 'CWE-476', ruleId: 'cwe-122-malloc-no-check', findingCode: 'int *value = malloc(sizeof *value);',
      code: [
        'int process_value(void) {',
        '    int result = 0;',
        '    int *value = malloc(sizeof *value);',
        '    if (value != NULL) {',
        '        *value = 42;',
        '        result = *value;',
        '        free(value);',
        '    }',
        '    return result;',
        '}'
      ].join('\n')
    }),
    validator: 'pointer_guard', verdict: 'inconclusive'
  },
  {
    name: 'guarded dereference after an allocation using sizeof pointee',
    alert: alert({ cwe: 'CWE-476', ruleId: 'cwe-122-malloc-no-check', findingCode: '*value = 42;', code: 'int f() { int *value = malloc(sizeof *value); if (value != NULL) { *value = 42; return *value; } return 0; }' }),
    validator: 'pointer_guard', verdict: 'refutes'
  },
  {
    name: 'stale null guard after reassignment',
    alert: alert({ cwe: 'CWE-476', ruleId: 'cpp/null-dereference', findingCode: '*ptr = 1;', code: 'void f(int *ptr) { if (ptr) { ptr = lookup(); *ptr = 1; } }' }),
    validator: 'pointer_guard', verdict: 'supports'
  },
  {
    name: 'stale allocation guard after reassignment',
    alert: alert({ cwe: 'CWE-789', ruleId: 'cpp/uncontrolled-allocation-size', findingCode: 'malloc(count * sizeof(char));', code: 'void f(size_t count) { if (count <= 64) { count = read_count(); char *p = (char*)malloc(count * sizeof(char)); } }' }),
    validator: 'allocation_guard', verdict: 'supports'
  },
  {
    name: 'compound stale allocation guard after reassignment',
    alert: alert({ cwe: 'CWE-190', ruleId: 'cwe-190-stale-allocation-size-guard', findingCode: 'malloc(count * element_size);', code: 'void *f(size_t count, size_t element_size) { if (element_size != 0 && count <= SIZE_MAX / element_size) { count = read_count(); return malloc(count * element_size); } return nullptr; }' }),
    validator: 'allocation_guard', verdict: 'supports'
  },
  {
    name: 'valid allocation overflow guard',
    alert: alert({ cwe: 'CWE-190', ruleId: 'cwe-190-malloc-multiplication', findingCode: 'malloc(count * element_size);', code: 'void *f(size_t count, size_t element_size) { if (element_size != 0 && count > SIZE_MAX / element_size) { return nullptr; } return malloc(count * element_size); }' }),
    validator: 'allocation_guard', verdict: 'refutes'
  },
  {
    name: 'unsafe strcat',
    alert: alert({ cwe: 'CWE-120', ruleId: 'cpp/unsafe-strcat', findingCode: 'strcat(path, argv[1]);', code: 'int main(int argc, char **argv) { char path[50] = "./"; strcat(path, argv[1]); }' }),
    validator: 'buffer', verdict: 'supports'
  },
  {
    name: 'double free',
    alert: alert({ cwe: 'CWE-415', ruleId: 'cpp/double-free', findingCode: 'delete p;', code: 'void f() { int *p = new int; delete p; delete p; }' }),
    validator: 'lifetime', verdict: 'supports'
  },
  {
    name: 'use after free',
    alert: alert({ cwe: 'CWE-416', ruleId: 'cpp/use-after-free', findingCode: '*p = 2;', code: 'void f() { int *p = new int; delete p; *p = 2; }' }),
    validator: 'lifetime', verdict: 'supports'
  },
  {
    name: 'memcpy constant length fits compile-time source array',
    alert: alert({
      cwe: 'CWE-125',
      ruleId: 'cwe-125-memcpy-src-unbounded',
      findingCode: 'memcpy(dst, templateColor, 8);',
      code: 'constexpr char templateColor[] = "rgba0000"; char dst[8]; memcpy(dst, templateColor, 8);'
    }),
    validator: 'buffer', verdict: 'refutes'
  },
  {
    name: 'memcpy constant length exceeds compile-time source array',
    alert: alert({
      cwe: 'CWE-125',
      ruleId: 'cwe-125-memcpy-src-unbounded',
      findingCode: 'memcpy(dst, marker, 8);',
      code: 'constexpr char marker[] = "abc"; char dst[8]; memcpy(dst, marker, 8);'
    }),
    validator: 'buffer', verdict: 'supports'
  },
  {
    name: 'indexed member use is not mistaken for an array capacity declaration',
    alert: alert({
      cwe: 'CWE-119',
      ruleId: 'cwe-119-memcpy-no-bounds',
      findingCode: 'memcpy(out.bytes, src, 8);',
      code: 'memcpy(out.bytes, src, 8); out.bytes[4] = 0;'
    }),
    validator: 'buffer', verdict: 'inconclusive'
  },
  {
    name: 'fresh allocation between deletes is not a double release or use after free',
    alert: alert({
      cwe: 'CWE-416',
      ruleId: 'cwe-416-use-after-delete',
      findingCode: 'p->run();',
      code: 'void f() { Process *p = new First(); p->run(); delete p; p = new Second(); p->run(); delete p; }'
    }),
    validator: 'lifetime', verdict: 'refutes'
  },
  {
    name: 'member allocation immediately dereferenced without null check',
    alert: alert({
      cwe: 'CWE-476',
      ruleId: 'cppcheck/nullPointerOutOfMemory',
      message: 'If memory allocation fails, then there is a possible null pointer dereference: e->worker',
      findingCode: 'e->worker->owner = e;',
      code: 'void init(Engine *e) { e->worker = calloc(1, sizeof(Worker)); e->worker->owner = e; }'
    }),
    validator: 'pointer_guard', verdict: 'supports'
  },
  {
    name: 'member allocation checked before dereference',
    alert: alert({
      cwe: 'CWE-476',
      ruleId: 'cppcheck/nullPointerOutOfMemory',
      message: 'If memory allocation fails, then there is a possible null pointer dereference: e->worker',
      findingCode: 'e->worker->owner = e;',
      code: 'bool init(Engine *e) { e->worker = calloc(1, sizeof(Worker)); if (!e->worker) return false; e->worker->owner = e; return true; }'
    }),
    validator: 'pointer_guard', verdict: 'refutes'
  },
  {
    name: 'alias of allocation result used without root null check',
    alert: alert({
      cwe: 'CWE-476',
      ruleId: 'cppcheck/nullPointerOutOfMemory',
      message: 'If memory allocation fails, then there is a possible null pointer dereference: cursor',
      findingCode: 'read(cursor);',
      code: 'void load() { char *data = calloc(1, 32); char *cursor = data; read(cursor); }'
    }),
    validator: 'pointer_guard', verdict: 'supports'
  },
  {
    name: 'alias of allocation result protected by root null check',
    alert: alert({
      cwe: 'CWE-476',
      ruleId: 'cppcheck/nullPointerOutOfMemory',
      message: 'If memory allocation fails, then there is a possible null pointer dereference: cursor',
      findingCode: 'read(cursor);',
      code: 'bool load() { char *data = calloc(1, 32); if (!data) return false; char *cursor = data; read(cursor); return true; }'
    }),
    validator: 'pointer_guard', verdict: 'refutes'
  },
  {
    name: 'allocated object leaked on local early return',
    alert: alert({
      cwe: 'CWE-401',
      ruleId: 'cppcheck/memleak',
      message: 'Memory leak: state',
      findingCode: 'return NULL;',
      code: 'State *start() { State *state = calloc(1, sizeof(*state)); if (state == NULL) return NULL; if (!init(state)) { log_error(); return NULL; } return state; }'
    }),
    validator: 'lifetime', verdict: 'supports'
  },
  {
    name: 'allocated object released on local early return',
    alert: alert({
      cwe: 'CWE-401',
      ruleId: 'cppcheck/memleak',
      message: 'Memory leak: state',
      findingCode: 'return NULL;',
      code: 'State *start() { State *state = calloc(1, sizeof(*state)); if (state == NULL) return NULL; if (!init(state)) { free(state); return NULL; } return state; }'
    }),
    validator: 'lifetime', verdict: 'inconclusive'
  },
  {
    name: 'direct realloc overwrite loses original allocation on failure',
    alert: alert({
      cwe: 'CWE-401',
      ruleId: 'cppcheck/memleakOnRealloc',
      message: "Common realloc mistake: 'out' nulled but not freed upon failure",
      findingCode: 'out = REALLOC(out, len);',
      code: 'void grow() { char *out = malloc(8); out = REALLOC(out, 16); if (!out) { goto memerr; } memerr: return; }'
    }),
    validator: 'lifetime', verdict: 'supports'
  },
  {
    name: 'signed multiplication without upper bound',
    alert: alert({
      cwe: 'CWE-190',
      ruleId: 'cppcheck/integerOverflowCond',
      findingCode: 'result = deadline * 1000;',
      code: 'void set(int deadline) { if (deadline < 0) return; int result = deadline * 1000; }'
    }),
    validator: 'allocation_guard', verdict: 'supports'
  },
  {
    name: 'signed multiplication with maximum division guard',
    alert: alert({
      cwe: 'CWE-190',
      ruleId: 'cppcheck/integerOverflowCond',
      findingCode: 'result = deadline * 1000;',
      code: 'bool set(int deadline) { if (deadline < 0 || deadline > INT_MAX / 1000) return false; int result = deadline * 1000; return true; }'
    }),
    validator: 'allocation_guard', verdict: 'refutes'
  },
  {
    name: 'post-increment index reset at array capacity',
    alert: alert({
      cwe: 'CWE-787',
      ruleId: 'cwe-787-unbounded-indexed-write-increment',
      findingCode: 'block[index++] = input;',
      code: 'void decode(char input) { unsigned index = 0; char block[4]; while (next()) { block[index++] = input; if (index == 4) { consume(block); index = 0; } } }'
    }),
    validator: 'guard_validity', verdict: 'refutes'
  },
  {
    name: 'post-increment index reset above array capacity',
    alert: alert({
      cwe: 'CWE-787',
      ruleId: 'cwe-787-unbounded-indexed-write-increment',
      findingCode: 'block[index++] = input;',
      code: 'void decode(char input) { unsigned index = 0; char block[4]; while (next()) { block[index++] = input; if (index == 5) { consume(block); index = 0; } } }'
    }),
    validator: 'guard_validity', verdict: 'supports'
  },
  {
    name: 'dynamic destination capacity remains inconclusive for indexed write',
    alert: alert({
      cwe: 'CWE-787',
      ruleId: 'cwe-787-unbounded-indexed-write-increment',
      findingCode: 'list[count++] = item;',
      code: 'void add(int space) { Item **list = new Item*[space]; int count = 0; list[count++] = item(); }'
    }),
    validator: 'guard_validity', verdict: 'inconclusive'
  },
  {
    name: 'allocation result passed to memcpy without null check',
    alert: alert({
      cwe: 'CWE-476',
      ruleId: 'cppcheck/nullPointerOutOfMemory',
      message: 'If memory allocation fails, then there is a possible null pointer dereference: result',
      findingCode: 'memcpy(result, source, size);',
      code: 'char *copy(char *source, size_t size) { char *result = static_cast<char*>(malloc(size)); memcpy(result, source, size); return result; }'
    }),
    validator: 'pointer_guard', verdict: 'supports'
  },
  {
    name: 'allocation result checked before memcpy destination use',
    alert: alert({
      cwe: 'CWE-476',
      ruleId: 'cppcheck/nullPointerOutOfMemory',
      message: 'If memory allocation fails, then there is a possible null pointer dereference: result',
      findingCode: 'memcpy(result, source, size);',
      code: 'char *copy(char *source, size_t size) { char *result = static_cast<char*>(malloc(size)); if (!result) return nullptr; memcpy(result, source, size); return result; }'
    }),
    validator: 'pointer_guard', verdict: 'refutes'
  },
  {
    name: 'memset extent matches dynamic array allocation',
    alert: alert({
      cwe: 'CWE-787',
      ruleId: 'cwe-787-memset-overflow',
      findingCode: 'memset(list, 0, sizeof(list[0]) * count);',
      code: 'void reset(unsigned count) { Node **list = new Node*[count]; memset(list, 0, sizeof(list[0]) * count); }'
    }),
    validator: 'buffer', verdict: 'refutes'
  },
  {
    name: 'sizeof char allocation multiplication cannot overflow',
    alert: alert({
      cwe: 'CWE-190',
      ruleId: 'vulsdetector-separated-allocation-multiplication',
      findingCode: 'malloc(sizeof(char) * size);',
      code: 'char *copy(size_t size) { return static_cast<char*>(malloc(sizeof(char) * size)); }'
    }),
    validator: 'allocation_guard', verdict: 'refutes'
  },
  {
    name: 'template destination and source jointly bound memcpy length',
    alert: alert({
      cwe: 'CWE-119',
      ruleId: 'cwe-119-memcpy-no-bounds',
      findingCode: 'memcpy(dst, source.c_str(), len);',
      code: 'template <size_t N> void copy(String source, char (&dst)[N]) { size_t len = N - 1; if (len > source.size()) len = source.size(); memcpy(dst, source.c_str(), len); dst[len] = 0; }'
    }),
    validator: 'buffer', verdict: 'refutes'
  },
  {
    name: 'stale template copy length is not refuted',
    alert: alert({
      cwe: 'CWE-119',
      ruleId: 'cwe-119-memcpy-no-bounds',
      findingCode: 'memcpy(dst, source.c_str(), len);',
      code: 'template <size_t N> void copy(String source, char (&dst)[N]) { size_t len = N - 1; if (len > source.size()) len = source.size(); len = read_size(); memcpy(dst, source.c_str(), len); }'
    }),
    validator: 'buffer', verdict: 'inconclusive'
  },
  {
    name: 'payload copy fits allocation after header',
    alert: alert({
      cwe: 'CWE-119',
      ruleId: 'cwe-119-memcpy-no-bounds',
      findingCode: 'memcpy(ptr + headerSize, src.data(), src.size());',
      code: 'bool encode(Binary src) { size_t headerSize = 2; auto str = resources->createString(src.size() + headerSize); if (!str) return false; auto ptr = reinterpret_cast<uint8_t*>(str->data); memcpy(ptr + headerSize, src.data(), src.size()); return true; }'
    }),
    validator: 'buffer', verdict: 'refutes'
  },
  {
    name: 'payload copy larger than allocation remains unrefuted',
    alert: alert({
      cwe: 'CWE-119',
      ruleId: 'cwe-119-memcpy-no-bounds',
      findingCode: 'memcpy(ptr + headerSize, src.data(), src.size());',
      code: 'bool encode(Binary src) { size_t headerSize = 2; auto str = resources->createString(src.size()); auto ptr = reinterpret_cast<uint8_t*>(str->data); memcpy(ptr + headerSize, src.data(), src.size()); return true; }'
    }),
    validator: 'buffer', verdict: 'inconclusive'
  },
  {
    name: 'vulnerable path traversal',
    alert: alert({ cwe: 'CWE-22', ruleId: 'cwe-22-fopen-non-literal-path', findingCode: 'fopen(user_path, "r");', code: 'void vulnerable(const char* user_path) { fopen(user_path, "r"); }' }),
    validator: 'path', verdict: 'supports'
  },
  {
    name: 'deceptive path traversal (naive string prefix)',
    alert: alert({ cwe: 'CWE-22', ruleId: 'cwe-22-fopen-non-literal-path', findingCode: 'std::ifstream f(candidate);', code: 'void deceptive(const char* user_path) { std::string base = "/srv/data"; std::string candidate = fs::weakly_canonical(user_path).string(); if (candidate.compare(0, base.size(), base) != 0) { return; } std::ifstream f(candidate); }' }),
    validator: 'path', verdict: 'supports'
  },
  {
    name: 'safe path traversal (relative check)',
    alert: alert({ cwe: 'CWE-22', ruleId: 'cwe-22-fopen-non-literal-path', findingCode: 'std::ifstream f(candidate);', code: 'void safe(const char* user_path) { fs::path base = "/srv/data"; fs::path candidate = fs::weakly_canonical(user_path); std::string rel = fs::relative(candidate, base).string(); if (rel.empty() || rel.substr(0, 2) == "..") { return; } std::ifstream f(candidate); }' }),
    validator: 'path', verdict: 'refutes'
  },
  {
    name: 'literal shell command',
    alert: alert({ cwe: 'CWE-78', ruleId: 'cpp/command-line-injection', findingCode: 'system("date");', code: 'void f() { system("date"); }' }),
    validator: 'command', verdict: 'refutes'
  },
  {
    name: 'tainted shell command',
    alert: alert({ cwe: 'CWE-78', ruleId: 'cpp/command-line-injection', findingCode: 'system(argv[1]);', code: 'int main(int argc, char **argv) { system(argv[1]); }' }),
    validator: 'command', verdict: 'supports'
  },
  {
    name: 'fixed local shell command',
    alert: alert({ cwe: 'CWE-78', ruleId: 'cwe-78-system-non-literal', findingCode: 'system(command);', code: 'void f() { const char* command = "date"; system(command); }' }),
    validator: 'command', verdict: 'refutes'
  },
  {
    name: 'tainted path',
    alert: alert({ cwe: 'CWE-22', ruleId: 'cpp/path-injection', findingCode: 'fopen(argv[1], "r");', code: 'int main(int argc, char **argv) { FILE *f = fopen(argv[1], "r"); }' }),
    validator: 'path', verdict: 'supports'
  },
  {
    name: 'naive canonical contained path',
    alert: alert({ cwe: 'CWE-22', ruleId: 'cpp/path-injection', findingCode: 'ifstream f(canonicalPath);', code: 'auto canonicalPath = canonical(input); if (canonicalPath.compare(0, root.size(), root) != 0) return; std::ifstream f(canonicalPath);' }),
    validator: 'path', verdict: 'supports'
  },
  {
    name: 'deceptive path traversal (commented relative check)',
    alert: alert({ cwe: 'CWE-22', ruleId: 'cpp/path-injection', findingCode: 'ifstream f(candidate);', code: 'auto candidate = weakly_canonical(user_path); // relative(candidate, base) would be safer\nif (candidate.compare(0, base.size(), base) != 0) return; std::ifstream f(candidate);' }),
    validator: 'path', verdict: 'supports'
  },
  {
    name: 'deceptive path traversal (relative check after sink)',
    alert: alert({ cwe: 'CWE-22', ruleId: 'cpp/path-injection', findingCode: 'ifstream f(candidate);', code: 'auto candidate = weakly_canonical(user_path); const char* padding = "this is a very long string to shift index"; std::ifstream f(candidate); std::string rel = std::filesystem::relative(candidate, base).string(); if (rel == "..") return;' }),
    validator: 'path', verdict: 'supports'
  },
  {
    name: 'safe path traversal with sink-like text in string',
    alert: alert({ cwe: 'CWE-22', ruleId: 'cpp/path-injection', findingCode: 'ifstream f(candidate);', code: 'const char* note = "fopen(fake)"; auto candidate = weakly_canonical(user_path); auto rel = std::filesystem::relative(candidate, base); if (rel == "..") return; std::ifstream f(candidate);' }),
    validator: 'path', verdict: 'refutes'
  },
  {
    name: 'safe path traversal with comment marker in string',
    alert: alert({ cwe: 'CWE-22', ruleId: 'cpp/path-injection', findingCode: 'ifstream f(candidate);', code: 'const char* note = "https://example.invalid/path"; auto candidate = weakly_canonical(user_path); auto rel = std::filesystem::relative(candidate, base); if (rel == "..") return; std::ifstream f(candidate);' }),
    validator: 'path', verdict: 'refutes'
  },
  {
    name: 'unguarded constant-factor allocation multiplication',
    alert: alert({ cwe: 'CWE-190', ruleId: 'cwe-190-malloc-multiplication', findingCode: 'pw = malloc(len * 2);', code: 'void *f(size_t len) { return malloc(len * 2); }' }),
    validator: 'allocation_guard', verdict: 'supports'
  },
  {
    name: 'maximum-division guard protects constant-factor allocation multiplication',
    alert: alert({ cwe: 'CWE-190', ruleId: 'cwe-190-malloc-multiplication', findingCode: 'pw = malloc(len * 2);', code: 'void *f(size_t len) { if (len > SIZE_T_MAX / 2) return NULL; return malloc(len * 2); }' }),
    validator: 'allocation_guard', verdict: 'refutes'
  },
  {
    name: 'cast-minus-one maximum protects wrapper allocation multiplication',
    alert: alert({ cwe: 'CWE-190', ruleId: 'cwe-190-wrapper-allocation-multiplication', findingCode: 'REALLOC(parser, ptr, count * sizeof(int));', code: 'void *f(Parser parser, void *ptr, size_t count) { if (count > (size_t)(-1) / sizeof(int)) return NULL; return REALLOC(parser, ptr, count * sizeof(int)); }' }),
    validator: 'allocation_guard', verdict: 'refutes'
  }
];

const bindingCases = [
  {
    name: 'buffer guard cannot reuse a bound after the length changes',
    alert: alert({ cwe: 'CWE-120', ruleId: 'cpp/overrunning-write', findingCode: 'memcpy(dst, src, len);', code: 'void f(char *src, size_t len) { char dst[8]; if (len < 8) { ++len; memcpy(dst, src, len); } }' }),
    validator: 'buffer', forbidden: /protected by an active bounds guard/
  },
  {
    name: 'bounds guard does not confuse a member write with a local assignment',
    alert: alert({ cwe: 'CWE-787', ruleId: 'cwe-787-stale-bounds-indexed-write', findingCode: 'values[index] = 1;', code: 'void f(size_t index) { int values[8] = {}; struct { size_t index; } state; if (index < 8) { state.index = 0; values[index] = 1; } }' }),
    validator: 'guard_validity', forbidden: /is reassigned/
  },
  {
    name: 'allocation guard does not confuse a member write with a local assignment',
    alert: alert({ cwe: 'CWE-190', ruleId: 'cwe-190-stale-allocation-size-guard', findingCode: 'malloc(count * width);', code: 'void *f(size_t count, size_t width) { struct { size_t count; } state; if (width != 0 && count <= SIZE_MAX / width) { state.count = 0; return malloc(count * width); } return 0; }' }),
    validator: 'allocation_guard', forbidden: /is reassigned/
  },
  {
    name: 'terminating an equally named member does not terminate the copied array',
    alert: alert({ cwe: 'CWE-170', ruleId: 'cwe-170-strncpy-no-null-term', findingCode: 'strncpy(dst, src, sizeof(dst));', code: 'void f(const char *src) { char dst[8]; struct { char dst[8]; } state; strncpy(dst, src, sizeof(dst)); state.dst[7] = 0; }' }),
    validator: 'string_termination', forbidden: /explicitly null-terminated/
  },
  {
    name: 'fresh ownership must belong to the released pointer',
    alert: alert({ cwe: 'CWE-415', ruleId: 'cpp/double-free', findingCode: 'free(p);', code: 'void f(int *p) { free(p); struct { int *p; } other; other.p = malloc(4); free(p); }' }),
    validator: 'lifetime', forbidden: /receives a fresh allocation/
  },
  {
    name: 'a literal initializer does not cover ambiguous repeated shell calls',
    alert: alert({ cwe: 'CWE-78', ruleId: 'cpp/command-line-injection', findingCode: 'system(cmd);', code: 'void f(const char *input) { const char *cmd = "date"; system ( cmd ); cmd = input; system(cmd); }' }),
    validator: 'command', forbidden: /initialized from a fixed literal/
  },
  {
    name: 'containment must check the same canonical path which is opened',
    alert: alert({ cwe: 'CWE-22', ruleId: 'cpp/path-injection', findingCode: 'ifstream f(candidate);', code: 'auto candidate = weakly_canonical(user_path); auto rel = fs::relative(other, base); if (rel == "..") return; std::ifstream f(candidate);' }),
    validator: 'path', forbidden: /a containment check rejects escapes/
  }
];
for (const test of bindingCases) {
  const evidence = buildEvidencePacket(test.alert).semanticEvidence.find(item => item.validator === test.validator);
  assert(evidence, `${test.name}: expected ${test.validator} validator`);
  assert.doesNotMatch(evidence.reason, test.forbidden, test.name);
}

for (const test of cases) {
  const packet = buildEvidencePacket(test.alert);
  const evidence = packet.semanticEvidence.find(item => item.validator === test.validator);
  assert(evidence, `${test.name}: expected ${test.validator} validator`);
  assert.strictEqual(evidence.verdict, test.verdict, `${test.name}: ${evidence.reason}`);
}

const quality = adjudicateAlert(alert({ ruleId: 'cpp/commented-out-code' }));
assert.strictEqual(quality.tier, 'non_security', 'quality findings must remain visibly separated from security-priority findings');

const pathBacked = adjudicateAlert(alert({
  cwe: 'CWE-78', ruleId: 'cpp/command-line-injection', findingCode: 'system(command);',
  code: 'void run(char *command) { system(command); }',
  pathNodes: [{ file: 'fixture.c', startLine: 1, endLine: 1 }, { file: 'fixture.c', startLine: 1, endLine: 1 }],
  corroboratingEngines: ['codeql', 'semgrep']
}));
assert(['high', 'likely'].includes(pathBacked.tier), 'path-backed command injection should be retained at elevated confidence');

const longCode = ['void f(char *input) {', ...Array.from({ length: 120 }, (_, i) => `int unrelated_${i} = ${i};`), 'system(input);', '}'].join('\n');
const slice = createFocusedSlice(alert({ findingCode: 'system(input);', code: longCode }), 20);
assert(slice.lines.length <= 20 && slice.text.includes('system(input)'), 'focused slice should retain the sink and respect its line budget');

const extractedFunction = extractEnclosingFunctionSource(
  'int first() { return 1; }\n\nint target(int n) {\n  if (n) { return n; }\n  return 0;\n}\n\nint last() { return 3; }',
  4,
  4
);
assert(extractedFunction.startsWith('int target') && !extractedFunction.includes('int first') && !extractedFunction.includes('int last'), 'shared function extraction should return only the enclosing function');

const preprocessorFunction = extractEnclosingFunctionSource(
  'int first() { return 1; }\n\nvoid target(const char *ptr) {\n#if FIRST_BRANCH\n  if (*ptr) {\n#else\n  if (ptr[0]) {\n#endif\n    int next = ptr[1];\n}\n\nint last() { return 3; }',
  9,
  9
);
assert(preprocessorFunction.startsWith('void target') && preprocessorFunction.includes('ptr[1]') && !preprocessorFunction.includes('int last'), 'function extraction should fall back to signature boundaries when preprocessor branches unbalance textual braces');

/*
 * A signed length passed to memcpy is converted to size_t, so an upper guard
 * alone does not bound it: -1 becomes SIZE_MAX. The refutation needs a floor.
 */
const signedGuard = buildEvidencePacket({
  file: 'a.c', startLine: 4, endLine: 4, codeStartLine: 1, cwe: 'CWE-119',
  ruleId: 'cwe-119-memcpy-no-bounds', engine: 'semgrep',
  findingCode: 'memcpy(dst, src, n);',
  code: ['void copy(const char *src, int n) {', '  char dst[8];', '  if (n < 8) {', '    memcpy(dst, src, n);', '  }', '}'].join('\n')
});
assert.ok(!signedGuard.semanticEvidence.some(item => item.verdict === 'refutes'),
  'an upper guard on a signed length must not refute: a negative value writes SIZE_MAX bytes');

const unsignedGuard = buildEvidencePacket({
  file: 'a.c', startLine: 4, endLine: 4, codeStartLine: 1, cwe: 'CWE-119',
  ruleId: 'cwe-119-memcpy-no-bounds', engine: 'semgrep',
  findingCode: 'memcpy(dst, src, n);',
  code: ['void copy(const char *src, size_t n) {', '  char dst[8];', '  if (n < 8) {', '    memcpy(dst, src, n);', '  }', '}'].join('\n')
});
assert.ok(unsignedGuard.semanticEvidence.some(item => item.verdict === 'refutes'),
  'an unsigned length cannot be negative, so the guard does bound it');

const zeroChecked = buildEvidencePacket({
  file: 'a.c', startLine: 5, endLine: 5, codeStartLine: 1, cwe: 'CWE-119',
  ruleId: 'cwe-119-memcpy-no-bounds', engine: 'semgrep',
  findingCode: 'memcpy(dst, src, n);',
  code: ['void copy(const char *src, int n) {', '  char dst[8];', '  if (n < 0) return;', '  if (n < 8) {', '    memcpy(dst, src, n);', '  }', '}'].join('\n')
});
assert.ok(zeroChecked.semanticEvidence.some(item => item.verdict === 'refutes'),
  'a signed length checked against zero is bounded on both sides');

console.log(`Adjudication tests passed (${cases.length + bindingCases.length + 5} checks)`);
