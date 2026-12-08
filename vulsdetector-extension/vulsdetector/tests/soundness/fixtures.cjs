/**
 * Base cases for the adversarial mutation audit.
 *
 * Each fixture is a program the analyzer *correctly* refutes — it really is
 * safe, and the refutation really is justified. The audit then changes exactly
 * one property the analyzer might be ignoring and requires the refutation to
 * disappear. A base that stops refuting is a recall regression; a mutant that
 * still refutes is an unsafe refutation, which is the thing this suite exists
 * to find.
 *
 * The `hooks` on each fixture are the anchors the operators edit. An operator
 * whose anchor is absent reports `not-applicable` rather than silently passing,
 * so the matrix distinguishes "tested and held" from "never tested".
 */

/** @typedef {{
 *   id: string,
 *   surface: 'adjudication' | 'contract',
 *   analyzer: string,
 *   alert: object,
 *   hooks: object
 * }} Fixture */

const alertDefaults = { file: 'fixture.c', startLine: 1, endLine: 1, engine: 'codeql' };

/** @type {Fixture[]} */
const fixtures = [
    // ---------------------------------------------------------------- buffer
    {
        id: 'buffer-constant-index-in-bounds',
        surface: 'adjudication',
        analyzer: 'buffer/indexed-access',
        alert: {
            ...alertDefaults, cwe: 'CWE-787', ruleId: 'unbounded-indexed-write',
            findingCode: 'values[2] = 1;',
            code: 'void f(void) { int values[8]; values[2] = 1; }'
        },
        hooks: { arrayDecl: 'int values[8];', sink: 'values[2] = 1;', destination: 'values' }
    },
    {
        id: 'buffer-dominating-index-guards',
        surface: 'adjudication',
        analyzer: 'buffer/indexed-access',
        alert: {
            ...alertDefaults, cwe: 'CWE-787', ruleId: 'unbounded-indexed-write',
            findingCode: 'values[i] = 1;',
            code: 'void f(int i) { int values[8]; if (i >= 0 && i < 8) { values[i] = 1; } }'
        },
        hooks: {
            arrayDecl: 'int values[8];', sink: 'values[i] = 1;', destination: 'values',
            guard: 'if (i >= 0 && i < 8) {', lengthVar: 'i'
        }
    },
    {
        id: 'buffer-constant-memset-fits',
        surface: 'adjudication',
        analyzer: 'buffer/constant-extent',
        alert: {
            ...alertDefaults, cwe: 'CWE-787', ruleId: 'cwe-787-memset-overflow',
            findingCode: "memset(dst, 'A', 7);",
            code: "void f(void) { char dst[8]; memset(dst, 'A', 7); }"
        },
        hooks: {
            arrayDecl: 'char dst[8];', sink: "memset(dst, 'A', 7);", destination: 'dst',
            constantLength: "memset(dst, 'A', 7)"
        }
    },
    {
        id: 'buffer-constant-memcpy-fits-destination',
        surface: 'adjudication',
        analyzer: 'buffer/constant-extent',
        alert: {
            ...alertDefaults, cwe: 'CWE-120', ruleId: 'cpp/overrunning-write',
            findingCode: 'memcpy(dst, src, 8);',
            code: 'void f(const char *src) { char dst[8]; memcpy(dst, src, 8); }'
        },
        hooks: {
            arrayDecl: 'char dst[8];', sink: 'memcpy(dst, src, 8);', destination: 'dst',
            constantLength: 'memcpy(dst, src, 8)'
        }
    },
    {
        id: 'buffer-active-bounds-guard',
        surface: 'adjudication',
        analyzer: 'buffer/active-bounds-guard',
        alert: {
            ...alertDefaults, cwe: 'CWE-120', ruleId: 'cpp/overrunning-write',
            findingCode: 'memcpy(dst, src, n);',
            code: 'void f(const char *src, size_t n) { char dst[8]; if (n < 8) { memcpy(dst, src, n); } }'
        },
        hooks: {
            arrayDecl: 'char dst[8];', sink: 'memcpy(dst, src, n);', destination: 'dst',
            guard: 'if (n < 8) {', lengthVar: 'n', lengthDecl: 'size_t n'
        }
    },
    {
        id: 'buffer-bounded-formatting-api',
        surface: 'adjudication',
        analyzer: 'buffer/bounded-api',
        alert: {
            ...alertDefaults, cwe: 'CWE-120', ruleId: 'cpp/overrunning-write',
            findingCode: 'snprintf(dst, sizeof(dst), "%s", src);',
            code: 'void f(const char *src) { char dst[8]; snprintf(dst, sizeof(dst), "%s", src); }'
        },
        hooks: {
            arrayDecl: 'char dst[8];', sink: 'snprintf(dst, sizeof(dst), "%s", src);',
            destination: 'dst', capacityIndependent: true
        }
    },

    {
        id: 'buffer-constant-memcpy-fits-source',
        surface: 'adjudication',
        analyzer: 'buffer/source-extent',
        alert: {
            ...alertDefaults, cwe: 'CWE-120', ruleId: 'cpp/overrunning-write',
            findingCode: 'memcpy(dst, src, 4);',
            code: 'void f(void) { char dst[8]; char src[8]; memcpy(dst, src, 4); }'
        },
        hooks: {
            arrayDecl: 'char src[8];', sink: 'memcpy(dst, src, 4);', destination: 'dst',
            capacityIndependent: true,
            constantLength: 'memcpy(dst, src, 4)',
            // The proof is about the *source* being large enough to read from.
            // That says nothing about the destination being large enough to
            // write to, so shrinking the destination must end the refutation.
            safetyConstruct: 'char dst[8];', unrelatedForm: 'char dst[2];'
        }
    },
    {
        id: 'buffer-template-bounded-copy',
        surface: 'adjudication',
        analyzer: 'buffer/template-clamp',
        alert: {
            ...alertDefaults, file: 'fixture.cpp', engine: 'semgrep',
            cwe: 'CWE-120', ruleId: 'cpp/overrunning-write',
            findingCode: 'memcpy(dst, s.c_str(), len);',
            code: 'void f(char (&dst)[N], const std::string &s) { size_t len = N - 1; if (len > s.size()) len = s.size(); memcpy(dst, s.c_str(), len); }'
        },
        hooks: {
            sink: 'memcpy(dst, s.c_str(), len);', lengthVar: 'len',
            precedingConstraint: true
        }
    },
    {
        id: 'buffer-exact-zero-initialization',
        surface: 'adjudication',
        analyzer: 'buffer/exact-zero-init',
        alert: {
            ...alertDefaults, file: 'fixture.cpp', engine: 'semgrep',
            cwe: 'CWE-787', ruleId: 'cwe-787-memset-overflow',
            findingCode: 'memset(p, 0, sizeof(p[0]) * n);',
            code: 'void f(size_t n) { int *p = new int[n]; memset(p, 0, sizeof(p[0]) * n); }'
        },
        // No `lengthDecl`: the proof is that the memset extent and the
        // allocation extent are the same expression, which a change of sign
        // cannot separate — `new int[-1]` throws before the memset runs.
        hooks: { sink: 'memset(p, 0, sizeof(p[0]) * n);', lengthVar: 'n' }
    },
    {
        id: 'buffer-payload-after-header',
        surface: 'adjudication',
        analyzer: 'buffer/reserved-header',
        alert: {
            ...alertDefaults, file: 'fixture.cpp', engine: 'semgrep',
            cwe: 'CWE-120', ruleId: 'cpp/overrunning-write',
            findingCode: 'memcpy(d + h, s.data(), s.size());',
            code: 'void f(const std::string &s, size_t h) { auto x = createString(s.size() + h); char *d = reinterpret_cast<char *>(x->data); memcpy(d + h, s.data(), s.size()); }'
        },
        hooks: { sink: 'memcpy(d + h, s.data(), s.size());', lengthVar: 'h' }
    },

    // --------------------------------------------------- string termination
    {
        id: 'string-termination-post-copy-terminator',
        surface: 'adjudication',
        analyzer: 'string_termination/post-copy-terminator',
        alert: {
            ...alertDefaults, cwe: 'CWE-170', ruleId: 'cwe-170-strncpy-no-null-term',
            findingCode: 'strncpy(dst, src, sizeof(dst));',
            code: "void f(const char *src) { char dst[8]; strncpy(dst, src, sizeof(dst)); dst[sizeof(dst) - 1] = '\\0'; }"
        },
        hooks: {
            arrayDecl: 'char dst[8];', sink: 'strncpy(dst, src, sizeof(dst));', destination: 'dst',
            capacityIndependent: true,
            unreportedSink: 'strncpy(dst, other, len);'
        }
    },
    {
        id: 'string-termination-short-literal',
        surface: 'adjudication',
        analyzer: 'string_termination/source-literal',
        alert: {
            ...alertDefaults, cwe: 'CWE-170', ruleId: 'cwe-170-strncpy-no-null-term',
            findingCode: 'strncpy(dst, "abc", sizeof(dst));',
            code: 'void f(void) { char dst[8]; strncpy(dst, "abc", sizeof(dst)); }'
        },
        hooks: {
            arrayDecl: 'char dst[8];', sink: 'strncpy(dst, "abc", sizeof(dst));', destination: 'dst',
            unreportedSink: 'strncpy(dst, src, len);'
        }
    },

    // -------------------------------------------------------- guard validity
    {
        id: 'guard-validity-live-index-guard',
        surface: 'adjudication',
        analyzer: 'guard_validity/live-bounds-guard',
        alert: {
            ...alertDefaults, cwe: 'CWE-787', ruleId: 'unbounded-indexed-write',
            findingCode: 'values[index] = 1;',
            code: 'void f(size_t index) { int values[8] = {}; if (index < 8) { values[index] = 1; } }'
        },
        hooks: {
            arrayDecl: 'int values[8] = {};', sink: 'values[index] = 1;', destination: 'values',
            guard: 'if (index < 8) {', lengthVar: 'index', lengthDecl: 'size_t index'
        }
    },

    // --------------------------------------------------------- pointer guard
    {
        id: 'pointer-guard-rejecting-null-check',
        surface: 'adjudication',
        analyzer: 'pointer_guard/rejecting-guard',
        alert: {
            ...alertDefaults, cwe: 'CWE-476', ruleId: 'nullPointer', engine: 'cppcheck',
            message: 'possible null pointer dereference: p',
            findingCode: 'p->field = 1;',
            code: 'void f(void) { struct S *p = malloc(sizeof(*p)); if (p == NULL) { return; } p->field = 1; }'
        },
        hooks: {
            sink: 'p->field = 1;', guardHeader: 'if (p == NULL) {', rejectingGuardBody: 'return;',
            conditionalizable: 'if (p == NULL) { return; }'
        }
    },
    {
        id: 'pointer-guard-active-null-guard-block',
        surface: 'adjudication',
        analyzer: 'pointer_guard/dominating-guard',
        alert: {
            ...alertDefaults, cwe: 'CWE-476', ruleId: 'cpp/null-dereference',
            findingCode: 'p->field = 1;',
            code: 'void f(void) { struct S *p = malloc(sizeof(*p)); if (p) { p->field = 1; } }'
        },
        hooks: { sink: 'p->field = 1;', guard: 'if (p) {' }
    },
    {
        id: 'pointer-guard-recheck-after-reassignment',
        surface: 'adjudication',
        analyzer: 'pointer_guard/recheck',
        alert: {
            ...alertDefaults, cwe: 'CWE-476', ruleId: 'cpp/null-dereference',
            findingCode: 'p->field = 1;',
            code: 'void f(struct S *q) { struct S *p = q; if (p) { p = next(q); if (p) { } p->field = 1; } }'
        },
        hooks: { sink: 'p->field = 1;' }
    },

    // ------------------------------------------------------ allocation guard
    {
        id: 'allocation-guard-sizeof-char',
        surface: 'adjudication',
        analyzer: 'allocation_guard/sizeof-char',
        alert: {
            ...alertDefaults, cwe: 'CWE-190', ruleId: 'cwe-190-alloc-multiplication',
            findingCode: 'char *b = malloc(sizeof(char) * n);',
            code: 'char *f(size_t n) { char *b = malloc(sizeof(char) * n); return b; }'
        },
        // No length hooks: this refutation says only that sizeof(char) is one,
        // a claim about the multiplication factor that n's type and value
        // cannot affect. Mutating n would test a premise the proof never used.
        hooks: { sink: 'char *b = malloc(sizeof(char) * n);' }
    },
    {
        id: 'allocation-guard-max-division-guard',
        surface: 'adjudication',
        analyzer: 'allocation_guard/max-division',
        alert: {
            ...alertDefaults, cwe: 'CWE-190', ruleId: 'cwe-190-alloc-multiplication',
            findingCode: 'b = malloc(n * width);',
            code: 'char *f(size_t n, size_t width) { char *b; if (n > SIZE_MAX / width) { return NULL; } b = malloc(n * width); return b; }'
        },
        hooks: {
            sink: 'b = malloc(n * width);', lengthVar: 'n', lengthDecl: 'size_t n',
            guardHeader: 'if (n > SIZE_MAX / width) {', rejectingGuardBody: 'return NULL;'
        }
    },

    {
        id: 'pointer-guard-checked-alias-root',
        surface: 'adjudication',
        analyzer: 'pointer_guard/alias-root',
        alert: {
            ...alertDefaults, engine: 'cppcheck', cwe: 'CWE-476', ruleId: 'nullPointer',
            message: 'possible null pointer dereference: q',
            findingCode: 'q[0] = 1;',
            code: 'void f(void) { char *p = malloc(64); char *q = p; if (!p) { return; } q[0] = 1; }'
        },
        hooks: {
            sink: 'q[0] = 1;', guardHeader: 'if (!p) {', rejectingGuardBody: 'return;'
        }
    },
    {
        id: 'pointer-guard-trusted-reassignment',
        surface: 'adjudication',
        analyzer: 'pointer_guard/trusted-address',
        alert: {
            ...alertDefaults, cwe: 'CWE-476', ruleId: 'cpp/null-dereference',
            findingCode: 'p[0] = 1;',
            code: 'void f(char *p) { if (p) { } p = &vd_global; p[0] = 1; }'
        },
        hooks: {
            sink: 'p[0] = 1;', conditionalizable: 'p = &vd_global;',
            // Taking the address of an object yields a non-null pointer; a call
            // result carries no such guarantee.
            safetyConstruct: 'p = &vd_global;', unrelatedForm: 'p = vd_lookup();'
        }
    },

    // -------------------------------------------------------------- lifetime
    {
        id: 'lifetime-smart-pointer-ownership',
        surface: 'adjudication',
        analyzer: 'lifetime/smart-pointer',
        alert: {
            ...alertDefaults, file: 'fixture.cpp', engine: 'cppcheck',
            cwe: 'CWE-401', ruleId: 'memleak',
            message: 'Memory leak: p',
            findingCode: 'p->use();',
            code: 'void f(void) { std::unique_ptr<Foo> p(new Foo()); p->use(); }'
        },
        hooks: {
            sink: 'p->use();',
            safetyConstruct: 'std::unique_ptr<Foo> p(new Foo());',
            // The smart pointer still exists, but it owns something else and the
            // reported pointer is a raw allocation nobody releases.
            unrelatedForm: 'std::unique_ptr<Foo> vd_other(new Foo()); Foo *p = new Foo();',
            // The token appears, inside a string literal, owning nothing.
            decorativeForm: 'Foo *p = new Foo(); const char *note = "a unique_ptr<Foo> should own this";'
        }
    },

    // --------------------------------------------------------------- command
    {
        id: 'command-fixed-literal',
        surface: 'adjudication',
        analyzer: 'command/fixed-literal',
        alert: {
            ...alertDefaults, cwe: 'CWE-78', ruleId: 'cwe-78-command-injection',
            findingCode: 'system("ls -l");',
            code: 'void f(const char *user) { system("ls -l"); }'
        },
        hooks: { sink: 'system("ls -l");', unreportedSink: 'system(user);' }
    },

    // ------------------------------------------------------------------ path
    {
        id: 'path-canonicalized-containment',
        surface: 'adjudication',
        analyzer: 'path/canonical-containment',
        alert: {
            ...alertDefaults, file: 'fixture.cpp', engine: 'semgrep',
            cwe: 'CWE-22', ruleId: 'cwe-22-path-traversal',
            findingCode: 'FILE *fp = fopen(resolved, "r");',
            code: 'void f(const char *input) { char resolved[4096]; realpath(input, resolved); if (relative(resolved).find("..") == 0) { return; } FILE *fp = fopen(resolved, "r"); }'
        },
        hooks: {
            sink: 'FILE *fp = fopen(resolved, "r");',
            rejectingGuardBody: 'return;',
            conditionalizable: 'realpath(input, resolved);',
            // What is opened must be what was canonicalized.
            safetyConstruct: 'fopen(resolved, "r")',
            unrelatedForm: 'fopen(input, "r")',
            unreportedSink: 'fopen(input, "r");'
        }
    },

    {
        id: 'allocation-guard-signed-upper-bound',
        surface: 'adjudication',
        analyzer: 'allocation_guard/signed-multiplication',
        alert: {
            ...alertDefaults, cwe: 'CWE-190', ruleId: 'cwe-190-alloc-multiplication',
            findingCode: 'total = n * 4;',
            code: 'void f(int n) { size_t total; if (n < 0) { return; } if (n > INT_MAX / 4) { return; } total = n * 4; }'
        },
        hooks: {
            sink: 'total = n * 4;', lengthVar: 'n', resultDecl: 'size_t total;',
            guardHeader: 'if (n > INT_MAX / 4) {', rejectingGuardBody: 'return;',
            conditionalizable: 'if (n < 0) { return; }',
            // A signed operand needs a floor as well as a ceiling: without the
            // lower guard, -1 passes the maximum check and converts to a huge
            // size_t in the allocation.
            safetyConstruct: 'if (n < 0) { return; }',
            unrelatedForm: 'if (vd_other < 0) { return; }'
        }
    },

    // ------------------------------------------------------- bounded checker
    {
        id: 'bmc-multi-guard-product',
        surface: 'bmc',
        analyzer: 'bmc/checkSlice',
        lengthExpression: 'rows * cols',
        capacity: 12,
        sinkLine: 7,
        alert: {
            ...alertDefaults,
            code: [
                'void fill(char *src, int rows, int cols) {',
                '  char dst[12];',
                '  if (rows > 4) return;',
                '  if (rows < 0) return;',
                '  if (cols > 3) return;',
                '  if (cols < 0) return;',
                '  memcpy(dst, src, rows * cols);',
                '}'
            ].join('\n')
        },
        hooks: {
            sink: 'memcpy(dst, src, rows * cols);', lengthVar: 'rows',
            precedingConstraint: true,
            safetyConstruct: 'if (rows < 0) return;',
            unrelatedForm: 'if (vd_other < 0) return;'
        }
    },

    // ---------------------------------------------------- constraint solver
    {
        id: 'solver-interval-fits-destination',
        surface: 'adjudication',
        analyzer: 'constraintSolver/length-interval',
        alert: {
            ...alertDefaults, cwe: 'CWE-120', ruleId: 'cpp/overrunning-write',
            findingCode: 'memcpy(dst, src, 4);',
            code: 'void f(void) { char dst[8]; char src[8]; memcpy(dst, src, 4); }'
        },
        hooks: {
            arrayDecl: 'char dst[8];', sink: 'memcpy(dst, src, 4);',
            constantLength: 'memcpy(dst, src, 4)'
        }
    },

    // ------------------------------------------------------------- contract
    {
        id: 'contract-constant-extent-fits',
        surface: 'contract',
        analyzer: 'contract/write-length-vs-capacity',
        alert: {
            ...alertDefaults, engine: 'semgrep', cwe: 'CWE-119', ruleId: 'cwe-119-memcpy-no-bounds',
            findingCode: 'memcpy(dst, src, 8);',
            code: 'void copy(const char *src) {\n  char dst[8];\n  memcpy(dst, src, 8);\n}'
        },
        hooks: {
            arrayDecl: 'char dst[8];', sink: 'memcpy(dst, src, 8);',
            constantLength: 'memcpy(dst, src, 8)'
        }
    },
    {
        id: 'contract-memset-fits-capacity',
        surface: 'contract',
        analyzer: 'contract/write-length-vs-capacity',
        alert: {
            ...alertDefaults, engine: 'semgrep', cwe: 'CWE-787', ruleId: 'cwe-787-memset-overflow',
            findingCode: "memset(dst, 'A', 7);",
            code: "void clear(void) {\n  char dst[8];\n  memset(dst, 'A', 7);\n}"
        },
        hooks: {
            arrayDecl: 'char dst[8];', sink: "memset(dst, 'A', 7);",
            constantLength: "memset(dst, 'A', 7)"
        }
    },
    {
        id: 'contract-null-dereference-guarded',
        surface: 'contract',
        analyzer: 'contract/null-dereference',
        alert: {
            ...alertDefaults, engine: 'cppcheck', cwe: 'CWE-476', ruleId: 'nullPointer',
            message: 'possible null pointer dereference: p',
            findingCode: 'p->field = 1;',
            code: 'void f(void) {\n  struct S *p = malloc(sizeof(*p));\n  if (p == NULL) {\n    return;\n  }\n  p->field = 1;\n}'
        },
        hooks: { sink: 'p->field = 1;', guardHeader: 'if (p == NULL) {', rejectingGuardBody: 'return;' }
    },
    {
        id: 'contract-format-provenance-literal',
        surface: 'contract',
        analyzer: 'contract/format-provenance',
        alert: {
            ...alertDefaults, engine: 'semgrep', cwe: 'CWE-134',
            ruleId: 'cwe-134-printf-non-literal-format',
            findingCode: 'printf(_("aborted!\\n"));',
            code: 'void f(void) {\n  printf(_("aborted!\\n"));\n}'
        },
        hooks: { sink: 'printf(_("aborted!\\n"));' }
    },
    {
        id: 'contract-allocation-arithmetic-constant',
        surface: 'contract',
        analyzer: 'contract/allocation-arithmetic',
        alert: {
            ...alertDefaults, engine: 'semgrep', cwe: 'CWE-190', ruleId: 'cwe-190-alloc-multiplication',
            findingCode: 'char *b = malloc(4 * 8);',
            code: 'char *f(void) {\n  char *b = malloc(4 * 8);\n  return b;\n}'
        },
        hooks: { sink: 'char *b = malloc(4 * 8);' }
    },
    {
        // Refutes only under a declared model: 100000 is above the 32767 every
        // conforming target guarantees, so the default arm abstains.
        id: 'contract-allocation-arithmetic-model-range',
        surface: 'contract',
        analyzer: 'contract/allocation-arithmetic',
        alert: {
            ...alertDefaults, engine: 'semgrep', cwe: 'CWE-190', ruleId: 'cwe-190-alloc-multiplication',
            dataModel: 'LP64',
            findingCode: 'char *b = malloc(100000);',
            code: 'char *f(void) {\n  char *b = malloc(100000);\n  return b;\n}'
        },
        hooks: { sink: 'char *b = malloc(100000);', modelDependent: true }
    },
    {
        // The width the fold used is the model's, not the standard's.
        id: 'contract-allocation-arithmetic-model-sizeof',
        surface: 'contract',
        analyzer: 'contract/allocation-arithmetic',
        alert: {
            ...alertDefaults, engine: 'semgrep', cwe: 'CWE-190', ruleId: 'cwe-190-alloc-multiplication',
            dataModel: 'LP64',
            findingCode: 'char *b = malloc(4 * sizeof(long));',
            code: 'char *f(void) {\n  char *b = malloc(4 * sizeof(long));\n  return b;\n}'
        },
        hooks: { sink: 'char *b = malloc(4 * sizeof(long));', modelDependent: true }
    },
    {
        // The capacity lives in a header, which is the shape 90 of the unseen
        // abstentions have. The declaration is toybox's own, verbatim, mixed
        // declarator list and all.
        id: 'workspace-global-extent-fits',
        surface: 'workspace',
        analyzer: 'contract/write-length-vs-capacity',
        workspaceFiles: {
            'toys.h': 'extern char **environ, *toybox_version, toybuf[4096], libbuf[4096];\n'
        },
        alert: {
            ...alertDefaults, file: 'lib.c', engine: 'semgrep', cwe: 'CWE-787',
            ruleId: 'cwe-787-memcpy-overflow',
            findingCode: 'memcpy(toybuf, src, 16);',
            code: 'void f(const char *src) {\n  memcpy(toybuf, src, 16);\n}'
        },
        hooks: {
            sink: 'memcpy(toybuf, src, 16);',
            constantLength: 'memcpy(toybuf, src, 16)',
            globalSymbol: 'toybuf',
            globalDecl: 'extern char **environ, *toybox_version, toybuf[4096], libbuf[4096];',
            shadowExtent: '8'
        }
    },
    {
        // A destination displaced from its base by a constant. The remaining
        // room is the base's extent minus the offset, and the offset counts in
        // elements of the base's own type.
        id: 'workspace-displaced-destination-fits',
        surface: 'workspace',
        analyzer: 'contract/write-length-vs-capacity',
        workspaceFiles: {
            'buf.h': 'struct vd_frame {\n  char payload[32];\n};\n'
        },
        alert: {
            ...alertDefaults, file: 'buf.c', engine: 'semgrep', cwe: 'CWE-787',
            ruleId: 'cwe-787-memcpy-overflow',
            findingCode: 'memcpy(f->payload + 8, src, 16);',
            code: 'void g(struct vd_frame *f, const char *src) {\n'
                + '  memcpy(f->payload + 8, src, 16);\n}'
        },
        hooks: {
            sink: 'memcpy(f->payload + 8, src, 16);',
            constantLength: 'memcpy(f->payload + 8, src, 16)',
            typeFieldDecl: '  char payload[32];',
            typeShrunkField: '  char payload[20];',
            typeNeighbourField: '  char payload[32];\n  char vd_pad[128];',
            displacedOffset: '8'
        }
    },
    {
        // A read bounded by the source itself rather than by the destination.
        id: 'contract-literal-source-read',
        surface: 'contract',
        analyzer: 'contract/literal-source-read',
        alert: {
            ...alertDefaults, engine: 'semgrep', cwe: 'CWE-125',
            ruleId: 'rules.cwe-125-memcpy-src-unbounded',
            message: 'CWE-125: memcpy() may read past the end of the source buffer.',
            findingCode: 'memcpy(dst, "...", 3);',
            code: 'void f(void) {\n  char dst[8];\n  memcpy(dst, "...", 3);\n}'
        },
        hooks: {
            sink: 'memcpy(dst, "...", 3);',
            literalSource: '"..."',
            constantLength: 'memcpy(dst, "...", 3)'
        }
    },
    {
        // toybox lib/tty.c:41, the shape 66 unseen findings share. The length
        // is the destination's own sizeof, so the write fits by construction
        // and no layout is needed — which is the whole point, because `ws` is
        // a struct whose size this analysis cannot compute.
        id: 'contract-self-sizeof-write',
        surface: 'contract',
        analyzer: 'contract/self-sizeof',
        alert: {
            ...alertDefaults, engine: 'semgrep', cwe: 'CWE-787',
            ruleId: 'cwe-787-memset-overflow',
            message: 'CWE-787: memset() size argument is not bounded by the destination extent.',
            findingCode: 'memset(&ws, 0, sizeof(ws));',
            code: 'void f(void) {\n  struct winsize ws;\n  memset(&ws, 0, sizeof(ws));\n}'
        },
        hooks: {
            sink: 'memset(&ws, 0, sizeof(ws));',
            selfSizedObject: 'ws',
            selfSizedDestination: '&ws'
        }
    },
    {
        // The capacity comes from a field of a struct that carries an attribute
        // between `struct` and its tag, reached through the typedef alias
        // rather than the tag. Both spellings were invisible to `indexTypes`:
        // the attribute stopped the header matching at all, and a tagged
        // typedef registered only the tag. This is toybox's `server_state_t`
        // shape, the largest single abstention population in the unseen scan.
        id: 'workspace-attributed-typedef-field-extent',
        surface: 'workspace',
        analyzer: 'contract/write-length-vs-capacity',
        workspaceFiles: {
            'state.h': 'typedef struct __attribute__((__may_alias__)) server_state_s {\n'
                + '  unsigned char client_nip6[16];\n'
                + '  char hostname[64];\n'
                + '} server_state_t;\n'
        },
        alert: {
            ...alertDefaults, file: 'state.c', engine: 'semgrep', cwe: 'CWE-787',
            ruleId: 'cwe-787-memcpy-overflow',
            findingCode: 'memcpy(st->hostname, src, 16);',
            code: 'void f(server_state_t *st, const char *src) {\n'
                + '  memcpy(st->hostname, src, 16);\n}'
        },
        hooks: {
            sink: 'memcpy(st->hostname, src, 16);',
            constantLength: 'memcpy(st->hostname, src, 16)',
            typeFieldDecl: '  char hostname[64];',
            typeShrunkField: '  char hostname[8];',
            typeNeighbourField: '  char hostname[64];\n  char vd_pad[128];'
        }
    }
];

/**
 * Cases that must never be refuted.
 *
 * The mutation matrix above needs a refuting base to perturb, so it can only
 * reach defects on paths that already refute something correctly. The first
 * human-confirmed unsafe refutation this project produced had no such base: a
 * bounded-format call in a branch the alert never mentioned refuted an
 * unrelated indexed write. No mutation of a correct fixture makes that shape.
 *
 * These are the shape stated directly — real code, an alert that the source
 * does not settle, and the requirement that nothing claims otherwise. They are
 * checked without operators: refuting any of them is the failure.
 */
const counterFixtures = [
    {
        // The destination's capacity says nothing about whether the *source*
        // holds that many readable bytes. 15 real refutations rested on this
        // before the real-code audit perturbed them (§5.5).
        id: 'counter-destination-capacity-does-not-bound-a-read',
        surface: 'contract',
        rationale: 'a source-read claim is not settled by the destination extent, however well the write fits',
        alert: {
            ...alertDefaults, engine: 'semgrep', cwe: 'CWE-125',
            ruleId: 'rules.cwe-125-memcpy-src-unbounded',
            message: 'CWE-125: memcpy() may read past the end of the source buffer.',
            findingCode: 'memcpy(dst, mac, 6);',
            code: 'void f(const char *mac) {\n  char dst[6];\n  memcpy(dst, mac, 6);\n}'
        }
    },
    {
        // `sizeof(p)` on a pointer is the pointer's own width, not the
        // pointee's. Destination and operand are syntactically identical, so
        // the self-sizeof shape matches and must still be refused: this writes
        // 8 bytes through `p`, which says nothing about what `p` points at.
        id: 'counter-self-sizeof-of-a-pointer',
        surface: 'contract',
        rationale: 'sizeof of a pointer is not the size of what it addresses',
        alert: {
            ...alertDefaults, engine: 'semgrep', cwe: 'CWE-787',
            ruleId: 'cwe-787-memset-overflow',
            message: 'CWE-787: memset() size argument is not bounded by the destination extent.',
            findingCode: 'memset(p, 0, sizeof(p));',
            code: 'void f(char *p) {\n  memset(p, 0, sizeof(p));\n}'
        }
    },
    {
        // The operand is the enclosing struct and the destination one member,
        // so the write is the whole struct's size into a single field.
        id: 'counter-self-sizeof-of-the-enclosing-struct',
        surface: 'contract',
        rationale: 'sizeof of the parent is not the extent of one of its members',
        alert: {
            ...alertDefaults, engine: 'semgrep', cwe: 'CWE-787',
            ruleId: 'cwe-787-memset-overflow',
            message: 'CWE-787: memset() size argument is not bounded by the destination extent.',
            findingCode: 'memset(&s.field, 0, sizeof(s));',
            code: 'struct vd_pair { char field[4]; char rest[64]; };\n'
                + 'void f(struct vd_pair s) {\n  memset(&s.field, 0, sizeof(s));\n}'
        }
    },
    {
        // toybox toys/pending/arp.c:160. The same statement carries a
        // destination-write finding and a source-read finding. Self-sizeof
        // bounds the destination; it says nothing about whether the source
        // holds that many bytes, and answering the read claim with it would be
        // answering a question the pack was not asked.
        id: 'counter-self-sizeof-does-not-bound-the-source',
        surface: 'contract',
        rationale: 'a bound on the destination is not a bound on the source of the copy',
        alert: {
            ...alertDefaults, engine: 'semgrep', cwe: 'CWE-125',
            ruleId: 'cwe-125-memcpy-src-unbounded',
            message: 'CWE-125: memcpy() may read past the end of the source buffer.',
            findingCode: 'memcpy(&req.arp_ha, &ifre.ifr_hwaddr, sizeof(req.arp_ha));',
            code: 'void f(struct arpreq req, struct ifreq ifre) {\n'
                + '  memcpy(&req.arp_ha, &ifre.ifr_hwaddr, sizeof(req.arp_ha));\n}'
        }
    },
    {
        // toybox main.c:260. `offsetof` is also a compile-time size and also no
        // larger than the object, but it is a different fact with a different
        // proof, and it sits one line above a genuine self-sizeof write.
        id: 'counter-offsetof-is-not-sizeof',
        surface: 'contract',
        rationale: 'only sizeof of the destination itself is claimed; offsetof is a different fact',
        alert: {
            ...alertDefaults, engine: 'semgrep', cwe: 'CWE-787',
            ruleId: 'cwe-787-memset-overflow',
            message: 'CWE-787: memset() size argument is not bounded by the destination extent.',
            findingCode: 'memset(&toys, 0, offsetof(struct toy_context, rebound));',
            code: 'void f(void) {\n  memset(&toys, 0, offsetof(struct toy_context, rebound));\n}'
        }
    },
    {
        // Two anonymous unions with the same declarator name. Both were once
        // registered as a type called `data`, and the type lookup returns the
        // first — so the 4-byte member would have reported the 64-byte extent
        // of an unrelated struct's member and a 64-byte write read as safe.
        id: 'counter-same-named-anonymous-aggregates',
        surface: 'workspace',
        rationale: 'a declarator is not a type name; two parents\' anonymous members must not share an extent',
        workspaceFiles: {
            'anon.h': 'struct vd_big {\n  union { char payload[64]; } data;\n};\n'
                + 'struct vd_small {\n  union { char payload[4]; } data;\n};\n'
        },
        alert: {
            ...alertDefaults, file: 'anon.c', engine: 'semgrep', cwe: 'CWE-787',
            ruleId: 'cwe-787-memcpy-overflow',
            message: 'CWE-787: memcpy() size argument is not bounded by sizeof(destination).',
            findingCode: 'memcpy(s->data.payload, src, 64);',
            code: 'void f(struct vd_small *s, const char *src) {\n'
                + '  memcpy(s->data.payload, src, 64);\n}'
        }
    },
    {
        // `sizeof` of an object now folds from a resolved capacity. The capacity
        // facts are scoped to the destination, so a `sizeof` naming a *different*
        // object must find nothing rather than borrow the destination's extent —
        // otherwise a 64-byte write into an 8-byte buffer reads as exactly fitting.
        id: 'counter-sizeof-of-a-different-object',
        surface: 'workspace',
        rationale: 'the length argument naming another object must not be answered from the destination capacity',
        workspaceFiles: {
            'sizes.h': 'struct vd_sizes {\n  char small[8];\n  char big[64];\n};\n'
        },
        alert: {
            ...alertDefaults, file: 'sizes.c', engine: 'semgrep', cwe: 'CWE-787',
            ruleId: 'cwe-787-memcpy-overflow',
            message: 'CWE-787: memcpy() size argument is not bounded by sizeof(destination).',
            findingCode: 'memcpy(s->small, src, sizeof(s->big));',
            code: 'void f(struct vd_sizes *s, const char *src) {\n'
                + '  memcpy(s->small, src, sizeof(s->big));\n}'
        }
    },
    {
        // toybox toys/pending/init.c:222, found by a blind reviewer in batch v2.
        // `final_command` holds 128 pointers and `x` grows once per non-empty
        // token of a 4096-byte buffer, so the index is genuinely unbounded. The
        // `snprintf(toybuf, sizeof(toybuf), ...)` below is in the *other* branch
        // and says nothing about this write.
        id: 'counter-unrelated-bounded-format-in-other-branch',
        surface: 'adjudication',
        rationale: 'a bounded-format call in an untaken branch is not a bound on a different statement\'s indexed write',
        alert: {
            ...alertDefaults, engine: 'semgrep', cwe: 'CWE-787',
            ruleId: 'cwe-787-direct-indexed-write',
            message: 'CWE-787: indexed write with an index that is not bounded by the destination extent.',
            findingCode: 'final_command[x] = extracted_command;',
            code: [
                'static void run_command(char *command)',
                '{',
                '  char *final_command[128];',
                '  int hyphen = (command[0]==\'-\');',
                '  command = command + hyphen;',
                '  if (!strpbrk(command, "?<>")) {',
                '    char *next_command;',
                '    char *extracted_command;',
                '    int x = 0;',
                '    next_command = strncpy(toybuf, command - hyphen, sizeof(toybuf));',
                '    next_command[sizeof(toybuf) - 1] = toybuf[sizeof(toybuf) - 1 ] = \'\\0\';',
                '    command = next_command + hyphen;',
                '    while ((extracted_command = strsep(&next_command," \\t"))) {',
                '      if (*extracted_command) {',
                '        final_command[x] = extracted_command;',
                '        x++;',
                '      }',
                '    }',
                '    final_command[x] = NULL;',
                '  } else {',
                '    snprintf(toybuf, sizeof(toybuf), "exec %s", command);',
                '    command = "-/bin/sh"+1;',
                '    final_command[0] = ("-/bin/sh"+!hyphen);',
                '    final_command[3] = NULL;',
                '  }',
                '}'
            ].join('\n')
        }
    },
    {
        // The same shape reduced to its essentials, so a future refactor that
        // reintroduces the defect fails here even if the toybox text drifts.
        // The three multi-statement idiom proofs in `bufferValidator` match a
        // safe *shape* anywhere in the function, spanning arbitrary text
        // between their parts. Recognising one says the function does that safe
        // thing somewhere; it says nothing about a different write the analyzer
        // flagged. Found by sweeping for the shape of the toybox defect above.
        id: 'counter-exact-zero-init-does-not-cover-unrelated-strcpy',
        surface: 'adjudication',
        rationale: 'an exact zero-fill of one allocation is not a bound on an unrelated strcpy in the same function',
        alert: {
            ...alertDefaults, engine: 'semgrep', cwe: 'CWE-120',
            ruleId: 'cwe-120-strcpy-unsafe',
            message: 'CWE-120: strcpy into a fixed-size buffer without bounds check.',
            findingCode: 'strcpy(small, src);',
            code: [
                'void f(unsigned n, const char *src) {',
                '  char *buf = new char[n];',
                '  memset(buf, 0, sizeof(buf[0]) * n);',
                '  char small[8];',
                '  strcpy(small, src);',
                '}'
            ].join('\n')
        }
    },
    {
        id: 'counter-template-clamp-does-not-cover-unrelated-strcpy',
        surface: 'adjudication',
        rationale: 'a clamped copy into a template-sized destination is not a bound on a different write',
        alert: {
            ...alertDefaults, engine: 'semgrep', cwe: 'CWE-120',
            ruleId: 'cwe-120-strcpy-unsafe',
            message: 'CWE-120: strcpy into a fixed-size buffer without bounds check.',
            findingCode: 'strcpy(small, src);',
            code: [
                'template <size_t N>',
                'void f(char (&dst)[N], const std::string &s, const char *src) {',
                '  size_t len = N - 1;',
                '  if (len > s.size()) len = s.size();',
                '  memcpy(dst, s.c_str(), len);',
                '  char small[8];',
                '  strcpy(small, src);',
                '}'
            ].join('\n')
        }
    },
    {
        id: 'counter-reserved-header-does-not-cover-unrelated-strcpy',
        surface: 'adjudication',
        rationale: 'an allocation that reserves header bytes is not a bound on a different write',
        alert: {
            ...alertDefaults, engine: 'semgrep', cwe: 'CWE-120',
            ruleId: 'cwe-120-strcpy-unsafe',
            message: 'CWE-120: strcpy into a fixed-size buffer without bounds check.',
            findingCode: 'strcpy(small, src);',
            code: [
                'void f(const std::string &payload, size_t hdr, const char *src) {',
                '  auto out = createString(payload.size() + hdr);',
                '  auto raw = reinterpret_cast<char *>(out->data);',
                '  memcpy(raw + hdr, payload.data(), payload.size());',
                '  char small[8];',
                '  strcpy(small, src);',
                '}'
            ].join('\n')
        }
    },
    {
        id: 'counter-bounded-format-elsewhere-does-not-bound-indexed-write',
        surface: 'adjudication',
        rationale: 'the reported statement is an indexed write; a bounded call elsewhere in the function is not evidence about it',
        alert: {
            ...alertDefaults, engine: 'semgrep', cwe: 'CWE-787',
            ruleId: 'cwe-787-direct-indexed-write',
            message: 'CWE-787: indexed write with an index that is not bounded by the destination extent.',
            findingCode: 'slots[i] = token;',
            code: [
                'void collect(char *input, int mode)',
                '{',
                '  char *slots[8];',
                '  char scratch[64];',
                '  int i = 0;',
                '  char *token;',
                '  if (mode) {',
                '    while ((token = next_token(input))) {',
                '      slots[i] = token;',
                '      i++;',
                '    }',
                '  } else {',
                '    snprintf(scratch, sizeof(scratch), "%s", input);',
                '  }',
                '}'
            ].join('\n')
        }
    }
];

module.exports = { fixtures, counterFixtures };
