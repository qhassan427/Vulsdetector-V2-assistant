'use strict';
/*
 * Task 2.3 (Phase 2): patch-verification tests for src/patchVerify.ts.
 *
 * All 11 exports here are genuinely private to the patch-verification domain
 * (see the module's own header comment: traced from verifySuggestedFix's
 * callee closure, SAFE, and confirmed zero adjudication-identifier hits) --
 * unlike verifySuggestedFix/attachFixVerification/etc., which stay COUPLED
 * in extension.ts. No vscode import anywhere in this module, so it loads
 * with a plain require() against out/patchVerify.js.
 *
 * runConfiguredRepairReplay and verificationToolVersion spawn real child
 * processes (powershell.exe / execFileSync) -- these are exercised with
 * real subprocess calls below (a trivial PowerShell one-liner, and `node
 * --version`, both already on this machine's PATH), not mocked, matching
 * this repo's existing convention for tool-invocation tests (e.g. smoke_test.cjs).
 */
const assert = require('assert');
const path = require('path');
const mod = require(path.join(__dirname, '..', 'out', 'patchVerify.js'));
const {
    compactCode,
    stripCommentsAndStrings,
    extractCompilerDiagnostic,
    buildPatchedSourceForVerification,
    isProvablySafeRepairRegression,
    runConfiguredRepairReplay,
    verificationHash,
    certificateDigest,
    verificationToolVersion,
    cleanReplacementCode,
    recognizedSyntacticFixGuard
} = mod;

let failures = 0;
const asyncChecks = [];
function check(name, fn) {
    try { fn(); console.log(`  ok   ${name}`); }
    catch (error) { failures++; console.log(`  FAIL ${name}\n       ${error.message}`); }
}
function checkAsync(name, fn) {
    asyncChecks.push((async () => {
        try { await fn(); console.log(`  ok   ${name}`); }
        catch (error) { failures++; console.log(`  FAIL ${name}\n       ${error.message}`); }
    })());
}

console.log('compactCode');
check('runs of whitespace (including newlines) collapse to a single space, edges trimmed', () => {
    assert.strictEqual(compactCode('  void  f(int  x) {\n\treturn  x;\n}  '), 'void f(int x) { return x; }');
});

console.log('\nstripCommentsAndStrings');
check('block and line comments are removed, string literals blanked but kept as empty pairs', () => {
    const code = 'char *s = "secret"; // note\nint x = 1; /* block\ncomment */ int y = 2;';
    assert.strictEqual(stripCommentsAndStrings(code), 'char *s = ""; \nint x = 1;  int y = 2;');
});
check('an escaped quote inside a string does not end the string early', () => {
    assert.strictEqual(stripCommentsAndStrings('char *s = "a\\"b";'), 'char *s = "";');
});

console.log('\nextractCompilerDiagnostic');
check('an error: line is preferred over a warning: line', () => {
    const out = extractCompilerDiagnostic('some/file.c:3:5: warning: unused variable\nsome/file.c:9:1: error: expected ;');
    assert.strictEqual(out, 'some/file.c:9:1: error: expected ;');
});
check('with only a warning present, the warning line is used', () => {
    assert.strictEqual(extractCompilerDiagnostic('note: irrelevant\nfile.c:1: warning: implicit declaration'), 'file.c:1: warning: implicit declaration');
});
check('with neither error: nor warning:, the first non-blank line is used', () => {
    assert.strictEqual(extractCompilerDiagnostic('\n  \nsome raw compiler noise'), 'some raw compiler noise');
});
check('with no usable output at all, the generic fallback message is used', () => {
    assert.strictEqual(extractCompilerDiagnostic('   \n  \n'), 'Compiler reported a syntax error.');
});
check('an over-long diagnostic is truncated to 240 characters', () => {
    const out = extractCompilerDiagnostic(`x.c:1: error: ${'a'.repeat(300)}`);
    assert.strictEqual(out.length, 240);
});

console.log('\nbuildPatchedSourceForVerification');
const FIXTURE = path.join(__dirname, 'fixtures', 'overflow.c');
const fs = require('fs');
// core.autocrlf checks this fixture out with CRLF on Windows; the function
// under test normalizes to LF internally before splicing (`source.replace(/\r\n?/g, '\n')`)
// and returns that normalized text, so the expected values below must be
// built from the same normalized form, not the raw on-disk bytes.
const fixtureSource = fs.readFileSync(FIXTURE, 'utf8').replace(/\r\n?/g, '\n');
check('missing finding.code is rejected before ever touching the filesystem', () => {
    const result = buildPatchedSourceForVerification({ file: FIXTURE, code: '' }, 'fix');
    assert.strictEqual(result.error, 'Context verification requires the complete original function.');
});
check('a finding.file that does not exist on disk is rejected', () => {
    const result = buildPatchedSourceForVerification({ file: path.join(__dirname, 'fixtures', 'does-not-exist.c'), code: 'void f() {}' }, 'fix');
    assert.strictEqual(result.error, 'The original source file no longer exists.');
});
check('when finding.code cannot be located verbatim in the current file, the mismatch is reported', () => {
    const result = buildPatchedSourceForVerification({ file: FIXTURE, code: 'this text is not in overflow.c' }, 'fix');
    assert.strictEqual(result.error, 'Could not locate the original function in the current source file. The file may have changed since the scan.');
});
check('a real function body found in the real fixture is spliced with the fix text, with correct 1-based replacement line numbers', () => {
    // overflow.c's whole content is the one function body this test targets.
    const originalFunction = fixtureSource.trim();
    const fix = 'void copy_fixed(const char *src) { char dst[8]; strncpy(dst, src, sizeof(dst) - 1); dst[sizeof(dst) - 1] = 0; }';
    const result = buildPatchedSourceForVerification({ file: FIXTURE, code: originalFunction }, fix);
    assert.ok(!result.error, result.error);
    assert.strictEqual(result.source, fixtureSource.replace(originalFunction, fix));
    assert.strictEqual(result.originalSource, fixtureSource);
    assert.strictEqual(result.replacementStartLine, 1, 'the function starts on line 1 of the fixture');
    assert.strictEqual(result.replacementEndLine, 1, 'both the original and the one-line fix span a single line');
});

console.log('\nisProvablySafeRepairRegression');
check('a non-length-subtraction-as-size rule is never treated as a safe regression', () => {
    assert.strictEqual(isProvablySafeRepairRegression({ ruleId: 'cwe-120-strcpy-unsafe', findingCode: 'sizeof(buf) - 4' }, 'char buf[16];'), false);
});
check('a length-subtraction-as-size finding is safe when the replacement array is provably large enough', () => {
    const finding = { ruleId: 'rules.cwe-131-length-subtraction-as-size', findingCode: 'memcpy(dst, src, sizeof(buf) - 4)' };
    assert.strictEqual(isProvablySafeRepairRegression(finding, 'char buf[16];'), true, '16 - 4 subtraction is within the declared capacity');
});
check('the same rule is NOT safe when the replacement capacity is too small to prove it', () => {
    const finding = { ruleId: 'rules.cwe-131-length-subtraction-as-size', findingCode: 'memcpy(dst, src, sizeof(buf) - 20)' };
    assert.strictEqual(isProvablySafeRepairRegression(finding, 'char buf[16];'), false, '16 - 20 subtraction is not provably bounded');
});
check('with no sizeof(...)-N subtraction pattern in the statement, it is not provably safe', () => {
    const finding = { ruleId: 'rules.cwe-131-length-subtraction-as-size', findingCode: 'memcpy(dst, src, n)' };
    assert.strictEqual(isProvablySafeRepairRegression(finding, 'char buf[16];'), false);
});

console.log('\nverificationHash / certificateDigest');
check('verificationHash is a deterministic sha256 hex digest, independently computed', () => {
    const crypto = require('crypto');
    const expected = crypto.createHash('sha256').update('hello').digest('hex');
    assert.strictEqual(verificationHash('hello'), expected);
    assert.strictEqual(verificationHash('hello').length, 64);
});
check('verificationHash normalizes CRLF/CR to LF before hashing, so line-ending alone never changes the digest', () => {
    assert.strictEqual(verificationHash('a\r\nb'), verificationHash('a\nb'));
    assert.strictEqual(verificationHash('a\rb'), verificationHash('a\nb'));
});
check('certificateDigest hashes the JSON.stringify of the certificate object (order-sensitive, like JSON.stringify itself)', () => {
    const crypto = require('crypto');
    const cert = { id: 'c1', issuedAt: '2026-01-01T00:00:00Z' };
    const expected = crypto.createHash('sha256').update(JSON.stringify(cert)).digest('hex');
    assert.strictEqual(certificateDigest(cert), expected);
});

console.log('\ncleanReplacementCode');
check('a fenced ```cpp tag is fully stripped', () => {
    // The source regex is /^```(?:c\+\+|cpp|c)?\s*([\s\S]*?)\s*```$/i -- the
    // alternation is ordered longest-to-shortest specifically so this holds:
    // JS regex alternation is first-match-wins, not longest-match, and with
    // the shorter 'c' alternative listed first, 'c' would match immediately
    // (the rest of the pattern still succeeds since \s* can match
    // zero-width), leaking "pp" into the captured code. Was a real bug,
    // independently confirmed against the bare regex before being fixed;
    // this now pins down the corrected behavior.
    assert.strictEqual(cleanReplacementCode('```cpp\nvoid f() {}\n```'), 'void f() {}');
});
check('a fenced ```c++ tag is fully stripped too', () => {
    assert.strictEqual(cleanReplacementCode('```c++\nint x = 1;\n```'), 'int x = 1;');
});
check('a plain single-character "c" tag strips cleanly', () => {
    assert.strictEqual(cleanReplacementCode('```c\nint x = 1;\n```'), 'int x = 1;');
});
check('a fence with no language tag is unwrapped too', () => {
    assert.strictEqual(cleanReplacementCode('```\nint x = 1;\n```'), 'int x = 1;');
});
check('unfenced code is trimmed but otherwise passed through', () => {
    assert.strictEqual(cleanReplacementCode('  int x = 1;  '), 'int x = 1;');
});
check('#include lines are stripped -- a suggested fix should not inject new includes', () => {
    assert.strictEqual(cleanReplacementCode('#include <string.h>\nvoid f() { strncpy(a, b, 4); }'), 'void f() { strncpy(a, b, 4); }');
});
check('an #include appearing mid-fence is also stripped, not just a leading one', () => {
    const out = cleanReplacementCode('```c\nvoid f() {\n#include <stdio.h>\n  return;\n}\n```');
    assert.ok(!out.includes('#include'));
    assert.ok(out.includes('return;'));
});

console.log('\nrecognizedSyntacticFixGuard');
check('a CWE-22 fix using realpath is recognized', () => {
    assert.strictEqual(recognizedSyntacticFixGuard('rules.cwe-22-path-traversal', 'char *r = realpath(path, NULL);'), true);
});
check('a CWE-22 fix combining a traversal guard AND an absolute-path guard is recognized', () => {
    const fix = 'if (strstr(path, "..") || strchr(path, \'/\')) { return -1; }';
    assert.strictEqual(recognizedSyntacticFixGuard('rules.cwe-22-path-traversal', fix), true);
});
check('a CWE-22 fix with only a traversal guard and no absolute-path guard is NOT recognized', () => {
    assert.strictEqual(recognizedSyntacticFixGuard('rules.cwe-22-path-traversal', 'if (strstr(path, "..")) { return -1; }'), false);
});
check('a system-non-literal fix using a strcmp allowlist check is recognized', () => {
    assert.strictEqual(recognizedSyntacticFixGuard('rules.cwe-78-system-non-literal', 'if (strcmp(cmd, "ls") == 0) { system(cmd); }'), true);
});
check('an unrelated rule with no matching pattern falls through to false', () => {
    assert.strictEqual(recognizedSyntacticFixGuard('rules.cwe-120-strcpy-unsafe', 'strncpy(dst, src, 8);'), false);
});
check('format-string-non-literal and separated-allocation rules are recognized purely by rule id, regardless of patch text', () => {
    assert.strictEqual(recognizedSyntacticFixGuard('rules.cwe-134-format-string-non-literal', 'anything at all'), true);
    assert.strictEqual(recognizedSyntacticFixGuard('rules.separated-allocation', 'anything at all'), true);
});

console.log('\nrunConfiguredRepairReplay (real subprocess calls, no mocking)');
checkAsync('an empty command is not-configured, without ever spawning a process', async () => {
    const result = await runConfiguredRepairReplay('test', '', 'C:\\tmp\\patched.c', 'C:\\tmp\\src.c', __dirname, 5000);
    assert.strictEqual(result.status, 'not-configured');
});
checkAsync('a command missing the required {patchedFile} placeholder fails fast, without spawning a process', async () => {
    const result = await runConfiguredRepairReplay('witness', 'echo hi', 'C:\\tmp\\patched.c', 'C:\\tmp\\src.c', __dirname, 5000);
    assert.strictEqual(result.status, 'failed');
    assert.ok(result.message.includes('{patchedFile}'));
});
checkAsync('a real command that succeeds reports passed, with its stdout in the message', async () => {
    const result = await runConfiguredRepairReplay('test', 'Write-Output patched-ok-{patchedFile}', 'marker.c', 'src.c', process.cwd(), 15000);
    assert.strictEqual(result.status, 'passed');
    assert.ok(result.message.includes('patched-ok-'), result.message);
});
checkAsync('a real command that exits non-zero reports failed', async () => {
    const result = await runConfiguredRepairReplay('witness', 'Write-Error boom ; exit 1 # {patchedFile}', 'marker.c', 'src.c', process.cwd(), 15000);
    assert.strictEqual(result.status, 'failed');
    assert.ok(result.message.includes('repair witness replay failed'));
});

console.log('\nverificationToolVersion (real subprocess call, no mocking)');
checkAsync('a real, on-PATH tool (node --version) returns its actual first output line, not a placeholder', async () => {
    const { execFileSync } = require('child_process');
    const expected = String(execFileSync('node', ['--version'], { encoding: 'utf8' })).trim().split(/\r?\n/)[0];
    assert.strictEqual(verificationToolVersion('node', ['--version']), expected);
});
checkAsync('a nonexistent command falls back to "unavailable" rather than throwing', async () => {
    assert.strictEqual(verificationToolVersion('vulsdetector-definitely-not-a-real-command-xyz'), 'unavailable');
});
checkAsync('a quoted executable path has its surrounding quotes stripped before spawning', async () => {
    // normalizeConfiguredExecutable strips a wrapping pair of double quotes;
    // "node" (quoted) must resolve exactly as the bare node command does.
    const expected = verificationToolVersion('node', ['--version']);
    assert.strictEqual(verificationToolVersion('"node"', ['--version']), expected);
});

const { propertySinkStatements } = mod;
check('propertySinkStatements finds every write sink and ignores comments and strings', () => {
    const code = [
        'void f(char *d, const char *s, size_t n) {',
        '    // memcpy(d, s, 99);',
        '    const char *t = "strcpy(x, y);";',
        '    memcpy(d, s, n);',
        '    snprintf(d, n, "%s", s);',
        '}'
    ].join('\n');
    const sinks = propertySinkStatements(code);
    assert.deepStrictEqual(sinks.map(s => s.line), [4, 5]);
    assert.strictEqual(sinks[0].statement, 'memcpy(d, s, n);');
    assert.ok(sinks[1].statement.startsWith('snprintf('));
    assert.deepStrictEqual(propertySinkStatements('int g(void) { return 0; }'), []);
});

(async () => {
    await Promise.all(asyncChecks);
    console.log(`\n${failures === 0 ? 'all patch-verify tests passed' : `${failures} test(s) FAILED`}`);
    process.exit(failures === 0 ? 0 : 1);
})();
