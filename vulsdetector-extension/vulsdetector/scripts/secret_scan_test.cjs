'use strict';
/*
 * Task 2.4 (Phase 2): secret-scan tests for src/secretScan.ts.
 *
 * Fully self-contained, no vscode, no injected deps -- scanTextForSecrets is
 * bound by exact name in integration_test.cjs's __test block, and
 * scanForSecrets (a thin fs.readFileSync wrapper around it) is bound the same
 * way in smoke_test.cjs's. Both load here with a plain require() against
 * out/secretScan.js.
 */
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const mod = require(path.join(__dirname, '..', 'out', 'secretScan.js'));
const { scanTextForSecrets, scanForSecrets } = mod;

let failures = 0;
function check(name, fn) {
    try { fn(); console.log(`  ok   ${name}`); }
    catch (error) { failures++; console.log(`  FAIL ${name}\n       ${error.message}`); }
}

console.log('scanTextForSecrets -- private-key and AWS-key patterns');
check('a PEM private-key header is flagged as hardcoded-private-key, HIGH confidence', () => {
    const findings = scanTextForSecrets('a.c', '-----BEGIN RSA PRIVATE KEY-----\nMIIExyz...\n');
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].ruleId, 'hardcoded-private-key');
    assert.strictEqual(findings[0].cwe, 'CWE-798');
    assert.strictEqual(findings[0].confidence, 'HIGH');
    assert.strictEqual(findings[0].startLine, 1);
});
check('an AWS Access Key ID pattern (AKIA + 16 chars) is flagged as hardcoded-aws-key', () => {
    const findings = scanTextForSecrets('a.c', 'const char *key = "AKIAABCDEFGHIJKLMNOP";');
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].ruleId, 'hardcoded-aws-key');
});
check('a private-key line and an AWS-key line on different lines each get their own finding, at the correct 1-based line number', () => {
    const text = 'int x = 1;\n-----BEGIN EC PRIVATE KEY-----\nint y = 2;\nchar *k = "AKIAABCDEFGHIJKLMNOP";\n';
    const findings = scanTextForSecrets('a.c', text);
    assert.strictEqual(findings.length, 2);
    assert.strictEqual(findings[0].startLine, 2);
    assert.strictEqual(findings[1].startLine, 4);
});

console.log('\nscanTextForSecrets -- declared-variable and #define secrets (entropy-gated)');
check('a char* variable named like a secret, with a high-entropy value, is flagged', () => {
    const findings = scanTextForSecrets('a.c', 'char *api_key = "xK9$mQ2!zR7#pL4wN8vT";');
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].ruleId, 'hardcoded-variable-secret');
    assert.ok(findings[0].message.includes("'api_key'"));
});
check('a std::string variable named like a secret is also matched', () => {
    const findings = scanTextForSecrets('a.c', 'std::string auth_token = "zQ8#nR3$wL6!kM9pX2v";');
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].ruleId, 'hardcoded-variable-secret');
});
check('a low-entropy value assigned to a secret-named variable is NOT flagged (below the 3.0 threshold)', () => {
    const findings = scanTextForSecrets('a.c', 'char *password = "aaaaaaaaaaaaaaaa";');
    assert.deepStrictEqual(findings, []);
});
check('an obvious placeholder value is never flagged, even with a secret-shaped name and enough length', () => {
    const findings = scanTextForSecrets('a.c', 'char *api_key = "your_api_key_here_12345";');
    assert.deepStrictEqual(findings, []);
});
check('a #define with a secret-shaped name and high-entropy value is flagged as hardcoded-define-secret', () => {
    const findings = scanTextForSecrets('a.c', '#define API_SECRET "zQ8#nR3$wL6!kM9pX2v"');
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].ruleId, 'hardcoded-define-secret');
    assert.ok(findings[0].message.includes('API_SECRET'));
});
check('a variable NOT named like a secret is never flagged by the variable-secret rule, regardless of entropy', () => {
    const findings = scanTextForSecrets('a.c', 'char *greeting = "zQ8#nR3$wL6!kM9pX2v";');
    assert.deepStrictEqual(findings, []);
});

console.log('\nscanTextForSecrets -- high-entropy generic string-literal fallback');
check('a token-shaped literal (ghp_... GitHub PAT prefix) is flagged even with no credential-context keyword nearby', () => {
    const findings = scanTextForSecrets('a.c', 'const char *x = "ghp_1234567890abcdefghijklmnopqrstuv";');
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].ruleId, 'high-entropy-string-secret');
    assert.strictEqual(findings[0].confidence, 'MEDIUM');
});
// entropy > 4.5 requires roughly 23+ DISTINCT characters (the theoretical max
// for a string of N all-unique characters is log2(N); log2(22) = 4.459 still
// falls short, log2(23) = 4.524 clears it) -- so every fixture below uses a
// 23-character, all-distinct-character value, not just a "random-looking" one.
const HIGH_ENTROPY_VALUE = 'zQ8#nR3$wL6!kM9pX2v7YjF'; // 23 chars, 23 distinct, entropy ~4.52
check('a high-entropy literal near a credential-context keyword elsewhere on the same line is flagged', () => {
    // hasCredentialContext uses \b word-boundary matching, which does NOT split
    // camelCase -- "setAuthorization" has no boundary before "Authorization" since
    // both surrounding characters are word characters, so it would NOT match.
    // Use a quoted header name instead, where the closing/opening quote gives a
    // real (non-word-char) boundary around "Authorization".
    const findings = scanTextForSecrets('a.c', `req.setHeader("Authorization", "${HIGH_ENTROPY_VALUE}");`);
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].ruleId, 'high-entropy-string-secret');
});
check('a high-entropy literal with NEITHER a token shape NOR credential context is not flagged', () => {
    const findings = scanTextForSecrets('a.c', `const char *x = "${HIGH_ENTROPY_VALUE}";`);
    assert.deepStrictEqual(findings, []);
});
check('a path-like or URL-like string is never flagged, even with a credential keyword nearby', () => {
    const findings = scanTextForSecrets('a.c', '// token path\nconst char *x = "/usr/local/etc/config/settings.ini";');
    assert.deepStrictEqual(findings, []);
});
check('an alphabet/lookup table (near-uniform character distribution, base64 alphabet) is not flagged even near a credential keyword', () => {
    // shouldFlagHighEntropyStringLiteral's isAlphabetTable guard: every symbol
    // used about once, restricted to the base64-ish charset.
    const alphabetTable = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    const findings = scanTextForSecrets('a.c', `// secret encoding table\nconst char *b64_alphabet = "${alphabetTable}";`);
    assert.deepStrictEqual(findings, []);
});
check('a short string (under 16 characters) never reaches the high-entropy fallback check at all', () => {
    const findings = scanTextForSecrets('a.c', 'const char *x = "ghp_short";');
    assert.deepStrictEqual(findings, []);
});
check('multiple high-entropy literals on one line each produce at most one finding for that line (breaks after the first match)', () => {
    const findings = scanTextForSecrets('a.c', 'f("ghp_1234567890abcdefghijklmnop", "gho_1234567890abcdefghijklmnop");');
    assert.strictEqual(findings.length, 1);
});

console.log('\nscanTextForSecrets -- structural behavior');
check('an empty file produces no findings', () => {
    assert.deepStrictEqual(scanTextForSecrets('a.c', ''), []);
});
check('CRLF and LF line endings are both split correctly, keeping line numbers 1-based and accurate', () => {
    const findings = scanTextForSecrets('a.c', 'int x;\r\n-----BEGIN RSA PRIVATE KEY-----\r\nint y;\r\n');
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].startLine, 2);
});
check('findingCode and code both carry the trimmed source line', () => {
    const findings = scanTextForSecrets('a.c', '    -----BEGIN RSA PRIVATE KEY-----   ');
    assert.strictEqual(findings[0].findingCode, '-----BEGIN RSA PRIVATE KEY-----');
    assert.strictEqual(findings[0].code, '-----BEGIN RSA PRIVATE KEY-----');
});
check('the file path passed in is carried through to every finding unchanged', () => {
    const findings = scanTextForSecrets('src/weird path/a.c', '-----BEGIN RSA PRIVATE KEY-----');
    assert.strictEqual(findings[0].file, 'src/weird path/a.c');
});

console.log('\nscanForSecrets -- real filesystem read');
const tmpFile = path.join(os.tmpdir(), `vulsdetector-secret-scan-test-${process.pid}.c`);
check('scanForSecrets reads the real file from disk and scans its real content', () => {
    fs.writeFileSync(tmpFile, 'char *api_key = "xK9$mQ2!zR7#pL4wN8vT";\n', 'utf8');
    try {
        const findings = scanForSecrets(tmpFile);
        assert.strictEqual(findings.length, 1);
        assert.strictEqual(findings[0].file, tmpFile);
    } finally {
        fs.unlinkSync(tmpFile);
    }
});
check('scanForSecrets rethrows (rather than swallowing) when the file does not exist', () => {
    assert.throws(() => scanForSecrets(path.join(os.tmpdir(), 'vulsdetector-does-not-exist-xyz.c')));
});

console.log(`\n${failures === 0 ? 'all secret-scan tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
