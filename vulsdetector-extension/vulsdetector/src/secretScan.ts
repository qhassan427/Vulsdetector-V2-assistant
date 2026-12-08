// Extracted from extension.ts (Phase 1, Task 1.7): secret scanning -- entropy-based
// and pattern-based hardcoded-secret detection over C/C++ source text.
//
// calculateEntropy and shouldFlagHighEntropyStringLiteral are private helpers with
// no callers outside scanTextForSecrets (confirmed by grep: each call site sits
// inside scanTextForSecrets's own body), so all three move together unchanged.
//
// scanTextForSecrets keeps its exact original name and two-argument signature (no
// deps injection needed -- it is fully self-contained): integration_test.cjs binds
// `scanTextForSecrets` by name through a `module.exports.__test = {...}` block
// appended to the raw bundle text. Since the signature is unchanged, extension.ts
// imports this export directly under its own name with no wrapper -- there is only
// one declaration of `scanTextForSecrets` in the bundle (this module's), so there
// is no esbuild rename-collision risk.
//
// All three regexes in scanTextForSecrets are declared LOCAL to the function body
// (freshly constructed on every call), not module-scope -- there is no lastIndex
// statefulness hazard to carry into Task 2.4.
//
// scanForSecrets (Task 1.11) joins it: a thin file-reading wrapper around
// scanTextForSecrets with no other dependency, so its domain is this module,
// not extension.ts. Same no-wrapper reasoning as scanTextForSecrets -- there is
// only one declaration of `scanForSecrets` in the bundle now that it has moved,
// so smoke_test.cjs's `module.exports.__test = { scanForSecrets, ... }` binds
// straight to this export.
import * as fs from 'fs';
import type { Finding } from './findingTypes';

function calculateEntropy(str: string): number {
    const frequencies: Record<string, number> = {};
    for (const char of str) {
        frequencies[char] = (frequencies[char] || 0) + 1;
    }
    let entropy = 0;
    const len = str.length;
    for (const char in frequencies) {
        const p = frequencies[char] / len;
        entropy -= p * Math.log2(p);
    }
    return entropy;
}

// Shared by shouldFlagHighEntropyStringLiteral and the two declared-secret
// branches in scanTextForSecrets below (variable assignment, #define) --
// all three independently need the same "looks like a placeholder, not a
// real secret" guard over a candidate value.
function isLikelyPlaceholderSecret(value: string): boolean {
    return /placeholder|your_|insert_|<.*>|todo|example|test|dummy/i.test(value);
}

function shouldFlagHighEntropyStringLiteral(line: string, value: string, entropy: number): boolean {
    const hasCredentialContext = /\b(api[_-]?key|access[_-]?key|secret|token|password|passwd|credential|authorization|bearer|private[_-]?key)\b/i.test(line);
    const hasTokenShape = /^(?:ghp_|gho_|github_pat_|sk-|xox[baprs]-|ya29\.|eyJ)[A-Za-z0-9_\-.=]{12,}/.test(value);
    const isCommonPathOrUrl = /^[a-zA-Z0-9_\-./:]+$/.test(value) && (value.includes('/') || value.includes('.') || value.includes('://'));
    const isAlphabetTable = value.length <= 128 && new Set(value).size / value.length > 0.85 && /^[A-Za-z0-9+/=_-]+$/.test(value);

    return entropy > 4.5
        && !isLikelyPlaceholderSecret(value)
        && !isCommonPathOrUrl
        && (hasTokenShape || (hasCredentialContext && !isAlphabetTable));
}

// Shared by the variable-declaration and #define secret checks in
// scanTextForSecrets below: both reduce to "does this captured name/value
// pair clear the 3.0 entropy bar and avoid looking like a placeholder",
// differing only in ruleId and how the captured name is described in the
// message. Returns undefined (rather than pushing) on no match or a value
// that doesn't clear the bar, so the caller's existing fallthrough to the
// next check on the same line is unchanged.
function declaredSecretFinding(
    filePath: string,
    lineNumber: number,
    rawLine: string,
    match: RegExpMatchArray | null,
    ruleId: string,
    describeName: (name: string) => string
): Finding | undefined {
    if (!match) {
        return undefined;
    }
    const secretVal = match[2];
    const entropy = calculateEntropy(secretVal);
    if (entropy <= 3.0 || isLikelyPlaceholderSecret(secretVal)) {
        return undefined;
    }
    return {
        file: filePath,
        startLine: lineNumber,
        endLine: lineNumber,
        cwe: 'CWE-798',
        ruleId,
        engine: 'secret-detector',
        message: `Potential hardcoded secret ${describeName(match[1])} (value entropy: ${entropy.toFixed(2)}).`,
        confidence: 'HIGH',
        findingCode: rawLine.trim(),
        code: rawLine.trim()
    };
}

export function scanTextForSecrets(filePath: string, content: string): Finding[] {
    const findings: Finding[] = [];
    const lines = content.split(/\r?\n/);

        const privateKeyRegex = /-----BEGIN [A-Z ]+ PRIVATE KEY-----/;
        const awsKeyRegex = /(?:AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}/;
        const variableSecretRegex = /(?:const\s+)?(?:char\s*\*\s*|std::string\s+|auto\s+|const\s+char\s+\w+\s*\[\s*\]\s*)\s*(\w*(?:key|token|secret|password|passwd|auth|credential)\w*)\s*=\s*"([^"]{8,})"/i;
        const defineSecretRegex = /#define\s+(\w*(?:key|token|secret|password|passwd|auth)\w*)\s+"([^"]{8,})"/i;

    for (let i = 0; i < lines.length; i++) {
            const line = lines[i];
            const lineNumber = i + 1;

            if (privateKeyRegex.test(line)) {
                findings.push({
                    file: filePath,
                    startLine: lineNumber,
                    endLine: lineNumber,
                    cwe: 'CWE-798',
                    ruleId: 'hardcoded-private-key',
                    engine: 'secret-detector',
                    message: 'Potential hardcoded private key detected. Move this to a secure secret manager or environment variable.',
                    confidence: 'HIGH',
                    findingCode: line.trim(),
                    code: line.trim()
                });
                continue;
            }

            if (awsKeyRegex.test(line)) {
                findings.push({
                    file: filePath,
                    startLine: lineNumber,
                    endLine: lineNumber,
                    cwe: 'CWE-798',
                    ruleId: 'hardcoded-aws-key',
                    engine: 'secret-detector',
                    message: 'Potential hardcoded AWS Access Key ID detected. Use IAM roles or environment variables instead.',
                    confidence: 'HIGH',
                    findingCode: line.trim(),
                    code: line.trim()
                });
                continue;
            }

            const varFinding = declaredSecretFinding(
                filePath, lineNumber, line, line.match(variableSecretRegex),
                'hardcoded-variable-secret', name => `assigned to variable '${name}'`
            );
            if (varFinding) {
                findings.push(varFinding);
                continue;
            }

            const defFinding = declaredSecretFinding(
                filePath, lineNumber, line, line.match(defineSecretRegex),
                'hardcoded-define-secret', name => `in macro definition '${name}'`
            );
            if (defFinding) {
                findings.push(defFinding);
                continue;
            }

            const stringMatches = line.match(/"([^"]{16,})"/g);
            if (stringMatches) {
                for (const match of stringMatches) {
                    const content = match.slice(1, -1);
                    const entropy = calculateEntropy(content);
                    if (shouldFlagHighEntropyStringLiteral(line, content, entropy)) {
                        findings.push({
                            file: filePath,
                            startLine: lineNumber,
                            endLine: lineNumber,
                            cwe: 'CWE-798',
                            ruleId: 'high-entropy-string-secret',
                            engine: 'secret-detector',
                            message: `High-entropy string literal detected (entropy: ${entropy.toFixed(2)}). May contain a hardcoded credential or token.`,
                            confidence: 'MEDIUM',
                            findingCode: line.trim(),
                            code: line.trim()
                        });
                        break;
                    }
                }
            }
    }
    return findings;
}

export function scanForSecrets(filePath: string): Finding[] {
    try {
        return scanTextForSecrets(filePath, fs.readFileSync(filePath, 'utf8'));
    } catch (e) {
        console.error('Error scanning for secrets:', e);
        throw e;
    }
}
