// Extracted from extension.ts (Phase 1, Task 1.9): patch-verification support --
// code normalization, compiler-diagnostic extraction, patched-source construction,
// repair-regression guards, configured repair-replay, and verification certificate
// hashing.
//
// Measured, not assumed (the plan itself flags this figure as inferred): the
// "39-symbol patch-verification community" was traced from verifySuggestedFix's
// transitive callee closure plus certificate-cluster siblings. Of that closure,
// the SAFE members that are genuinely PRIVATE to this domain (all callers stay
// in extension.ts, or move here too) are the 11 functions in this module.
// comparableRuleId, extractLineRangeSource, and normalizeConfiguredExecutable
// are SAFE but are NOT among those 11 -- each has several external call sites
// spread across large COUPLED functions elsewhere in extension.ts, so they are
// genuinely shared utilities, not patch-verification-private helpers. Task 1.9
// deferred them to extension.ts with an injected-dependency workaround pending
// Task 1.11's shared-helper policy; Task 1.11 gave each a real owning module
// (./ruleIdentity, ./functionContext, ./toolExecution respectively) and this
// file now imports all three directly -- isProvablySafeRepairRegression,
// recognizedSyntacticFixGuard, and verificationToolVersion no longer take them
// as injected dependencies.
//
// The other COUPLED members of the closure that stay in extension.ts, named per
// the plan's acceptance criterion: verifySuggestedFix, runFixContextVerification,
// attachFixVerification, createPatchCandidate, verifyAppliedPatch,
// applyPatchCandidate, applyAllVerifiedPatches, createVerificationCertificate,
// validateVerificationCertificate, repairConfigurationSha256,
// runOriginatingSemgrepRule, getSemgrepInvocation, getToolCommand,
// resolveFixVerificationRulesPath, resolveSemgrepRulesPath, runSemgrep. Also
// SAFE-but-shared, incidentally reached from this closure but belonging to the
// Job-1 scanning/dashboard domains rather than patch verification: extractCwe
// and displayRuleId moved alongside comparableRuleId into ./ruleIdentity in this
// same task; mapSemgrepParseErrors, readSemgrepRuleIds, resolveSemgrepResultPath,
// and scanForSecrets remain in extension.ts pending their own Task 1.11 sweep.
//
// Dependency-direction / ordering: none of these 11 call anything in the
// patch-verification COUPLED cluster, and Task 1.8 already confirmed context is
// called BY patch-verification, never the reverse -- consistent with this
// module having no import back into extension.ts.
//
// Adjudication-identifier hard-stop grep (sound|refute|judge|adjudicat, case
// insensitive) against all 11 bodies before moving: zero hits.
//
// None of these 11 names are bound by name in any of the three by-name binder
// files (integration_test.cjs, unresolved_ranking_integration_test.cjs,
// smoke_test.cjs), confirmed by grep -- so no Pure-suffix/wrapper treatment is
// needed anywhere in this module; extension.ts imports each directly under its
// bare name.
//
// runConfiguredRepairReplay re-derives `const execFileAsync = promisify(execFile)`
// locally rather than importing it from extension.ts: it is a stateless,
// side-effect-free construction (promisify has no mutable module state), so
// re-deriving it here carries none of the "forked mutable state" risk the audit
// script warns about for moduleLet/moduleConstMutable bindings.
import * as fs from 'fs';
import { execFileSync } from 'child_process';
import { explainExecFile, remainingExplainTime } from './explainDeadline';
import * as crypto from 'crypto';
import type { Finding, VerificationCertificate } from './findingTypes';
import { comparableRuleId } from './ruleIdentity';
import { extractLineRangeSource } from './functionContext';
import { normalizeConfiguredExecutable } from './toolExecution';

const execFileAsync = explainExecFile;

export function compactCode(code: string): string {
    return code.replace(/\s+/g, ' ').trim();
}

export function stripCommentsAndStrings(code: string): string {
    return code
        .replace(/\/\*[\s\S]*?\*\//g, '')       // Remove /*...*/ comments
        .replace(/\/\/.*/g, '')                 // Remove //... comments
        .replace(/"(?:[^"\\]|\\.)*"/g, '""');   // Replace "..." with ""
}

/** Length-preserving mask: comments and string/char literal bodies become spaces; newlines are kept. */
function maskCommentsAndLiterals(code: string): string {
    const blank = (text: string): string => text.replace(/[^\r\n]/g, ' ');
    return code.replace(/\/\*[\s\S]*?(?:\*\/|$)|\/\/[^\r\n]*|"(?:[^"\\\r\n]|\\.)*"|'(?:[^'\\\r\n]|\\.)*'/g, blank);
}

/**
 * Every memory/string write call statement in the code (comments and literals ignored).
 * Used to make property replay stricter: all such sinks in a patched function must be
 * evidenced, not only the originally reported one.
 */
export function propertySinkStatements(source: string): Array<{ statement: string; line: number }> {
    const masked = maskCommentsAndLiterals(source);
    const pattern = /\b(?:memcpy|memmove|memset|strcpy|strcat|strncpy|strncat|sprintf|vsprintf|snprintf|vsnprintf|stpcpy|gets)\s*\(/g;
    const statements: Array<{ statement: string; line: number }> = [];
    let match: RegExpExecArray | null;
    while ((match = pattern.exec(masked)) !== null) {
        const start = match.index;
        const open = masked.indexOf('(', start);
        let depth = 0;
        let close = -1;
        for (let index = open; index < masked.length; index++) {
            if (masked[index] === '(') { depth++; }
            else if (masked[index] === ')' && --depth === 0) { close = index; break; }
        }
        if (close < 0) { continue; }
        let end = close + 1;
        while (/\s/.test(masked[end] || '')) { end++; }
        if (masked[end] === ';') { end++; }
        statements.push({ statement: source.slice(start, end).trim(), line: masked.slice(0, start).split(/\r?\n/).length });
        pattern.lastIndex = end;
    }
    return statements;
}

export function extractCompilerDiagnostic(output: string): string {
    const lines = output.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
    const errorLine = lines.find(line => /\berror:/.test(line));
    const warningLine = lines.find(line => /\bwarning:/.test(line));
    return (errorLine || warningLine || lines[0] || 'Compiler reported a syntax error.').slice(0, 240);
}

export function buildPatchedSourceForVerification(finding: Finding, fix: string, capturedSource?: string): {
    source?: string;
    originalSource?: string;
    replacementStartLine?: number;
    replacementEndLine?: number;
    error?: string;
} {
    if (!finding.code?.trim()) {
        return { error: 'Context verification requires the complete original function.' };
    }
    if (!fs.existsSync(finding.file)) {
        return { error: 'The original source file no longer exists.' };
    }

    const source = (capturedSource ?? fs.readFileSync(finding.file, 'utf8')).replace(/\r\n?/g, '\n');
    const originalCode = finding.code.replace(/\r\n?/g, '\n');
    const startOffset = source.indexOf(originalCode);
    if (startOffset < 0) {
        return { error: 'Could not locate the original function in the current source file. The file may have changed since the scan.' };
    }

    const prefix = source.slice(0, startOffset);
    const replacementStartLine = prefix.split('\n').length;
    const replacementEndLine = replacementStartLine + fix.split(/\r?\n/).length - 1;
    return {
        source: `${prefix}${fix}${source.slice(startOffset + originalCode.length)}`,
        originalSource: source,
        replacementStartLine,
        replacementEndLine
    };
}

/** Consume occurrences rather than allowing an existing rule ID to cover arbitrarily many new matches. */
export function newRepairOccurrences(baseline: Finding[], patched: Finding[], region: {originalEndLine:number;replacementEndLine:number}): Finding[] {
    const delta=region.replacementEndLine-region.originalEndLine;
    const key=(finding:Finding,after:boolean):string=>JSON.stringify([finding.engine,comparableRuleId(finding.ruleId),
        finding.analysisProvenance?.configurationId || 'default',
        finding.startLine-(after && finding.startLine>region.replacementEndLine?delta:0),
        finding.endLine-(after && finding.endLine>region.replacementEndLine?delta:0),finding.startColumn,finding.endColumn,
        finding.findingCode?.trim() || finding.matchId]);
    const counts=new Map<string,number>();
    for(const finding of baseline) { const identity=key(finding,false);counts.set(identity,(counts.get(identity)||0)+1); }
    return patched.filter(finding=>{const identity=key(finding,true),count=counts.get(identity)||0;if(!count){return true;}counts.set(identity,count-1);return false;});
}

export function isProvablySafeRepairRegression(
    finding: Finding,
    replacementCode: string
): boolean {
    const rule = comparableRuleId(finding.ruleId);
    if (!rule.includes('length-subtraction-as-size')) { return false; }
    const statement = finding.findingCode || extractLineRangeSource(finding.file, finding.startLine, finding.endLine);
    const subtraction = /sizeof\s*\(\s*([A-Za-z_]\w*)\s*\)\s*-\s*(\d+)/.exec(statement);
    if (!subtraction) { return false; }
    const array = subtraction[1].replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const capacity = new RegExp(`\\bchar\\s+${array}\\s*\\[\\s*(\\d+)\\s*\\]`).exec(replacementCode);
    return Boolean(capacity && Number(subtraction[2]) <= Number(capacity[1]));
}

export async function runConfiguredRepairReplay(
    label: 'test' | 'witness',
    command: string,
    patchedFile: string,
    sourceFile: string,
    workspaceRoot: string,
    timeoutMs: number
): Promise<{ status: 'passed' | 'failed' | 'not-configured'; message: string }> {
    if (!command.trim()) {
        return { status: 'not-configured', message: `No project-specific repair ${label} command is configured.` };
    }
    if (!command.includes('{patchedFile}')) {
        return {
            status: 'failed',
            message: `Configured repair ${label} command must contain {patchedFile} so it verifies the temporary patch.`
        };
    }
    const quote = (value: string) => process.platform === 'win32'
        ? `'${value.replace(/'/g, "''")}'`
        : `'${value.replace(/'/g, "'\\''")}'`;
    const expanded = command
        .replaceAll('{patchedFile}', quote(patchedFile))
        .replaceAll('{sourceFile}', quote(sourceFile))
        .replaceAll('{workspaceRoot}', quote(workspaceRoot));
    const executable = process.platform === 'win32' ? 'powershell.exe' : '/bin/sh';
    const args = process.platform === 'win32'
        ? ['-NoProfile', '-NonInteractive', '-Command', expanded]
        : ['-c', expanded];
    try {
        const { stdout, stderr } = await execFileAsync(executable, args, {
            cwd: workspaceRoot,
            encoding: 'utf8',
            timeout: timeoutMs,
            maxBuffer: 5 * 1024 * 1024,
            windowsHide: true
        });
        const detail = `${stdout || ''}\n${stderr || ''}`.trim().replace(/\s+/g, ' ').slice(0, 300);
        return {
            status: 'passed',
            message: `Configured repair ${label} replay passed${detail ? `: ${detail}` : '.'}`
        };
    } catch (error: any) {
        const detail = `${error.stderr || error.stdout || error.message || error}`.trim().replace(/\s+/g, ' ').slice(0, 300);
        return { status: 'failed', message: `Configured repair ${label} replay failed: ${detail}` };
    }
}

export function verificationHash(value: string): string {
    return crypto.createHash('sha256').update(value.replace(/\r\n?/g, '\n')).digest('hex');
}

export function certificateDigest(certificate: Omit<VerificationCertificate, 'certificateSha256'>): string {
    return verificationHash(JSON.stringify(certificate));
}

export function verificationToolVersion(command: string, args: string[] = ['--version']): string {
    try {
        return String(execFileSync(normalizeConfiguredExecutable(command), args, {
            encoding: 'utf8',
            timeout: remainingExplainTime(10000),
            windowsHide: true
        })).trim().split(/\r?\n/)[0].slice(0, 240);
    } catch {
        return 'unavailable';
    }
}

export function cleanReplacementCode(raw: string): string {
    let code = raw.trim();
    // Longest alternative first: JS regex alternation is first-match-wins, not
    // longest-match -- with (?:c|cpp|c\+\+)?, 'c' matches immediately (the rest
    // of the pattern still succeeds since \s* can match zero-width), so 'cpp'
    // and 'c++' were never tried and their extra "pp"/"++" leaked into the
    // captured code. Ordering longest-to-shortest fixes it without changing
    // anything else about the pattern.
    const fenced = code.match(/^```(?:c\+\+|cpp|c)?\s*([\s\S]*?)\s*```$/i);
    if (fenced) {
        code = fenced[1].trim();
    }

    return code
        .split(/\r?\n/)
        .filter(line => !line.trim().startsWith('#include'))
        .join('\n')
        .trim();
}

export function recognizedSyntacticFixGuard(ruleId: string, replacementCode: string): boolean {
    const rule = comparableRuleId(ruleId);
    const patch = replacementCode.toLowerCase();
    if (rule.includes('cwe-22')) {
        const hasTraversalGuard = patch.includes('strstr') && patch.includes('..');
        const hasAbsoluteGuard = patch.includes('strchr') || patch.includes('/') || patch.includes('\\');
        return patch.includes('realpath') || patch.includes('canonical') || (hasTraversalGuard && hasAbsoluteGuard);
    }
    if (rule.includes('system-non-literal')) {
        return patch.includes('==') || patch.includes('strcmp');
    }
    return rule.includes('format-string-non-literal') || rule.includes('separated-allocation');
}
