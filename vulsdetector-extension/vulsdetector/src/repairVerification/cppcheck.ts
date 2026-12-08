import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';
import { createHash } from 'crypto';
import { deadlineProcessOptions, explainExecFile } from '../explainDeadline';
import { mapCppcheckSarifPure } from '../sarifMapping';
import { comparableRuleId } from '../ruleIdentity';

const execute = explainExecFile;
const hash = (value: string | Buffer): string => createHash('sha256').update(value).digest('hex');

export interface CppcheckRepairProof {
    sourceSha256: string;
    patchedSourceSha256: string;
    cppcheckVersion: string;
    configurationSha256: string;
    baselineDigest: string;
    patchedDigest: string;
}

export interface CppcheckRepairOptions {
    file: string;
    originalSource: string;
    patchedSource: string;
    ruleId: string;
    alertStart: number;
    alertEnd: number;
    replacementStart: number;
    originalEnd: number;
    replacementEnd: number;
    cppcheckCommand: string;
    securityOnly?: boolean;
    includePaths?: string[];
    timeoutMs?: number;
    appliedReplay?: boolean;
    isCurrent?: () => boolean;
}

export type CppcheckRunner = (
    command: string,
    args: string[],
    options: { cwd?: string; timeout: number; maxBuffer: number; windowsHide: boolean; encoding: 'utf8' }
) => Promise<{ stdout: string; stderr?: string }>;

export function validateCppcheckRepairProof(
    proof: CppcheckRepairProof | undefined,
    file: string,
    currentConfig?: { cppcheckVersion?: string; configurationSha256?: string },
    currentSource?: string,
    applied = false
): { valid: boolean; reason?: string } {
    if (!proof) {
        return { valid: false, reason: 'No Cppcheck repair proof is attached.' };
    }
    let source = currentSource;
    if (source === undefined) {
        if (!fs.existsSync(file)) {
            return { valid: false, reason: 'Verified source file no longer exists.' };
        }
        source = fs.readFileSync(file, 'utf8');
    }
    const expectedHash = applied ? proof.patchedSourceSha256 : proof.sourceSha256;
    if (expectedHash !== hash(source)) {
        return {
            valid: false,
            reason: applied
                ? 'Saved source differs from the Cppcheck-verified patch.'
                : 'Source file changed after Cppcheck verification.'
        };
    }
    if (currentConfig?.cppcheckVersion && currentConfig.cppcheckVersion !== proof.cppcheckVersion) {
        return { valid: false, reason: 'Cppcheck version changed after verification.' };
    }
    if (currentConfig?.configurationSha256 && currentConfig.configurationSha256 !== proof.configurationSha256) {
        return { valid: false, reason: 'Cppcheck verification configuration changed after certification.' };
    }
    return { valid: true };
}

export async function verifyCppcheckRepair(
    options: CppcheckRepairOptions,
    runner?: CppcheckRunner
): Promise<{ passed: boolean; message: string; proof?: CppcheckRepairProof }> {
    let temporary: string | undefined;
    const run: CppcheckRunner = runner || (async (cmd, args, opts) => {
        const res = await execute(cmd, args, deadlineProcessOptions(opts));
        return { stdout: String(res.stdout || ''), stderr: String(res.stderr || '') };
    });

    try {
        if (options.isCurrent?.() === false) {
            throw new Error('Project or editor changed before Cppcheck verification; run verification again.');
        }
        const replacementRegion = options.patchedSource.replace(/\r\n?/g, '\n')
            .split('\n').slice(options.replacementStart - 1, options.replacementEnd).join('\n');
        if (/\bcppcheck-suppress\b/i.test(replacementRegion)) {
            throw new Error('Suggested fix contains a Cppcheck inline suppression in the replacement region.');
        }
        if (fs.existsSync(options.file)) {
            const currentDiskSource = fs.readFileSync(options.file, 'utf8');
            const expectedLive = options.appliedReplay ? options.patchedSource : options.originalSource;
            if (hash(currentDiskSource) !== hash(expectedLive)) {
                throw new Error('The source file changed before Cppcheck repair verification started.');
            }
        }

        temporary = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-cppcheck-repair-'));
        const ext = path.extname(options.file) || '.cpp';
        const baselineFile = path.join(temporary, `baseline${ext}`);
        const patchedFile = path.join(temporary, `patched${ext}`);

        fs.writeFileSync(baselineFile, options.originalSource, 'utf8');
        fs.writeFileSync(patchedFile, options.patchedSource, 'utf8');

        const timeout = Math.max(1000, Math.min(options.timeoutMs ?? 60000, 300000));
        const runOpts = { cwd: temporary, timeout, maxBuffer: 20 * 1024 * 1024, windowsHide: true, encoding: 'utf8' as const };

        let cppcheckVersion = 'unknown';
        try {
            const versionRes = await run(options.cppcheckCommand, ['--version'], runOpts);
            cppcheckVersion = String(versionRes.stdout || versionRes.stderr || 'unknown').trim().split(/\r?\n/)[0];
        } catch (e: any) {
            throw new Error(`Cppcheck executable failed or unavailable (${options.cppcheckCommand}): ${e?.message || e}`);
        }

        const buildArgs = (targetFile: string) => [
            '--output-format=sarif',
            '--enable=warning',
            '--inconclusive',
            '--check-level=normal',
            '--inline-suppr',
            '--quiet',
            ...(options.includePaths || []).filter(Boolean).map(inc => `-I${inc}`),
            targetFile
        ];

        // 1. Run baseline
        let baselineRaw = '';
        try {
            const res = await run(options.cppcheckCommand, buildArgs(baselineFile), runOpts);
            baselineRaw = String(res.stderr || res.stdout || '').trim();
        } catch (e: any) {
            const raw = String(e.stderr || e.stdout || '').trim();
            if (raw.startsWith('{')) {
                baselineRaw = raw;
            } else {
                throw new Error(`Cppcheck baseline analysis failed: ${e.message || e}`);
            }
        }

        const baselineFindings = baselineRaw
            ? mapCppcheckSarifPure(baselineRaw, [baselineFile], options.securityOnly ?? true)
            : [];

        const originatingRule = comparableRuleId(options.ruleId);
        const baselineReproduced = baselineFindings.some(f =>
            comparableRuleId(f.ruleId) === originatingRule
            && f.startLine <= options.alertEnd
            && f.endLine >= options.alertStart
        );

        if (!baselineReproduced) {
            throw new Error(`The isolated baseline did not reproduce the original Cppcheck alert (${options.ruleId} at lines ${options.alertStart}-${options.alertEnd}).`);
        }

        // 2. Run patched
        let patchedRaw = '';
        try {
            const res = await run(options.cppcheckCommand, buildArgs(patchedFile), runOpts);
            patchedRaw = String(res.stderr || res.stdout || '').trim();
        } catch (e: any) {
            const raw = String(e.stderr || e.stdout || '').trim();
            if (raw.startsWith('{')) {
                patchedRaw = raw;
            } else {
                throw new Error(`Cppcheck patched analysis failed: ${e.message || e}`);
            }
        }

        const patchedFindings = patchedRaw
            ? mapCppcheckSarifPure(patchedRaw, [patchedFile], options.securityOnly ?? true)
            : [];

        // 3. Confirm originating rule disappeared from replacement region
        const remainingAlerts = patchedFindings.filter(f =>
            comparableRuleId(f.ruleId) === originatingRule
            && f.startLine <= options.replacementEnd
            && f.endLine >= options.replacementStart
        );
        if (remainingAlerts.length > 0) {
            throw new Error(`The originating Cppcheck rule (${options.ruleId}) still reports the patched function.`);
        }

        // 4. Line-offset normalization and no new findings check
        const key = (rule: string, line: number) => `${rule}::${line}`;
        const baselineCounts = new Map<string, number>();
        for (const f of baselineFindings) {
            if (f.startLine <= options.originalEnd && f.endLine >= options.replacementStart) {
                continue;
            }
            const delta = f.startLine > options.originalEnd ? options.replacementEnd - options.originalEnd : 0;
            const k = key(comparableRuleId(f.ruleId), f.startLine + delta);
            baselineCounts.set(k, (baselineCounts.get(k) || 0) + 1);
        }

        for (const f of patchedFindings) {
            const k = key(comparableRuleId(f.ruleId), f.startLine);
            const current = baselineCounts.get(k) || 0;
            if (current <= 0) {
                throw new Error(`Patched analysis introduced an unmatched Cppcheck finding: ${f.ruleId} at line ${f.startLine}.`);
            }
            baselineCounts.set(k, current - 1);
        }

        const configurationSha256 = hash(JSON.stringify({
            command: options.cppcheckCommand,
            securityOnly: options.securityOnly ?? true,
            includePaths: options.includePaths ?? []
        }));

        const proof: CppcheckRepairProof = {
            sourceSha256: hash(options.originalSource),
            patchedSourceSha256: hash(options.patchedSource),
            cppcheckVersion,
            configurationSha256,
            baselineDigest: hash(baselineRaw),
            patchedDigest: hash(patchedRaw)
        };

        return {
            passed: true,
            message: 'Cppcheck verification passed: originating alert removed with no new findings introduced.',
            proof
        };
    } catch (e: any) {
        return {
            passed: false,
            message: `Cppcheck verification failed: ${String(e?.stderr || e?.message || e).trim().slice(-1400)}`
        };
    } finally {
        if (temporary && path.dirname(temporary) === path.resolve(os.tmpdir()) && path.basename(temporary).startsWith('vulsdetector-cppcheck-repair-')) {
            try {
                fs.rmSync(temporary, { recursive: true, force: true });
            } catch {
                // best-effort cleanup
            }
        }
    }
}
