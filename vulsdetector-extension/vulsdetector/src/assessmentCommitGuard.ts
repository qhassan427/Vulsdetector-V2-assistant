'use strict';
/**
 * src/assessmentCommitGuard.ts
 *
 * Production commit guard for asynchronous finding assessment refreshes (e.g. on-demand CodeQL).
 *
 * Protects against:
 * 1. Stale scan generations / same-title rescans.
 * 2. Source edits during asynchronous operations.
 * 3. Dependency / header modifications during analysis.
 * 4. Configuration / target data model changes during analysis.
 * 5. Finding removal or reordering in the active findings collection.
 * 6. Workspace root identity mismatch.
 *
 * All identity inputs are validated strictly; missing identity data causes rejection.
 */

import * as fs from 'fs';
import * as path from 'path';
import * as crypto from 'crypto';
import type { Finding } from './findingTypes';

export interface CommitSnapshot {
    scanGenerationId: string;
    findingFingerprint: string;
    sourceFileCanonical: string;
    sourceHash: string;
    dependencyHash: string;
    configFingerprint: string;
    workspaceIdentity: string;
    capturedAt: string;
}

export interface CommitVerificationResult {
    ok: boolean;
    reason?: string;
    currentFinding?: Finding;
}

const ASSESSMENT_CONFIG_KEYS = [
    'targetDataModel',
    'semgrepRulesPath',
    'semgrepCommand',
    'semgrepCommandArgs',
    'enableCppcheck',
    'cppcheckCommand',
    'enableCodeql',
    'codeqlCommand',
    'codeqlDatabaseCacheDir',
    'codeqlPackPath',
    'codeqlCustomPackPath'
];

/**
 * Computes a stable, non-fallback fingerprint for a finding.
 * Missing required identity information throws an error to reject incomplete findings.
 */
export function computeStableFingerprint(
    canonicalFile: string,
    startLine: number,
    endLine: number,
    ruleId: string,
    findingCodeOrSinkText: string,
    sourceHash: string
): string {
    if (!canonicalFile || !ruleId || !sourceHash || !findingCodeOrSinkText) {
        throw new Error('Incomplete identity data for finding fingerprint');
    }
    if (typeof startLine !== 'number' || typeof endLine !== 'number' || startLine <= 0 || endLine <= 0) {
        throw new Error(`Invalid line range for finding fingerprint: ${startLine}-${endLine}`);
    }

    return crypto.createHash('sha256')
        .update([
            canonicalFile.toLowerCase(),
            startLine,
            endLine,
            ruleId.trim().toLowerCase(),
            findingCodeOrSinkText.trim(),
            sourceHash
        ].join('|'))
        .digest('hex');
}

/**
 * Computes SHA256 of the source file on disk.
 */
export function computeSourceHash(filePath: string): string {
    if (!fs.existsSync(filePath)) {
        throw new Error(`Source file does not exist: ${filePath}`);
    }
    const content = fs.readFileSync(filePath);
    return crypto.createHash('sha256').update(content).digest('hex');
}

/**
 * Computes deterministic dependency hash from bounded source files manifest.
 */
export function computeDependencyHash(sourceFiles: string[], workspaceRoot: string): string {
    const canonicalRoot = path.resolve(workspaceRoot);
    const sorted = [...sourceFiles].sort((a, b) => {
        const relA = path.relative(canonicalRoot, a).toLowerCase();
        const relB = path.relative(canonicalRoot, b).toLowerCase();
        return relA.localeCompare(relB);
    });

    const hash = crypto.createHash('sha256');
    for (const file of sorted) {
        const rel = path.relative(canonicalRoot, file).replace(/\\/g, '/').toLowerCase();
        try {
            const stat = fs.statSync(file);
            if (stat.isFile()) {
                const content = fs.readFileSync(file);
                hash.update(`file:${rel}\n`);
                hash.update(content);
                hash.update('\n');
            } else {
                hash.update(`dir:${rel}\n`);
            }
        } catch {
            hash.update(`missing:${rel}\n`);
        }
    }
    return hash.digest('hex');
}

/**
 * Computes deterministic fingerprint of assessment-relevant configuration.
 * Strictly excludes any API keys or credentials.
 */
export function computeConfigFingerprint(config: any): string {
    const entries: Array<[string, any]> = [];
    for (const key of ASSESSMENT_CONFIG_KEYS) {
        const val = typeof config?.get === 'function' ? config.get(key) : config?.[key];
        entries.push([key, val ?? null]);
    }
    entries.sort((a, b) => a[0].localeCompare(b[0]));
    return crypto.createHash('sha256').update(JSON.stringify(entries)).digest('hex');
}

/**
 * Captures an immutable commit snapshot *before* any asynchronous operation.
 */
export function captureCommitSnapshot(
    scanGenerationId: string,
    finding: Finding,
    workspaceRoot: string,
    config: any,
    sourceFiles: string[] = []
): CommitSnapshot {
    if (!scanGenerationId || typeof scanGenerationId !== 'string') {
        throw new Error('Invalid or missing scanGenerationId');
    }
    if (!finding || !finding.file) {
        throw new Error('Invalid finding for commit snapshot');
    }

    const canonicalFile = path.resolve(finding.file);
    const sourceHash = computeSourceHash(canonicalFile);
    const codeSnippet = finding.findingCode || finding.code || '';
    const findingFingerprint = computeStableFingerprint(
        canonicalFile,
        finding.startLine,
        finding.endLine,
        finding.ruleId,
        codeSnippet,
        sourceHash
    );

    const dependencyHash = computeDependencyHash(sourceFiles.length ? sourceFiles : [canonicalFile], workspaceRoot);
    const configFingerprint = computeConfigFingerprint(config);
    const workspaceIdentity = path.resolve(workspaceRoot).toLowerCase();

    return {
        scanGenerationId,
        findingFingerprint,
        sourceFileCanonical: canonicalFile,
        sourceHash,
        dependencyHash,
        configFingerprint,
        workspaceIdentity,
        capturedAt: new Date().toISOString()
    };
}

/**
 * Verifies all identity preconditions immediately before committing an assessment.
 * Locates the current finding in the active generation's findings array rather than
 * mutating a stale reference.
 */
export function verifyCommitGuard(
    snapshot: CommitSnapshot,
    currentScanGenerationId: string,
    currentFindings: Finding[],
    currentWorkspaceRoot: string,
    currentConfig: any,
    currentSourceFiles: string[] = []
): CommitVerificationResult {
    // 1. Scan generation check
    if (!currentScanGenerationId || currentScanGenerationId !== snapshot.scanGenerationId) {
        return {
            ok: false,
            reason: `Scan generation mismatch: active scan is ${currentScanGenerationId}, snapshot was ${snapshot.scanGenerationId}`
        };
    }

    // 2. Workspace identity check
    const currentWorkspaceIdentity = path.resolve(currentWorkspaceRoot).toLowerCase();
    if (currentWorkspaceIdentity !== snapshot.workspaceIdentity) {
        return {
            ok: false,
            reason: `Workspace identity mismatch: current is ${currentWorkspaceIdentity}, snapshot was ${snapshot.workspaceIdentity}`
        };
    }

    // 3. Source file hash check
    let currentSourceHash = '';
    try {
        currentSourceHash = computeSourceHash(snapshot.sourceFileCanonical);
    } catch (e: any) {
        return {
            ok: false,
            reason: `Source file unavailable or modified: ${e.message}`
        };
    }
    if (currentSourceHash !== snapshot.sourceHash) {
        return {
            ok: false,
            reason: 'Source file was modified on disk during analysis'
        };
    }

    // 4. Configuration fingerprint check
    const currentConfigFingerprint = computeConfigFingerprint(currentConfig);
    if (currentConfigFingerprint !== snapshot.configFingerprint) {
        return {
            ok: false,
            reason: 'Assessment configuration was changed during analysis'
        };
    }

    // 5. Dependency hash check
    const currentDepHash = computeDependencyHash(
        currentSourceFiles.length ? currentSourceFiles : [snapshot.sourceFileCanonical],
        currentWorkspaceRoot
    );
    if (currentDepHash !== snapshot.dependencyHash) {
        return {
            ok: false,
            reason: 'Workspace dependencies were modified during analysis'
        };
    }

    // 6. Locate target finding in current findings collection by stable fingerprint
    if (!Array.isArray(currentFindings) || currentFindings.length === 0) {
        return {
            ok: false,
            reason: 'Current findings collection is empty or invalid'
        };
    }

    const currentFinding = currentFindings.find(f => {
        try {
            const canFile = path.resolve(f.file);
            if (canFile.toLowerCase() !== snapshot.sourceFileCanonical.toLowerCase()) {
                return false;
            }
            const snippet = f.findingCode || f.code || '';
            const fp = computeStableFingerprint(canFile, f.startLine, f.endLine, f.ruleId, snippet, currentSourceHash);
            return fp === snapshot.findingFingerprint;
        } catch {
            return false;
        }
    });

    if (!currentFinding) {
        return {
            ok: false,
            reason: 'Target finding is no longer present in current scan findings'
        };
    }

    return {
        ok: true,
        currentFinding
    };
}
