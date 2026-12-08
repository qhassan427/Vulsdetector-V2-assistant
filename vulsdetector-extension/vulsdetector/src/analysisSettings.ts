import type { AnalysisIssue } from './scanOutcome';
import {
    DEFAULT_ANALYSIS_INCLUDE_PATTERNS,
    DEFAULT_ANALYSIS_EXCLUDE_PATTERNS
} from './sourceDiscovery';

export interface ReadonlyConfig {
    get<T>(key: string, fallback: T): T;
}

export type ParseRecoveryMode = 'off' | 'project' | 'save';

export interface AnalysisSettings {
    includePatterns: string[];
    excludePatterns: string[];
    sourceAdmissionLimit: number;
    compileDatabasePaths: string[];
    configurationIds: string[];
    recoveryMode: ParseRecoveryMode;
    perFileTimeoutMs: number;
    totalTimeoutMs: number;
    concurrency: number;
    localAnalysisMaxFiles: number;
    localAnalysisMaxTotalBytes: number;
    contextResolutionMaxFiles: number;
    issues: AnalysisIssue[];
}

const MISSING_SENTINEL = Symbol('missing-setting');

function readRaw(config: ReadonlyConfig, key: string): unknown {
    const direct = config.get<unknown>(key, MISSING_SENTINEL);
    if (direct !== MISSING_SENTINEL) {
        return direct;
    }
    const withPrefix = config.get<unknown>(`vulsdetector.${key}`, MISSING_SENTINEL);
    if (withPrefix !== MISSING_SENTINEL) {
        return withPrefix;
    }
    return undefined;
}

function parseStringArray(
    raw: unknown,
    settingKey: string,
    defaultSupplier: () => string[],
    issues: AnalysisIssue[]
): string[] {
    if (raw === undefined) {
        return defaultSupplier();
    }
    if (!Array.isArray(raw)) {
        issues.push({
            code: 'analysis-setting-invalid',
            message: `Setting 'vulsdetector.${settingKey}' must be an array of nonempty strings.`
        });
        return defaultSupplier();
    }
    for (const item of raw) {
        if (typeof item !== 'string' || item.trim().length === 0) {
            issues.push({
                code: 'analysis-setting-invalid',
                message: `Setting 'vulsdetector.${settingKey}' must contain only nonempty, non-whitespace strings.`
            });
            return defaultSupplier();
        }
    }
    return [...raw];
}

function parseNonnegativeInteger(
    raw: unknown,
    settingKey: string,
    defaultValue: number,
    issues: AnalysisIssue[]
): number {
    if (raw === undefined) {
        return defaultValue;
    }
    if (typeof raw !== 'number' || !Number.isSafeInteger(raw)) {
        issues.push({
            code: 'analysis-setting-invalid',
            message: `Setting 'vulsdetector.${settingKey}' must be a nonnegative integer.`
        });
        return defaultValue;
    }
    if (raw < 0) {
        issues.push({
            code: 'analysis-setting-invalid',
            message: `Setting 'vulsdetector.${settingKey}' cannot be negative; defaulted to ${defaultValue}.`
        });
        return defaultValue;
    }
    return raw;
}

function parseRangedInteger(
    raw: unknown,
    settingKey: string,
    defaultValue: number,
    min: number,
    max: number,
    issues: AnalysisIssue[]
): number {
    if (raw === undefined) {
        return defaultValue;
    }
    if (typeof raw !== 'number' || !Number.isSafeInteger(raw)) {
        issues.push({
            code: 'analysis-setting-invalid',
            message: `Setting 'vulsdetector.${settingKey}' must be an integer between ${min} and ${max}.`
        });
        return defaultValue;
    }
    if (raw < min) {
        issues.push({
            code: 'analysis-setting-clamped',
            message: `Setting 'vulsdetector.${settingKey}' was clamped to minimum value ${min}.`
        });
        return min;
    }
    if (raw > max) {
        issues.push({
            code: 'analysis-setting-clamped',
            message: `Setting 'vulsdetector.${settingKey}' was clamped to maximum value ${max}.`
        });
        return max;
    }
    return raw;
}

function parseRecoveryMode(
    raw: unknown,
    settingKey: string,
    defaultValue: ParseRecoveryMode,
    issues: AnalysisIssue[]
): ParseRecoveryMode {
    if (raw === undefined) {
        return defaultValue;
    }
    if (raw === 'off' || raw === 'project' || raw === 'save') {
        return raw;
    }
    issues.push({
        code: 'analysis-setting-invalid',
        message: `Setting 'vulsdetector.${settingKey}' must be one of: 'off', 'project', 'save'.`
    });
    return defaultValue;
}

/**
 * Pure adapter to read and validate resource-scoped analysis settings from VS Code configuration.
 * Missing values receive documented defaults. Malformed values produce 'analysis-setting-invalid'.
 * Out-of-range budget integers are clamped with 'analysis-setting-clamped'.
 * Conflicting timeouts produce 'analysis-settings-inconsistent' with perFileTimeoutMs clamped down.
 */
export function readAnalysisSettings(config: ReadonlyConfig): AnalysisSettings {
    const issues: AnalysisIssue[] = [];

    const includePatterns = parseStringArray(
        readRaw(config, 'analysis.includePatterns'),
        'analysis.includePatterns',
        () => [...DEFAULT_ANALYSIS_INCLUDE_PATTERNS],
        issues
    );

    const excludePatterns = parseStringArray(
        readRaw(config, 'analysis.excludePatterns'),
        'analysis.excludePatterns',
        () => [...DEFAULT_ANALYSIS_EXCLUDE_PATTERNS],
        issues
    );

    const sourceAdmissionLimit = parseNonnegativeInteger(
        readRaw(config, 'analysis.sourceAdmissionLimit'),
        'analysis.sourceAdmissionLimit',
        10000,
        issues
    );

    const compileDatabasePaths = parseStringArray(
        readRaw(config, 'analysis.compileDatabasePaths'),
        'analysis.compileDatabasePaths',
        () => [],
        issues
    );

    const configurationIds = parseStringArray(
        readRaw(config, 'analysis.configurationIds'),
        'analysis.configurationIds',
        () => [],
        issues
    );

    const recoveryMode = parseRecoveryMode(
        readRaw(config, 'parseRecovery.mode'),
        'parseRecovery.mode',
        'project',
        issues
    );

    let perFileTimeoutMs = parseRangedInteger(
        readRaw(config, 'parseRecovery.perFileTimeoutMs'),
        'parseRecovery.perFileTimeoutMs',
        30000,
        1000,
        120000,
        issues
    );

    const totalTimeoutMs = parseRangedInteger(
        readRaw(config, 'parseRecovery.totalTimeoutMs'),
        'parseRecovery.totalTimeoutMs',
        120000,
        1000,
        600000,
        issues
    );

    const concurrency = parseRangedInteger(
        readRaw(config, 'parseRecovery.concurrency'),
        'parseRecovery.concurrency',
        2,
        1,
        4,
        issues
    );

    const localAnalysisMaxFiles = parseNonnegativeInteger(
        readRaw(config, 'localAnalysisMaxFiles'),
        'localAnalysisMaxFiles',
        500,
        issues
    );

    const localAnalysisMaxTotalBytes = parseNonnegativeInteger(
        readRaw(config, 'localAnalysisMaxTotalBytes'),
        'localAnalysisMaxTotalBytes',
        32000000,
        issues
    );

    const contextResolutionMaxFiles = parseNonnegativeInteger(
        readRaw(config, 'contextResolutionMaxFiles'),
        'contextResolutionMaxFiles',
        4000,
        issues
    );

    if (totalTimeoutMs < perFileTimeoutMs) {
        issues.push({
            code: 'analysis-settings-inconsistent',
            message: `Setting 'vulsdetector.parseRecovery.perFileTimeoutMs' (${perFileTimeoutMs} ms) cannot exceed 'vulsdetector.parseRecovery.totalTimeoutMs' (${totalTimeoutMs} ms); perFileTimeoutMs was reduced to ${totalTimeoutMs} ms.`
        });
        perFileTimeoutMs = totalTimeoutMs;
    }

    return {
        includePatterns,
        excludePatterns,
        sourceAdmissionLimit,
        compileDatabasePaths,
        configurationIds,
        recoveryMode,
        perFileTimeoutMs,
        totalTimeoutMs,
        concurrency,
        localAnalysisMaxFiles,
        localAnalysisMaxTotalBytes,
        contextResolutionMaxFiles,
        issues
    };
}
