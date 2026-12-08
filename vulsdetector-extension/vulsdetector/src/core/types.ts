// VS-Code-free core contracts. src/core/** must never import 'vscode', directly
// or through extension.ts, kaggleIntegration.ts, editorProofTrail.ts,
// report/previewApplyUi.ts or ui/* (enforced by scripts/core_import_guard.cjs).
import type { ReadonlyConfig } from '../analysisSettings';
import type { ScanResultCache } from '../scanCache';
import type { ScanSourceSnapshot } from '../recoveryCoordinator';
import type { Finding } from '../findingTypes';

export type { ReadonlyConfig, ScanResultCache, ScanSourceSnapshot };

export type CoreLogLevel = 'info' | 'warn' | 'error';

export interface CoreOpenBuffer {
    path: string;
    text: string;
    version: number;
    isDirty: boolean;
}

export interface ExecOptions {
    cwd?: string;
    timeout?: number;
    maxBuffer?: number;
    signal?: AbortSignal;
    env?: NodeJS.ProcessEnv;
    windowsHide?: boolean;
}

export interface ExecResult {
    stdout: string;
    stderr: string;
}

/** Process runner seam; the default implementation wraps child_process. */
export type ExecRunner = (file: string, args: string[], options?: ExecOptions) => Promise<ExecResult>;

/**
 * Everything the analysis pipeline needs from its host. The VS Code extension,
 * the CLI and the MCP server each supply their own implementation.
 */
export interface CoreHost {
    config: ReadonlyConfig | ((file?: string) => ReadonlyConfig);
    roots: readonly string[];
    workspaceTrusted: boolean;
    openBuffers?: () => Iterable<CoreOpenBuffer>;
    progress?: (msg: string) => void;
    log?: (level: CoreLogLevel, msg: string) => void;
    /** Replaces showWarningMessage, e.g. warnAboutUnanalyzedFiles. */
    warn?: (msg: string) => void;
    signal?: AbortSignal;
    exec?: ExecRunner;
    /** Semgrep-only result cache; other engines are never cached. */
    scanCache?: ScanResultCache;
}

export type SnapshotStatus = 'unbound' | 'available' | 'evicted';

export interface SnapshotAvailability {
    status: SnapshotStatus;
    sources?: readonly ScanSourceSnapshot[];
    reason?: string;
}

/**
 * Replaces ensureFindingSourceSnapshotAvailable and the module-level snapshot
 * store: resolves the captured source proof bound to a finding, recapturing
 * from current source when the stored copy was evicted and still matches its
 * scan receipt.
 */
export interface SnapshotAccess {
    ensureAvailable(finding: Finding): SnapshotAvailability;
}

export function resolveConfig(host: Pick<CoreHost, 'config'>, file?: string): ReadonlyConfig {
    return typeof host.config === 'function' ? host.config(file) : host.config;
}
