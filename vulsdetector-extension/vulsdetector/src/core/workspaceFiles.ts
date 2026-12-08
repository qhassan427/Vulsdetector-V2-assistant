// Pure filesystem workspace walker and context builder for hosts without
// vscode.workspace.findFiles (CLI, MCP). The extension's own
// buildWorkspaceContext keeps using findFiles so its file order, exclusions and
// relative names stay exactly as they were.
import * as fs from 'fs';
import * as path from 'path';
import { WorkspaceContext, type WorkspaceContextOptions } from '../workspaceContext';
import { readAnalysisSettings } from '../analysisSettings';
import { sourceIdentity } from '../scanOutcome';
import { resolveConfig, type CoreHost } from './types';

/** Same pattern as buildWorkspaceContext: **\/*.{c,h,cc,cpp,cxx,hpp,hh,hxx,inc}. */
export const WORKSPACE_CONTEXT_EXTENSIONS: ReadonlySet<string> =
    new Set(['.c', '.h', '.cc', '.cpp', '.cxx', '.hpp', '.hh', '.hxx', '.inc']);
/** Same exclusion as buildWorkspaceContext: **\/{node_modules,.git,out,dist,build}/**. */
export const WORKSPACE_CONTEXT_SKIP_DIRS: ReadonlySet<string> =
    new Set(['node_modules', '.git', 'out', 'dist', 'build']);

export function safeRealpathSync(target: string): string {
    try {
        return fs.realpathSync(target);
    } catch {
        return path.resolve(target);
    }
}

export function isWithinRoot(file: string, root: string): boolean {
    const canonRoot = safeRealpathSync(root);
    const canonFile = safeRealpathSync(file);
    const rel = path.relative(canonRoot, canonFile);
    return rel === '' || (!rel.startsWith(`..${path.sep}`) && rel !== '..' && !path.isAbsolute(rel));
}

export interface WalkOptions {
    extensions: ReadonlySet<string>;
    /** True for an entry name (file or directory) that must not be visited. */
    skip: (name: string) => boolean;
    signal?: AbortSignal;
}

/**
 * Depth-first, name-sorted walk of `root` that never leaves it (symlinks are
 * followed only while their target stays inside the root and unvisited).
 * `onFile` returns true to stop the walk.
 */
export function walkSourceFiles(root: string, options: WalkOptions, onFile: (file: string) => boolean | void): void {
    const canonRoot = safeRealpathSync(root);
    const visitedDirs = new Set<string>();
    let stopped = false;
    const walk = (dir: string): void => {
        if (stopped || options.signal?.aborted) { return; }
        const canonDir = safeRealpathSync(dir);
        if (!isWithinRoot(canonDir, canonRoot)) { return; }
        const dirKey = sourceIdentity(canonDir);
        if (visitedDirs.has(dirKey)) { return; }
        visitedDirs.add(dirKey);
        let entries: fs.Dirent[];
        try {
            entries = fs.readdirSync(canonDir, { withFileTypes: true });
        } catch {
            return;
        }
        entries.sort((a, b) => a.name.localeCompare(b.name));
        for (const entry of entries) {
            if (stopped || options.signal?.aborted) { return; }
            if (options.skip(entry.name)) { continue; }
            const full = path.join(canonDir, entry.name);
            let isDir = entry.isDirectory();
            let isFile = entry.isFile();
            if (entry.isSymbolicLink()) {
                try {
                    const stat = fs.statSync(full);
                    isDir = stat.isDirectory();
                    isFile = stat.isFile();
                } catch {
                    continue;
                }
            }
            if (isDir) {
                walk(full);
            } else if (isFile && options.extensions.has(path.extname(entry.name).toLowerCase())) {
                if (isWithinRoot(full, canonRoot) && onFile(full)) {
                    stopped = true;
                    return;
                }
            }
        }
    };
    walk(canonRoot);
}

/**
 * Filesystem counterpart of the extension's buildWorkspaceContext: honours
 * enableContextResolution and contextResolutionMaxFiles, records deferred,
 * cancelled and unreadable files so completeness is never overstated, and
 * returns undefined when disabled or when nothing was indexed.
 */
export async function buildWorkspaceContextCore(
    host: CoreHost, options?: WorkspaceContextOptions
): Promise<WorkspaceContext | undefined> {
    const config = resolveConfig(host);
    if (!config.get<boolean>('enableContextResolution', true)) {
        return undefined;
    }
    if (!host.roots.length) {
        return undefined;
    }
    const started = Date.now();
    try {
        const settings = readAnalysisSettings(config);
        const maxFiles = options?.maxFiles ?? settings.contextResolutionMaxFiles;
        const findLimit = maxFiles > 0 ? maxFiles + 1 : undefined;
        const files: Array<{ file: string; root: string }> = [];
        for (const root of host.roots) {
            walkSourceFiles(root, {
                extensions: WORKSPACE_CONTEXT_EXTENSIONS,
                skip: name => WORKSPACE_CONTEXT_SKIP_DIRS.has(name),
                signal: options?.signal ?? host.signal
            }, file => {
                files.push({ file, root });
                return findLimit !== undefined && files.length >= findLimit;
            });
            if (findLimit !== undefined && files.length >= findLimit) { break; }
        }
        const context = new WorkspaceContext({
            ...options,
            maxFiles
        });
        const signal = options?.signal ?? host.signal;
        for (let i = 0; i < files.length; i++) {
            if (signal?.aborted) {
                context.recordDeferredFiles(files.length - i, 'cancelled');
                break;
            }
            if (maxFiles > 0 && context.stats.files >= maxFiles) {
                context.recordDeferredFiles(files.length - i, 'max-files');
                break;
            }
            const { file, root } = files[i];
            try {
                const source = (await fs.promises.readFile(file)).toString('utf8');
                context.addSource(source, path.relative(root, file).replace(/\\/g, '/'));
            } catch {
                // An unreadable file is recorded so completeness is not overstated, not fatal.
                context.recordReadFailure();
            }
        }
        const stats = context.finishIncrementalBuild(Date.now() - started);
        if (!context.isReady) {
            return undefined;
        }
        host.log?.('info', `context index: ${stats.files} files, ${stats.macros} macros, ` +
            `${stats.declarations} declarations, ${stats.types} types in ${stats.buildMs}ms` +
            (stats.truncated ? ' (truncated)' : ''));
        return context;
    } catch (error) {
        // Indexing is an enhancement; never let it break a scan.
        host.log?.('warn', `context index unavailable: ${String((error as Error)?.message || error)}`);
        return undefined;
    }
}
