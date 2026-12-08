import * as fs from 'fs/promises';
import * as path from 'path';
import {
    sourceIdentity,
    type AnalysisIssue,
    type DiscoveryManifest,
    type ExcludedDirectory
} from './scanOutcome';

export const DEFAULT_ANALYSIS_INCLUDE_PATTERNS: readonly string[] = ['**/*.{c,cc,cpp,cxx,h,hh,hpp,hxx}'];
/** Policy mirrors repoBuildCommand's directory and test/demo filename exclusions. */
export const DEFAULT_ANALYSIS_EXCLUDE_PATTERNS: readonly string[] = [
    '**/{.git,node_modules,dist,out,build,cmake-build*,.vscode,.vulsdetector-*,test,tests,docs,examples,contrib,vendor,third_party,external}/**',
    '**/{test,tests,demo,example,examples,sample,samples}{,[-_]*}/**',
    '**/*{test,tests}.cpp', '**/{test,tests,demo,example,sample}{,[-_.]*}.{c,cc,cpp,cxx,h,hh,hpp,hxx}',
    '**/*[-_.]{test,tests,demo,example,sample}{,[-_.]*}.{c,cc,cpp,cxx,h,hh,hpp,hxx}'
];
export interface DiscoveryOptions {
    includePatterns?: readonly string[];
    excludePatterns?: readonly string[];
    /** Admission is an analysis budget, not an inventory limit. */
    sourceAdmissionLimit?: number;
    /** Optional inventory budget; reaching it means incomplete discovery. */
    discoveryLimit?: number;
    localPathIdentityPolicy?: 'canonical';
}
export interface AdmissionSelection {
    admittedFiles: string[];
    deferredFiles: string[];
    eligibleLowerBound: number;
    eligibleExact: boolean;
    inventoryComplete: boolean;
}
export interface ScopedDiscoveryEntry {
    root: string;
    options: DiscoveryOptions;
}
export interface ScopedAdmissionResult {
    discovery: DiscoveryManifest;
    admission: AdmissionSelection;
}

function compareStrings(a: string, b: string): number {
    return a < b ? -1 : a > b ? 1 : 0;
}
function isOutsideRoot(root: string, candidate: string): boolean {
    const relative = path.relative(root, candidate);
    return relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative);
}
function expandBraces(pattern: string): string[] {
    const start = pattern.indexOf('{');
    if (start < 0) { return [pattern]; }
    const end = pattern.indexOf('}', start);
    if (end < 0) { throw new Error('Unclosed glob brace'); }
    return pattern.slice(start + 1, end).split(',').flatMap(value =>
        expandBraces(pattern.slice(0, start) + value + pattern.slice(end + 1))
    );
}
function globExpression(pattern: string): RegExp {
    let expression = '';
    for (let i = 0; i < pattern.length; i++) {
        const ch = pattern[i];
        if (ch === '*' && pattern[i + 1] === '*') {
            i++;
            if (pattern[i + 1] === '/') { i++; expression += '(?:.*/)?'; } else { expression += '.*'; }
        } else if (ch === '*') {
            expression += '[^/]*';
        } else if (ch === '?') {
            expression += '[^/]';
        } else if (ch === '[') {
            const end = pattern.indexOf(']', i + 1);
            if (end < 0) { throw new Error('Unclosed glob class'); }
            expression += pattern.slice(i, end + 1);
            i = end;
        } else {
            expression += ch.replace(/[\\^$+?.()|{}]/g, '\\$&');
        }
    }
    return new RegExp(`^${expression}$`, process.platform === 'win32' ? 'i' : '');
}
function matchers(patterns: readonly string[]): RegExp[] {
    return patterns.flatMap(expandBraces).map(globExpression);
}
function isSubtreeExcludePattern(pattern: string): boolean {
    if (!pattern.endsWith('/**') || pattern.length <= 3) { return false; }
    const prefix = pattern.slice(0, -3);
    if (prefix.length === 0 || prefix.endsWith('/')) { return false; }
    let inClass = false;
    for (let i = 0; i < prefix.length; i++) {
        if (prefix[i] === '[' && !inClass) { inClass = true; }
        else if (prefix[i] === ']' && inClass) { inClass = false; }
    }
    return !inClass;
}
function compileDirectoryPruners(patterns: readonly string[]): Array<{ prefix: RegExp; full: RegExp }> {
    const pruners: Array<{ prefix: RegExp; full: RegExp }> = [];
    for (const expanded of patterns.flatMap(expandBraces)) {
        if (!isSubtreeExcludePattern(expanded)) { continue; }
        pruners.push({
            prefix: globExpression(expanded.slice(0, -3)),
            full: globExpression(expanded)
        });
    }
    return pruners;
}

export async function discoverSources(roots: string[], options: DiscoveryOptions, signal: AbortSignal): Promise<DiscoveryManifest> {
    const excludedDirectories: ExcludedDirectory[] = [];
    const manifest: DiscoveryManifest = {
        roots: [],
        includedFiles: [],
        excludedFiles: [],
        excludedDirectories,
        includePatterns: [...(options.includePatterns ?? DEFAULT_ANALYSIS_INCLUDE_PATTERNS)],
        excludePatterns: [...(options.excludePatterns ?? DEFAULT_ANALYSIS_EXCLUDE_PATTERNS)],
        discoveryComplete: true,
        issues: []
    };
    let includes: RegExp[];
    let excludes: RegExp[];
    let pruners: Array<{ prefix: RegExp; full: RegExp }>;
    try {
        includes = matchers(manifest.includePatterns);
        excludes = matchers(manifest.excludePatterns);
        pruners = compileDirectoryPruners(manifest.excludePatterns);
    } catch (error) {
        manifest.discoveryComplete = false;
        manifest.issues.push({ code: 'discovery-invalid-pattern', message: String(error) });
        return manifest;
    }
    const directories = new Set<string>();
    const files = new Set<string>();
    const prunedDirs = new Set<string>();
    const resolvedRoots: string[] = [];
    const canonicalRootIds = new Set<string>();
    const limit = options.discoveryLimit && options.discoveryLimit > 0 ? options.discoveryLimit : undefined;
    let stopped = false;
    const fail = (code: string, message: string, file?: string): void => {
        manifest.discoveryComplete = false;
        manifest.issues.push({ code, message, file });
    };
    const checkCancel = (): boolean => {
        if (!signal.aborted) { return false; }
        if (!stopped) { fail('discovery-cancelled', 'Source inventory was cancelled.'); }
        stopped = true;
        return true;
    };
    const shouldPruneDirectory = (relativeDir: string): boolean => {
        if (!relativeDir) { return false; }
        return pruners.some(pruner =>
            pruner.prefix.test(relativeDir)
            && pruner.full.test(`${relativeDir}/__vulsdetector_probe__.c`)
            && pruner.full.test(`${relativeDir}/__vulsdetector_sub__/__vulsdetector_probe__.cpp`)
        );
    };
    const recordPrunedDirectory = (directoryPath: string): void => {
        const key = sourceIdentity(directoryPath);
        if (prunedDirs.has(key)) { return; }
        prunedDirs.add(key);
        excludedDirectories.push({
            directory: directoryPath,
            reason: 'excluded directory pruned (contents unenumerated)',
            enumerated: false
        });
    };

    for (const root of roots) {
        if (stopped || checkCancel()) { break; }
        if (/^[a-z][a-z\d+.-]*:\/\//i.test(root)) {
            fail('discovery-unsupported-uri', 'Only local filesystem paths are supported.', root);
            continue;
        }
        try {
            const canonical = await fs.realpath(path.resolve(root));
            const rootId = sourceIdentity(canonical);
            if (!canonicalRootIds.has(rootId)) {
                canonicalRootIds.add(rootId);
                manifest.roots.push(canonical);
            }
            resolvedRoots.push(canonical);
        } catch (error) {
            fail('discovery-unreadable-root', String(error), root);
        }
    }

    async function walk(directory: string, root: string): Promise<void> {
        if (stopped || checkCancel()) { return; }
        let actual: string;
        try {
            actual = await fs.realpath(directory);
        } catch (error) {
            fail('discovery-unreadable-path', String(error), directory);
            return;
        }
        // Avoid traversing symlinks outside the declared local roots, independent of root order.
        if (isOutsideRoot(root, actual)) {
            fail('discovery-outside-root', 'A directory link points outside its declared root.', directory);
            return;
        }
        const id = sourceIdentity(actual);
        if (directories.has(id)) { return; }
        const relativeActual = path.relative(root, actual).replace(/\\/g, '/');
        if (relativeActual && !canonicalRootIds.has(id) && shouldPruneDirectory(relativeActual)) {
            recordPrunedDirectory(actual);
            return;
        }
        directories.add(id);
        let dirents;
        try {
            dirents = await fs.readdir(actual, { withFileTypes: true });
        } catch (error) {
            fail('discovery-unreadable-directory', String(error), actual);
            return;
        }
        for (const entry of dirents.sort((a, b) => compareStrings(a.name, b.name))) {
            if (stopped || checkCancel()) { return; }
            const full = path.join(actual, entry.name);
            if (entry.isSymbolicLink()) {
                const stat = await fs.stat(full).catch(error => {
                    fail('discovery-unreadable-link', String(error), full);
                    return undefined;
                });
                if (!stat) { continue; }
                if (stat.isDirectory()) {
                    await walk(full, root);
                    continue;
                }
                if (!stat.isFile()) { continue; }
            } else if (entry.isDirectory()) {
                const relativeDir = path.relative(root, full).replace(/\\/g, '/');
                if (!canonicalRootIds.has(sourceIdentity(full)) && shouldPruneDirectory(relativeDir)) {
                    recordPrunedDirectory(full);
                    continue;
                }
                await walk(full, root);
                continue;
            } else if (!entry.isFile()) {
                continue;
            }
            const relative = path.relative(root, full).replace(/\\/g, '/');
            if (!includes.some(regex => regex.test(relative))) { continue; }
            let canonical: string;
            try {
                canonical = await fs.realpath(full);
            } catch (error) {
                fail('discovery-unreadable-path', String(error), full);
                continue;
            }
            if (isOutsideRoot(root, canonical)) {
                fail('discovery-outside-root', 'A file link points outside its declared root.', full);
                continue;
            }
            const key = sourceIdentity(canonical);
            if (files.has(key)) { continue; }
            files.add(key);
            const canonicalRelative = path.relative(root, canonical).replace(/\\/g, '/');
            if (excludes.some(regex => regex.test(relative) || (!isOutsideRoot(root, canonical) && regex.test(canonicalRelative)))) {
                manifest.excludedFiles.push({ file: canonical, reason: 'declared exclusion pattern' });
                continue;
            }
            if (limit && manifest.includedFiles.length >= limit) {
                stopped = true;
                manifest.truncationLimit = limit;
                fail('discovery-truncated', 'The inventory limit was reached; remaining file count is unknown.');
                return;
            }
            manifest.includedFiles.push(canonical);
        }
    }

    for (const canonical of resolvedRoots) {
        if (stopped || checkCancel()) { break; }
        await walk(canonical, canonical);
    }
    manifest.includedFiles.sort(compareStrings);
    manifest.excludedFiles.sort((a, b) => compareStrings(a.file, b.file));
    excludedDirectories.sort((a, b) => compareStrings(a.directory, b.directory));
    return manifest;
}

export function admitDiscoveredSources(manifest: DiscoveryManifest, limit: number): AdmissionSelection {
    const deduped = new Map<string, string>();
    for (const file of manifest.includedFiles) {
        const key = sourceIdentity(file);
        if (!deduped.has(key)) {
            deduped.set(key, file);
        }
    }
    const eligibleFiles = [...deduped.values()].sort(compareStrings);
    const inventoryComplete = Boolean(manifest.discoveryComplete) && manifest.truncationLimit === undefined;
    const cap = typeof limit === 'number' && Number.isFinite(limit) && limit > 0 ? Math.floor(limit) : 0;
    const admittedFiles = cap > 0 ? eligibleFiles.slice(0, cap) : [...eligibleFiles];
    const deferredFiles = cap > 0 ? eligibleFiles.slice(cap) : [];
    return {
        admittedFiles,
        deferredFiles,
        eligibleLowerBound: eligibleFiles.length,
        eligibleExact: inventoryComplete,
        inventoryComplete
    };
}

export async function discoverAndAdmitScopedRoots(
    entries: readonly ScopedDiscoveryEntry[],
    signal: AbortSignal
): Promise<ScopedAdmissionResult> {
    if (entries.length === 0) {
        const empty: DiscoveryManifest = {
            roots: [],
            includedFiles: [],
            excludedFiles: [],
            excludedDirectories: [],
            includePatterns: [...DEFAULT_ANALYSIS_INCLUDE_PATTERNS],
            excludePatterns: [...DEFAULT_ANALYSIS_EXCLUDE_PATTERNS],
            discoveryComplete: !signal.aborted,
            issues: signal.aborted ? [{ code: 'discovery-cancelled', message: 'Source inventory was cancelled.' }] : []
        };
        return { discovery: empty, admission: admitDiscoveredSources(empty, 0) };
    }
    const roots: string[] = [];
    const rootIds = new Set<string>();
    const includedMap = new Map<string, string>();
    const admittedIds = new Set<string>();
    const excludedMap = new Map<string, { file: string; reason: string }>();
    const excludedDirMap = new Map<string, ExcludedDirectory>();
    const includePatterns: string[] = [];
    const excludePatterns: string[] = [];
    const issues: AnalysisIssue[] = [];
    let discoveryComplete = true;
    let truncationLimit: number | undefined;

    for (const entry of entries) {
        if (signal.aborted) {
            discoveryComplete = false;
            issues.push({ code: 'discovery-cancelled', message: 'Source inventory was cancelled.' });
            break;
        }
        const manifest = await discoverSources([entry.root], entry.options, signal);
        const selection = admitDiscoveredSources(manifest, entry.options.sourceAdmissionLimit ?? 10000);
        for (const r of manifest.roots) {
            const key = sourceIdentity(r);
            if (!rootIds.has(key)) { rootIds.add(key); roots.push(r); }
        }
        for (const p of manifest.includePatterns) {
            if (!includePatterns.includes(p)) { includePatterns.push(p); }
        }
        for (const p of manifest.excludePatterns) {
            if (!excludePatterns.includes(p)) { excludePatterns.push(p); }
        }
        for (const f of manifest.includedFiles) {
            const key = sourceIdentity(f);
            if (!includedMap.has(key)) { includedMap.set(key, f); }
        }
        for (const f of selection.admittedFiles) {
            admittedIds.add(sourceIdentity(f));
        }
        for (const ex of manifest.excludedFiles) {
            const key = sourceIdentity(ex.file);
            if (!excludedMap.has(key)) { excludedMap.set(key, ex); }
        }
        for (const dir of manifest.excludedDirectories ?? []) {
            const key = sourceIdentity(dir.directory);
            if (!excludedDirMap.has(key)) { excludedDirMap.set(key, dir); }
        }
        if (!manifest.discoveryComplete) { discoveryComplete = false; }
        if (manifest.truncationLimit !== undefined && truncationLimit === undefined) {
            truncationLimit = manifest.truncationLimit;
        }
        issues.push(...manifest.issues);
    }

    const includedFiles = [...includedMap.values()].sort(compareStrings);
    const admittedFiles = includedFiles.filter(file => admittedIds.has(sourceIdentity(file)));
    const deferredFiles = includedFiles.filter(file => !admittedIds.has(sourceIdentity(file)));
    const excludedFiles = [...excludedMap.values()].sort((a, b) => compareStrings(a.file, b.file));
    const excludedDirectories = [...excludedDirMap.values()].sort((a, b) => compareStrings(a.directory, b.directory));
    const discovery: DiscoveryManifest = {
        roots,
        includedFiles,
        excludedFiles,
        excludedDirectories,
        includePatterns,
        excludePatterns,
        discoveryComplete,
        ...(truncationLimit !== undefined ? { truncationLimit } : {}),
        issues
    };
    const inventoryComplete = discoveryComplete && truncationLimit === undefined;
    return {
        discovery,
        admission: {
            admittedFiles,
            deferredFiles,
            eligibleLowerBound: includedFiles.length,
            eligibleExact: inventoryComplete,
            inventoryComplete
        }
    };
}
