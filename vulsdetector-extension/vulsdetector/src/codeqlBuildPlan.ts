import * as fs from 'fs';
import * as path from 'path';
import { createHash } from 'crypto';
import { spawn } from 'child_process';
import { resolveBuildProfilesSync, tokenizeCommand, type BuildOptions, type BuildProfile } from './buildConfiguration';
import { getCompilableCppSources, getHeaderSources, createHeaderOnlyCodeQLStubs, quoteCmdArg, quotePowerShellSingle } from './repoBuildCommand';
import { sourceIdentity } from './scanOutcome';

export type CodeQLBuildMethod =
    | 'configured'
    | 'compile-commands'
    | 'build-script'
    | 'cmake'
    | 'make'
    | 'auto-powershell'
    | 'auto-posix'
    | 'refused';

export interface CodeQLCompilerDependency {
    kind: string;
    file: string;
    sha256: string;
}

export interface CodeQLCompilerEntry {
    file: string;
    cwd: string;
    executable: string;
    args: string[];
    profileId: string;
    dependencies?: CodeQLCompilerDependency[];
    dependencyState?: 'complete' | 'partial' | 'unknown';
    dependencySha256?: string;
}

export interface CodeQLBuildPlanInput {
    rootPath?: string;
    configuredCommand?: string;
    compileCommandsPath?: string;
    defaultCommand?: string;
    defaultMethod?: 'build-script' | 'cmake' | 'make';
    compilableSourceCount?: number;
    headerSourceCount?: number;
    sourceFiles?: readonly string[];
    autoBuildMaxSources?: number;
    buildTimeoutMs?: number;
    workspaceTrusted?: boolean;
    platform?: NodeJS.Platform;
    compileDatabasePaths?: readonly string[];
    configurationIds?: readonly string[];
    allowedCompilers?: readonly string[];
    cCompilerCommand?: string;
    cppCompilerCommand?: string;
    querySpecs?: readonly string[];
    codeqlVersion?: string;
    rulesSha256?: string;
}

export interface CodeQLBuildPlan {
    status: 'ready' | 'refused';
    refused: boolean;
    method: CodeQLBuildMethod;
    command: string;
    reason: string;
    cwd: string;
    timeoutMs: number;
    inputFingerprint: string;
    compileCommandsPath?: string;
    entries?: CodeQLCompilerEntry[];
    skippedEntries?: Array<{ file: string; reason: string }>;
    buildInputsComplete?: boolean;
    incompleteReasons?: string[];
}

export const DEFAULT_CODEQL_AUTO_BUILD_MAX_SOURCES = 400;
export const DEFAULT_CODEQL_BUILD_TIMEOUT_MS = 600_000;

function sha256(value: string | Buffer): string {
    return createHash('sha256').update(value).digest('hex');
}

function safeFileSha256(filePath: string): string {
    try {
        const stat = fs.statSync(filePath);
        if (!stat.isFile() || stat.size > 16 * 1024 * 1024) {
            return `stat:${stat.size}:${stat.mtimeMs}`;
        }
        return sha256(fs.readFileSync(filePath));
    } catch {
        return 'unavailable';
    }
}

function isWithinRoot(candidatePath: string, rootPath: string): boolean {
    const resolvedRoot = path.resolve(rootPath);
    const resolvedCandidate = path.resolve(candidatePath);
    const rel = path.relative(resolvedRoot, resolvedCandidate);
    return rel === '' || (!rel.startsWith(`..${path.sep}`) && rel !== '..' && !path.isAbsolute(rel));
}

function tokenizeBuildCommandLoose(command: string): string[] {
    const result: string[] = [];
    let current = '';
    let quote = '';
    for (let i = 0; i < command.length; i++) {
        const ch = command[i];
        if (!quote && /\s/.test(ch)) {
            if (current) {
                result.push(current);
                current = '';
            }
            continue;
        }
        if (!quote && (ch === '&' || ch === '|' || ch === ';')) {
            if (current) {
                result.push(current);
                current = '';
            }
            continue;
        }
        if (ch === '"' || ch === "'") {
            if (!quote) {
                quote = ch;
                continue;
            }
            if (quote === ch) {
                quote = '';
                continue;
            }
        }
        current += ch;
    }
    if (current) {
        result.push(current);
    }
    return result;
}

const STANDARD_BUILD_FILES = [
    'build-codeql.ps1',
    'CMakeLists.txt',
    'CMakePresets.json',
    'CMakeUserPresets.json',
    'Makefile',
    'makefile',
    'GNUmakefile',
    'meson.build',
    'configure',
    'configure.ac',
    'Makefile.am',
    'Makefile.in'
];

function collectBuildFileDigests(
    rootPath: string | undefined,
    resolvedMethod: CodeQLBuildMethod,
    configuredCommand: string,
    resolvedCommand: string
): { digests: Array<{ file: string; sha256: string }>; incompleteReasons: string[] } {
    if (!rootPath) {
        return { digests: [], incompleteReasons: [] };
    }
    const resolvedRoot = path.resolve(rootPath);
    let rootExists = false;
    try {
        rootExists = fs.statSync(resolvedRoot).isDirectory();
    } catch {
        return { digests: [], incompleteReasons: [] };
    }
    if (!rootExists) {
        return { digests: [], incompleteReasons: [] };
    }

    const candidates = new Map<string, string>();
    const requiredMissing: string[] = [];
    const addCandidateIfFile = (absPath: string, requireExist = false) => {
        const normalized = path.resolve(absPath);
        if (!isWithinRoot(normalized, resolvedRoot)) {
            return;
        }
        const key = sourceIdentity(normalized);
        try {
            if (fs.statSync(normalized).isFile()) {
                candidates.set(key, normalized);
                return;
            }
        } catch {
            // missing or unreadable
        }
        if (requireExist) {
            requiredMissing.push(path.relative(resolvedRoot, normalized).replace(/\\/g, '/'));
        }
    };

    for (const rel of STANDARD_BUILD_FILES) {
        addCandidateIfFile(path.join(resolvedRoot, rel), false);
    }

    for (const rawCommand of [configuredCommand, resolvedCommand]) {
        if (!rawCommand) {
            continue;
        }
        const cmdTokens = tokenizeBuildCommandLoose(rawCommand);
        for (let i = 0; i < cmdTokens.length; i++) {
            const tok = cmdTokens[i];
            if ((tok === '-f' || tok === '-File' || tok === '--file' || tok === '--makefile') && cmdTokens[i + 1]) {
                const nextTok = cmdTokens[++i];
                const resolvedTarget = path.isAbsolute(nextTok) ? nextTok : path.resolve(resolvedRoot, nextTok);
                if (isWithinRoot(resolvedTarget, resolvedRoot)) {
                    addCandidateIfFile(resolvedTarget, true);
                }
                continue;
            }
            const eqMatch = /^--(?:file|makefile)=(.+)$/.exec(tok);
            if (eqMatch) {
                const resolvedTarget = path.isAbsolute(eqMatch[1]) ? eqMatch[1] : path.resolve(resolvedRoot, eqMatch[1]);
                if (isWithinRoot(resolvedTarget, resolvedRoot)) {
                    addCandidateIfFile(resolvedTarget, true);
                }
                continue;
            }
            if ((tok === '-C' || tok === '-S' || tok === '--directory') && cmdTokens[i + 1]) {
                const dirPath = path.resolve(resolvedRoot, cmdTokens[++i]);
                for (const name of ['Makefile', 'makefile', 'GNUmakefile', 'CMakeLists.txt']) {
                    addCandidateIfFile(path.join(dirPath, name), false);
                }
                continue;
            }
            if (!tok.startsWith('-') && (/[/\\]/.test(tok) || /\.(?:mk|cmake|ps1|sh|bat|cmd|py|js|cjs|json|rsp)$/i.test(tok))) {
                const resolvedTarget = path.isAbsolute(tok) ? tok : path.resolve(resolvedRoot, tok);
                addCandidateIfFile(resolvedTarget, false);
            }
        }
    }

    // Also include simple Make include directives within rootPath (bounded to 32 files).
    const queue = Array.from(candidates.values());
    const visited = new Set(queue.map(f => sourceIdentity(f)));
    for (let idx = 0; idx < queue.length && candidates.size < 32; idx++) {
        const buildFile = queue[idx];
        const base = path.basename(buildFile).toLowerCase();
        if (!(base === 'makefile' || base === 'gnumakefile' || base.endsWith('.mk'))) {
            continue;
        }
        try {
            const stat = fs.statSync(buildFile);
            if (!stat.isFile() || stat.size > 1024 * 1024) {
                continue;
            }
            const lines = fs.readFileSync(buildFile, 'utf8').split(/\r?\n/);
            for (const line of lines) {
                const match = /^\s*-?include\s+(.+)$/.exec(line);
                if (!match) {
                    continue;
                }
                const parts = match[1].trim().split(/\s+/);
                for (const part of parts) {
                    if (!part || part.includes('$(') || part.includes('*')) {
                        continue;
                    }
                    const incPath = path.resolve(path.dirname(buildFile), part);
                    if (!isWithinRoot(incPath, resolvedRoot)) {
                        continue;
                    }
                    const incId = sourceIdentity(incPath);
                    if (visited.has(incId)) {
                        continue;
                    }
                    visited.add(incId);
                    try {
                        if (fs.statSync(incPath).isFile()) {
                            candidates.set(incId, incPath);
                            queue.push(incPath);
                        }
                    } catch {
                        // optional -include files may not exist
                    }
                }
            }
        } catch {
            // ignore unreadable build files here; handled in digest loop below
        }
    }

    const digests = Array.from(candidates.values())
        .sort((a, b) => sourceIdentity(a).localeCompare(sourceIdentity(b)))
        .map(absPath => {
            const rel = path.relative(resolvedRoot, absPath).replace(/\\/g, '/');
            return {
                file: rel,
                sha256: safeFileSha256(absPath)
            };
        });

    const incompleteReasons = [...requiredMissing.map(rel => `build-file-missing:${rel}`)];
    for (const item of digests) {
        if (item.sha256 === 'unavailable' || item.sha256.startsWith('stat:')) {
            incompleteReasons.push(`build-file-unhashed:${item.file}`);
        }
    }
    if (resolvedMethod === 'make' && !digests.some(d => /(?:^|\/)(?:[Gg][Nn][Uu])?[Mm]akefile$|\.mk$/i.test(d.file))) {
        incompleteReasons.push('makefile-missing');
    } else if (resolvedMethod === 'cmake' && !digests.some(d => /(?:^|\/)CMakeLists\.txt$/i.test(d.file))) {
        incompleteReasons.push('cmakelists-missing');
    } else if (resolvedMethod === 'build-script' && digests.length === 0) {
        incompleteReasons.push('build-script-missing');
    }

    return { digests, incompleteReasons };
}

function resolveDependencyDigests(entry: CodeQLCompilerEntry): { dependencies: CodeQLCompilerDependency[]; complete: boolean } {
    const resolved = new Map<string, CodeQLCompilerDependency>();
    let complete = entry.dependencyState !== 'unknown';

    for (const dep of entry.dependencies || []) {
        const currentSha = safeFileSha256(dep.file);
        const effectiveSha = currentSha !== 'unavailable' ? currentSha : 'unavailable';
        if (effectiveSha === 'unavailable' || effectiveSha.startsWith('stat:')) {
            complete = false;
        }
        resolved.set(`${dep.kind}:${sourceIdentity(dep.file)}`, {
            kind: dep.kind,
            file: dep.file,
            sha256: effectiveSha
        });
    }

    // Belt-and-suspenders scan of entry.args for direct forced headers or response files
    const args = entry.args || [];
    for (let i = 0; i < args.length; i++) {
        const arg = args[i];
        let kind: string | undefined;
        let target: string | undefined;
        if (arg.startsWith('@') && arg.length > 1) {
            kind = 'response-file';
            target = path.resolve(entry.cwd, arg.slice(1));
        } else if ((arg === '-include' || arg === '-imacros' || arg === '/FI') && args[i + 1]) {
            kind = 'forced-header';
            target = path.resolve(entry.cwd, args[++i]);
        } else if (arg.startsWith('/FI') && arg.length > 3) {
            kind = 'forced-header';
            target = path.resolve(entry.cwd, arg.slice(3));
        }
        if (kind && target) {
            const key = `${kind}:${sourceIdentity(target)}`;
            if (!resolved.has(key)) {
                const sha = safeFileSha256(target);
                if (sha === 'unavailable' || sha.startsWith('stat:')) {
                    complete = false;
                }
                resolved.set(key, { kind, file: target, sha256: sha });
            }
        }
    }

    const dependencies = Array.from(resolved.values()).sort((a, b) =>
        `${a.kind}:${sourceIdentity(a.file)}`.localeCompare(`${b.kind}:${sourceIdentity(b.file)}`)
    );
    return { dependencies, complete };
}

export function computeCodeQLDatabaseFingerprintDetails(
    input: CodeQLBuildPlanInput,
    resolvedMethod: CodeQLBuildMethod,
    resolvedCommand: string,
    entries?: readonly CodeQLCompilerEntry[],
    skippedEntries?: readonly { file: string; reason: string }[]
): { fingerprint: string; complete: boolean; incompleteReasons: string[] } {
    const rootPath = input.rootPath ? path.resolve(input.rootPath) : '';
    const incompleteReasons: string[] = [];

    const codeqlVersion = (input.codeqlVersion || '').trim() || 'unknown';
    if (codeqlVersion === 'unknown') {
        incompleteReasons.push('codeql-version-unknown');
    }
    const rulesSha256 = (input.rulesSha256 || '').trim();
    if (!rulesSha256) {
        incompleteReasons.push('rules-sha256-missing');
    }

    const sourceDigests = (input.sourceFiles || [])
        .slice()
        .sort((a, b) => sourceIdentity(a).localeCompare(sourceIdentity(b)))
        .map(file => {
            const rel = rootPath ? path.relative(rootPath, file).replace(/\\/g, '/') : file;
            const digestValue = safeFileSha256(file);
            if (digestValue === 'unavailable' || digestValue.startsWith('stat:')) {
                incompleteReasons.push(`source-unhashed:${rel}`);
            }
            return { file: rel, sha256: digestValue };
        });

    const dbSha = input.compileCommandsPath ? safeFileSha256(input.compileCommandsPath) : undefined;
    if (input.compileCommandsPath && (!dbSha || dbSha === 'unavailable' || dbSha.startsWith('stat:'))) {
        incompleteReasons.push('compile-commands-unhashed');
    }

    if (skippedEntries && skippedEntries.length > 0) {
        incompleteReasons.push(`skipped-entries:${skippedEntries.length}`);
    }

    const entryDigests = (entries || []).map(entry => {
        const depResolution = resolveDependencyDigests(entry);
        if (!depResolution.complete) {
            incompleteReasons.push(`entry-dependencies-incomplete:${rootPath ? path.relative(rootPath, entry.file).replace(/\\/g, '/') : entry.file}`);
        }
        return {
            file: rootPath ? path.relative(rootPath, entry.file).replace(/\\/g, '/') : entry.file,
            cwd: rootPath ? path.relative(rootPath, entry.cwd).replace(/\\/g, '/') : entry.cwd,
            executable: entry.executable,
            args: entry.args,
            profileId: entry.profileId,
            dependencyState: depResolution.complete ? (entry.dependencyState || 'partial') : 'unknown',
            dependencies: depResolution.dependencies.map(dep => ({
                kind: dep.kind,
                file: rootPath ? path.relative(rootPath, dep.file).replace(/\\/g, '/') : dep.file,
                sha256: dep.sha256
            }))
        };
    });

    const buildFileInfo = collectBuildFileDigests(
        input.rootPath,
        resolvedMethod,
        (input.configuredCommand || '').trim(),
        resolvedCommand
    );
    incompleteReasons.push(...buildFileInfo.incompleteReasons);

    const querySpecDigests = (input.querySpecs || []).map(spec => {
        try {
            if (fs.statSync(spec).isFile()) {
                return { spec, sha256: safeFileSha256(spec) };
            }
        } catch {
            // logical pack/suite selector, not a local filesystem path
        }
        return { spec };
    });

    const payload = {
        schemaVersion: 2,
        method: resolvedMethod,
        command: resolvedCommand,
        configuredCommand: (input.configuredCommand || '').trim(),
        compileCommandsPath: input.compileCommandsPath ? (rootPath ? path.relative(rootPath, input.compileCommandsPath).replace(/\\/g, '/') : input.compileCommandsPath) : undefined,
        compileCommandsSha256: dbSha,
        configurationIds: [...(input.configurationIds || [])].sort(),
        cCompilerCommand: input.cCompilerCommand || 'gcc',
        cppCompilerCommand: input.cppCompilerCommand || 'g++',
        querySpecs: querySpecDigests,
        codeqlVersion,
        rulesSha256,
        buildFiles: buildFileInfo.digests,
        entries: entryDigests,
        sources: sourceDigests
    };

    const uniqueReasons = Array.from(new Set(incompleteReasons));
    return {
        fingerprint: sha256(JSON.stringify(payload)),
        complete: uniqueReasons.length === 0,
        incompleteReasons: uniqueReasons
    };
}

export function computeCodeQLDatabaseFingerprint(input: CodeQLBuildPlanInput, resolvedMethod: CodeQLBuildMethod, resolvedCommand: string, entries?: readonly CodeQLCompilerEntry[]): string {
    return computeCodeQLDatabaseFingerprintDetails(input, resolvedMethod, resolvedCommand, entries).fingerprint;
}

function buildCompileArgsForEntry(profile: BuildProfile, targetSource: string, objectPath: string): string[] {
    const microsoft = profile.driver === 'msvc' || profile.driver === 'clang-cl';
    const languageFlag = microsoft
        ? (profile.language === 'c' ? ['/TC'] : ['/TP'])
        : (profile.language ? ['-x', profile.language] : []);
    if (microsoft) {
        return [...profile.analysisArgs, ...languageFlag, '/c', targetSource, `/Fo${objectPath}`];
    }
    return [...profile.analysisArgs, ...languageFlag, '-c', targetSource, '-o', objectPath];
}

export function extractCompileCommandsEntries(
    rootPath: string,
    compileCommandsPath: string,
    sourceFiles: readonly string[] | undefined,
    options: {
        workspaceTrusted?: boolean;
        configurationIds?: readonly string[];
        allowedCompilers?: readonly string[];
    } = {}
): {
    entries: CodeQLCompilerEntry[];
    skipped: Array<{ file: string; reason: string }>;
    fatalReason?: string;
} {
    if (options.workspaceTrusted === false) {
        return {
            entries: [],
            skipped: [],
            fatalReason: 'Workspace is untrusted; refusing to execute compilation database commands for CodeQL.'
        };
    }
    let raw: Buffer;
    try {
        const stat = fs.statSync(compileCommandsPath);
        if (!stat.isFile()) {
            return { entries: [], skipped: [], fatalReason: `Compilation database is not a regular file: ${compileCommandsPath}` };
        }
        if (stat.size > 16 * 1024 * 1024) {
            return { entries: [], skipped: [], fatalReason: `Compilation database exceeds the 16 MiB limit: ${compileCommandsPath}` };
        }
        raw = fs.readFileSync(compileCommandsPath);
    } catch (err: any) {
        return { entries: [], skipped: [], fatalReason: `Compilation database is unreadable: ${err?.message || err}` };
    }

    let parsed: unknown;
    try {
        parsed = JSON.parse(raw.toString('utf8').replace(/^\uFEFF/, ''));
    } catch {
        return { entries: [], skipped: [], fatalReason: `Compilation database is invalid JSON: ${compileCommandsPath}` };
    }
    if (!Array.isArray(parsed)) {
        return { entries: [], skipped: [], fatalReason: `Compilation database root must be a JSON array: ${compileCommandsPath}` };
    }

    const admittedSet = sourceFiles && sourceFiles.length > 0
        ? new Set(sourceFiles.map(file => sourceIdentity(path.resolve(rootPath, file))))
        : undefined;

    const candidateFiles: string[] = [];
    const seenFiles = new Set<string>();
    const skipped: Array<{ file: string; reason: string }> = [];

    for (const item of parsed) {
        if (!item || typeof item !== 'object') {
            skipped.push({ file: compileCommandsPath, reason: 'build-database-invalid: malformed entry' });
            continue;
        }
        const record = item as Record<string, unknown>;
        if (typeof record.file !== 'string' || typeof record.directory !== 'string' || !record.file.trim() || !record.directory.trim()) {
            skipped.push({ file: compileCommandsPath, reason: 'build-database-invalid: entry requires file and directory' });
            continue;
        }
        const cwd = path.resolve(path.dirname(compileCommandsPath), record.directory);
        const resolvedFile = path.resolve(cwd, record.file);
        const id = sourceIdentity(resolvedFile);
        if (admittedSet && !admittedSet.has(id)) {
            continue;
        }
        if (seenFiles.has(id)) {
            continue;
        }
        seenFiles.add(id);
        candidateFiles.push(resolvedFile);
    }

    const buildOptions: BuildOptions = {
        roots: [rootPath],
        workspaceTrusted: options.workspaceTrusted ?? true,
        compileDatabasePaths: [compileCommandsPath],
        configurationIds: options.configurationIds ? [...options.configurationIds] : undefined,
        allowedCompilers: options.allowedCompilers ? [...options.allowedCompilers] : undefined
    };

    const entries: CodeQLCompilerEntry[] = [];
    const buildDir = path.join(rootPath, '.vulsdetector-build', 'codeql-objs');

    for (let i = 0; i < candidateFiles.length; i++) {
        const file = candidateFiles[i];
        const profiles = resolveBuildProfilesSync(file, buildOptions).filter(p => p.origin === 'database');
        if (!profiles.length) {
            skipped.push({ file, reason: 'build-file-not-found: no matching database profile' });
            continue;
        }
        const selected = profiles.find(p => p.selected) || profiles[0];
        const blocking = selected.issues.find(issue =>
            !['build-database-missing', 'build-file-not-found', 'dependency-closure-unknown', 'multiple-build-profiles', 'configuration-id-collision', 'header-owner-context'].includes(issue.code)
        );
        if (blocking) {
            skipped.push({ file, reason: `${blocking.code}: ${blocking.message}` });
            continue;
        }
        const objPath = path.join(buildDir, `tu-${i}.o`);
        const args = buildCompileArgsForEntry(selected, selected.translationUnit || selected.file, objPath);
        const deps: CodeQLCompilerDependency[] = (selected.dependencies || []).map(dep => {
            const diskSha = safeFileSha256(dep.file);
            return {
                kind: dep.kind,
                file: dep.file,
                sha256: diskSha !== 'unavailable' ? diskSha : (dep.sha256 || 'unavailable')
            };
        });
        const depsComplete = selected.dependencyState !== 'unknown'
            && deps.every(d => d.sha256 !== 'unavailable' && !d.sha256.startsWith('stat:'));
        entries.push({
            file: selected.translationUnit || selected.file,
            cwd: selected.cwd,
            executable: selected.compiler,
            args,
            profileId: selected.id,
            dependencies: deps,
            dependencyState: depsComplete ? selected.dependencyState : 'unknown',
            dependencySha256: selected.dependencySha256
        });
    }

    if (entries.length === 0) {
        return {
            entries: [],
            skipped,
            fatalReason: skipped.length > 0
                ? `Compilation database ${path.basename(compileCommandsPath)} yielded 0 valid translation units (${skipped[0].reason}).`
                : `Compilation database ${path.basename(compileCommandsPath)} contained 0 matching translation units.`
        };
    }

    return { entries, skipped };
}

/**
 * Pure/deterministic planner for repository CodeQL database creation.
 *
 * Preference order:
 * 1. Explicit `configuredCommand` (`vulsdetector.repoCodeQLBuildCommand`)
 * 2. Validated `compile_commands.json` (`compileCommandsPath`)
 * 3. Detected project build (`defaultCommand`: `build-codeql.ps1`, `CMakeLists.txt`, `Makefile`)
 * 4. Bounded fallback (`auto-powershell` / `auto-posix`) when compilable/header sources <= `autoBuildMaxSources` (default 400)
 * 5. Otherwise `refused` with a remedy naming `vulsdetector.repoCodeQLAutoBuildMaxSources` and `compile_commands.json` / `vulsdetector.repoCodeQLBuildCommand`.
 */
export function planRepoCodeQLBuild(input: CodeQLBuildPlanInput): CodeQLBuildPlan {
    const cwd = input.rootPath ? path.resolve(input.rootPath) : process.cwd();
    const timeoutMs = typeof input.buildTimeoutMs === 'number' && Number.isFinite(input.buildTimeoutMs) && input.buildTimeoutMs >= 1000
        ? Math.floor(input.buildTimeoutMs)
        : DEFAULT_CODEQL_BUILD_TIMEOUT_MS;
    const autoBuildMaxSources = typeof input.autoBuildMaxSources === 'number' && Number.isFinite(input.autoBuildMaxSources) && input.autoBuildMaxSources >= 0
        ? Math.floor(input.autoBuildMaxSources)
        : DEFAULT_CODEQL_AUTO_BUILD_MAX_SOURCES;
    const configuredCommand = (input.configuredCommand || '').trim();
    const defaultCommand = (input.defaultCommand || '').trim();
    const compilableCount = typeof input.compilableSourceCount === 'number'
        ? input.compilableSourceCount
        : (input.sourceFiles ? getCompilableCppSources([...input.sourceFiles]).length : 0);
    const headerCount = typeof input.headerSourceCount === 'number'
        ? input.headerSourceCount
        : (input.sourceFiles ? getHeaderSources([...input.sourceFiles]).length : 0);
    const effectiveSourceCount = compilableCount > 0 ? compilableCount : headerCount;

    if (input.workspaceTrusted === false) {
        const reason = 'Workspace is untrusted; CodeQL build execution is refused until the workspace is trusted.';
        const fp = computeCodeQLDatabaseFingerprintDetails(input, 'refused', '');
        return {
            status: 'refused',
            refused: true,
            method: 'refused',
            command: '',
            reason,
            cwd,
            timeoutMs,
            inputFingerprint: fp.fingerprint,
            buildInputsComplete: false,
            incompleteReasons: ['workspace-untrusted', ...fp.incompleteReasons]
        };
    }

    // 1. Explicit configured command wins first
    if (configuredCommand.length > 0) {
        const fp = computeCodeQLDatabaseFingerprintDetails(input, 'configured', configuredCommand);
        return {
            status: 'ready',
            refused: false,
            method: 'configured',
            command: configuredCommand,
            reason: 'Using configured vulsdetector.repoCodeQLBuildCommand.',
            cwd,
            timeoutMs,
            inputFingerprint: fp.fingerprint,
            buildInputsComplete: fp.complete,
            incompleteReasons: fp.incompleteReasons
        };
    }

    // 2. compile_commands.json next
    if (input.compileCommandsPath && input.compileCommandsPath.trim().length > 0) {
        const dbPath = input.compileCommandsPath.trim();
        // When rootPath exists on disk and the database path exists on disk, validate entries now.
        if (input.rootPath && fs.existsSync(dbPath)) {
            const extracted = extractCompileCommandsEntries(cwd, dbPath, input.sourceFiles, {
                workspaceTrusted: input.workspaceTrusted,
                configurationIds: input.configurationIds,
                allowedCompilers: input.allowedCompilers
            });
            if (extracted.fatalReason) {
                const fp = computeCodeQLDatabaseFingerprintDetails(input, 'refused', '', undefined, extracted.skipped);
                return {
                    status: 'refused',
                    refused: true,
                    method: 'refused',
                    command: '',
                    reason: extracted.fatalReason,
                    cwd,
                    timeoutMs,
                    compileCommandsPath: dbPath,
                    skippedEntries: extracted.skipped,
                    inputFingerprint: fp.fingerprint,
                    buildInputsComplete: false,
                    incompleteReasons: ['compile-commands-refused', ...fp.incompleteReasons]
                };
            }
            const fp = computeCodeQLDatabaseFingerprintDetails(input, 'compile-commands', '', extracted.entries, extracted.skipped);
            return {
                status: 'ready',
                refused: false,
                method: 'compile-commands',
                command: '',
                reason: `Replaying ${extracted.entries.length} validated compiler invocation(s) from ${dbPath}.`,
                cwd,
                timeoutMs,
                compileCommandsPath: dbPath,
                entries: extracted.entries,
                skippedEntries: extracted.skipped,
                inputFingerprint: fp.fingerprint,
                buildInputsComplete: fp.complete,
                incompleteReasons: fp.incompleteReasons
            };
        }
        // Pure unit-test path where compileCommandsPath is supplied as a virtual path string
        const fp = computeCodeQLDatabaseFingerprintDetails(input, 'compile-commands', '');
        return {
            status: 'ready',
            refused: false,
            method: 'compile-commands',
            command: '',
            reason: `Using compilation database at ${dbPath}.`,
            cwd,
            timeoutMs,
            compileCommandsPath: dbPath,
            inputFingerprint: fp.fingerprint,
            buildInputsComplete: fp.complete,
            incompleteReasons: fp.incompleteReasons
        };
    }

    // 3. Default repository build command (build-codeql.ps1, CMake, Make)
    if (defaultCommand.length > 0) {
        const inferredMethod: CodeQLBuildMethod = input.defaultMethod
            || (defaultCommand.includes('build-codeql.ps1') ? 'build-script'
                : defaultCommand.toLowerCase().includes('cmake') ? 'cmake'
                : 'make');
        const fp = computeCodeQLDatabaseFingerprintDetails(input, inferredMethod, defaultCommand);
        return {
            status: 'ready',
            refused: false,
            method: inferredMethod,
            command: defaultCommand,
            reason: `Using detected repository ${inferredMethod} build command.`,
            cwd,
            timeoutMs,
            inputFingerprint: fp.fingerprint,
            buildInputsComplete: fp.complete,
            incompleteReasons: fp.incompleteReasons
        };
    }

    // 4. Bounded fallback build
    if (effectiveSourceCount <= 0) {
        const reason = 'CodeQL build refused: no compilable C/C++ source or header files were found to build.';
        const fp = computeCodeQLDatabaseFingerprintDetails(input, 'refused', '');
        return {
            status: 'refused',
            refused: true,
            method: 'refused',
            command: '',
            reason,
            cwd,
            timeoutMs,
            inputFingerprint: fp.fingerprint,
            buildInputsComplete: false,
            incompleteReasons: ['no-compilable-sources', ...fp.incompleteReasons]
        };
    }

    if (autoBuildMaxSources === 0 || effectiveSourceCount > autoBuildMaxSources) {
        const reason = `CodeQL auto-build refused: repository has ${effectiveSourceCount} compilable sources, which exceeds vulsdetector.repoCodeQLAutoBuildMaxSources=${autoBuildMaxSources}. Provide compile_commands.json, CMakeLists.txt, Makefile, or set vulsdetector.repoCodeQLBuildCommand.`;
        const fp = computeCodeQLDatabaseFingerprintDetails(input, 'refused', '');
        return {
            status: 'refused',
            refused: true,
            method: 'refused',
            command: '',
            reason,
            cwd,
            timeoutMs,
            inputFingerprint: fp.fingerprint,
            buildInputsComplete: false,
            incompleteReasons: ['auto-build-cap-exceeded', ...fp.incompleteReasons]
        };
    }

    const fp = computeCodeQLDatabaseFingerprintDetails(input, 'auto-powershell', '');
    return {
        status: 'ready',
        refused: false,
        method: 'auto-powershell',
        command: '',
        reason: `Using bounded auto-build fallback for ${effectiveSourceCount} source file(s) (limit vulsdetector.repoCodeQLAutoBuildMaxSources=${autoBuildMaxSources}).`,
        cwd,
        timeoutMs,
        inputFingerprint: fp.fingerprint,
        buildInputsComplete: fp.complete,
        incompleteReasons: fp.incompleteReasons
    };
}

export interface ReplayPlanManifest {
    schemaVersion: 1;
    rootPath: string;
    buildMethod: string;
    entries: CodeQLCompilerEntry[];
    summaryPath: string;
}

export function resolveReplayCompileCommandsScriptPath(explicitPath?: string): string | null {
    const candidates = explicitPath !== undefined
        ? [explicitPath]
        : [
            path.resolve(__dirname, '..', 'resources', 'replay_compile_commands.cjs'),
            path.resolve(__dirname, 'resources', 'replay_compile_commands.cjs'),
            path.resolve(__dirname, '..', 'scripts', 'replay_compile_commands.cjs')
        ];
    for (const candidate of candidates) {
        if (!candidate) {
            continue;
        }
        try {
            if (fs.statSync(candidate).isFile()) {
                return candidate;
            }
        } catch {
            // try next candidate
        }
    }
    return null;
}

/**
 * Generates both a portable replay manifest (`.vulsdetector-build/compile-plan.json`),
 * a PowerShell script (`.vulsdetector-build/build-codeql-auto.ps1` or `build-from-compile-commands.ps1`)
 * for Windows compatibility, and a portable Node replay command using the shipped
 * `resources/replay_compile_commands.cjs` (or dev `scripts/replay_compile_commands.cjs`).
 * Refuses to fall back to PowerShell on non-Windows platforms or when `preferPowerShell === false`.
 */
export function materializeCodeQLBuildCommand(options: {
    rootPath: string;
    plan: CodeQLBuildPlan;
    sourceFiles: string[];
    cCompilerCommand: string;
    cppCompilerCommand: string;
    replayScriptPath?: string;
    preferPowerShell?: boolean;
}): { command: string; summaryPath: string; planPath?: string; ps1Path?: string; replayScriptPath?: string; error?: string } {
    const { rootPath, plan, sourceFiles, cCompilerCommand, cppCompilerCommand } = options;
    const buildDir = path.join(rootPath, '.vulsdetector-build');
    fs.mkdirSync(buildDir, { recursive: true });
    const summaryPath = path.join(buildDir, 'build-summary.json');

    if (plan.refused) {
        return { command: '', summaryPath, error: plan.reason || 'CodeQL build plan refused.' };
    }
    if (plan.command) {
        return { command: plan.command, summaryPath };
    }

    let entries: CodeQLCompilerEntry[] = [];
    let scriptFilename = 'build-codeql-auto.ps1';
    let buildMethodLabel: string = plan.method;

    if (plan.method === 'compile-commands') {
        scriptFilename = 'build-from-compile-commands.ps1';
        if (plan.entries && plan.entries.length > 0) {
            entries = plan.entries;
        } else if (plan.compileCommandsPath) {
            const extracted = extractCompileCommandsEntries(rootPath, plan.compileCommandsPath, sourceFiles);
            entries = extracted.entries;
        }
        if (entries.length === 0) {
            return { command: '', summaryPath, error: 'Compilation database contained zero valid compiler entries.' };
        }
    } else {
        // auto-powershell / auto-posix fallback
        let compilableSources = getCompilableCppSources(sourceFiles);
        if (compilableSources.length === 0) {
            compilableSources = createHeaderOnlyCodeQLStubs(buildDir, sourceFiles);
            if (compilableSources.length === 0) {
                return { command: '', summaryPath, error: 'No compilable C/C++ sources or header stubs were produced for CodeQL build.' };
            }
        }
        const includeDirs = Array.from(new Set([
            rootPath,
            ...compilableSources.map(file => path.dirname(file)),
            ...getHeaderSources(sourceFiles).map(file => path.dirname(file))
        ]));
        const objDir = path.join(buildDir, 'codeql-objs');
        fs.mkdirSync(objDir, { recursive: true });
        entries = compilableSources.map((file, index) => {
            const ext = path.extname(file).toLowerCase();
            const executable = ext === '.c' ? cCompilerCommand : cppCompilerCommand;
            const standard = ext === '.c' ? '-std=c11' : '-std=c++17';
            const objectPath = path.join(buildDir, `codeql-${index}.obj`);
            const includeFlags = includeDirs.flatMap(dir => ['-I', dir]);
            return {
                file,
                cwd: rootPath,
                executable,
                args: [standard, ...includeFlags, '-c', file, '-o', objectPath],
                profileId: `auto-${index}`
            };
        });
        buildMethodLabel = 'auto-powershell';
    }

    // Write PowerShell helper only for explicit Windows PowerShell compatibility
    const ps1Path = path.join(buildDir, scriptFilename);
    const compileLines = entries.map(entry => {
        const quotedArgs = entry.args.map(arg => quotePowerShellSingle(arg)).join(' ');
        return [
            `Push-Location -LiteralPath ${quotePowerShellSingle(entry.cwd)}`,
            `try {`,
            `  & ${quotePowerShellSingle(entry.executable)} ${quotedArgs}`,
            `  if ($LASTEXITCODE -eq 0) { $compiledCount += 1 } else { $failedCount += 1; Write-Warning ${quotePowerShellSingle(`VulsDetector CodeQL build skipped ${entry.file}`)} }`,
            `} finally { Pop-Location }`
        ].join('\n');
    });

    const ps1Script = [
        '# Auto-generated by VulsDetector for CodeQL repo analysis.',
        '$ErrorActionPreference = \'Stop\'',
        `New-Item -ItemType Directory -Force -Path ${quotePowerShellSingle(buildDir)} | Out-Null`,
        '$compiledCount = 0',
        '$failedCount = 0',
        '',
        ...compileLines,
        '',
        `$summary = @{`,
        `  extracted = $compiledCount`,
        `  failed = $failedCount`,
        `  total = ${entries.length}`,
        `  buildMethod = ${quotePowerShellSingle(buildMethodLabel)}`,
        `}`,
        `$summary | ConvertTo-Json | Out-File -FilePath ${quotePowerShellSingle(summaryPath)} -Encoding utf8`,
        'if ($compiledCount -eq 0) { throw \'VulsDetector CodeQL build could not compile any C/C++ source files.\' }',
        'exit 0'
    ].join('\n\n');
    fs.writeFileSync(ps1Path, ps1Script, 'utf8');

    // Write the portable JSON plan manifest for cross-platform Node replay
    const planPath = path.join(buildDir, 'compile-plan.json');
    const manifest: ReplayPlanManifest = {
        schemaVersion: 1,
        rootPath,
        buildMethod: buildMethodLabel,
        entries,
        summaryPath
    };
    fs.writeFileSync(planPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');

    const resolvedReplayScript = resolveReplayCompileCommandsScriptPath(options.replayScriptPath);
    if (options.preferPowerShell === true) {
        return {
            command: `powershell -ExecutionPolicy Bypass -File ${quoteCmdArg(ps1Path)}`,
            summaryPath,
            planPath,
            ps1Path
        };
    }

    if (resolvedReplayScript) {
        return {
            command: `${quoteCmdArg(process.execPath)} ${quoteCmdArg(resolvedReplayScript)} --plan ${quoteCmdArg(planPath)}`,
            summaryPath,
            planPath,
            ps1Path,
            replayScriptPath: resolvedReplayScript
        };
    }

    if (options.preferPowerShell === false || process.platform !== 'win32') {
        const missingTarget = options.replayScriptPath || 'resources/replay_compile_commands.cjs';
        return {
            command: '',
            summaryPath,
            planPath,
            ps1Path,
            error: `CodeQL compile-command replay runner is missing (${missingTarget}) and PowerShell fallback is disabled on this platform.`
        };
    }

    return {
        command: `powershell -ExecutionPolicy Bypass -File ${quoteCmdArg(ps1Path)}`,
        summaryPath,
        planPath,
        ps1Path
    };
}

export interface CodeQLDatabaseProvenance {
    schemaVersion: 1;
    fingerprint: string;
    method: CodeQLBuildMethod;
    createdAt: string;
    rootPath: string;
    codeqlVersion?: string;
    rulesSha256?: string;
    dependencyComplete?: boolean;
    extractedCount: number;
    totalCount: number;
    failedCount: number;
}

export const CODEQL_PROVENANCE_FILENAME = '.vulsdetector-provenance.json';

export function readCodeQLDatabaseProvenance(dbPath: string): CodeQLDatabaseProvenance | null {
    try {
        const provPath = path.join(dbPath, CODEQL_PROVENANCE_FILENAME);
        if (!fs.existsSync(provPath)) {
            return null;
        }
        const dbYaml = path.join(dbPath, 'codeql-database.yml');
        if (!fs.existsSync(dbYaml)) {
            return null;
        }
        const parsed = JSON.parse(fs.readFileSync(provPath, 'utf8'));
        if (!parsed || parsed.schemaVersion !== 1 || typeof parsed.fingerprint !== 'string' || !parsed.fingerprint) {
            return null;
        }
        if (typeof parsed.extractedCount !== 'number' || parsed.extractedCount <= 0) {
            return null;
        }
        return parsed as CodeQLDatabaseProvenance;
    } catch {
        return null;
    }
}

export function canReuseCodeQLDatabase(
    provenance: CodeQLDatabaseProvenance | null,
    plan: CodeQLBuildPlan,
    context: { codeqlVersion?: string; rulesSha256?: string } = {}
): { reuse: boolean; reason: string } {
    if (!provenance) {
        return { reuse: false, reason: 'missing-or-invalid-provenance' };
    }
    if (plan.refused || plan.buildInputsComplete === false) {
        return { reuse: false, reason: `build-inputs-incomplete:${(plan.incompleteReasons || ['unknown']).join(',')}` };
    }
    const currentVersion = (context.codeqlVersion || '').trim();
    if (!currentVersion || currentVersion === 'unknown') {
        return { reuse: false, reason: 'codeql-version-unknown' };
    }
    if (!provenance.codeqlVersion || provenance.codeqlVersion === 'unknown' || provenance.codeqlVersion !== currentVersion) {
        return { reuse: false, reason: `codeql-version-mismatch:${provenance.codeqlVersion || 'missing'}!=${currentVersion}` };
    }
    const currentRules = (context.rulesSha256 || '').trim();
    if (!currentRules) {
        return { reuse: false, reason: 'rules-sha256-missing' };
    }
    if (!provenance.rulesSha256 || provenance.rulesSha256 !== currentRules) {
        return { reuse: false, reason: 'rules-sha256-mismatch' };
    }
    if (provenance.dependencyComplete !== true) {
        return { reuse: false, reason: 'provenance-dependency-incomplete' };
    }
    if (provenance.fingerprint !== plan.inputFingerprint) {
        return { reuse: false, reason: 'fingerprint-mismatch' };
    }
    return { reuse: true, reason: 'provenance-match' };
}

export function writeCodeQLDatabaseProvenance(dbPath: string, provenance: CodeQLDatabaseProvenance): void {
    const provPath = path.join(dbPath, CODEQL_PROVENANCE_FILENAME);
    const tmpPath = `${provPath}.tmp-${process.pid}-${Date.now()}`;
    fs.writeFileSync(tmpPath, JSON.stringify(provenance, null, 2) + '\n', 'utf8');
    fs.renameSync(tmpPath, provPath);
}

/**
 * Executes a replay manifest directly inside Node (used by `scripts/replay_compile_commands.cjs`
 * and unit tests).
 */
export async function executeReplayPlanManifest(
    manifest: ReplayPlanManifest,
    signal?: AbortSignal
): Promise<{ extracted: number; failed: number; total: number; buildMethod: string; errors: string[] }> {
    let extracted = 0;
    let failed = 0;
    const errors: string[] = [];

    for (const entry of manifest.entries) {
        if (signal?.aborted) {
            throw Object.assign(new Error('CodeQL build replay was cancelled.'), { code: 'ABORT_ERR', name: 'AbortError' });
        }
        fs.mkdirSync(path.dirname(entry.args[entry.args.length - 1] || manifest.summaryPath), { recursive: true });
        await new Promise<void>((resolve) => {
            const child = spawn(entry.executable, entry.args, {
                cwd: entry.cwd,
                windowsHide: true,
                stdio: ['ignore', 'pipe', 'pipe']
            });
            let stderr = '';
            child.stderr?.on('data', chunk => {
                if (stderr.length < 4096) {
                    stderr += chunk.toString('utf8');
                }
            });
            const onAbort = () => {
                try { child.kill('SIGKILL'); } catch { /* ignore */ }
            };
            signal?.addEventListener('abort', onAbort, { once: true });
            child.once('error', err => {
                signal?.removeEventListener('abort', onAbort);
                failed++;
                errors.push(`${entry.file}: ${err.message}`);
                resolve();
            });
            child.once('close', code => {
                signal?.removeEventListener('abort', onAbort);
                if (code === 0) {
                    extracted++;
                } else {
                    failed++;
                    errors.push(`${entry.file}: exited with ${code}${stderr.trim() ? ` (${stderr.trim().slice(0, 200)})` : ''}`);
                }
                resolve();
            });
        });
    }

    const summary = {
        extracted,
        failed,
        total: manifest.entries.length,
        buildMethod: manifest.buildMethod,
        errors: errors.slice(0, 25)
    };
    fs.mkdirSync(path.dirname(manifest.summaryPath), { recursive: true });
    fs.writeFileSync(manifest.summaryPath, JSON.stringify(summary, null, 2) + '\n', 'utf8');
    if (extracted === 0) {
        throw new Error(`VulsDetector CodeQL build could not compile any C/C++ source files (${failed}/${manifest.entries.length} failed).`);
    }
    return summary;
}

export { tokenizeCommand };
