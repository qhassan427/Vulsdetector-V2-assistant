import * as fs from 'fs';
import * as path from 'path';
import { createHash } from 'crypto';
import { sourceIdentity, type AnalysisIssue } from './scanOutcome';

export type CompilerDriver = 'clang' | 'gcc' | 'clang-cl' | 'msvc' | 'unsupported';
export interface BuildDependency { file: string; kind: 'response-file' | 'forced-header' | 'generated-header'; sha256?: string; }
export interface BuildProfile {
    id: string; file: string; compiler: string; driver: CompilerDriver; cwd: string;
    analysisArgs: string[]; origin: 'database' | 'explicit' | 'fallback'; databaseSha256?: string;
    /** Declared context dependencies only; transitive compiler includes are not certified here. */
    dependencyState: 'complete' | 'partial' | 'unknown';
    dependencies: BuildDependency[]; dependencySha256: string; issues: AnalysisIssue[];
    selected: boolean; workspaceTrusted: boolean; language?: 'c' | 'c++'; translationUnit?: string;
}
export interface ExplicitBuildConfiguration { id: string; compiler: string; cwd: string; arguments: string[]; language?: 'c' | 'c++'; }
export interface BuildOptions {
    roots: string[]; workspaceTrusted: boolean; compileDatabasePaths?: string[]; configurationIds?: string[];
    explicitProfiles?: ExplicitBuildConfiguration[]; fallbackCompiler?: string; language?: 'c' | 'c++';
    /** Explicitly trusted tool paths. Database entries cannot authorize executables themselves. */
    allowedCompilers?: string[]; allowedCacheWrappers?: string[]; responseFileRoots?: string[];
    owningTranslationUnits?: Record<string, string>; requiredHeaders?: string[];
    commandSyntax?: 'windows' | 'posix'; maxResponseBytes?: number; maxResponseDepth?: number;
    maxDatabaseBytes?: number;
}
export interface AnalysisInvocation { executable: string; args: string[]; cwd: string; profileId: string; }

export const BUILD_CONFIGURATION_ISSUE_CODES = [
    'workspace-untrusted', 'unsupported-filesystem', 'build-file-outside-roots', 'source-unavailable', 'build-cwd-unavailable',
    'build-database-missing', 'build-database-invalid', 'build-database-too-large', 'build-file-not-found',
    'build-command-invalid', 'compiler-driver-unsupported', 'compiler-unavailable', 'compiler-not-allowed',
    'build-argument-unsupported', 'response-file-outside-roots', 'response-file-cycle', 'response-file-limit',
    'build-dependency-missing', 'build-dependency-limit', 'dependency-closure-unknown', 'multiple-build-profiles',
    'configuration-not-found', 'configuration-id-collision', 'configuration-not-selected',
    'header-language-unknown', 'header-owner-context', 'driver-mode-unsupported'
] as const;
type BuildIssueCode = typeof BUILD_CONFIGURATION_ISSUE_CODES[number];
const NONBLOCKING = new Set<BuildIssueCode>(['build-database-missing', 'build-file-not-found', 'dependency-closure-unknown', 'multiple-build-profiles', 'header-owner-context']);
const digest = (value: string | Buffer): string => createHash('sha256').update(value).digest('hex');
const isLocal = (file: string): boolean => !/^[a-z][\w+.-]*:\/\//i.test(file) && !file.includes('\0');
function canonical(file: string): string { try { return fs.realpathSync(file); } catch { return path.resolve(file); } }
function within(file: string, root: string): boolean {
    const relative = path.relative(canonical(root), canonical(file));
    return relative === '' || (!relative.startsWith(`..${path.sep}`) && relative !== '..' && !path.isAbsolute(relative));
}
function issue(profile: BuildProfile, code: BuildIssueCode, message: string): void { profile.issues.push({ code, message, file: profile.file }); }
function driverOf(compiler: string): CompilerDriver {
    const name = path.basename(compiler.replace(/\\/g, '/')).replace(/\.exe$/i, '').toLowerCase();
    if (/^clang-cl(?:-\d+)?$/.test(name)) { return 'clang-cl'; }
    if (/^clang(?:\+\+)?(?:-\d+)?$/.test(name)) { return 'clang'; }
    if (/^(?:[\w.-]+-)?(?:gcc|g\+\+)(?:-\d+)?$/.test(name)) { return 'gcc'; }
    return name === 'cl' ? 'msvc' : 'unsupported';
}
function cppDriver(compiler: string): boolean { return /(?:clang\+\+|g\+\+)(?:-\d+)?(?:\.exe)?$/i.test(compiler); }
function onPath(command: string): string | undefined {
    const candidates = path.isAbsolute(command) || /[\\/]/.test(command) ? [command]
        : (process.env.PATH || '').split(path.delimiter).filter(Boolean).flatMap(dir =>
            process.platform === 'win32' ? [path.join(dir, command), path.join(dir, `${command}.exe`)] : [path.join(dir, command)]);
    return candidates.find(candidate => {
        try { return fs.statSync(candidate).isFile() && !/\.(?:cmd|bat|ps1|sh)$/i.test(candidate); } catch { return false; }
    });
}
function resolveCompiler(profile: BuildProfile, requested: string, options: BuildOptions): void {
    profile.driver = driverOf(requested);
    profile.compiler = requested;
    if (profile.driver === 'unsupported') { issue(profile, 'compiler-driver-unsupported', `Unsupported compiler driver: ${requested || '(missing)'}.`); return; }
    const resolved = onPath(path.isAbsolute(requested) ? requested : /[\\/]/.test(requested) ? path.resolve(profile.cwd, requested) : requested);
    if (!resolved) { issue(profile, 'compiler-unavailable', `Compiler is unavailable: ${requested}.`); return; }
    const explicit = (options.allowedCompilers || []).some(compiler => sourceIdentity(canonical(compiler)) === sourceIdentity(canonical(resolved)));
    const standard = onPath(path.basename(requested));
    if (!explicit && (!standard || sourceIdentity(canonical(standard)) !== sourceIdentity(canonical(resolved)) || options.roots.some(root => within(resolved, root)))) {
        issue(profile, 'compiler-not-allowed', 'The database compiler path is not a configured trusted compiler or a compiler from PATH.'); return;
    }
    profile.compiler = canonical(resolved);
}

/** Decode argv only. Shell operators/expansion are refused rather than evaluated. */
export function tokenizeCommand(text: string, syntax: 'windows' | 'posix' = process.platform === 'win32' ? 'windows' : 'posix'): string[] {
    const result: string[] = []; let word = ''; let started = false; let quote = '';
    for (let i = 0; i < text.length; i++) {
        const ch = text[i];
        if (!quote && /[\s]/.test(ch)) { if (started) { result.push(word); word = ''; started = false; } continue; }
        if (!quote && /[;&|<>`$]/.test(ch)) { throw new Error('Shell operators or expansion are not supported.'); }
        if (ch === '\0') { throw new Error('NUL in compiler arguments.'); }
        if (syntax === 'windows' && ch === '\\') {
            let count = 1; while (text[i + 1] === '\\') { count++; i++; }
            if (text[i + 1] === '"') {
                word += '\\'.repeat(Math.floor(count / 2)); i++;
                if (count % 2) { word += '"'; } else { quote = quote ? '' : '"'; }
            } else { word += '\\'.repeat(count); }
            started = true; continue;
        }
        if (syntax === 'posix' && ch === '\\' && quote !== "'") {
            if (i + 1 >= text.length) { throw new Error('Incomplete command escape.'); }
            word += text[++i]; started = true; continue;
        }
        if (ch === '"' || (syntax === 'posix' && ch === "'")) {
            if (!quote) { quote = ch; started = true; continue; }
            if (quote === ch) { quote = ''; continue; }
        }
        if (syntax === 'posix' && quote === '"' && /[`$]/.test(ch)) { throw new Error('Shell expansion is not supported.'); }
        word += ch; started = true;
    }
    if (quote) { throw new Error('Unclosed command quote.'); }
    if (started) { result.push(word); }
    return result;
}
function tokens(text: string, syntax: 'windows' | 'posix'): string[] {
    return tokenizeCommand(text, syntax);
}
function expandResponses(args: string[], profile: BuildProfile, options: BuildOptions, stack: string[] = [], budget = {bytes: 0}): string[] {
    const expanded: string[] = [];
    for (const arg of args) {
        if (!arg.startsWith('@')) { expanded.push(arg); continue; }
        const file = canonical(path.resolve(profile.cwd, arg.slice(1)));
        if (![...options.roots, ...(options.responseFileRoots || [])].some(root => within(file, root))) { issue(profile, 'response-file-outside-roots', 'Response file is outside the configured response-file roots.'); continue; }
        if (stack.includes(sourceIdentity(file))) { issue(profile, 'response-file-cycle', 'Response files contain a cycle.'); continue; }
        if (stack.length >= (options.maxResponseDepth ?? 8)) { issue(profile, 'response-file-limit', 'Response-file nesting limit reached.'); continue; }
        const dependency: BuildDependency = {file, kind: 'response-file'}; profile.dependencies.push(dependency);
        try {
            const size = fs.statSync(file).size;
            if (size + budget.bytes > (options.maxResponseBytes ?? 256 * 1024)) { issue(profile, 'response-file-limit', 'Response-file byte limit reached.'); continue; }
            budget.bytes += size; const contents = fs.readFileSync(file); dependency.sha256 = digest(contents);
            const syntax = profile.driver === 'msvc' || profile.driver === 'clang-cl' ? 'windows' : 'posix';
            expanded.push(...expandResponses(tokens(contents.toString('utf8').replace(/^\uFEFF/, ''), syntax), profile, options, [...stack, sourceIdentity(file)], budget));
        } catch { issue(profile, 'build-dependency-missing', `Response file is missing, unreadable or malformed: ${file}.`); }
    }
    return expanded;
}
function dependency(profile: BuildProfile, file: string, kind: BuildDependency['kind']): void {
    if (profile.dependencies.some(dep => sourceIdentity(dep.file) === sourceIdentity(canonical(file)) && dep.kind === kind)) { return; }
    const dep: BuildDependency = {file: canonical(file), kind}; profile.dependencies.push(dep);
    try {
        if (fs.statSync(file).size > 16 * 1024 * 1024) { issue(profile, 'build-dependency-limit', `Required header exceeds the 16 MiB hash read limit: ${file}.`); return; }
        dep.sha256 = digest(fs.readFileSync(file));
    } catch { issue(profile, 'build-dependency-missing', `Required header is missing or unreadable: ${file}.`); }
}
function contextArgs(args: string[], profile: BuildProfile): string[] {
    const result: string[] = []; const microsoft = profile.driver === 'msvc' || profile.driver === 'clang-cl';
    const input = profile.translationUnit || profile.file;
    const includeGroups: Record<string, string[]> = {quote: [], user: [], system: [], after: []};
    for (let i = 0; i < args.length; i++) {
        const pair = microsoft ? ['/I', '/external:I'].includes(args[i]) : ['-iquote', '-I', '-isystem', '-idirafter'].includes(args[i]);
        const joined = microsoft ? /^(\/external:I|\/I)(.+)$/.exec(args[i]) : /^(-iquote|-isystem|-idirafter|-I)(.+)$/.exec(args[i]);
        const flag = pair ? args[i] : joined?.[1];
        const value = pair ? args[++i] : joined?.[2];
        if (flag && value) {
            const group = flag === '-iquote' ? 'quote' : /system|external/.test(flag) ? 'system' : flag === '-idirafter' ? 'after' : 'user';
            includeGroups[group].push(path.resolve(profile.cwd, value));
        }
    }
    const forcedHeader = (value: string): string => {
        if (path.isAbsolute(value)) { return value; }
        const search = microsoft ? [path.dirname(input), profile.cwd] : [profile.cwd];
        for (const directory of [...search, ...includeGroups.quote, ...includeGroups.user, ...includeGroups.system, ...includeGroups.after]) {
            const candidate = path.resolve(directory, value);
            try { if (fs.statSync(candidate).isFile()) { return candidate; } } catch { /* Try the next declared include directory. */ }
        }
        return path.resolve(profile.cwd, value);
    };
    for (let i = 0; i < args.length; i++) {
        const arg = args[i];
        // These -W forms forward arbitrary options to another tool; they are not warnings.
        if (/^-W[alp],/.test(arg)) { result.push(arg); issue(profile, 'build-argument-unsupported', `Compiler forwarding is unsupported: ${arg}.`); continue; }
        if (sourceIdentity(path.resolve(profile.cwd, arg)) === sourceIdentity(input)) { continue; }
        if (['-c', '-S', '-E', '-P', '-fsyntax-only', '-M', '-MM', '-MD', '-MMD', '-MP', '-MG'].includes(arg) || (microsoft && ['/c', '/E', '/EP', '/P', '/Zs', '/nologo', '/showIncludes'].includes(arg))) { continue; }
        const outputPair = ['-o', '-MF', '-MT', '-MQ', '-MJ', '--output'].includes(arg) || (microsoft && ['/Fo', '/Fe', '/Fd', '/Fa', '/Fi'].includes(arg));
        if (outputPair) { if (++i >= args.length) { issue(profile, 'build-command-invalid', `Missing value for ${arg}.`); } continue; }
        if (/^(?:-MF|-MT|-MQ|-MJ|--output=).+/.test(arg) || (microsoft && /^\/(?:Fo|Fe|Fd|Fa|Fi).+/.test(arg))) { continue; }
        // Clang has contextual -objc-* flags: these are not joined -o output.
        if (/^-o.+/.test(arg) && !/^-(?:objc-|object-|offload-|openmp|opt-record-)/.test(arg)) { continue; }
        const pathFlag = (!microsoft && ['-I', '-isystem', '-iquote', '-idirafter', '-include', '-imacros', '-isysroot', '--sysroot'].includes(arg))
            || (microsoft && ['/I', '/FI', '/external:I'].includes(arg));
        if (pathFlag) {
            const value = args[++i];
            if (!value || value.startsWith('-') || value.includes('\0')) { issue(profile, 'build-command-invalid', `Missing or invalid value for ${arg}.`); continue; }
            const forced = ['-include', '-imacros', '/FI'].includes(arg);
            const resolved = forced ? forcedHeader(value) : path.resolve(profile.cwd, value); result.push(arg, resolved);
            if (['-include', '-imacros', '/FI'].includes(arg)) { dependency(profile, resolved, 'forced-header'); }
            continue;
        }
        const joined = microsoft ? /^(\/external:I|\/FI|\/I)(.+)$/.exec(arg) : /^(--sysroot=|-isysroot=|-iquote|-isystem|-idirafter|-I)(.+)$/.exec(arg);
        if (joined) { const resolved = joined[1] === '/FI' ? forcedHeader(joined[2]) : path.resolve(profile.cwd, joined[2]); result.push(joined[1] + resolved); if (joined[1] === '/FI') { dependency(profile, resolved, 'forced-header'); } continue; }
        if ((!microsoft && ['-D', '-U', '-x', '-std', '-target', '--target', '-arch'].includes(arg)) || (microsoft && ['/D', '/U'].includes(arg))) {
            const value = args[++i];
            if (!value || value.startsWith('-') || value.includes('\0')) { issue(profile, 'build-command-invalid', `Missing or invalid value for ${arg}.`); continue; }
            result.push(arg, value); if (arg === '-x') { profile.language = value === 'c' ? 'c' : value === 'c++' ? 'c++' : undefined; if (!profile.language) { issue(profile, 'build-argument-unsupported', 'Unsupported source language.'); } } continue;
        }
        const common = /^(?:-[DU].+|-std=.+|--target=.+|-m(?:32|64|arch=.+|cpu=.+|tune=.+)|-O(?:[0-3sgz]|fast)?|-g(?:[0-3]|line-tables-only)?|-W[\w=,+.-]+|-f(?:no-)?(?:exceptions|rtti|signed-char|unsigned-char|short-wchar|short-enums|ms-extensions|ms-compatibility|PIC|PIE|pic|pie|common|strict-aliasing|builtin|wrapv|char8_t)|-pthread|-nostdinc(?:\+\+)?|-undef|-ansi|-pedantic(?:-errors)?|-w|-objc-runtime=[\w.-]+)$/;
        const windows = /^\/(?:[DU].+|std:(?:c11|c17|c\+\+14|c\+\+17|c\+\+20|c\+\+latest)|EH(?:sc|s|a)|MDd?|MTd?|Z[cp][\w:=-]*|W[0-4]|w[deov]?\d+|O[12dx]|permissive-?|utf-8|G[drvz]|GR-?)$/;
        if (arg === '/TC' || arg === '/TP') { if (microsoft) { profile.language = arg === '/TC' ? 'c' : 'c++'; result.push(arg); continue; } }
        if ((!microsoft && common.test(arg)) || (microsoft && windows.test(arg))) { result.push(arg); continue; }
        result.push(arg); issue(profile, 'build-argument-unsupported', `Unsupported analysis argument: ${arg}. Raw scanning remains available.`);
    }
    return result;
}
function profileFor(file: string, cwd: string, origin: BuildProfile['origin'], options: BuildOptions): BuildProfile {
    const extension = path.extname(file);
    const language = options.language || (extension === '.c' ? 'c' : /^(?:\.C|\.cc|\.cpp|\.cxx|\.hpp|\.hh|\.hxx)$/.test(extension) ? 'c++' : undefined);
    const profile: BuildProfile = {id: '', file, compiler: '', driver: 'unsupported', cwd, analysisArgs: [], origin,
        dependencyState: 'partial', dependencies: [], dependencySha256: digest('[]'), issues: [], selected: false,
        workspaceTrusted: options.workspaceTrusted === true, language};
    if (!profile.workspaceTrusted) { issue(profile, 'workspace-untrusted', 'Trust this workspace before running build-aware compiler analysis. Raw scanning remains available.'); }
    if (!isLocal(file)) { issue(profile, 'unsupported-filesystem', 'Build-aware analysis supports local filesystem paths only.'); }
    else {
        if (!options.roots.some(root => within(file, root))) { issue(profile, 'build-file-outside-roots', 'Source is outside the declared workspace roots.'); }
        try { if (!fs.statSync(file).isFile()) { throw new Error(); } } catch { issue(profile, 'source-unavailable', 'Source file is unavailable.'); }
    }
    try { if (!fs.statSync(cwd).isDirectory()) { throw new Error(); } }
    catch { issue(profile, 'build-cwd-unavailable', 'The build entry working directory is unavailable; its context cannot be replaced with another directory.'); }
    return profile;
}

/** Reads metadata only; no process, shell, version probe, build or header generation. */
export function resolveBuildProfilesSync(sourceFile: string, options: BuildOptions): BuildProfile[] {
    const file = isLocal(sourceFile) ? path.resolve(sourceFile) : sourceFile;
    const owner = options.owningTranslationUnits?.[file];
    if (owner && sourceIdentity(owner) !== sourceIdentity(file)) {
        return resolveBuildProfilesSync(owner, {...options, owningTranslationUnits: undefined}).map(profile => {
            const owned = {...profile, file, translationUnit: profile.file, issues: [...profile.issues]};
            owned.issues.push(...profileFor(file, profile.cwd, profile.origin, {...options, language: profile.language}).issues);
            issue(owned, 'header-owner-context', `Header context comes from the selected owning translation unit: ${profile.file}.`);
            return owned;
        });
    }
    const root = options.roots.filter(candidate => isLocal(file) && within(file, candidate))
        .sort((a, b) => path.resolve(b).length - path.resolve(a).length)[0];
    const fallbackCwd = root || path.dirname(file);
    const databases = new Set<string>();
    if (options.compileDatabasePaths?.length) {
        for (const database of options.compileDatabasePaths) {
            if (!isLocal(database)) { continue; }
            if (path.isAbsolute(database)) { databases.add(path.resolve(database)); }
            else if (root) { databases.add(path.resolve(root, database)); }
        }
    } else if (root) {
        databases.add(path.join(root, 'compile_commands.json')); databases.add(path.join(root, 'build', 'compile_commands.json'));
        let current = path.dirname(file);
        while (within(current, root)) { databases.add(path.join(current, 'compile_commands.json')); if (sourceIdentity(current) === sourceIdentity(root)) { break; } current = path.dirname(current); }
    }
    const profiles: BuildProfile[] = []; const databaseIssues: AnalysisIssue[] = []; let databaseFound = false;
    function fromArgs(cwd: string, argv: unknown, origin: BuildProfile['origin'], id?: string, databaseSha256?: string, language?: 'c' | 'c++'): void {
        const profile = profileFor(file, cwd, origin, options); profile.databaseSha256 = databaseSha256;
        if (language) { profile.language = language; }
        if (!Array.isArray(argv) || !argv.length || argv.some(arg => typeof arg !== 'string' || !arg || arg.includes('\0'))) {
            issue(profile, 'build-command-invalid', 'Compiler argv must be a nonempty array of nonempty strings.');
        } else {
            const argumentsCopy = (argv as string[]).slice(); let requested = argumentsCopy.shift()!;
            if ((options.allowedCacheWrappers || []).includes(requested)) {
                requested = argumentsCopy.shift() || '';
                if (requested.startsWith('-')) { issue(profile, 'build-command-invalid', 'Configured cache wrapper must be followed directly by a compiler.'); }
            }
            resolveCompiler(profile, requested, options);
            if (!options.language && !language && path.extname(file) === '.c' && cppDriver(requested)) { profile.language = 'c++'; }
            profile.analysisArgs = contextArgs(expandResponses(argumentsCopy, profile, options), profile);
        }
        for (const header of options.requiredHeaders || []) { dependency(profile, path.resolve(cwd, header), 'generated-header'); }
        if (!profile.language) { issue(profile, 'header-language-unknown', 'No unambiguous C/C++ language context. Select an owning translation unit or an explicit language.'); }
        profile.dependencyState = profile.issues.some(entry => /^(?:response-file-|build-dependency-)/.test(entry.code)) ? 'unknown' : 'partial';
        issue(profile, 'dependency-closure-unknown', 'Response and declared header hashes are recorded; transitive compiler include dependencies are not yet captured.');
        profile.dependencySha256 = digest(JSON.stringify(profile.dependencies));
        profile.id = id || `${origin}-${digest(JSON.stringify([file, cwd, profile.compiler, profile.analysisArgs])).slice(0, 16)}`;
        profiles.push(profile);
    }
    if (options.explicitProfiles?.length) {
        for (const configured of options.explicitProfiles) { fromArgs(path.resolve(configured.cwd), [configured.compiler, ...configured.arguments], 'explicit', configured.id, undefined, configured.language); }
    } else {
        for (const database of databases) {
            if (!fs.existsSync(database)) { continue; }
            databaseFound = true;
            try {
                if (fs.statSync(database).size > (options.maxDatabaseBytes ?? 16 * 1024 * 1024)) { databaseIssues.push({code: 'build-database-too-large', file: database, message: 'Compilation database exceeds its read limit.'}); continue; }
                const contents = fs.readFileSync(database); const entries: unknown = JSON.parse(contents.toString('utf8').replace(/^\uFEFF/, ''));
                if (!Array.isArray(entries)) { throw new Error('Database must be an array.'); }
                for (const value of entries) {
                    if (!value || typeof value !== 'object') { databaseIssues.push({code: 'build-database-invalid', file: database, message: 'Malformed compilation database entry.'}); continue; }
                    const entry = value as Record<string, unknown>;
                    if (typeof entry.file !== 'string' || typeof entry.directory !== 'string' || !entry.directory) { databaseIssues.push({code: 'build-database-invalid', file: database, message: 'Entry requires a file and directory.'}); continue; }
                    const cwd = path.resolve(path.dirname(database), entry.directory);
                    if (sourceIdentity(path.resolve(cwd, entry.file)) !== sourceIdentity(file)) { continue; }
                    let argv: unknown = entry.arguments;
                    if (argv === undefined) {
                        try { argv = typeof entry.command === 'string' ? tokens(entry.command, options.commandSyntax || (process.platform === 'win32' ? 'windows' : 'posix')) : []; }
                        catch { argv = []; }
                    }
                    fromArgs(cwd, argv, 'database', typeof entry.configurationId === 'string' && entry.configurationId ? entry.configurationId : undefined, digest(contents));
                }
            } catch { databaseIssues.push({code: 'build-database-invalid', file: database, message: 'Compilation database is unreadable or invalid JSON.'}); }
        }
    }
    if (!profiles.length) {
        const isC = options.language ? options.language === 'c' : path.extname(file) === '.c' && !cppDriver(options.fallbackCompiler || '');
        const compiler = options.fallbackCompiler || (isC ? 'clang' : 'clang++');
        const microsoft = driverOf(compiler) === 'msvc' || driverOf(compiler) === 'clang-cl';
        fromArgs(fallbackCwd, [compiler, microsoft ? (isC ? '/std:c11' : '/std:c++17') : (isC ? '-std=c11' : '-std=c++17')], 'fallback');
        profiles[0].issues.push(...databaseIssues);
        issue(profiles[0], databaseFound ? 'build-file-not-found' : 'build-database-missing', databaseFound ? 'No matching build entry; fallback context is not the project build configuration.' : 'No compilation database; using disclosed fallback language flags.');
    } else { for (const profile of profiles) { profile.issues.push(...databaseIssues); } }
    profiles.sort((a, b) => a.id.localeCompare(b.id));
    const wanted = new Set(options.configurationIds || []);
    for (const profile of profiles) {
        profile.selected = wanted.size ? wanted.has(profile.id) : profile === profiles[0];
        if (profiles.filter(other => other.id === profile.id).length > 1) { issue(profile, 'configuration-id-collision', 'Configuration ID is shared by different build entries; assign unique IDs.'); }
        if (profiles.length > 1) { issue(profile, 'multiple-build-profiles', `Available configurations: ${profiles.map(other => other.id).join(', ')}. Selected: ${wanted.size ? [...wanted].join(', ') : profiles[0].id}. Other configurations are not automatically analyzed.`); }
        if ([...wanted].some(id => !profiles.some(other => other.id === id))) { issue(profile, 'configuration-not-found', 'A requested configuration ID does not exist. Select an available profile.'); }
    }
    return profiles;
}
export function resolveBuildProfiles(file: string, options: BuildOptions): Promise<BuildProfile[]> {
    return Promise.resolve().then(() => resolveBuildProfilesSync(file, options));
}

/** Only compiler analysis actions; never returns a build/shell command. */
export function prepareAnalysisInvocation(profile: BuildProfile, mode: 'preprocess' | 'syntax' | 'ast'): AnalysisInvocation | AnalysisIssue {
    if (!profile.workspaceTrusted) { return {code: 'workspace-untrusted', file: profile.file, message: 'Trust this workspace before running compiler analysis.'}; }
    if (mode === 'ast' && profile.driver !== 'clang' && profile.driver !== 'clang-cl') { return {code: 'driver-mode-unsupported', file: profile.file, message: 'JSON AST analysis requires the selected Clang driver. The project compiler is not automatically replaced.'}; }
    if (!profile.selected) { return {code: 'configuration-not-selected', file: profile.file, message: 'This configuration was not selected for analysis.'}; }
    const blocked = profile.issues.find(entry => !NONBLOCKING.has(entry.code as BuildIssueCode));
    if (blocked) { return blocked; }
    const microsoft = profile.driver === 'msvc' || profile.driver === 'clang-cl';
    const flags = microsoft ? mode === 'preprocess' ? ['/E'] : mode === 'ast' ? ['/Zs', '/clang:-Xclang', '/clang:-ast-dump=json'] : ['/Zs']
        : mode === 'preprocess' ? ['-E'] : mode === 'ast' ? ['-fsyntax-only', '-Xclang', '-ast-dump=json'] : ['-fsyntax-only'];
    const language = microsoft ? [profile.language === 'c' ? '/TC' : '/TP'] : ['-x', profile.language || 'c++'];
    return {executable: profile.compiler, args: [...profile.analysisArgs, ...language, ...flags, profile.translationUnit || profile.file], cwd: profile.cwd, profileId: profile.id};
}

/**
 * Prepare GCC's SARIF-on-stderr analyzer pass from a selected, trusted build profile.
 * Uses -c (not -fsyntax-only, which skips the analyzer) with the output discarded to the
 * platform null device, so no object, SARIF or other artifact is written to the workspace.
 */
export function prepareGccAnalyzerInvocation(profile: BuildProfile, platform: NodeJS.Platform = process.platform): AnalysisInvocation | AnalysisIssue {
    if (!profile.workspaceTrusted) { return {code: 'workspace-untrusted', file: profile.file, message: 'Trust this workspace before running GCC analyzer.'}; }
    if (profile.driver !== 'gcc') { return {code: 'driver-mode-unsupported', file: profile.file, message: 'GCC analyzer requires the selected GCC or G++ driver; the project compiler is not automatically replaced.'}; }
    if (!profile.selected) { return {code: 'configuration-not-selected', file: profile.file, message: 'This configuration was not selected for analysis.'}; }
    const blocked = profile.issues.find(entry => !NONBLOCKING.has(entry.code as BuildIssueCode));
    if (blocked) { return blocked; }
    const language = profile.language ? ['-x', profile.language] : [];
    // The final -fdiagnostics-format flag deliberately wins over any format inherited from
    // compile_commands.json.
    return {
        executable: profile.compiler,
        args: [...profile.analysisArgs, ...language, '-fanalyzer', '-fdiagnostics-format=sarif-stderr', '-c',
            profile.translationUnit || profile.file, '-o', platform === 'win32' ? 'NUL' : '/dev/null'],
        cwd: profile.cwd,
        profileId: profile.id
    };
}
