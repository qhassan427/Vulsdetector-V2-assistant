import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';
import { fileURLToPath } from 'url';
import { createHash } from 'crypto';
import { deadlineProcessOptions, explainExecFile } from './explainDeadline';
import { extractCompilerDiagnostic } from './patchVerify';

const execute = explainExecFile;
const hash = (value: string | Buffer): string => createHash('sha256').update(value).digest('hex');
export interface CodeQLRepairProof {
    workspaceRoot: string;
    projectSha256: string;
    sourceSha256: string;
    patchedSourceSha256: string;
    queryRoots: string[];
    queriesSha256: string;
    queries: string[];
    codeqlVersion: string;
    baselineSarifSha256: string;
    patchedSarifSha256: string;
}
export interface CodeQLRepairOptions {
    workspaceRoot: string; file: string; originalSource: string; patchedSource: string;
    ruleId: string; alertStart: number; alertEnd: number;
    replacementStart: number; originalEnd: number; replacementEnd: number;
    codeqlCommand: string; cmakeCommand: string; ninjaCommand?: string; cCompiler: string; cppCompiler: string;
    querySpecs: string[]; modelPackPath?: string | null; timeoutMs: number;
    appliedReplay?: boolean;
    isCurrent?: () => boolean;
}
type Runner = (command: string, args: string[], options: { cwd: string; timeout: number; maxBuffer: number; windowsHide: boolean; encoding: 'utf8' }) => Promise<{ stdout: string }>;
interface Alert { rule: string; file: string; start: number; end: number; message: string }

function relativeInside(root: string, file: string): string {
    const relative = path.relative(root, file);
    if (!relative || relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
        throw new Error('CodeQL repair requires files inside the project snapshot.');
    }
    return relative.replace(/\\/g, '/');
}

// Generated output is deliberately not an input. Build dependencies in these
// directories are unsupported; CMake must regenerate them in the isolated build.
function excluded(name: string): boolean {
    return /^(?:\.git|node_modules|build|out|dist|task-evidence|CMakeFiles|cmake-build-.*)$/i.test(name)
        || /^\.vulsdetector/i.test(name) || /\.(?:sarif|vsix|o|obj|exe|dll|a|lib|pyc)$/i.test(name);
}
function inputs(root: string, queryOnly = false): Array<{ relative: string; sha256: string }> {
    const files: Array<{ relative: string; sha256: string }> = [];
    let bytes = 0;
    const walk = (dir: string): void => {
        for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
            if (excluded(entry.name) || (queryOnly && entry.name === '.cache')) { continue; }
            const file = path.join(dir, entry.name);
            if (entry.isSymbolicLink()) { throw new Error(`Linked inputs are unsupported for isolated repair: ${file}`); }
            if (entry.isDirectory()) { walk(file); }
            else if (entry.isFile()) {
                if (queryOnly && !/\.(?:ql|qll|qls|ya?ml|json|dbscheme|dbscheme\.stats)$/i.test(entry.name)) { continue; }
                bytes += fs.statSync(file).size;
                if (files.length >= 20000 || bytes > 200 * 1024 * 1024) { throw new Error('Repair snapshot exceeds the 20,000-file / 200 MiB limit.'); }
                files.push({ relative: relativeInside(root, file), sha256: hash(fs.readFileSync(file)) });
            } else { throw new Error(`Unsupported project input: ${file}`); }
        }
    };
    walk(root);
    return files;
}
const projectHash = (root: string): string => hash(JSON.stringify(inputs(root)));
const queryHash = (roots: string[]): string => hash(JSON.stringify(roots.map(root => ({ root, files: inputs(root, true) }))));

export function validateCodeQLRepairProof(proof: CodeQLRepairProof | undefined, root: string, appliedFile?: string): { valid: boolean; reason?: string } {
    try {
        const currentInputs = inputs(root);
        if (proof && appliedFile) {
            const file = currentInputs.find(input => input.relative === relativeInside(root, appliedFile));
            if (!file || hash(fs.readFileSync(appliedFile, 'utf8').replace(/\r\n?/g, '\n')) !== proof.patchedSourceSha256) {
                return { valid: false, reason: 'Saved source differs from the CodeQL-verified patch.' };
            }
            file.sha256 = proof.sourceSha256;
        }
        if (!proof || path.resolve(root) !== proof.workspaceRoot || hash(JSON.stringify(currentInputs)) !== proof.projectSha256) {
            return { valid: false, reason: 'Project inputs changed after CodeQL repair verification.' };
        }
        if (queryHash(proof.queryRoots) !== proof.queriesSha256) {
            return { valid: false, reason: 'CodeQL queries or libraries changed after repair verification.' };
        }
        return { valid: true };
    } catch (e) { return { valid: false, reason: String(e) }; }
}

function readAlerts(sarif: any, root: string, requiredRule: string): Alert[] {
    if (sarif?.version !== '2.1.0' || !Array.isArray(sarif.runs) || !sarif.runs.length) { throw new Error('Missing or invalid CodeQL SARIF runs.'); }
    const alerts: Alert[] = [];
    let covered = false;
    for (const run of sarif.runs) {
        if (!Array.isArray(run.results) || !Array.isArray(run.tool?.driver?.rules)) { throw new Error('Incomplete CodeQL SARIF results or rule coverage.'); }
        covered ||= run.tool.driver.rules.some((r: any) => r.id === requiredRule);
        for (const invocation of run.invocations || []) {
            if (invocation.executionSuccessful === false || [...(invocation.toolExecutionNotifications || []), ...(invocation.toolConfigurationNotifications || [])].some((n: any) => n.level === 'error')) {
                throw new Error('CodeQL reported an incomplete or failed analysis.');
            }
        }
        for (const result of run.results) {
            if (result?.kind && !['fail', 'review'].includes(result.kind)) { continue; }
            const loc = result?.locations?.[0]?.physicalLocation;
            const artifact = loc?.artifactLocation;
            const uri = artifact?.uri ?? run.artifacts?.[artifact?.index]?.location?.uri;
            const start = loc?.region?.startLine;
            const end = loc?.region?.endLine ?? start;
            const rule = result?.ruleId ?? run.tool.driver.rules[result?.ruleIndex]?.id;
            if (typeof uri !== 'string' || typeof rule !== 'string' || !rule || !Number.isInteger(start) || start < 1 || !Number.isInteger(end) || end < start) {
                throw new Error('CodeQL returned a finding with an invalid rule or source location.');
            }
            // %SRCROOT% is intentionally rebound to the snapshot; unknown bases
            // must never be silently treated as a file inside it.
            if (artifact?.uriBaseId && artifact.uriBaseId !== '%SRCROOT%') { throw new Error('Unsupported SARIF URI base.'); }
            const file = uri.startsWith('file:') ? fileURLToPath(uri) : path.resolve(root, decodeURIComponent(uri));
            alerts.push({ rule, file: relativeInside(root, file), start, end, message: result.message?.text || result.message?.markdown || '' });
        }
    }
    if (!covered) { throw new Error('The selected CodeQL queries did not cover the originating rule.'); }
    return alerts;
}

function packRoot(query: string): string {
    let dir = path.dirname(query);
    while (!fs.existsSync(path.join(dir, 'qlpack.yml')) && !fs.existsSync(path.join(dir, 'codeql-pack.yml'))) {
        const parent = path.dirname(dir);
        if (parent === dir) { throw new Error('A resolved CodeQL query has no pack manifest.'); }
        dir = parent;
    }
    return dir;
}

export async function verifyCodeQLRepair(options: CodeQLRepairOptions, runner: Runner = execute): Promise<{ passed: boolean; message: string; proof?: CodeQLRepairProof }> {
    let temporary: string | undefined;
    try {
        const root = path.resolve(options.workspaceRoot);
        const relative = relativeInside(root, path.resolve(options.file));
        const expectedLive = options.appliedReplay ? options.patchedSource : options.originalSource;
        if (fs.readFileSync(options.file, 'utf8').replace(/\r\n?/g, '\n') !== expectedLive.replace(/\r\n?/g, '\n')) {
            throw new Error('The source changed before CodeQL repair verification started.');
        }
        if (!fs.existsSync(path.join(root, 'CMakeLists.txt'))) { throw new Error('CodeQL repair currently requires a CMake project at the workspace root.'); }
        if (!options.querySpecs.length) { throw new Error('No CodeQL query suite is configured.'); }
        const originalInputs = inputs(root);
        const projectSha256 = hash(JSON.stringify(originalInputs));
        const current = (): void => {
            if (options.isCurrent?.() === false || projectHash(root) !== projectSha256) { throw new Error('Project or editor changed during CodeQL verification; run verification again.'); }
        };
        current();
        temporary = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-codeql-repair-'));
        const snapshot = path.join(temporary, 'source');
        fs.mkdirSync(snapshot);
        for (const input of originalInputs) {
            const destination = path.join(snapshot, input.relative);
            fs.mkdirSync(path.dirname(destination), { recursive: true });
            fs.copyFileSync(path.join(root, input.relative), destination);
            if (hash(fs.readFileSync(destination)) !== input.sha256) { throw new Error('Source changed while copying the repair snapshot.'); }
        }
        if (!originalInputs.some(f => f.relative === relative)) { throw new Error('The finding is outside the supported source snapshot.'); }
        const deadline = Date.now() + Math.max(1000, Math.min(options.timeoutMs, 3600000));
        const run = async (command: string, args: string[]): Promise<string> => {
            current();
            const remaining = deadline - Date.now();
            if (remaining <= 0) { throw new Error('CodeQL repair verification timed out.'); }
            const result = await runner(command, args, deadlineProcessOptions({ cwd: snapshot, encoding: 'utf8', timeout: remaining, maxBuffer: 40 * 1024 * 1024, windowsHide: true }));
            current();
            return result.stdout;
        };
        const modelArgs = options.modelPackPath ? [`--additional-packs=${path.dirname(options.modelPackPath)}`] : [];
        const queries: unknown = JSON.parse(await run(options.codeqlCommand, ['resolve', 'queries', '--format=json', ...modelArgs, ...options.querySpecs]));
        if (!Array.isArray(queries) || !queries.length || !queries.every(q => typeof q === 'string' && path.isAbsolute(q) && fs.existsSync(q))) { throw new Error('CodeQL query resolution was empty or invalid.'); }
        const roots = new Set<string>();
        for (const pack of new Set(queries.map(packRoot))) {
            const libraries = JSON.parse(await run(options.codeqlCommand, ['resolve', 'library-path', '--format=json', `--dir=${pack}`, ...modelArgs]));
            if (!Array.isArray(libraries.libraryPath) || !libraries.libraryPath.length) { throw new Error('CodeQL library resolution failed.'); }
            roots.add(pack);
            for (const lib of libraries.libraryPath) { roots.add(path.resolve(lib)); }
        }
        if (options.modelPackPath) { roots.add(options.modelPackPath); }
        const queryRoots = [...roots].sort();
        const queriesSha256 = queryHash(queryRoots);
        const codeqlVersion = (await run(options.codeqlCommand, ['version', '--format=terse'])).trim();
        const checkQueries = (): void => { if (queryHash(queryRoots) !== queriesSha256) { throw new Error('CodeQL query inputs changed during verification.'); } };
        const analyze = async (name: 'baseline' | 'patched', source: string): Promise<{ alerts: Alert[]; digest: string; coverage: string }> => {
            checkQueries();
            fs.writeFileSync(path.join(snapshot, relative), source, 'utf8');
            const expectedInputs = originalInputs.map(input => input.relative === relative ? { ...input, sha256: hash(source) } : input);
            const checkSnapshot = (): void => {
                if (hash(JSON.stringify(inputs(snapshot))) !== hash(JSON.stringify(expectedInputs))) {
                    throw new Error('The build modified source inputs in the isolated snapshot.');
                }
            };
            checkSnapshot();
            const build = path.join(temporary!, `${name}-build`);
            const database = path.join(temporary!, `${name}-db`);
            await run(options.cmakeCommand, ['-S', snapshot, '-B', build, '-G', 'Ninja',
                ...(options.ninjaCommand ? [`-DCMAKE_MAKE_PROGRAM=${options.ninjaCommand}`] : []),
                `-DCMAKE_C_COMPILER=${options.cCompiler}`, `-DCMAKE_CXX_COMPILER=${options.cppCompiler}`]);
            try {
                await run(options.cmakeCommand, ['--build', build, '--clean-first']);
            } catch (compileErr: any) {
                const rawOutput = String(compileErr.stderr || compileErr.stdout || compileErr.message || compileErr);
                const diag = extractCompilerDiagnostic(rawOutput);
                throw new Error(`${name === 'patched' ? 'Patched' : 'Baseline'} compilation failed: ${diag}`);
            }
            // CodeQL parses this command string itself; it is not a shell script.
            const quote = (s: string): string => { if (/["\r\n]/.test(s)) { throw new Error('Unsupported quote in CMake path.'); } return `"${s}"`; };
            await run(options.codeqlCommand, ['database', 'create', database, '--language=cpp', `--source-root=${snapshot}`, `--command=${quote(options.cmakeCommand)} --build ${quote(build)} --clean-first`]);
            const output = path.join(temporary!, `${name}.sarif`);
            await run(options.codeqlCommand, ['database', 'analyze', database, '--format=sarif-latest', `--output=${output}`, ...modelArgs,
                ...(options.modelPackPath ? ['--model-packs=vulsdetector/generated-cpp-models@0.0.0'] : []), ...queries]);
            const raw = fs.readFileSync(output, 'utf8');
            checkQueries(); checkSnapshot();
            const parsed = JSON.parse(raw);
            const alerts = readAlerts(parsed, snapshot, options.ruleId);
            const coverage = JSON.stringify(parsed.runs.flatMap((r: any) => r.tool.driver.rules.map((rule: any) => rule.id)).sort());
            return { alerts, digest: hash(raw), coverage };
        };
        const baseline = await analyze('baseline', options.originalSource);
        if (!baseline.alerts.some(a => a.rule === options.ruleId && a.file === relative && a.start <= options.alertEnd && a.end >= options.alertStart)) {
            throw new Error('The isolated baseline did not reproduce the original CodeQL alert.');
        }
        const patched = await analyze('patched', options.patchedSource);
        if (baseline.coverage !== patched.coverage) { throw new Error('CodeQL query coverage changed between baseline and patched analysis.'); }
        if (patched.alerts.some(a => a.rule === options.ruleId && a.file === relative && a.start <= options.replacementEnd && a.end >= options.replacementStart)) {
            throw new Error('The originating CodeQL rule still reports the patched function.');
        }
        const key = (a: Alert): string => JSON.stringify(a);
        const counts = new Map<string, number>();
        for (const alert of baseline.alerts) {
            // No old finding inside the replacement can excuse a new finding.
            if (alert.file === relative && alert.start <= options.originalEnd && alert.end >= options.replacementStart) { continue; }
            const delta = alert.file === relative && alert.start > options.originalEnd ? options.replacementEnd - options.originalEnd : 0;
            const k = key({ ...alert, start: alert.start + delta, end: alert.end + delta });
            counts.set(k, (counts.get(k) || 0) + 1);
        }
        for (const alert of patched.alerts) {
            const k = key(alert);
            if (!counts.get(k)) { throw new Error(`Patched analysis introduced an unmatched CodeQL finding: ${alert.rule} at ${alert.file}:${alert.start}.`); }
            counts.set(k, counts.get(k)! - 1);
        }
        current(); checkQueries();
        return { passed: true, message: 'Fresh CMake builds and CodeQL analyses reproduced then removed the originating alert; no unmatched findings were introduced across the selected query suite.', proof: {
            workspaceRoot: root, projectSha256, sourceSha256: hash(fs.readFileSync(options.file)), patchedSourceSha256: hash(options.patchedSource),
            queryRoots, queriesSha256, queries, codeqlVersion, baselineSarifSha256: baseline.digest, patchedSarifSha256: patched.digest
        } };
    } catch (e: any) {
        return { passed: false, message: `CodeQL repair verification blocked: ${String(e.stderr || e.message || e).trim().slice(-1400)}` };
    } finally {
        // Only delete the exact directory allocated by mkdtemp under the OS temp
        // directory; never a workspace, database supplied by the user, or glob.
        if (temporary && path.dirname(temporary) === path.resolve(os.tmpdir()) && path.basename(temporary).startsWith('vulsdetector-codeql-repair-')) {
            try { fs.rmSync(temporary, { recursive: true, force: true }); } catch { /* best-effort cleanup */ }
        }
    }
}
