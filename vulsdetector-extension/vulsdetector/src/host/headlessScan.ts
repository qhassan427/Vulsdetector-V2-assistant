import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { resolveSemgrepRulesPath } from '../core/config';
import { headlessFileRoot, runHeadlessScan, type HeadlessScanResult, type HeadlessScanTarget } from '../core/scanPipeline';
import { resolveConfig } from '../core/types';
import { coverageToExport } from '../coverageExport';
import { sourceIdentity } from '../scanOutcome';
import { findingToHeadlessJson } from '../repairVerification/certificateEvidence';
import { createNodeHost } from './nodeHost';
import { isInsideRoot, workspaceFile } from './scopedPaths';

export function isCSource(path: string): boolean {
    return /\.(?:c|cc|cpp|cxx|h|hh|hpp|hxx)$/i.test(path);
}

function decodeGitPath(raw: string): string {
    if (!raw.startsWith('"')) { return raw.split('\t', 1)[0]; }
    const quoted = /^"((?:[^"\\]|\\.)*)"(?:\t.*)?$/.exec(raw);
    if (!quoted) { throw new Error('Malformed quoted path in unified diff.'); }
    const octets = quoted[1].replace(/\\([0-7]{3}|[abfnrtv"\\])/g, (_match, escape: string) => {
        if (escape.length === 3) { return String.fromCharCode(parseInt(escape, 8)); }
        const escapes: Record<string, string> = { a: '\x07', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v' };
        return escapes[escape] ?? escape;
    });
    return Buffer.from(octets, 'latin1').toString('utf8');
}

export function diffFiles(diff: string): string[] {
    const paths = new Set<string>();
    let oldHeader = false;
    let before = 0;
    let after = 0;
    for (const line of diff.split(/\r?\n/)) {
        if (before || after) {
            if (line.startsWith('-') || line.startsWith(' ')) { before--; }
            if (line.startsWith('+') || line.startsWith(' ')) { after--; }
            continue;
        }
        const hunk = /^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@/.exec(line);
        if (hunk) {
            before = Number(hunk[1] ?? 1);
            after = Number(hunk[2] ?? 1);
        } else if (oldHeader && line.startsWith('+++ ')) {
            const file = decodeGitPath(line.slice(4));
            if (file !== '/dev/null') { paths.add(file.replace(/^b\//, '')); }
        } else if (/^(?:rename|copy) to /.test(line)) {
            paths.add(decodeGitPath(line.replace(/^(?:rename|copy) to /, '')));
        }
        oldHeader = line.startsWith('--- ');
    }
    return [...paths];
}

export async function changedFiles(host: ReturnType<typeof createNodeHost>, root: string, base: string): Promise<string[]> {
    const opts = { cwd: root, maxBuffer: 32 * 1024 * 1024, timeout: 30_000 };
    // Resolve the caller's ref before using it as a diff operand. Disable custom diff programs.
    const { stdout: revision } = await host.exec('git', ['rev-parse', '--verify', '--end-of-options', `${base}^{commit}`], opts);
    const { stdout } = await host.exec('git', [
        'diff', '--no-ext-diff', '--no-textconv', '--relative', '--name-only', '-z', '--diff-filter=ACMRT', revision.trim(), '--', '.'
    ], opts);
    return stdout.split('\0').filter(Boolean);
}

export function selectedSources(root: string, inputs: readonly string[]): string[] {
    for (const input of inputs) {
        if (!isInsideRoot(root, resolve(root, input))) { throw new Error('Path must be inside the workspace root.'); }
    }
    const sources = inputs.filter(isCSource).map(input => workspaceFile(root, input));
    return [...new Map(sources.map(file => [sourceIdentity(file), file])).values()].sort();
}

export async function runNodeScan(host: ReturnType<typeof createNodeHost>, projectPath: string, target: HeadlessScanTarget) {
    const { codeql } = host.engineStates;
    const scan = await runHeadlessScan({
        host,
        rulesPath: resolveSemgrepRulesPath(projectPath, resolveConfig(host)),
        scanGenerationId: randomUUID(),
        extraEngines: [{
            engine: 'codeql',
            run: () => Promise.resolve({ enabled: codeql.state === 'skipped', status: codeql.reason, findings: [] })
        }],
        target
    });
    return { ...scan, engineStates: host.engineStates };
}

export function runSelectedScan(host: ReturnType<typeof createNodeHost>, projectPath: string, root: string, files?: readonly string[]) {
    return runNodeScan(host, projectPath, { kind: 'repository', root: headlessFileRoot(root), files });
}

export function projectScan(result: HeadlessScanResult & Pick<ReturnType<typeof createNodeHost>, 'engineStates'>) {
    const coverage = result.coverage ?? coverageToExport(result.campaign);
    const receipts = new Map<string, Set<string>>();
    const key = (file: string, engine: string) => JSON.stringify([sourceIdentity(file), engine]);
    for (const outcome of result.campaign?.outcomes ?? []) {
        const id = key(outcome.file, outcome.engine);
        if (!receipts.has(id)) { receipts.set(id, new Set()); }
        receipts.get(id)!.add(outcome.receipt.id);
    }
    const findingCoverage = result.findings.map((finding, index) => {
        const engines = [finding.engine, ...(finding.corroboratingEngines ?? [])];
        const receiptIds = engines.flatMap(engine => [...(receipts.get(key(finding.file, engine)) ?? [])]);
        return { findingIndex: index, receiptIds: [...new Set(receiptIds)] };
    });
    return {
        status: result.status,
        engineStates: result.engineStates,
        findings: result.findings.map(findingToHeadlessJson),
        findingCoverage,
        coverage,
        summary: result.summary,
        warnings: result.warnings,
        diagnostics: result.diagnostics,
        unanalyzed: result.unanalyzed,
        sourceFiles: result.sourceFiles,
        error: result.error
    };
}

export function readDiffInput(file: string): string {
    return readFileSync(file === '-' ? 0 : resolve(file), 'utf8');
}
