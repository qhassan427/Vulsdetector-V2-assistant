#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import type { ReportExportData } from '../findingTypes';
import { changedFiles, diffFiles, projectScan, readDiffInput, runSelectedScan, selectedSources } from '../host/headlessScan';
import { createNodeHost } from '../host/nodeHost';
import { workspaceRoot } from '../host/scopedPaths';
import { findingsToSarifJson } from '../sarifExport';
import { importSarifLog } from '../sarifImport';

type FailOn = 'none' | 'any' | 'violation';

interface CliOptions {
    root?: string;
    files?: string[];
    diff?: string;
    sarif?: string;
    json?: string | true;
    imported: string[];
    failOn: FailOn;
    help?: boolean;
}

const USAGE = `Usage: vulsdetector-ci --root <directory> [options]

  --files <file...>        Scan only the listed workspace files
  --diff <path|ref|->      Scan files touched by a unified diff (or a Git ref)
  --sarif <path>           Write SARIF 2.1.0
  --json [path]            Write JSON to a file or stdout
  --import-sarif <path>    Merge a SARIF 2.1.0 report (repeatable)
  --fail-on <none|any|violation>
  --help                  Show this help
`;

function parseArgs(args: readonly string[]): CliOptions {
    const options: CliOptions = { imported: [], failOn: 'none' };
    for (let i = 0; i < args.length; i++) {
        const flag = args[i];
        const next = () => {
            const value = args[++i];
            if (!value || value.startsWith('--')) { throw new Error(`${flag} requires a value.`); }
            return value;
        };
        switch (flag) {
            case '--help': case '-h': options.help = true; break;
            case '--root': options.root = next(); break;
            case '--diff': options.diff = next(); break;
            case '--sarif': options.sarif = next(); break;
            case '--json': options.json = args[i + 1] && !args[i + 1].startsWith('--') ? next() : true; break;
            case '--import-sarif': options.imported.push(next()); break;
            case '--files': {
                const files = [next()];
                while (args[i + 1] && !args[i + 1].startsWith('--')) { files.push(next()); }
                (options.files ??= []).push(...files);
                break;
            }
            case '--fail-on': {
                const mode = next();
                if (mode !== 'none' && mode !== 'any' && mode !== 'violation') { throw new Error(`Invalid --fail-on mode: ${mode}`); }
                options.failOn = mode;
                break;
            }
            default: throw new Error(`Unknown option: ${flag}`);
        }
    }
    if (!options.help && !options.root) { throw new Error('--root is required.'); }
    if (options.files && options.diff) { throw new Error('Choose either --files or --diff.'); }
    return options;
}

function writeOutput(file: string, content: string): void {
    const destination = resolve(file);
    mkdirSync(dirname(destination), { recursive: true });
    writeFileSync(destination, content + '\n', 'utf8');
}

export async function runVulsdetectorCi(args: string[], projectPath = resolve(__dirname, '..')): Promise<number> {
    try {
        const options = parseArgs(args);
        if (options.help) { process.stdout.write(USAGE); return 0; }
        const root = workspaceRoot(options.root!);
        const host = createNodeHost({ roots: [root], projectPath, configPath: process.env.VULSDETECTOR_CONFIG });
        const explicit = options.files?.flatMap(file => existsSync(resolve(root, file)) ? [file] : file.split(','));
        const diff = options.diff;
        const inputs = diff === undefined ? explicit : diff === '-' || existsSync(diff)
            ? diffFiles(readDiffInput(diff)) : await changedFiles(host, root, diff);
        const files = inputs === undefined ? undefined : selectedSources(root, inputs);
        const result = projectScan(await runSelectedScan(host, projectPath, root, files));
        const imports = options.imported.flatMap(file => existsSync(file) ? [file] : file.split(',')).map(file =>
            importSarifLog(readFileSync(file, 'utf8'), { workspaceRoot: root, rootPath: root }));
        const findings = [...result.findings, ...imports.flatMap(item => item.findings)];
        const incomplete = (result.status !== 'complete' || !result.coverage.counts?.scopedComplete) &&
            !(files?.length === 0 && result.status === 'no-sources' && result.coverage.discovery?.discoveryComplete);
        const importedSarif = imports.map(item => ({ ...item.provenanceReceipt, invocationSummary: item.invocationSummary }));
        const importedIncomplete = imports.some(item => !item.invocationSummary.executionSuccessful || item.unmappedResults > 0);
        const status = incomplete || importedIncomplete ? 'incomplete' : files?.length === 0 ? 'no-targets' : 'complete';
        let nextFindingIndex = result.findings.length;
        const findingCoverage = [...result.findingCoverage, ...imports.flatMap(item => item.findings.map(() => ({
            findingIndex: nextFindingIndex++, receiptIds: [item.provenanceReceipt.receiptId]
        })))];
        const report = { ...result, status, scanStatus: result.status, rootPath: root, findings, findingCoverage, importedSarif };
        if (options.sarif) {
            const data: ReportExportData = {
                title: 'VulsDetector CI Report', rootPath: root, findings,
                summary: result.summary ?? {
                    semgrepCount: 0, cppcheckStatus: 'not run', cppcheckCount: 0, cppcheckAdditionalCount: 0,
                    codeqlStatus: 'not run', codeqlCount: 0, codeqlAdditionalCount: 0, rankingLabel: '', explainerLabel: '',
                    scannedFiles: 0, scanTarget: root
                }
            };
            writeOutput(options.sarif, findingsToSarifJson(data, {
                rootPath: root, runProperties: { status, engineStates: result.engineStates, importedSarif }
            }));
        }
        if (typeof options.json === 'string') { writeOutput(options.json, JSON.stringify(report, null, 2)); }
        else if (options.json) { process.stdout.write(JSON.stringify(report, null, 2) + '\n'); }
        else if (!options.sarif) { process.stdout.write(JSON.stringify({ status, findings: findings.length }) + '\n'); }
        if (options.failOn === 'none') { return 0; }
        if (status === 'incomplete') { return 3; }
        return Number(options.failOn === 'any' ? findings.length > 0 :
            findings.some(finding => finding.evidenceContract?.outcome === 'violation-supported'));
    } catch (error) {
        process.stderr.write(`VulsDetector CI: ${error instanceof Error ? error.message : String(error)}\n`);
        return 2;
    }
}

if (require.main === module) {
    void runVulsdetectorCi(process.argv.slice(2)).then(code => { process.exitCode = code; });
}
