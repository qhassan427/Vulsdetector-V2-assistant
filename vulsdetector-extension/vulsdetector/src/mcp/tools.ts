import { lstatSync } from 'node:fs';
import { join } from 'node:path';
import { resolveFactCoreAsync, type FactLookupKind } from '../core/factResolver';
import { mintVerificationCertificateCore, verifyPatchCore, type PatchVerifyHost } from '../core/patchVerifyCore';
import { cleanReplacementCode } from '../patchVerify';
import { describeCertificateEvidence } from '../repairVerification/certificateEvidence';
import { changedFiles, diffFiles, isCSource, projectScan, runNodeScan, runSelectedScan, selectedSources } from '../host/headlessScan';
import { createNodeHost, type readNodeProject } from '../host/nodeHost';
import { workspaceFile } from '../host/scopedPaths';
import { toolResult, type ProtocolTool } from './protocol';

const factKinds: readonly FactLookupKind[] = ['all', 'capacity', 'macro', 'declaration', 'struct', 'member-type', 'expression', 'compiler'];
const fileProperties = {
    filePath: { type: 'string', minLength: 1 },
    file: { type: 'string', minLength: 1 },
    path: { type: 'string', minLength: 1 }
};

function definition(name: string, description: string, properties: Record<string, object>, required?: string[]): ProtocolTool {
    return { name: `vulsdetector_${name}`, description, inputSchema: { type: 'object', properties, required, additionalProperties: false } };
}

export const MCP_TOOLS = [
    definition('scan_file', 'Scan a C or C++ file and return findings and coverage.', fileProperties),
    definition('resolve_fact', 'Resolve a source fact with its citation or abstention reason.', {
        ...fileProperties, symbol: { type: 'string', minLength: 1 }, kind: { type: 'string', enum: factKinds },
        scope: { type: 'string' }
    }, ['symbol']),
    definition('verify_patch', 'Verify a proposed function replacement for a freshly scanned finding.', {
        ...fileProperties,
        line: { type: 'integer', minimum: 1 }, ruleId: { type: 'string' },
        engine: { type: 'string' }, patchedFunctionCode: { type: 'string' },
        patchedCode: { type: 'string' }, patch: { type: 'string' }, replacementCode: { type: 'string' }
    }, ['line']),
    definition('scan_diff', 'Scan C and C++ files selected by a unified diff or Git base ref.', {
        diff: { type: 'string' }, baseRef: { type: 'string' }, diffBaseRef: { type: 'string' }, ref: { type: 'string' }
    })
];

function stringArg(args: Record<string, unknown>, keys: string[], required = true): string | undefined {
    const present = keys.filter(key => args[key] !== undefined);
    if (!present.length && !required) { return undefined; }
    if (present.length !== 1) { throw new Error(`Supply exactly one of: ${keys.join(', ')}.`); }
    const value = args[present[0]];
    if (typeof value !== 'string' || !value.trim() || value.includes('\0')) {
        throw new Error(`${present[0]} must be a non-empty string.`);
    }
    return value;
}

function requireFile(root: string, input: string): string {
    const file = workspaceFile(root, input);
    if (!isCSource(file)) { throw new Error('Expected a C or C++ source file.'); }
    return file;
}

function checkWorkDirectories(root: string): void {
    // Core puts temporary repair and coverage files in these fixed directories.
    for (const name of ['.vulsdetector-tmp', '.vulsdetector-reports']) {
        try {
            const info = lstatSync(join(root, name));
            if (info.isSymbolicLink() || !info.isDirectory()) { throw new Error(`Unsafe workspace directory: ${name}`); }
        } catch (error) {
            if ((error as NodeJS.ErrnoException).code !== 'ENOENT') { throw error; }
        }
    }
    try {
        const receipt = lstatSync(join(root, '.vulsdetector-reports', 'scan-coverage-receipt.json'));
        if (receipt.isSymbolicLink() || !receipt.isFile()) { throw new Error('Unsafe workspace coverage receipt.'); }
    } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') { throw error; }
    }
}

export function mcpToolHandler(root: string, projectPath: string, project: ReturnType<typeof readNodeProject>, configPath?: string) {
    return async (name: string, args: Record<string, unknown>, signal: AbortSignal) => {
        try {
            const tool = MCP_TOOLS.find(item => item.name === name);
            if (!tool || Object.keys(args).some(key => !Object.hasOwn(tool.inputSchema.properties, key))) {
                throw new Error('Unknown tool or unexpected input field.');
            }
            checkWorkDirectories(root);
            const host = createNodeHost({ roots: [root], projectPath, configPath, signal }, project);
            if (name === 'vulsdetector_scan_diff') {
                const text = stringArg(args, ['diff'], false);
                const base = stringArg(args, ['baseRef', 'diffBaseRef', 'ref'], false);
                if (text && base) { throw new Error('Choose either a unified diff or a base ref.'); }
                const inputs = text ? diffFiles(text) : await changedFiles(host, root, base ?? 'HEAD');
                return toolResult(projectScan(await runSelectedScan(host, projectPath, root, selectedSources(root, inputs))));
            }

            const input = stringArg(args, ['filePath', 'file', 'path'], name !== 'vulsdetector_resolve_fact');
            const file = input === undefined ? undefined : requireFile(root, input);
            if (name === 'vulsdetector_resolve_fact') {
                const symbol = stringArg(args, ['symbol'])!;
                const kind = stringArg(args, ['kind'], false) as FactLookupKind | undefined;
                if (kind && !factKinds.includes(kind)) { throw new Error('Unknown fact kind.'); }
                const scope = stringArg(args, ['scope'], false);
                const fact = await resolveFactCoreAsync({ symbol, kind, scope, filePath: file, workspaceRoot: root, signal });
                return toolResult({ ...fact });
            }

            if (name === 'vulsdetector_scan_file') {
                return toolResult(projectScan(await runNodeScan(host, projectPath, { kind: 'file', filePath: file! })));
            }

            const line = args.line;
            if (typeof line !== 'number' || !Number.isSafeInteger(line) || line < 1) { throw new Error('line must be a positive integer.'); }
            const rule = stringArg(args, ['ruleId'], false);
            const engine = stringArg(args, ['engine'], false);
            const patch = cleanReplacementCode(stringArg(args, ['patchedFunctionCode', 'patchedCode', 'patch', 'replacementCode'])!);
            const scan = await runNodeScan(host, projectPath, { kind: 'file', filePath: file! });
            const candidates = scan.findings.filter(finding => (finding.startLine <= line && finding.endLine >= line)
                && (!rule || finding.ruleId === rule) && (!engine || finding.engine === engine));
            if (candidates.length !== 1) {
                return toolResult({ verified: false, scan: projectScan(scan), reason: candidates.length
                    ? 'Multiple scanner findings match this location. Specify a rule ID and engine.'
                    : 'No scanner finding matched this location.' });
            }
            const [finding] = candidates;
            const verifyHost: PatchVerifyHost = {
                ...host,
                extension: { extensionPath: projectPath },
                extensionVersion: project.version,
                bundleDir: __dirname,
                workspaceRootFor: candidate => workspaceFile(root, candidate) ? root : undefined,
                openDocuments: () => [],
                activeScanGenerationId: () => scan.campaign?.scanId ?? '',
                codeqlQuerySelection: () => ({ querySpecs: [], modelPackPath: null }),
                explainSignal: () => signal
            };
            const verification = await verifyPatchCore(verifyHost, finding, {
                cwe: finding.cwe, explanation: '', taint_flow: { source: '', propagator: '', sink: '' }, fix_suggestion: patch
            });
            const certificate = mintVerificationCertificateCore(verifyHost, finding, patch, verification);
            return toolResult({
                verified: Boolean(certificate),
                reason: certificate ? undefined : verification.warnings.join(' ') || 'Independent certificate requirements were not met.',
                fixVerification: { ...verification, certificate }, certificate,
                verificationEvidence: certificate ? describeCertificateEvidence(certificate) : undefined
            });
        } catch (error) {
            return toolResult({ error: error instanceof Error ? error.message : String(error) }, true);
        }
    };
}
