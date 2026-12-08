import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { fileURLToPath } from 'url';
import { extractEnclosingFunctionContext } from './adjudication';
import { buildVulnerabilityEvidenceContract } from './evidenceContract';
import type { AnalyzerPathEvidence, Finding } from './findingTypes';

export interface SarifImportOptions {
    workspaceRoot: string;
    rootPath?: string;
}

export interface ImportedInvocationSummary {
    runCount: number;
    invocationCount: number;
    successfulCount: number;
    failedCount: number;
    executionSuccessful: boolean;
    details: Array<{ toolName: string; executionSuccessful?: boolean; notificationCount: number }>;
}

export interface ImportedProvenanceReceipt {
    kind: 'imported-sarif';
    format: 'SARIF 2.1.0';
    receiptId: string;
    workspaceRoot: string;
    runCount: number;
    resultCount: number;
    importedFindingCount: number;
    unmappedResults: number;
    /** Why each unmapped result was skipped; never silently dropped. */
    skippedResults: SkippedSarifResult[];
    /** Original tool names for every run, kept alongside the imported-sarif tag. */
    sourceTools: string[];
    canReportNoFindings: false;
}

export interface SkippedSarifResult {
    runIndex: number;
    ruleId: string;
    reason: 'outside-workspace-or-unsafe-uri' | 'no-location' | 'invalid-region' | 'malformed-result';
}

export interface SarifImportResult {
    findings: Finding[];
    toolName: string;
    toolVersion?: string;
    invocationSummary: ImportedInvocationSummary;
    unmappedResults: number;
    skippedResults: SkippedSarifResult[];
    provenanceReceipt: ImportedProvenanceReceipt;
}

type JsonObject = Record<string, any>;
const CWE_RE = /(?:external\/cwe\/cwe[-_/ ]?|\bCWE[-_ ]?)(\d+)\b/i;

function isObject(value: unknown): value is JsonObject {
    return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

function sha256(value: string): string {
    return crypto.createHash('sha256').update(value).digest('hex');
}

function text(value: unknown): string {
    return typeof value === 'string' ? [...value].map(char => {
        const code = char.charCodeAt(0);
        return (code < 32 && code !== 9 && code !== 10 && code !== 13) || code === 127 ? ' ' : char;
    }).join('').trim() : '';
}

function parseLog(raw: string | object): { log: JsonObject; rawText: string } {
    let log: unknown;
    let rawText: string;
    if (typeof raw === 'string') {
        rawText = raw;
        try { log = JSON.parse(raw); } catch (error) {
            throw new Error(`Invalid SARIF JSON: ${error instanceof Error ? error.message : String(error)}`);
        }
    } else {
        log = raw;
        try { rawText = JSON.stringify(raw); } catch { rawText = '[unserializable SARIF object]'; }
    }
    if (!isObject(log) || log.version !== '2.1.0' || !Array.isArray(log.runs)) {
        throw new Error('Expected a SARIF 2.1.0 log with a runs array.');
    }
    return { log, rawText };
}

function within(root: string, target: string): boolean {
    const relative = path.relative(root, target);
    return relative === '' || (!relative.startsWith(`..${path.sep}`) && relative !== '..' && !path.isAbsolute(relative));
}

function cweFromText(value: unknown): string | undefined {
    const match = CWE_RE.exec(text(value));
    return match ? `CWE-${match[1]}` : undefined;
}

function cweFor(run: JsonObject, result: JsonObject, rule: JsonObject | undefined): string {
    const explicit = cweFromText(result.properties?.vulsdetector?.cwe)
        || cweFromText(result.properties?.cwe)
        || cweFromText(rule?.properties?.cwe);
    if (explicit) { return explicit; }

    const candidates: unknown[] = [];
    for (const taxa of Array.isArray(result.taxa) ? result.taxa : []) {
        const componentName = text(taxa?.toolComponent?.name).toLowerCase();
        if (componentName === 'cwe') { candidates.push(taxa.id); }
        if (taxa?.toolComponent?.name) {
            const taxonomy = (Array.isArray(run.taxonomies) ? run.taxonomies : []).find((item: JsonObject) =>
                text(item.name).toLowerCase() === componentName);
            const match = taxonomy?.taxa?.find((item: JsonObject, index: number) =>
                (taxa.id !== undefined && String(item.id) === String(taxa.id))
                || (Number.isInteger(taxa.index) && index === taxa.index));
            if (componentName === 'cwe' && match) { candidates.push(match.id); }
        }
    }
    const relationships = Array.isArray(rule?.relationships) ? rule.relationships : [];
    for (const relationship of relationships) {
        const componentName = text(relationship?.target?.toolComponent?.name).toLowerCase();
        if (componentName === 'cwe') {
            const target = relationship.target;
            candidates.push(target.id);
            if (Number.isInteger(target.index)) {
                const taxonomy = (Array.isArray(run.taxonomies) ? run.taxonomies : []).find((item: JsonObject) =>
                    text(item.name).toLowerCase() === componentName);
                const indexed = taxonomy?.taxa?.[target.index];
                if (indexed) { candidates.push(indexed.id); }
            }
        }
    }
    const tagLists = [result.properties?.tags, rule?.properties?.tags];
    for (const tags of tagLists) {
        if (Array.isArray(tags)) { candidates.push(...tags); }
    }
    for (const candidate of candidates) {
        const fromText = cweFromText(candidate);
        if (fromText) { return fromText; }
        if ((typeof candidate === 'number' || typeof candidate === 'string') && /^\d+$/.test(String(candidate))) { return `CWE-${String(candidate)}`; }
    }
    return 'CWE-000';
}

function ruleFor(run: JsonObject, result: JsonObject): JsonObject | undefined {
    const rules = Array.isArray(run.tool?.driver?.rules) ? run.tool.driver.rules : [];
    if (Number.isInteger(result.ruleIndex) && rules[result.ruleIndex]) { return rules[result.ruleIndex]; }
    return rules.find((rule: JsonObject) => String(rule.id) === String(result.ruleId));
}

function resolveBaseUri(baseId: string | undefined, run: JsonObject): string | undefined {
    if (!baseId) { return undefined; }
    const baseIds = run.originalUriBaseIds;
    if (!isObject(baseIds)) { return undefined; }
    const seen = new Set<string>();
    let current: string | undefined = baseId;
    let resolved = '';
    while (current && !seen.has(current)) {
        seen.add(current);
        const entry: JsonObject | undefined = baseIds[current] as JsonObject | undefined;
        if (!isObject(entry) || typeof entry.uri !== 'string') { break; }
        resolved = `${entry.uri}${resolved}`;
        current = typeof entry.uriBaseId === 'string' ? entry.uriBaseId : undefined;
    }
    return resolved || undefined;
}

function decodeUri(uri: string): string | undefined {
    try { return decodeURIComponent(uri); } catch { return undefined; }
}

function resolveArtifactPath(
    artifact: JsonObject | undefined,
    run: JsonObject,
    root: string
): string | undefined {
    if (!artifact || typeof artifact.uri !== 'string' || !artifact.uri.trim()) { return undefined; }
    let uri = artifact.uri.trim();
    const base = resolveBaseUri(typeof artifact.uriBaseId === 'string' ? artifact.uriBaseId : undefined, run);
    if (base) { uri = `${base}${uri}`; }
    let decoded = decodeUri(uri);
    if (decoded === undefined || [...decoded].some(char => char.charCodeAt(0) < 32 || char.charCodeAt(0) === 127)) { return undefined; }
    let candidate: string;
    if (/^file:/i.test(decoded)) {
        try { candidate = fileURLToPath(new URL(decoded)); } catch { return undefined; }
    } else if (/^[A-Za-z][A-Za-z0-9+.-]*:/.test(decoded)) {
        return undefined;
    } else {
        decoded = decoded.replace(/\\/g, '/');
        if (decoded.split('/').includes('..')) { return undefined; }
        candidate = path.isAbsolute(decoded) ? path.resolve(decoded) : path.resolve(root, decoded);
    }
    if (!within(root, candidate)) { return undefined; }
    // Resolve the nearest existing path component so a symlink cannot escape
    // even when the artifact itself is missing.
    let existing = candidate;
    while (!fs.existsSync(existing)) {
        const parent = path.dirname(existing);
        if (parent === existing) { return undefined; }
        existing = parent;
    }
    try {
        const real = fs.realpathSync(existing);
        if (!within(root, real)) { return undefined; }
    } catch { return undefined; }
    return candidate;
}

function primaryLocation(result: JsonObject, run: JsonObject, root: string): { file: string; startLine: number; endLine: number; startColumn?: number; endColumn?: number } | undefined {
    for (const location of Array.isArray(result.locations) ? result.locations : []) {
        const physical = location?.physicalLocation;
        const file = resolveArtifactPath(physical?.artifactLocation, run, root);
        if (!file) { continue; }
        const r = physical?.region || {};
        const start = Number(r.startLine);
        const end = Number(r.endLine ?? r.startLine);
        if (!Number.isInteger(start) || start < 1 || !Number.isInteger(end) || end < start) { continue; }
        return {
            file,
            startLine: start,
            endLine: end,
            ...(Number.isInteger(r.startColumn) && r.startColumn > 0 ? { startColumn: r.startColumn } : {}),
            ...(Number.isInteger(r.endColumn) && r.endColumn > 0 ? { endColumn: r.endColumn } : {})
        };
    }
    return undefined;
}

function skipReason(result: JsonObject, run: JsonObject, root: string): SkippedSarifResult['reason'] {
    const locations = Array.isArray(result.locations) ? result.locations : [];
    if (locations.length === 0) { return 'no-location'; }
    let sawArtifact = false;
    for (const location of locations) {
        const artifact = location?.physicalLocation?.artifactLocation;
        if (!artifact || typeof artifact.uri !== 'string' || !artifact.uri.trim()) { continue; }
        sawArtifact = true;
        if (!resolveArtifactPath(artifact, run, root)) { return 'outside-workspace-or-unsafe-uri'; }
    }
    return sawArtifact ? 'invalid-region' : 'no-location';
}

function readContext(file: string, startLine: number, endLine: number): { code: string; codeStartLine: number; findingCode?: string } {
    try {
        const source = fs.readFileSync(file, 'utf8').replace(/\r\n?/g, '\n');
        const lines = source.split('\n');
        const context = extractEnclosingFunctionContext(source, startLine, endLine);
        const first = lines.slice(Math.max(0, startLine - 1), Math.max(startLine, endLine)).join('\n').trim();
        return { code: context.source, codeStartLine: context.startLine, findingCode: first || undefined };
    } catch {
        return { code: '', codeStartLine: startLine };
    }
}

function severity(result: JsonObject, rule: JsonObject | undefined): Finding['securitySeverity'] {
    const numeric = Number(result.properties?.['security-severity'] ?? rule?.properties?.['security-severity']);
    if (Number.isFinite(numeric)) {
        if (numeric >= 9) { return 'critical'; }
        if (numeric >= 7) { return 'high'; }
        if (numeric >= 4) { return 'medium'; }
        if (numeric > 0) { return 'low'; }
        return 'informational';
    }
    switch (String(result.level || rule?.defaultConfiguration?.level || '').toLowerCase()) {
        case 'error': return 'high';
        case 'warning': return 'medium';
        case 'note': return 'low';
        default: return 'informational';
    }
}

function mapFlow(result: JsonObject, run: JsonObject, root: string): AnalyzerPathEvidence | undefined {
    const nodes: AnalyzerPathEvidence['nodes'] = [];
    for (const codeFlow of Array.isArray(result.codeFlows) ? result.codeFlows : []) {
        for (const threadFlow of Array.isArray(codeFlow.threadFlows) ? codeFlow.threadFlows : []) {
            for (const step of Array.isArray(threadFlow.locations) ? threadFlow.locations : []) {
                const location = step.location;
                const physical = location?.physicalLocation;
                const file = resolveArtifactPath(physical?.artifactLocation, run, root);
                const startLine = Number(physical?.region?.startLine);
                if (!file || !Number.isInteger(startLine) || startLine < 1) { continue; }
                const end = Number(physical?.region?.endLine ?? startLine);
                nodes.push({
                    file,
                    startLine,
                    endLine: Number.isInteger(end) && end >= startLine ? end : startLine,
                    ...(Number.isInteger(physical?.region?.startColumn) && physical.region.startColumn > 0 ? { startColumn: physical.region.startColumn } : {}),
                    ...(Number.isInteger(physical?.region?.endColumn) && physical.region.endColumn > 0 ? { endColumn: physical.region.endColumn } : {}),
                    message: text(location.message?.text) || undefined
                });
            }
        }
    }
    return nodes.length ? { engine: 'imported-sarif', source: 'sarif-codeflow', nodes } : undefined;
}

function processResult(result: JsonObject, run: JsonObject, root: string, receiptId: string): Finding | undefined {
    const location = primaryLocation(result, run, root);
    if (!location) { return undefined; }
    const rule = ruleFor(run, result);
    const tool = run.tool?.driver || {};
    const ruleId = text(result.ruleId || rule?.id) || 'unknown-rule';
    const cwe = cweFor(run, result, rule);
    const message = text(result.message?.text) || text(result.message?.markdown) || `Imported finding from ${text(tool.name) || 'external analyzer'}.`;
    const context = readContext(location.file, location.startLine, location.endLine);
    const finding: Finding = {
        ...location,
        ruleId,
        engine: text(tool.name) || 'External SARIF analyzer',
        cwe,
        message,
        confidence: 'external analyzer report; independently re-evaluated locally',
        securitySeverity: severity(result, rule),
        code: context.code,
        codeStartLine: context.codeStartLine,
        findingCode: context.findingCode || message,
        fingerprint: text(Object.values(result.partialFingerprints || {})[0]) || undefined,
        dataFlow: mapFlow(result, run, root),
        analysisProvenance: {
            receiptId,
            configurationId: 'imported-sarif',
            sourceMode: 'raw',
            mapping: 'exact',
            originalSpan: { startLine: location.startLine, endLine: location.endLine,
                ...(location.startColumn ? { startColumn: location.startColumn } : {}),
                ...(location.endColumn ? { endColumn: location.endColumn } : {}) },
            matchIdentity: `${tool.name || 'external'}:${ruleId}:${location.file}:${location.startLine}`
        }
    };
    finding.evidenceContract = buildVulnerabilityEvidenceContract(finding);
    return finding;
}

/** Import every result from every run, rechecking source containment and rebuilding Job 2 evidence. */
export function importSarifLog(raw: string | object, options: SarifImportOptions): SarifImportResult {
    if (!options || typeof options.workspaceRoot !== 'string' || !options.workspaceRoot.trim()) {
        throw new Error('workspaceRoot is required to import SARIF safely.');
    }
    const { log, rawText } = parseLog(raw);
    let root: string;
    try { root = fs.realpathSync(path.resolve(options.workspaceRoot)); }
    catch { throw new Error(`workspaceRoot does not exist: ${options.workspaceRoot}`); }
    if (!fs.statSync(root).isDirectory()) { throw new Error(`workspaceRoot is not a directory: ${options.workspaceRoot}`); }

    const runs = log.runs.filter(isObject);
    const firstDriver = runs[0]?.tool?.driver || {};
    const toolName = text(firstDriver.name) || 'Unknown SARIF tool';
    const toolVersion = text(firstDriver.semanticVersion || firstDriver.version) || undefined;
    const receiptId = `sarif-${sha256(rawText).slice(0, 24)}`;
    const findings: Finding[] = [];
    let unmappedResults = 0;
    const skippedResults: SkippedSarifResult[] = [];
    let resultCount = 0;
    let invocationCount = 0;
    let successfulCount = 0;
    let failedCount = 0;
    const details: ImportedInvocationSummary['details'] = [];
    for (const [runIndex, run] of runs.entries()) {
        const driverName = text(run.tool?.driver?.name) || 'Unknown SARIF tool';
        const invocations = Array.isArray(run.invocations) ? run.invocations : [];
        for (const invocation of invocations) {
            invocationCount++;
            if (invocation?.executionSuccessful === true) { successfulCount++; }
            else if (invocation?.executionSuccessful === false) { failedCount++; }
            details.push({ toolName: driverName,
                ...(typeof invocation?.executionSuccessful === 'boolean' ? { executionSuccessful: invocation.executionSuccessful } : {}),
                notificationCount: Array.isArray(invocation?.toolExecutionNotifications) ? invocation.toolExecutionNotifications.length : 0 });
        }
        const results = Array.isArray(run.results) ? run.results : [];
        for (const result of results) {
            resultCount++;
            const finding = isObject(result) ? processResult(result, run, root, receiptId) : undefined;
            if (finding) { findings.push(finding); }
            else {
                unmappedResults++;
                skippedResults.push({
                    runIndex,
                    ruleId: isObject(result) ? text(result.ruleId) || 'unknown-rule' : 'unknown-rule',
                    reason: isObject(result) ? skipReason(result, run, root) : 'malformed-result'
                });
            }
        }
    }
    const invocationSummary: ImportedInvocationSummary = {
        runCount: runs.length,
        invocationCount,
        successfulCount,
        failedCount,
        executionSuccessful: invocationCount > 0 && failedCount === 0 && successfulCount === invocationCount,
        details
    };
    return {
        findings,
        toolName,
        toolVersion,
        invocationSummary,
        unmappedResults,
        skippedResults,
        provenanceReceipt: {
            kind: 'imported-sarif',
            format: 'SARIF 2.1.0',
            receiptId,
            workspaceRoot: root,
            runCount: runs.length,
            resultCount,
            importedFindingCount: findings.length,
            unmappedResults,
            skippedResults,
            sourceTools: runs.map((run: JsonObject) => text(run.tool?.driver?.name) || 'Unknown SARIF tool'),
            canReportNoFindings: false
        }
    };
}
