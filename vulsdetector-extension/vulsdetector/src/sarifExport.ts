import * as crypto from 'crypto';
import * as path from 'path';
import type { Finding, ReportExportData } from './findingTypes';
import { coverageToExport } from './coverageExport';
import { describeCertificateEvidence, findingExportCertificate } from './repairVerification/certificateEvidence';

export interface SarifExportDeps {
    toolVersion?: string;
    runProperties?: Record<string, unknown>;
    rootPath?: string;
    cleanDisplayText?: (value: unknown) => string;
    displayRuleId?: (ruleId: string) => string;
    getWorkspaceRelativePath?: (filePath: string) => string;
    formatAnalyzerPathInline?: (finding: Finding) => string;
    getAnalyzerPathRole?: (index: number, total: number) => string;
}

export interface SarifLog {
    $schema: string;
    version: '2.1.0';
    runs: Array<Record<string, unknown>>;
}

const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';

function clean(value: unknown, deps: SarifExportDeps): string {
    const raw = typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean'
        ? String(value)
        : value === undefined || value === null ? '' : JSON.stringify(value);
    const text = deps.cleanDisplayText
        ? deps.cleanDisplayText(value)
        : [...raw].map(char => {
            const code = char.charCodeAt(0);
            return code < 32 || code === 127 ? ' ' : char;
        }).join('').replace(/\s+/g, ' ').trim();
    return String(text || '').slice(0, 4000);
}

function hash(value: string): string {
    return crypto.createHash('sha256').update(value.replace(/\r\n?/g, '\n')).digest('hex');
}

function safeUri(filePath: string, rootPath: string | undefined, deps: SarifExportDeps): string {
    let candidate = deps.getWorkspaceRelativePath ? deps.getWorkspaceRelativePath(filePath) : filePath;
    candidate = String(candidate || '').replace(/\\/g, '/').trim();
    if (path.posix.isAbsolute(candidate) || /^[A-Za-z]:\//.test(candidate)) {
        const root = rootPath || deps.rootPath;
        if (root) {
            const rel = path.relative(path.resolve(root), path.resolve(candidate)).replace(/\\/g, '/');
            candidate = rel && rel !== '..' && !rel.startsWith('../') && !path.posix.isAbsolute(rel)
                ? rel
                : `_external/${hash(candidate).slice(0, 16)}/${path.posix.basename(candidate) || 'source'}`;
        } else {
            candidate = `_external/${hash(candidate).slice(0, 16)}/${path.posix.basename(candidate) || 'source'}`;
        }
    }
    const normalized = path.posix.normalize(candidate.replace(/^\.\//, ''));
    if (!normalized || normalized === '.' || normalized === '..' || normalized.startsWith('../')) {
        candidate = `_external/${hash(String(filePath)).slice(0, 16)}/${path.posix.basename(String(filePath).replace(/\\/g, '/')) || 'source'}`;
    } else {
        candidate = normalized;
    }
    const segments = candidate.split('/').filter(Boolean).map(segment => encodeURIComponent(segment));
    return segments.length ? segments.join('/') : '_unknown/source';
}

function line(value: unknown, fallback = 1): number {
    const n = Number(value);
    return Number.isFinite(n) ? Math.max(1, Math.trunc(n)) : fallback;
}

function region(finding: Finding): Record<string, number> {
    const startLine = line(finding.startLine);
    const endLine = Math.max(startLine, line(finding.endLine, startLine));
    const out: Record<string, number> = { startLine, endLine };
    if (Number.isFinite(finding.startColumn) && Number(finding.startColumn) > 0) { out.startColumn = Math.trunc(Number(finding.startColumn)); }
    if (Number.isFinite(finding.endColumn) && Number(finding.endColumn) > 0) { out.endColumn = Math.trunc(Number(finding.endColumn)); }
    return out;
}

function cweNumber(cwe: string): string | undefined {
    const match = /(?:^|\b)CWE[-_ ]?(\d+)\b/i.exec(cwe || '');
    return match ? match[1] : undefined;
}

function securitySeverity(finding: Finding): string {
    const levels: Record<string, number> = { critical: 9.8, high: 8.0, medium: 5.0, low: 2.0, informational: 0.5 };
    const n = levels[String(finding.securitySeverity || '').toLowerCase()];
    return (n ?? 5.0).toFixed(1);
}

function resultLevel(finding: Finding): 'error' | 'warning' | 'note' {
    if (finding.evidenceContract?.outcome === 'bounded-safety-evidenced') { return 'note'; }
    const severity = String(finding.securitySeverity || '').toLowerCase();
    return severity === 'critical' || severity === 'high' ? 'error' : 'warning';
}

function rank(finding: Finding): number {
    const raw = Number(finding.priorityScore ?? finding.likelihoodScore);
    if (!Number.isFinite(raw)) { return 50; }
    const scaled = raw >= 0 && raw <= 1 ? raw * 100 : raw;
    return Math.max(0, Math.min(100, Math.round(scaled)));
}

function stableFingerprint(finding: Finding, uri: string): string {
    const code = String(finding.findingCode || finding.code || finding.message || '').replace(/\s+/g, ' ').trim();
    return hash([String(finding.engine || ''), String(finding.ruleId || ''), uri, code].join('\n'));
}

function certifiedFix(finding: Finding, uri: string, deps: SarifExportDeps): Record<string, unknown> | undefined {
    const cert = findingExportCertificate(finding);
    if (!cert) { return undefined; }
    const fixText = clean(finding.explanation?.fix_suggestion, deps);
    if (!fixText) { return undefined; }
    return {
        description: { text: `V2-certified repair (${cert.id})` },
        artifactChanges: [{
            artifactLocation: { uri },
            replacements: [{ deletedRegion: region(finding), insertedContent: { text: fixText } }]
        }]
    };
}

function codeFlows(finding: Finding, rootPath: string | undefined, deps: SarifExportDeps): Record<string, unknown>[] | undefined {
    const nodes = finding.dataFlow?.nodes;
    if (!nodes?.length) { return undefined; }
    const locations = nodes.map((node, index) => {
        const role = deps.getAnalyzerPathRole?.(index, nodes.length)
            || (index === 0 ? 'source' : index === nodes.length - 1 ? 'sink' : 'step');
        return {
            location: {
                physicalLocation: { artifactLocation: { uri: safeUri(node.file, rootPath, deps) }, region: region(node as Finding) },
                message: { text: clean(node.message || role, deps) || role }
            },
            importance: role === 'essential' || role === 'sink' ? 'essential' : undefined
        };
    }).map(location => {
        if (location.importance === undefined) { delete (location as { importance?: string }).importance; }
        return location;
    });
    return [{ threadFlows: [{ locations }] }];
}

function campaignOf(data: ReportExportData): any {
    return (data.summary as unknown as { campaign?: unknown } | undefined)?.campaign;
}

function invocation(data: ReportExportData): Record<string, unknown> {
    const campaign = campaignOf(data);
    let record: ReturnType<typeof coverageToExport> | undefined;
    try { record = coverageToExport(campaign as Parameters<typeof coverageToExport>[0]); } catch { record = undefined; }
    const successful = record?.scopeKnown === true && record.status === 'complete';
    const messages = record?.issues.map(issue => `${issue.code}: ${issue.message}`) || [];
    if (!campaign) { messages.push('No scan coverage campaign was supplied; completeness is unknown.'); }
    if (campaign && !successful && messages.length === 0) {
        messages.push('Scan coverage is incomplete or unknown; execution completion cannot be asserted.');
    }
    return {
        executionSuccessful: successful,
        toolExecutionNotifications: messages.map(message => ({ level: 'warning', message: { text: message.slice(0, 1000) } })),
        properties: {
            vulsdetectorCoverage: {
                canReportNoFindings: record?.canReportNoFindings === true,
                status: record?.status || 'unknown',
                scopeKnown: record?.scopeKnown === true,
                scanId: (campaign as { scanId?: string } | undefined)?.scanId
            }
        }
    };
}

/** Convert every finding to a SARIF 2.1.0 result without treating bounded safety as absence. */
export function findingsToSarif(data: ReportExportData, deps: SarifExportDeps): SarifLog {
    const findings = Array.isArray(data.findings) ? data.findings : [];
    const rootPath = data.rootPath || deps.rootPath;
    const byRule = new Map<string, Finding[]>();
    for (const finding of findings) {
        const ruleId = clean(deps.displayRuleId?.(finding.ruleId) ?? finding.ruleId, deps) || 'vulsdetector/unknown';
        const rows = byRule.get(ruleId) || [];
        rows.push(finding);
        byRule.set(ruleId, rows);
    }
    const ruleIds = [...byRule.keys()].sort((a, b) => a.localeCompare(b));
    const rules = ruleIds.map(ruleId => {
        const rows = byRule.get(ruleId) || [];
        const cwes = [...new Set(rows.map(row => row.cwe).filter(Boolean))];
        const severity = Math.max(...rows.map(row => Number(securitySeverity(row))));
        const tags = ['security', ...cwes.map(cweNumber).filter((number): number is string => Boolean(number)).map(number => `external/cwe/cwe-${number}`)];
        const first = rows[0];
        return {
            id: ruleId,
            shortDescription: { text: clean(first?.message || ruleId, deps) || ruleId },
            fullDescription: { text: clean(first?.evidenceContract?.summary || first?.message || ruleId, deps) || ruleId },
            defaultConfiguration: { level: resultLevel(first), rank: rank(first) },
            properties: { tags: [...new Set(tags)], 'security-severity': severity.toFixed(1) }
        };
    });
    const indexes = new Map(ruleIds.map((ruleId, index) => [ruleId, index]));
    const cwes = [...new Set(findings.map(finding => cweNumber(String(finding.cwe || '')))
        .filter((id): id is string => Boolean(id)))].sort((a, b) => Number(a) - Number(b));
    const cweIndexes = new Map(cwes.map((id, index) => [id, index]));
    const results = findings.map(finding => {
        const ruleId = clean(deps.displayRuleId?.(finding.ruleId) ?? finding.ruleId, deps) || 'vulsdetector/unknown';
        const uri = safeUri(finding.file, rootPath, deps);
        const ruleCwe = cweNumber(String(finding.cwe || ''));
        const cert = findingExportCertificate(finding);
        const properties: Record<string, unknown> = {
            vulsdetector: {
                engine: String(finding.engine || 'unknown'),
                analysisProvenance: finding.analysisProvenance,
                clusterMembers: finding.clusterMembers,
                cwe: String(finding.cwe || ''),
                evidenceOutcome: finding.evidenceContract?.outcome || 'unresolved',
                evidenceSummary: finding.evidenceContract?.summary,
                assumptions: finding.evidenceContract?.assumptions?.map(value => clean(value, deps) || ''),
                confidenceTier: finding.confidenceTier,
                verificationState: finding.verificationState,
                certificateId: cert?.id,
                certificateSha256: cert?.certificateSha256,
                verificationEvidence: cert ? describeCertificateEvidence(cert) : undefined
            }
        };
        const flow = codeFlows(finding, rootPath, deps);
        const result: Record<string, unknown> = {
            ruleId,
            ruleIndex: indexes.get(ruleId),
            level: resultLevel(finding),
            message: { text: clean(finding.message || `${finding.engine || 'Analyzer'} reported ${finding.cwe || 'a finding'}.`, deps) || 'Static analysis finding.' },
            locations: [{ physicalLocation: { artifactLocation: { uri }, region: region(finding) } }],
            partialFingerprints: { 'vulsdetector/v1': stableFingerprint(finding, uri) },
            rank: rank(finding),
            properties
        };
        if (ruleCwe) {
            const reference = { id: ruleCwe, index: cweIndexes.get(ruleCwe), toolComponent: { name: 'CWE', index: 0 } };
            result.taxa = [reference];
            (properties.vulsdetector as Record<string, unknown>).taxa = [reference];
        }
        if (flow) { result.codeFlows = flow; }
        const fix = certifiedFix(finding, uri, deps);
        if (fix) { result.fixes = [fix]; }
        return result;
    });
    return {
        $schema: SARIF_SCHEMA,
        version: '2.1.0',
        runs: [{
            tool: { driver: { name: 'VulsDetector', version: deps.toolVersion || '0.1.0', rules } },
            taxonomies: cwes.length ? [{
                name: 'CWE', informationUri: 'https://cwe.mitre.org/',
                taxa: cwes.map(id => ({ id, helpUri: `https://cwe.mitre.org/data/definitions/${id}.html` }))
            }] : undefined,
            properties: deps.runProperties,
            invocations: [invocation(data)],
            results
        }]
    };
}

export function findingsToSarifJson(data: ReportExportData, deps: SarifExportDeps): string {
    return JSON.stringify(findingsToSarif(data, deps), null, 2);
}
