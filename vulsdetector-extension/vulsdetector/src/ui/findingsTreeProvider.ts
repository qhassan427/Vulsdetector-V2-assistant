import * as crypto from 'crypto';
import type * as vscode from 'vscode';
import type { Finding, ReportExportData } from '../findingTypes';
import type { ScanSummary } from '../report/model';
import { summarizeCampaignCoverage } from '../scanOutcome';
import { describeCertificateEvidence } from '../repairVerification/certificateEvidence';

export type FindingsGrouping = 'verdict' | 'file';
export type FindingsTreeNodeKind = 'group' | 'finding' | 'warning' | 'empty';
const VERDICT_ORDER = ['Violation Supported', 'Witnessed', 'Needs Review', 'Bounded Safe'];

export interface FindingsTreeNode {
    id: string;
    kind: FindingsTreeNodeKind;
    label: string;
    description?: string;
    tooltip?: string;
    finding?: Finding;
    children?: FindingsTreeNode[];
}

export interface FindingsTreeNodeOptions {
    grouping?: FindingsGrouping;
}

export function findingHasValidV2Certificate(finding: Finding): boolean {
    const verification = finding.explanation?.fix_verification;
    const certificate = verification?.certificate as (Record<string, unknown> | undefined);
    const verificationPassed = Boolean(verification && verification.status === 'passed'
        && verification.syntaxStatus === 'passed' && verification.scannerStatus === 'passed');
    const verificationState = finding.verificationState || (verificationPassed ? 'passed' : 'not-run');
    if (!verification || !verificationPassed || verificationState !== 'passed'
        || !certificate || certificate.version !== 2 || certificate.repairPolicyVersion !== 1
        || typeof certificate.certificateSha256 !== 'string'
        || !/^[a-f0-9]{64}$/i.test(certificate.certificateSha256)) {
        return false;
    }
    if (certificate.cwe !== finding.cwe || certificate.ruleId !== finding.ruleId || certificate.engine !== finding.engine) { return false; }
    const { certificateSha256, ...body } = certificate;
    const digest = crypto.createHash('sha256')
        .update(JSON.stringify(body).replace(/\r\n?/g, '\n'))
        .digest('hex');
    return digest === certificateSha256.toLowerCase();
}

function hasViolationSupport(finding: Finding): boolean {
    return finding.evidenceContract?.outcome === 'violation-supported'
        || finding.evidenceContract?.condition?.ifTrue === 'violation-supported';
}

function hasBoundedSafety(finding: Finding): boolean {
    return finding.evidenceContract?.outcome === 'bounded-safety-evidenced'
        || finding.evidenceContract?.condition?.ifTrue === 'bounded-safety-evidenced';
}

export function verdictGroupForFinding(finding: Finding): string {
    if (hasViolationSupport(finding)) { return 'Violation Supported'; }
    if (finding.witnessStatus === 'witnessed' || finding.dynamicEvidence?.status === 'confirmed') { return 'Witnessed'; }
    if (hasBoundedSafety(finding)) { return 'Bounded Safe'; }
    return 'Needs Review';
}

function coverageIsIncomplete(summary: ScanSummary | undefined): boolean {
    if (!summary) { return true; }
    if (summary.campaign) { return !summarizeCampaignCoverage(summary.campaign).scopedComplete; }
    return summary.unanalyzed === undefined || summary.unanalyzed.length > 0;
}

function findingIdentity(finding: Finding, index: number): string {
    return finding.fingerprint || `${finding.file}:${finding.startLine}:${finding.ruleId}:${index}`;
}

function findingNode(finding: Finding, index: number): FindingsTreeNode {
    const badges: string[] = [];
    if (finding.witnessStatus === 'witnessed' || finding.dynamicEvidence?.status === 'confirmed') { badges.push('Witnessed'); }
    const certificate = finding.explanation?.fix_verification?.certificate;
    if (certificate && findingHasValidV2Certificate(finding)) {
        badges.push(`V2 Certified. ${describeCertificateEvidence(certificate).label}`);
    }
    if (finding.teamTriageStatus) { badges.push(`Manual Triage: ${finding.teamTriageStatus}`); }
    const file = finding.file.replace(/\\/g, '/');
    const label = `${finding.cwe}: ${finding.message || finding.ruleId}`;
    return {
        id: `finding:${findingIdentity(finding, index)}`,
        kind: 'finding',
        label,
        description: `${file}:${finding.startLine} · ${finding.engine}${badges.length ? ` · ${badges.join(' · ')}` : ''}`,
        tooltip: `${file}:${finding.startLine}${finding.endLine !== finding.startLine ? `-${finding.endLine}` : ''}\n${finding.engine} · ${finding.ruleId}${badges.length ? `\n${badges.join(' · ')}` : ''}`,
        finding
    };
}

/** Build every row from the input findings; triage is a badge, never a filter. */
export function buildFindingsTreeNodes(
    findings: readonly Finding[],
    summary?: ScanSummary,
    options: FindingsTreeNodeOptions = {}
): FindingsTreeNode[] {
    const grouping = options.grouping || 'verdict';
    if (!findings.length) {
        if (!summary) {
            return [{ id: 'empty:not-scanned', kind: 'empty', label: 'No scan results yet', description: 'Run a file or workspace scan to populate findings.' }];
        }
        return [coverageIsIncomplete(summary)
            ? { id: 'empty:incomplete', kind: 'warning', label: 'No findings reported · scan coverage incomplete', description: 'Some files or checks were not fully analyzed.' }
            : { id: 'empty:complete', kind: 'empty', label: 'No findings in the fully analyzed scope', description: 'The completed checks reported no findings.' }];
    }

    const groups = new Map<string, FindingsTreeNode[]>();
    findings.forEach((finding, index) => {
        const groupLabel = grouping === 'file' ? finding.file.replace(/\\/g, '/') : verdictGroupForFinding(finding);
        const members = groups.get(groupLabel) || [];
        members.push(findingNode(finding, index));
        groups.set(groupLabel, members);
    });
    const nodes: FindingsTreeNode[] = [];
    if (coverageIsIncomplete(summary)) {
        nodes.push({ id: 'warning:coverage', kind: 'warning', label: 'Scan coverage is incomplete', description: 'Some files or checks were not fully analyzed; findings remain listed below.' });
    }
    const orderedGroups = [...groups.entries()].sort(([left], [right]) => grouping === 'verdict'
        ? VERDICT_ORDER.indexOf(left) - VERDICT_ORDER.indexOf(right)
        : left.localeCompare(right));
    for (const [label, children] of orderedGroups) {
        nodes.push({
            id: `group:${grouping}:${label}`,
            kind: 'group',
            label,
            description: `${children.length} finding${children.length === 1 ? '' : 's'}`,
            children
        });
    }
    return nodes;
}

/** VS Code adapter; all grouping and coverage decisions stay in the pure helper. */
export class FindingsTreeProvider implements vscode.TreeDataProvider<FindingsTreeNode> {
    private readonly vs: typeof vscode;
    private readonly emitter: vscode.EventEmitter<FindingsTreeNode | undefined>;
    readonly onDidChangeTreeData: vscode.Event<FindingsTreeNode | undefined | null | void>;
    private findings: Finding[] = [];
    private summary: ScanSummary | undefined;
    private grouping: FindingsGrouping = 'verdict';

    constructor() {
        // eslint-disable-next-line @typescript-eslint/no-require-imports
        this.vs = require('vscode') as typeof vscode;
        this.emitter = new this.vs.EventEmitter<FindingsTreeNode | undefined>();
        this.onDidChangeTreeData = this.emitter.event;
    }

    getChildren(element?: FindingsTreeNode): FindingsTreeNode[] {
        if (element?.children) { return element.children; }
        if (element) { return []; }
        return buildFindingsTreeNodes(this.findings, this.summary, { grouping: this.grouping });
    }

    getTreeItem(element: FindingsTreeNode): vscode.TreeItem {
        const collapsible = element.children?.length
            ? this.vs.TreeItemCollapsibleState.Expanded
            : this.vs.TreeItemCollapsibleState.None;
        const item = new this.vs.TreeItem(element.label, collapsible);
        item.id = element.id;
        item.description = element.description;
        item.tooltip = element.tooltip || element.description;
        item.contextValue = element.kind;
        if (element.kind === 'warning') { item.iconPath = new this.vs.ThemeIcon('warning'); }
        else if (element.kind === 'empty') { item.iconPath = new this.vs.ThemeIcon('check'); }
        else if (element.kind === 'group') { item.iconPath = new this.vs.ThemeIcon('folder'); }
        if (element.finding) {
            item.command = {
                command: 'vulsdetector.openFindingFromTree',
                title: 'Open Finding',
                arguments: [element.finding]
            };
        }
        return item;
    }

    setReport(data: ReportExportData | undefined, triageStatuses?: Record<string, string>): void {
        this.findings = (data?.findings || []).map(finding => ({
            ...finding,
            ...(triageStatuses?.[finding.fingerprint || `${finding.file}:${finding.startLine}:${finding.ruleId}`]
                ? { teamTriageStatus: triageStatuses[finding.fingerprint || `${finding.file}:${finding.startLine}:${finding.ruleId}`] as Finding['teamTriageStatus'] }
                : {})
        }));
        this.summary = data?.summary;
        this.emitter.fire(undefined);
    }

    setGrouping(grouping: FindingsGrouping): void {
        if (this.grouping === grouping) { return; }
        this.grouping = grouping;
        this.emitter.fire(undefined);
    }

    getGrouping(): FindingsGrouping { return this.grouping; }
    refresh(): void { this.emitter.fire(undefined); }
    dispose(): void { this.emitter.dispose(); }
}
