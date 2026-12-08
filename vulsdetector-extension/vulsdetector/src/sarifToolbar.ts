import * as path from 'path';
import { randomUUID } from 'crypto';
import type { Finding, ReportExportData } from './findingTypes';
import { findingsToSarif } from './sarifExport';
import { importSarifLog } from './sarifImport';

export interface SarifFileDialogs {
    save(defaultPath: string): Promise<{ fsPath: string } | undefined>;
    open(): Promise<Array<{ fsPath: string }> | undefined>;
    read(fsPath: string): Promise<string>;
    write(fsPath: string, contents: string): Promise<void>;
    info(message: string): void;
    workspaceRoot(): string | undefined;
}

/** Save the current report as SARIF 2.1.0. A dismissed dialog leaves the disk untouched. */
export async function exportSarifWithDialogs(
    data: ReportExportData | undefined,
    dialogs: SarifFileDialogs
): Promise<'saved' | 'canceled'> {
    if (!data) { throw new Error('No report data available to export as SARIF.'); }
    const rootPath = data.rootPath || dialogs.workspaceRoot();
    const target = await dialogs.save(path.join(rootPath || '', 'vulsdetector.sarif'));
    if (!target) { return 'canceled'; }
    const sarif = findingsToSarif(data, { rootPath });
    await dialogs.write(target.fsPath, `${JSON.stringify(sarif, null, 2)}\n`);
    dialogs.info(`VulsDetector: SARIF 2.1.0 exported to ${target.fsPath}`);
    return 'saved';
}

export interface SarifImportApplyResult {
    status: 'imported' | 'canceled';
    importedCount: number;
    unmappedCount: number;
}

/**
 * Append source-mapped SARIF results to the open report.
 * The scan summary, including coverage, is left unchanged: an import is not a scan.
 */
export async function importSarifWithDialogs(
    data: ReportExportData | undefined,
    dialogs: SarifFileDialogs
): Promise<SarifImportApplyResult> {
    if (!data) { throw new Error('No report data available for SARIF import.'); }
    const selected = await dialogs.open();
    if (!selected?.length) { return { status: 'canceled', importedCount: 0, unmappedCount: 0 }; }
    const workspaceRoot = data.rootPath
        || dialogs.workspaceRoot()
        || (data.findings[0] ? path.dirname(data.findings[0].file) : undefined);
    if (!workspaceRoot) {
        throw new Error('Open a workspace before importing SARIF so source paths can be confined safely.');
    }

    const pending: Finding[] = [];
    let unmappedCount = 0;
    for (const uri of selected) {
        const imported = importSarifLog(await dialogs.read(uri.fsPath), { workspaceRoot, rootPath: workspaceRoot });
        unmappedCount += imported.unmappedResults;
        for (const finding of imported.findings) { pending.push(finding); }
    }

    const findingId = (finding: Finding): string =>
        finding.fingerprint || `${finding.file}:${finding.startLine}:${finding.ruleId}`;
    const usedIds = new Set(data.findings.map(findingId));
    for (const finding of pending) {
        let id = findingId(finding);
        while (usedIds.has(id)) {
            id = `sarif-import:${randomUUID()}`;
        }
        finding.fingerprint = id;
        usedIds.add(id);
        data.findings.push(finding);
    }
    const importedCount = pending.length;
    const note = importedCount === 0
        ? 'No source-mapped findings were imported. SARIF import does not establish clean coverage.'
        : `Imported ${importedCount} finding${importedCount === 1 ? '' : 's'}; imported SARIF does not establish clean coverage.`;
    dialogs.info(`VulsDetector: ${note}${unmappedCount ? ` ${unmappedCount} result(s) had no safe workspace location and were not mapped.` : ''}`);
    return { status: 'imported', importedCount, unmappedCount };
}
