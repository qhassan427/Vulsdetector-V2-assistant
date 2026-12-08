import * as assert from 'node:assert/strict';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import { createRequire } from 'node:module';
import * as path from 'node:path';
import * as vscode from 'vscode';
import type * as Mocha from 'mocha';
import type { Finding, ReportExportData } from '../findingTypes';

declare const suite: typeof Mocha.suite;
declare const test: typeof Mocha.test;

suite('Native cross-file proof trail', () => {
    test('navigates between split editors, clears controls, and invalidates after edits', async function () {
        this.timeout(30000);
        const extension = vscode.extensions.all.find(item => item.packageJSON?.name === 'vulsdetector');
        assert.ok(extension, 'VulsDetector extension is unavailable');
        await extension.activate();

        // Use the loaded bundle so this fixture exercises the production command registrations.
        const { setLatestScanDataSupplier, getLatestScanData } = createRequire(__filename)(
            path.resolve(extension.extensionPath, extension.packageJSON.main)
        ) as {
            setLatestScanDataSupplier: (supplier?: () => ReportExportData) => void;
            getLatestScanData: () => ReportExportData | undefined;
        };
        const previousReport = getLatestScanData();
        const root = await fs.mkdtemp(path.join(os.tmpdir(), 'vulsdetector-proof-trail-'));
        const source = vscode.Uri.file(path.join(root, 'sample.c'));
        const header = vscode.Uri.file(path.join(root, 'sample.h'));
        const finding: Finding = {
            file: source.fsPath, startLine: 2, endLine: 2,
            cwe: 'CWE-unknown', ruleId: 'proof-trail-test', engine: 'test',
            dataFlow: {
                engine: 'codeql', source: 'sarif-codeflow', nodes: [
                    {file: source.fsPath, startLine: 2, endLine: 2, message: 'Source function'},
                    {file: header.fsPath, startLine: 2, endLine: 2, message: 'Capacity constant'},
                    {file: source.fsPath, startLine: 3, endLine: 3, message: 'Return the constant'},
                ],
            },
        };
        const navigation = async (uri: vscode.Uri): Promise<number[]> => {
            const lenses = await vscode.commands.executeCommand<vscode.CodeLens[]>('vscode.executeCodeLensProvider', uri);
            return (lenses ?? []).filter(lens => lens.command?.command === 'vulsdetector.clearProofTrail')
                .map(lens => lens.range.start.line + 1);
        };
        const activeLocation = (): [string | undefined, number] => [
            vscode.window.activeTextEditor?.document.uri.fsPath,
            (vscode.window.activeTextEditor?.selection.active.line ?? -1) + 1,
        ];

        try {
            await fs.writeFile(source.fsPath, '#include "sample.h"\nint capacity(void) {\n    return SAMPLE_CAPACITY;\n}\n');
            await fs.writeFile(header.fsPath, '#pragma once\n#define SAMPLE_CAPACITY 4\n');
            await vscode.window.showTextDocument(header, {viewColumn: vscode.ViewColumn.Two, preview: false});
            await vscode.window.showTextDocument(source, {viewColumn: vscode.ViewColumn.One, preview: false});
            setLatestScanDataSupplier(() => ({
                title: 'Proof-trail navigation fixture', rootPath: root, findings: [finding],
                summary: {
                    semgrepCount: 0, cppcheckStatus: 'disabled', cppcheckCount: 0, cppcheckAdditionalCount: 0,
                    codeqlStatus: 'disabled', codeqlCount: 0, codeqlAdditionalCount: 0,
                    rankingLabel: '', explainerLabel: '',
                },
            }));

            await vscode.commands.executeCommand('vulsdetector.openFindingFromTree', finding);
            assert.deepEqual(activeLocation(), [source.fsPath, 2]);
            assert.deepEqual(await navigation(source), [2]);
            await vscode.commands.executeCommand('vulsdetector.nextProofTrailStep');
            assert.deepEqual(activeLocation(), [header.fsPath, 2]);
            assert.deepEqual(await navigation(source), []);
            assert.deepEqual(await navigation(header), [2]);
            assert.ok(vscode.window.visibleTextEditors.some(editor => editor.document.uri.fsPath === source.fsPath));
            await vscode.commands.executeCommand('vulsdetector.prevProofTrailStep');
            assert.deepEqual(activeLocation(), [source.fsPath, 2]);

            await vscode.window.showTextDocument(header, {viewColumn: vscode.ViewColumn.Two, preview: false});
            await vscode.commands.executeCommand('vulsdetector.clearProofTrail');
            assert.deepEqual(await navigation(source), []);
            assert.deepEqual(await navigation(header), []);

            await vscode.commands.executeCommand('vulsdetector.openFindingFromTree', finding);
            await vscode.commands.executeCommand('vulsdetector.nextProofTrailStep');
            const editor = vscode.window.activeTextEditor;
            assert.equal(editor?.document.uri.fsPath, header.fsPath);
            assert.ok(await editor?.edit(edit => edit.insert(new vscode.Position(0, 0), '// test edit\n')));
            assert.deepEqual(await navigation(header), []);
            await vscode.commands.executeCommand('vulsdetector.prevProofTrailStep');
            assert.equal(vscode.window.activeTextEditor?.document.uri.fsPath, header.fsPath);
        } finally {
            await vscode.commands.executeCommand('vulsdetector.clearProofTrail');
            setLatestScanDataSupplier(previousReport ? () => previousReport : undefined);
            if (vscode.window.activeTextEditor?.document.uri.fsPath === header.fsPath
                && vscode.window.activeTextEditor.document.isDirty) {
                await vscode.commands.executeCommand('workbench.action.files.revert');
            }
            await vscode.commands.executeCommand('workbench.action.closeAllEditors');
            await fs.rm(root, {recursive: true, force: true, maxRetries: 8, retryDelay: 150}).catch(error => {
                console.warn('Could not remove temporary proof-trail fixture:', error.message);
            });
        }
    });
});
