import * as assert from 'assert';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as vscode from 'vscode';
// Use the runner's TDD globals; importing Mocha through a Windows junction can load a second instance.
import type * as Mocha from 'mocha';
declare const suite: typeof Mocha.suite;
declare const test: typeof Mocha.test;

suite('Rebuilt report scan in VS Code host', () => {
    test('scans a C++ file and opens the rebuilt results panel', async function () {
        this.timeout(90000);
        const extension = vscode.extensions.all.find(item => item.packageJSON?.name === 'vulsdetector');
        assert.ok(extension, 'VulsDetector extension is unavailable in the test host');
        await extension.activate();

        const config = vscode.workspace.getConfiguration('vulsdetector');
        const keys = ['useNewReportPanel', 'autoExplainCriticalAlerts', 'enableCodeQL', 'enableCppcheck'] as const;
        const previous = keys.map(key => config.get<boolean>(key));
        const fixtureDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-report-scan-'));
        const fixture = path.join(fixtureDir, 'unsafe.cpp');
        fs.writeFileSync(fixture, '#include <cstring>\nvoid copy(const char* src) { char dst[8]; strcpy(dst, src); }\n', 'utf8');

        try {
            await config.update('useNewReportPanel', true, vscode.ConfigurationTarget.Global);
            await config.update('autoExplainCriticalAlerts', false, vscode.ConfigurationTarget.Global);
            await config.update('enableCodeQL', false, vscode.ConfigurationTarget.Global);
            await config.update('enableCppcheck', false, vscode.ConfigurationTarget.Global);
            const document = await vscode.workspace.openTextDocument(fixture);
            await vscode.window.showTextDocument(document);
            await vscode.commands.executeCommand('vulsdetector.scanFile');

            const resultTabs = vscode.window.tabGroups.all.flatMap(group => group.tabs)
                .filter(tab => tab.label.includes('VulsDetector - unsafe.cpp'));
            assert.strictEqual(resultTabs.length, 1, 'scan did not open its results panel');
            assert.ok(resultTabs[0].input instanceof vscode.TabInputWebview, 'results panel is not a webview');
            assert.ok(vscode.languages.getDiagnostics(document.uri).some(d => d.source?.startsWith('VulsDetector')),
                'scan produced no VulsDetector diagnostic for unsafe strcpy');
        } finally {
            await vscode.commands.executeCommand('workbench.action.closeAllEditors');
            for (let i = 0; i < keys.length; i++) {
                await config.update(keys[i], previous[i], vscode.ConfigurationTarget.Global);
            }
            try { fs.rmSync(fixtureDir, { recursive: true, force: true }); } catch { /* scanner handle may close shortly */ }
        }
    });
});
