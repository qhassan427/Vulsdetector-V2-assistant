import * as assert from 'assert';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as vscode from 'vscode';
// Use the runner's TDD globals; importing Mocha through a Windows junction can load a second instance.
import type * as Mocha from 'mocha';
declare const suite: typeof Mocha.suite;
declare const test: typeof Mocha.test;

const wait = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

async function waitFor(
    predicate: () => boolean,
    timeoutMs: number,
    failureMessage: string | (() => string)
): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        if (predicate()) {
            return;
        }
        await wait(100);
    }
    assert.fail(typeof failureMessage==='function'?failureMessage():failureMessage);
}

function liveDiagnostics(uri: vscode.Uri): vscode.Diagnostic[] {
    return vscode.languages.getDiagnostics(uri)
        .filter(diagnostic => diagnostic.source === 'VulsDetector Live');
}

suite('Packaged-style persistent live scanning', () => {
    test('isolates rapid saves, retains unknown coverage and clears only after a complete CLI scan', async function () {
        this.timeout(120000);
        const extension = vscode.extensions.all.find(candidate =>
            candidate.packageJSON?.name === 'vulsdetector'
        );
        assert.ok(extension, 'VulsDetector extension was not loaded by the Extension Development Host');
        await extension.activate();

        const config = vscode.workspace.getConfiguration('vulsdetector');
        const previousPersistent = config.get<boolean>('enablePersistentLiveScanner');
        const previousDebounce = config.get<number>('liveLintDebounceMs');
        const previousEvidence = config.get<string>('liveLint.evidence');
        const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-vscode-host-'));
        const files = ['alpha.cpp', 'beta.cpp', 'gamma.cpp'].map(name => path.join(workspace, name));
        const vulnerable = (name: string) => `#include <cstdio>\nvoid ${name}(const char* input) { printf(input); }\n`;
        const safe = (name: string) => `#include <cstdio>\nvoid ${name}(const char* input) { printf("%s", input); }\n`;

        try {
            await config.update('enablePersistentLiveScanner', true, vscode.ConfigurationTarget.Global);
            await config.update('liveLintDebounceMs', 0, vscode.ConfigurationTarget.Global);
            await config.update('liveLint.evidence', 'filter', vscode.ConfigurationTarget.Global);
            files.forEach((file, index) => fs.writeFileSync(file, vulnerable(`check${index}`), 'utf8'));
            const documents = await Promise.all(files.map(file => vscode.workspace.openTextDocument(file)));

            await Promise.all(documents.map(async document => {
                const edit = new vscode.WorkspaceEdit();
                edit.insert(document.uri, new vscode.Position(document.lineCount, 0), '\n');
                assert.ok(await vscode.workspace.applyEdit(edit), `Could not dirty ${document.fileName}`);
                assert.ok(await document.save(), `Could not save ${document.fileName}`);
            }));

            await Promise.all(documents.map(document => waitFor(
                () => liveDiagnostics(document.uri).some(diagnostic => diagnostic.message.includes('CWE-134')),
                30000,
                `Live format-string diagnostic did not appear for ${document.fileName}`
            )));
            documents.forEach(document => {
                assert.strictEqual(
                    liveDiagnostics(document.uri).filter(diagnostic => diagnostic.message.includes('CWE-134')).length,
                    1,
                    `Diagnostics were duplicated or mixed for ${document.fileName}`
                );
            });

            await Promise.all(documents.map(async (document, index) => {
                const edit = new vscode.WorkspaceEdit();
                const fullRange = new vscode.Range(
                    document.positionAt(0),
                    document.positionAt(document.getText().length)
                );
                edit.replace(document.uri, fullRange, safe(`check${index}`));
                assert.ok(await vscode.workspace.applyEdit(edit), `Could not apply safe edit to ${document.fileName}`);
                assert.ok(await document.save(), `Could not save safe edit to ${document.fileName}`);
            }));
            await Promise.all(documents.map(document => waitFor(
                () => vscode.languages.getDiagnostics(document.uri).some(diagnostic=>diagnostic.code==='analysis-coverage'),
                30000,
                `Empty persistent results concealed incomplete coverage for ${document.fileName}`
            )));
            documents.forEach(document=>assert.ok(liveDiagnostics(document.uri).some(diagnostic=>diagnostic.message.includes('CWE-134')),
                'An unknown persistent result erased a known alert'));
            await config.update('enablePersistentLiveScanner',false,vscode.ConfigurationTarget.Global);
            await Promise.all(documents.map(async document=>{
                const edit=new vscode.WorkspaceEdit();edit.insert(document.uri,new vscode.Position(document.lineCount,0),'\n');
                assert.ok(await vscode.workspace.applyEdit(edit));assert.ok(await document.save());
            }));
            await Promise.all(documents.map(document => waitFor(
                () => liveDiagnostics(document.uri).length === 0,
                30000,
                () => `Safe edit retained stale diagnostics for ${document.fileName}: ` + JSON.stringify(vscode.languages.getDiagnostics(document.uri).map(diagnostic=>({source:diagnostic.source,message:diagnostic.message,code:diagnostic.code})))
            )));
            await config.update('enablePersistentLiveScanner',true,vscode.ConfigurationTarget.Global);

            const first = documents[0];
            const restore = new vscode.WorkspaceEdit();
            restore.replace(
                first.uri,
                new vscode.Range(first.positionAt(0), first.positionAt(first.getText().length)),
                vulnerable('check0')
            );
            assert.ok(await vscode.workspace.applyEdit(restore), 'Could not restore vulnerable source');
            assert.ok(await first.save(), 'Could not save restored vulnerable source');
            await waitFor(
                () => liveDiagnostics(first.uri).filter(diagnostic => diagnostic.message.includes('CWE-134')).length === 1,
                30000,
                'Restored vulnerability did not produce exactly one diagnostic'
            );
        } finally {
            await config.update('enablePersistentLiveScanner', previousPersistent, vscode.ConfigurationTarget.Global);
            await config.update('liveLintDebounceMs', previousDebounce, vscode.ConfigurationTarget.Global);
            await config.update('liveLint.evidence', previousEvidence, vscode.ConfigurationTarget.Global);
            await vscode.commands.executeCommand('workbench.action.closeAllEditors');
            try {
                fs.rmSync(workspace, { recursive: true, force: true });
            } catch {
                // Windows may retain a short-lived scanner/file-watcher handle
                // until the Extension Development Host disposes the worker.
            }
        }
    });
});
