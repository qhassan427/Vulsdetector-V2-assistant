import * as vscode from 'vscode';
import { PreviewApplications } from './previewApplications';

export function registerPreviewApplyUi(context: vscode.ExtensionContext, applications: PreviewApplications): void {
    const changes = new vscode.EventEmitter<void>();
    context.subscriptions.push(changes);
    context.subscriptions.push(vscode.languages.registerCodeLensProvider({ scheme: 'vulsdetector-suggested-fix' }, {
        onDidChangeCodeLenses: changes.event,
        provideCodeLenses(document) {
            const title = applications.label(document.uri.toString());
            if (!title) { return []; }
            const actionable = title === 'Apply verified fix' || title === 'Apply manually anyway…';
            return [new vscode.CodeLens(new vscode.Range(0, 0, 0, 0), {
                title, command: actionable ? 'vulsdetector.applyPreviewedFix' : '', arguments: [document.uri]
            })];
        }
    }));
    context.subscriptions.push(vscode.commands.registerCommand('vulsdetector.applyPreviewedFix', async (resource?: vscode.Uri) => {
        const uri = resource || vscode.window.activeTextEditor?.document.uri;
        if (!uri || uri.scheme !== 'vulsdetector-suggested-fix') {
            await vscode.window.showWarningMessage('VulsDetector: Open a suggested fix preview before applying.');
            return;
        }
        try {
            const result = await applications.apply(uri.toString());
            if (result.state === 'cancelled') { return; }
            if (result.ok && result.state === 'verified-apply') {
                await vscode.window.showInformationMessage(`VulsDetector: ${result.message}`);
            } else {
                await vscode.window.showWarningMessage(`VulsDetector: ${result.message}`);
            }
        } catch (error) {
            await vscode.window.showWarningMessage(`VulsDetector: ${error instanceof Error ? error.message : String(error)}`);
        } finally {
            changes.fire();
        }
    }));
}
