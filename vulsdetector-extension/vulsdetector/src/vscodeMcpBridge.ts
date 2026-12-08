import { join } from 'node:path';
import type * as vscode from 'vscode';
import { isInsideRoot } from './host/scopedPaths';

const PROVIDER = 'vulsdetector.mcp';
const SETTING = 'vulsdetector.enableMcpBridge';

export function registerVscodeMcpBridge(context: vscode.ExtensionContext, api: typeof vscode): void {
    if (typeof api.workspace?.onDidChangeConfiguration !== 'function'
        || typeof api.workspace.onDidGrantWorkspaceTrust !== 'function'
        || typeof api.workspace.onDidChangeWorkspaceFolders !== 'function') { return; }

    const changed = new api.EventEmitter<void>();
    const enabled = () => api.workspace.isTrusted === true
        && api.workspace.getConfiguration('vulsdetector').get<boolean>('enableMcpBridge', false) === true;
    const localFolders = () => (api.workspace.workspaceFolders ?? []).filter(folder => folder.uri.scheme === 'file');
    const script = join(context.extensionPath, 'dist', 'mcpServer.js');
    const provider: vscode.McpServerDefinitionProvider<vscode.McpStdioServerDefinition> = {
        onDidChangeMcpServerDefinitions: changed.event,
        provideMcpServerDefinitions() {
            if (!enabled()) { return []; }
            return localFolders().map(folder => {
                const server = new api.McpStdioServerDefinition(
                    `VulsDetector (${folder.name})`, process.execPath, [script, '--root', folder.uri.fsPath],
                    { ELECTRON_RUN_AS_NODE: '1' }
                );
                server.cwd = folder.uri;
                return server;
            });
        },
        resolveMcpServerDefinition(server) {
            if (!enabled() || server.args[0] !== script || server.args[1] !== '--root' || server.args.length !== 3) {
                return undefined;
            }
            const root = server.args[2];
            if (localFolders().some(folder => isInsideRoot(folder.uri.fsPath, root) && isInsideRoot(root, folder.uri.fsPath))) {
                return server;
            }
            return undefined;
        }
    };
    let registration: vscode.Disposable | undefined;
    const disposeRegistration = () => {
        registration?.dispose();
        registration = undefined;
    };
    const refreshRegistration = () => {
        if (!enabled()) {
            disposeRegistration();
            return;
        }
        if (!registration && typeof api.lm?.registerMcpServerDefinitionProvider === 'function'
            && typeof api.McpStdioServerDefinition === 'function') {
            registration = api.lm.registerMcpServerDefinitionProvider(PROVIDER, provider);
        }
    };

    context.subscriptions.push(
        { dispose: disposeRegistration },
        changed,
        api.workspace.onDidGrantWorkspaceTrust(refreshRegistration),
        api.workspace.onDidChangeWorkspaceFolders(() => { if (registration) { changed.fire(); } }),
        api.workspace.onDidChangeConfiguration(event => {
            if (event.affectsConfiguration(SETTING)) { refreshRegistration(); }
        })
    );
    refreshRegistration();
}
