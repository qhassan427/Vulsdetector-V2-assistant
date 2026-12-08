'use strict';

const assert = require('node:assert/strict');
const path = require('node:path');
const { registerVscodeMcpBridge } = require('../out/vscodeMcpBridge.js');
const manifest = require('../package.json');

const subscriptions = [];
const context = { extensionPath: path.resolve(__dirname, '..'), subscriptions };
registerVscodeMcpBridge(context, {});
assert.equal(subscriptions.length, 0, 'older VS Code host');
const callbacks = {};
const disposable = { dispose() {} };
function subscribe(name) { return callback => { callbacks[name] = callback; return disposable; }; }
let provider;
let changed = 0;
let optedIn = false;
let lmReads = 0;
let registrations = 0;
let disposals = 0;
const folder = (name, scheme = 'file') => ({ name, uri: { fsPath: path.resolve(name), scheme } });
const api = {
    EventEmitter: class { event = () => disposable; fire() { changed++; } dispose() {} },
    McpStdioServerDefinition: class { constructor(label, command, args, env) { Object.assign(this, { label, command, args, env }); } },
    get lm() {
        lmReads++;
        return { registerMcpServerDefinitionProvider(id, value) {
            assert.equal(id, manifest.contributes.mcpServerDefinitionProviders[0].id);
            registrations++;
            provider = value;
            return { dispose() { disposals++; } };
        } };
    },
    workspace: {
        isTrusted: false,
        workspaceFolders: [folder('first'), folder('second'), folder('remote', 'vscode-remote')],
        getConfiguration: () => ({ get: () => optedIn }),
        onDidGrantWorkspaceTrust: subscribe('grant'),
        onDidChangeWorkspaceFolders: subscribe('folders'),
        onDidChangeConfiguration: subscribe('configuration')
    }
};

assert.equal(manifest.contributes.configuration.properties['vulsdetector.enableMcpBridge'].default, false);
registerVscodeMcpBridge(context, api);
assert.equal(lmReads, 0, 'disabled activation never accesses the MCP API');
const changeSetting = () => callbacks.configuration({ affectsConfiguration: key => key === 'vulsdetector.enableMcpBridge' });
optedIn = true;
changeSetting();
assert.equal(registrations, 0, 'opted-in untrusted workspace');
assert.equal(lmReads, 0);
api.workspace.isTrusted = true;
callbacks.grant();
assert.equal(registrations, 1);
callbacks.grant();
changeSetting();
assert.equal(registrations, 1, 'only one registration while enabled');
const [first, second, remote] = provider.provideMcpServerDefinitions();
assert.equal(remote, undefined);
assert.deepEqual(first.args.slice(1), ['--root', path.resolve('first')]);
assert.deepEqual(second.args.slice(1), ['--root', path.resolve('second')]);
assert.equal(provider.resolveMcpServerDefinition(first), first);
api.workspace.workspaceFolders.shift();
callbacks.folders();
assert.equal(provider.resolveMcpServerDefinition(first), undefined);
assert.equal(changed, 1);
optedIn = false;
changeSetting();
assert.equal(disposals, 1);
assert.deepEqual(provider.provideMcpServerDefinitions(), []);
optedIn = true;
changeSetting();
assert.equal(registrations, 2, 'trusted setting change registers again');
api.workspace.isTrusted = false;
assert.equal(provider.resolveMcpServerDefinition(second), undefined);
assert.deepEqual(provider.provideMcpServerDefinitions(), []);
subscriptions.forEach(item => item.dispose());
assert.equal(disposals, 2, 'extension shutdown disposes the live registration');
console.log('VS Code MCP bridge checks passed');
