import * as vscode from 'vscode';
import * as fs from 'fs';
import * as path from 'path';
import { execFile } from 'child_process';
import { promisify } from 'util';
import { KaggleSessionManager, type KaggleSessionHealth } from './kaggleSession';
import { createKaggleAdapter, validateKaggleOptions, checkAcceptanceReport, assertKagglePreflight,
    KAGGLE_MODEL, KAGGLE_MANIFEST, type KaggleMode, type KaggleRuntimeOptions } from './kaggleRuntime';

const execute = promisify(execFile);
const TOKEN_KEY = 'vulsdetector.ollamaInferenceToken';
export class KaggleController {
    private manager?: KaggleSessionManager;
    private managerKey?: string;
    private manualSession?: { endpoint: string; sessionId: string };
    private reporter?: (message: string) => void;
    private output: vscode.OutputChannel;
    constructor(private readonly context: vscode.ExtensionContext) {
        this.output = vscode.window.createOutputChannel('VulsDetector Kaggle');
        context.subscriptions.push(this.output);
    }
    private resources(): string { return path.join(this.context.extensionPath, 'resources', 'kaggle'); }
    private directory(mode: KaggleMode): string { return path.join(this.context.globalStorageUri.fsPath, 'kaggle', mode); }
    private options(config: vscode.WorkspaceConfiguration, mode: KaggleMode, automatic: boolean, watchdogTest = true): KaggleRuntimeOptions {
        return {
            kernelId: config.get<string>('kaggleKernelId', ''), endpoint: config.get<string>('kaggleEndpoint', ''),
            deploymentDirectory: this.directory(mode), cli: config.get<string>('kaggleCommand', 'kaggle'), mode, automatic,
            preflightPath: config.get<string>('kagglePreflightPath', ''), acceptancePath: config.get<string>('kaggleAcceptancePath', ''),
            gatesPath: path.join(this.resources(), 'acceptance-gates.json'),
            maxRuntimeSeconds: automatic || !watchdogTest ? 7800 : 780,
            token: async () => await this.context.secrets.get(TOKEN_KEY) || process.env.VULSDETECTOR_OLLAMA_TOKEN || ''
        };
    }
    private getManager(config: vscode.WorkspaceConfiguration, mode: KaggleMode, automatic: boolean,
        report?: (message: string) => void, watchdogTest = true): KaggleSessionManager {
        if (!vscode.workspace.isTrusted) { throw new Error('Trust this workspace before starting remote inference.'); }
        const options = this.options(config, mode, automatic, watchdogTest);
        this.reporter = report;
        validateKaggleOptions(options);
        const key = JSON.stringify({ ...options, token: undefined });
        if (this.manager && key !== this.managerKey) {
            const stage = this.manager.getState().stage;
            // A failed poll/push/shutdown can still own a live remote kernel.
            if (!['idle', 'stopped'].includes(stage)) {
                throw new Error('Stop the existing Kaggle session before changing its connection or mode.');
            }
            this.manager = undefined;
        }
        if (!this.manager) {
            this.managerKey = key;
            this.manager = new KaggleSessionManager(createKaggleAdapter(options), {
                kernelId: options.kernelId, endpoint: options.endpoint, model: KAGGLE_MODEL,
                manifestDigest: KAGGLE_MANIFEST, serviceVersion: '1.0.0', mode,
                startupMs: 600_000, queueMs: 120_000, shutdownMs: 120_000, recoveryMs: 60_000
            }, state => { this.output.appendLine(state.message); this.reporter?.(state.message); });
        }
        return this.manager;
    }
    async ensure(config: vscode.WorkspaceConfiguration, model: string, report?: (message: string) => void): Promise<void> {
        if (this.manualSession && new URL(config.get<string>('ollamaUrl', '')).origin === this.manualSession.endpoint) {
            this.assertManualAccess(config);
            if (model !== KAGGLE_MODEL) { throw new Error('Manual Kaggle inference requires the pinned model.'); }
            const health = await this.probe(config);
            this.assertManualHealth(health);
            if (health.sessionId !== this.manualSession.sessionId) {
                throw new Error('Kaggle session changed. Run Connect to Running Kaggle Session again.');
            }
            return;
        }
        if (!config.get<boolean>('kaggleAutoStart', false)) { return; }
        if (config.get<boolean>('privacyMode', false)) { throw new Error('Strict Privacy Mode blocks Kaggle remote inference.'); }
        if (model !== KAGGLE_MODEL || new URL(config.get<string>('ollamaUrl', '')).origin !== new URL(config.get<string>('kaggleEndpoint', '')).origin) {
            throw new Error('Kaggle automatic inference requires its configured endpoint and pinned model.');
        }
        const options = this.options(config, 'gpu', true);
        assertKagglePreflight(JSON.parse(fs.readFileSync(options.preflightPath, 'utf8')), 'gpu');
        checkAcceptanceReport(JSON.parse(fs.readFileSync(options.acceptancePath, 'utf8')),
            JSON.parse(fs.readFileSync(options.gatesPath, 'utf8')));
        // Startup precedes the warm Explain budget; cold+first action is bounded at900s.
        await this.getManager(config, 'gpu', true, report).start();
    }
    async probe(config: vscode.WorkspaceConfiguration): Promise<KaggleSessionHealth | undefined> {
        const options = this.options(config, 'gpu', false);
        return createKaggleAdapter(options).health(options.endpoint);
    }
    private assertManualAccess(config: vscode.WorkspaceConfiguration): void {
        if (!vscode.workspace.isTrusted) { throw new Error('Trust this workspace before connecting remote inference.'); }
        if (config.get<boolean>('privacyMode', false)) { throw new Error('Strict Privacy Mode blocks Kaggle remote inference.'); }
        validateKaggleOptions(this.options(config, 'gpu', false));
    }
    private assertManualHealth(health: KaggleSessionHealth | undefined): asserts health is KaggleSessionHealth {
        if (!health || health.model !== KAGGLE_MODEL || health.manifestDigest !== KAGGLE_MANIFEST
            || health.serviceVersion !== '1.0.0' || !health.sessionId?.trim()
            || health.contextTokens !== 4096 || health.outputTokenCap !== 1000 || health.thinkingEnabled !== false
            || health.dummy !== false || health.busy !== false || health.draining !== false
            || health.gpuModel !== 'Tesla T4' || health.gpuCount !== 2) {
            throw new Error('Kaggle service is not ready or does not match the pinned two-T4 GPU inference contract.');
        }
    }
    /** Connect only: no notebook push, launch, ownership transfer or shutdown. */
    async connect(config: vscode.WorkspaceConfiguration): Promise<void> {
        this.assertManualAccess(config);
        if (this.manager && !['idle', 'stopped'].includes(this.manager.getState().stage)) {
            throw new Error('Stop the extension-managed Kaggle session before connecting manually.');
        }
        const endpoint = validateKaggleOptions(this.options(config, 'gpu', false)).origin;
        const health = await this.probe(config);
        this.assertManualHealth(health);
        await config.update('kaggleAutoStart', false, vscode.ConfigurationTarget.Global);
        await config.update('ollamaUrl', `${endpoint}/api/chat`, vscode.ConfigurationTarget.Global);
        await config.update('ollamaExplainerModel', KAGGLE_MODEL, vscode.ConfigurationTarget.Global);
        await config.update('explainerProvider', 'ollama', vscode.ConfigurationTarget.Global);
        this.manualSession = { endpoint, sessionId: health.sessionId };
        this.output.appendLine('Connected to manually launched Kaggle inference. Stop the notebook in Kaggle when finished.');
    }
    async stop(): Promise<void> { if (this.manager) { await this.manager.shutdown(); } }

    /** Generate a self-contained upload artifact without credentials or remote mutation. */
    prepare(config: vscode.WorkspaceConfiguration, mode: KaggleMode, automatic = false, watchdogTest = true): string {
        const options = this.options(config, mode, automatic, watchdogTest);
        const endpoint = validateKaggleOptions(options);
        const preflight = JSON.parse(fs.readFileSync(options.preflightPath, 'utf8'));
        const record = preflight.record || preflight;
        // Only public prerequisite booleans and the policy decision enter notebook source.
        const keys = ['skip_policy_account_preflight', 'policy_reviewed', 'kaggle_auth_confirmed', 'private_kernel_confirmed', 'internet_enabled_confirmed',
            'ngrok_plan_reviewed', 'ngrok_quota_confirmed', 'dummy_tunnel_test_passed', 'secrets_attached_in_saved_run'];
        const publicPreflight: Record<string, unknown> = { policy_decision: record.policy_decision };
        for (const key of keys) { publicPreflight[key] = record[key] === true; }
        const modelLock = JSON.parse(fs.readFileSync(path.join(this.resources(), 'model-lock.json'), 'utf8'));
        if (modelLock.manifest_digest !== KAGGLE_MANIFEST || modelLock.status !== 'pinned') { throw new Error('Packaged Kaggle model lock is invalid.'); }
        const runtimeLock = JSON.parse(fs.readFileSync(path.join(this.resources(), 'runtime-lock.json'), 'utf8'));
        const dataset = mode === 'gpu' ? config.get<string>('kaggleModelDataset', '').trim() : '';
        const cacheNotebook = mode === 'gpu' ? config.get<string>('kaggleModelCacheNotebook', '').trim() : '';
        const cachePath = mode === 'gpu' ? config.get<string>('kaggleModelCachePath', '').trim() : '';
        if (dataset && cacheNotebook) { throw new Error('Choose one cache source: dataset or preparation notebook.'); }
        if (Boolean(dataset || cacheNotebook) !== Boolean(cachePath)) { throw new Error('Set the Kaggle model dataset or notebook and cache path together.'); }
        if ((dataset || cacheNotebook) && !/^[A-Za-z0-9_-]+\/[A-Za-z0-9_-]+$/.test(dataset || cacheNotebook)) {
            throw new Error('Kaggle model cache source must be owner/slug.');
        }
        if (cachePath && (!cachePath.startsWith('/kaggle/input/') || cachePath.includes('..') || cachePath.includes('\\'))) {
            throw new Error('Model cache path must be inside an attached Kaggle input.');
        }
        const settings = { gpu: mode === 'gpu', domain: endpoint.hostname, kernel_id: options.kernelId,
            model_cache: cachePath,
            preflight: publicPreflight, model_lock: modelLock, runtime_lock: runtimeLock,
            idle_seconds: automatic || !watchdogTest ? 600 : 60, max_seconds: automatic || !watchdogTest ? 7200 : 180 };
        const encoded = Buffer.from(JSON.stringify(settings), 'utf8').toString('base64');
        const template = fs.readFileSync(path.join(this.resources(), 'notebook-entry.py'), 'utf8');
        const marker = /CONFIG = \{\}\s*# VULSDETECTOR_CONFIGURATION/;
        if (!marker.test(template)) { throw new Error('Kaggle notebook template is incompatible; rebuild the extension.'); }
        const script = template.replace(marker,
            `import base64\nCONFIG = json.loads(base64.b64decode('${encoded}'))`);
        const directory = this.directory(mode);
        fs.mkdirSync(directory, { recursive: true });
        fs.writeFileSync(path.join(directory, 'notebook-entry.py'), script, 'utf8');
        fs.writeFileSync(path.join(directory, 'kernel-metadata.json'), JSON.stringify({
            id: options.kernelId, title: options.kernelId.split('/')[1], code_file: 'notebook-entry.py',
            language: 'python', kernel_type: 'script', is_private: true, enable_internet: true,
            enable_gpu: mode === 'gpu', machine_shape: mode === 'gpu' ? 'NvidiaTeslaT4' : '',
            dataset_sources: dataset ? [dataset] : [], competition_sources: [],
            kernel_sources: cacheNotebook ? [cacheNotebook] : [], model_sources: []
        }, null, 2), 'utf8');
        return directory;
    }
    registerCommands(): void {
        const register = (name: string, work: () => Promise<void>) => this.context.subscriptions.push(
            vscode.commands.registerCommand(`vulsdetector.${name}`, async () => {
                try { await work(); } catch (error: any) { vscode.window.showErrorMessage(`VulsDetector: ${error?.message || 'Kaggle operation failed.'}`); }
            }));
        register('connectKaggleSession', async () => {
            await this.connect(vscode.workspace.getConfiguration('vulsdetector'));
            vscode.window.showInformationMessage('Connected to running Kaggle inference. Explain is ready. Stop the notebook in Kaggle when finished.');
        });
        register('setOllamaInferenceToken', async () => {
            const token = await vscode.window.showInputBox({ title: 'Kaggle inference token', password: true,
                prompt: 'Use the same value as the notebook KAGGLE_SERVICE_TOKEN secret. Blank removes the stored token.', ignoreFocusOut: true });
            if (token === undefined) { return; }
            if (token.trim()) { await this.context.secrets.store(TOKEN_KEY, token.trim()); }
            else { await this.context.secrets.delete(TOKEN_KEY); }
        });
        register('setupKaggle', async () => {
            if (!vscode.workspace.isTrusted) { throw new Error('Trust this workspace before configuring Kaggle.'); }
            const config = vscode.workspace.getConfiguration('vulsdetector');
            const kernelId = await vscode.window.showInputBox({ title: 'Kaggle notebook', prompt: 'Your private notebook ID: owner/kernel-slug',
                value: config.get<string>('kaggleKernelId', '') });
            if (!kernelId) { return; }
            const endpoint = await vscode.window.showInputBox({ title: 'Kaggle inference endpoint', prompt: 'Your fixed ngrok HTTPS domain',
                value: config.get<string>('kaggleEndpoint', '') });
            if (!endpoint) { return; }
            const url = validateKaggleOptions({ kernelId, endpoint });
            const selected = await vscode.window.showOpenDialog({ canSelectMany: false,
                title: 'Select Kaggle preflight record', filters: { JSON: ['json'] } });
            if (!selected?.[0]) { return; }
            await config.update('kaggleKernelId', kernelId, vscode.ConfigurationTarget.Global);
            await config.update('kaggleEndpoint', url.origin, vscode.ConfigurationTarget.Global);
            await config.update('kagglePreflightPath', selected[0].fsPath, vscode.ConfigurationTarget.Global);
            const directory = this.prepare(vscode.workspace.getConfiguration('vulsdetector'), 'cpu-dummy');
            this.output.appendLine(`CPU notebook prepared: ${directory}`);
            this.output.appendLine('Authenticate with kaggle auth login. Use Save Kaggle Notebook to upload without running; attach KAGGLE_SERVICE_TOKEN and NGROK_AUTHTOKEN in Kaggle.');
            this.output.show(true);
        });
        register('saveKaggleNotebook', async () => {
            if (!vscode.workspace.isTrusted) { throw new Error('Trust this workspace before saving a remote notebook.'); }
            const config = vscode.workspace.getConfiguration('vulsdetector');
            const selected = await vscode.window.showQuickPick<{ label: string; mode: KaggleMode }>([
                { label: 'CPU connection test', mode: 'cpu-dummy' },
                { label: 'GPU inference for manual Kaggle launch', mode: 'gpu' }
            ], { title: 'Save notebook without running' });
            if (!selected) { return; }
            const directory = this.prepare(config, selected.mode, false, false);
            try {
                await execute(config.get<string>('kaggleCommand', 'kaggle'), ['kernels', 'push', '-p', directory, '--no-run'],
                    { windowsHide: true, encoding: 'utf8', timeout: 30_000, maxBuffer: 1024 * 1024 });
            } catch { throw new Error('Could not save the private notebook. Check Kaggle CLI installation and authentication.'); }
            vscode.window.showInformationMessage('Private Kaggle notebook saved without running. Attach its two secrets before testing.');
        });
        register('startKaggleTestSession', async () => {
            if (!vscode.workspace.isTrusted) { throw new Error('Trust this workspace before starting remote inference.'); }
            const mode = await vscode.window.showQuickPick<{ label: string; mode: KaggleMode; watchdogTest: boolean }>([
                { label: 'CPU connection test', mode: 'cpu-dummy', watchdogTest: true },
                { label: 'GPU model benchmark', mode: 'gpu', watchdogTest: false },
                { label: 'GPU watchdog cleanup test (60s idle / 180s maximum)', mode: 'gpu', watchdogTest: true }
            ], { title: 'Kaggle test session' });
            if (!mode) { return; }
            const config = vscode.workspace.getConfiguration('vulsdetector');
            assertKagglePreflight(JSON.parse(fs.readFileSync(config.get<string>('kagglePreflightPath', ''), 'utf8')), mode.mode);
            this.prepare(config, mode.mode, false, mode.watchdogTest);
            this.output.show(true);
            await vscode.window.withProgress({ location: vscode.ProgressLocation.Notification,
                title: 'Starting Kaggle test session', cancellable: true }, async (progress, cancellation) => {
                const controller = new AbortController();
                const disposable = cancellation.onCancellationRequested(() => controller.abort());
                try { await this.getManager(config, mode.mode, false, message => progress.report({ message }), mode.watchdogTest).start(controller.signal); }
                finally { disposable.dispose(); }
            });
            if (mode.mode === 'gpu') {
                await config.update('ollamaUrl', `${new URL(config.get<string>('kaggleEndpoint', '')).origin}/api/chat`, vscode.ConfigurationTarget.Global);
                await config.update('ollamaExplainerModel', KAGGLE_MODEL, vscode.ConfigurationTarget.Global);
                await config.update('explainerProvider', 'ollama', vscode.ConfigurationTarget.Global);
                vscode.window.showInformationMessage('GPU test session ready. Explain uses this remote model; automatic startup remains disabled until acceptance passes.');
            }
        });
        register('enableKaggleAutomation', async () => {
            if (!vscode.workspace.isTrusted) { throw new Error('Trust this workspace before enabling remote inference.'); }
            const config = vscode.workspace.getConfiguration('vulsdetector');
            const selected = await vscode.window.showOpenDialog({ canSelectMany: false,
                title: 'Select completed Kaggle acceptance evidence', filters: { JSON: ['json'] } });
            if (!selected?.[0]) { return; }
            checkAcceptanceReport(JSON.parse(fs.readFileSync(selected[0].fsPath, 'utf8')),
                JSON.parse(fs.readFileSync(path.join(this.resources(), 'acceptance-gates.json'), 'utf8')));
            assertKagglePreflight(JSON.parse(fs.readFileSync(config.get<string>('kagglePreflightPath', ''), 'utf8')), 'gpu');
            await config.update('kaggleAcceptancePath', selected[0].fsPath, vscode.ConfigurationTarget.Global);
            this.prepare(vscode.workspace.getConfiguration('vulsdetector'), 'gpu', true);
            await config.update('ollamaUrl', `${new URL(config.get<string>('kaggleEndpoint', '')).origin}/api/chat`, vscode.ConfigurationTarget.Global);
            await config.update('ollamaExplainerModel', KAGGLE_MODEL, vscode.ConfigurationTarget.Global);
            await config.update('explainerProvider', 'ollama', vscode.ConfigurationTarget.Global);
            await config.update('kaggleAutoStart', true, vscode.ConfigurationTarget.Global);
            vscode.window.showInformationMessage('Kaggle inference enabled. Explain will start or reuse the verified remote session.');
        });
        register('stopKaggleSession', async () => {
            this.output.show(true);
            await this.stop();
            if (this.manualSession) {
                vscode.window.showInformationMessage('This Kaggle notebook was launched manually. Stop it in Kaggle; the extension does not own its lifecycle.');
            }
        });
    }
}
