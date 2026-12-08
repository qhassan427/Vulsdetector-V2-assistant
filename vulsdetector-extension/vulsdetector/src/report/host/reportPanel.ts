import * as crypto from 'crypto';
import type * as vscode from 'vscode';
import { ReportModel, DetailModel, ScanSummary, ClientActionType, ReportExplainerProvider, ReportProviderState } from '../model';
import { ViewModelFinding, buildDetailModel, buildReportModel } from '../reportViewModel';

export interface ReportActionHandlers {
    onExplain?: (finding: PanelFinding) => Promise<void>;
    onVerify?: (finding: PanelFinding) => Promise<void>;
    onApply?: (finding: PanelFinding) => Promise<{ ok: boolean; message: string }>;
    onPreview?: (finding: PanelFinding, file?: string, line?: number) => Promise<void>;
    onDeepAnalyze?: (finding: PanelFinding) => Promise<void>;
    onExport?: () => Promise<string | void>;
    onExportSarif?: () => Promise<void>;
    onImportSarif?: () => Promise<void>;
}

export interface HostContext {
    findings: ViewModelFinding[];
    model: ReportModel;
    /**
     * `"file:line"` keys for findings sitting on the working tree's own changes.
     * Carried on the context so a live update can rebuild the model without
     * dropping the flag the "My changes" filter reads. Computed in
     * `extension.ts`, which owns the diff scope; nothing here interprets it.
     */
    changedLines?: Set<string>;
    scanId?: string;
    actionHandlers?: ReportActionHandlers;
    activeRequests?: Set<string>;
    providerSettings?: {
        get: () => ReportProviderState;
        set: (provider: ReportExplainerProvider) => Promise<void>;
    };
    providerUpdatePending?: boolean;
}

/**
 * The live `HostContext` for each mounted panel.
 *
 * A webview reloads its content when it is hidden and shown again (this panel
 * sets no `retainContextWhenHidden`), so the client re-runs and re-sends
 * `report/ready`. Without this registry that second reply would be answered from
 * the context captured at mount time, silently rewinding the panel to its
 * pre-triage state. Keyed weakly so a disposed panel takes its entry with it.
 */
const hostContexts = new WeakMap<vscode.WebviewPanel, HostContext>();
export type HostReply =
    | { type: 'report/model'; model: ReportModel }
    | { type: 'report/detail'; detail: DetailModel }
    | { type: 'report/provider'; state: ReportProviderState; error?: string }
    | { type: 'report/actionResult'; requestId: string; id?: string; success: boolean; message?: string; error?: string };

function idOf(f: ViewModelFinding): string {
    return f.fingerprint || `${f.file}:${f.startLine}:${f.ruleId}`;
}

export function handleClientMessage(
    msg: { type: string; id?: string; action?: ClientActionType; file?: string; line?: number; requestId?: string; scanId?: string; provider?: unknown } | null | undefined,
    ctx: HostContext
): HostReply | Promise<HostReply | undefined> | undefined {
    if (!msg || typeof msg !== 'object') {
        return undefined;
    }
    if (!ctx) {
        return undefined;
    }
    if (msg.type === 'report/provider' || msg.type === 'report/setProvider') {
        return handleProviderMessage(msg, ctx);
    }
    if (msg.type === 'report/ready') {
        return ctx.model ? { type: 'report/model', model: ctx.model } : undefined;
    }
    if (msg.type === 'report/detail' && msg.id) {
        if (!Array.isArray(ctx.findings)) { return undefined; }
        const finding = ctx.findings.find(f => idOf(f) === msg.id);
        if (!finding) { return undefined; }
        return { type: 'report/detail', detail: buildDetailModel(finding) };
    }
    if (msg.type === 'report/action') {
        return handleActionMessage(msg, ctx);
    }
    return undefined;
}

async function handleProviderMessage(msg: { type: string; provider?: unknown }, ctx: HostContext): Promise<HostReply | undefined> {
    const settings = ctx.providerSettings;
    if (!settings) { return undefined; }
    if (msg.type === 'report/provider') {
        return { type: 'report/provider', state: settings.get() };
    }
    let error: string | undefined;
    const provider = msg.provider;
    if (provider !== 'gemini' && provider !== 'groq' && provider !== 'ollama') {
        error = 'Unsupported explainer provider.';
    } else if (settings.get().privacyMode && provider !== 'ollama') {
        error = 'Strict Privacy Mode allows only Ollama. Change privacy settings before choosing a cloud provider.';
    } else if (ctx.providerUpdatePending || ctx.activeRequests?.size) {
        error = 'Wait for the current report action to finish before changing provider.';
    } else {
        ctx.providerUpdatePending = true;
        try {
            await settings.set(provider);
        } catch (cause) {
            error = `Could not save provider: ${cause instanceof Error ? cause.message : String(cause)}`;
        } finally {
            ctx.providerUpdatePending = false;
        }
    }
    return { type: 'report/provider', state: settings.get(), ...(error ? { error } : {}) };
}

async function handleActionMessage(
    msg: { type: string; id?: string; action?: ClientActionType; requestId?: string; scanId?: string; file?: string; line?: number },
    ctx: HostContext
): Promise<HostReply | undefined> {
    const requestId = (typeof msg.requestId === 'string' && msg.requestId) ? msg.requestId : `req-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const actionId = typeof msg.id === 'string' ? msg.id : undefined;
    if (ctx.providerUpdatePending) {
        return { type: 'report/actionResult', requestId, id: actionId, success: false,
            error: 'Wait for the provider selection to finish saving.' };
    }
    if (!ctx.activeRequests) {
        ctx.activeRequests = new Set<string>();
    }
    if (ctx.activeRequests.has(requestId)) {
        return {
            type: 'report/actionResult',
            requestId,
            id: actionId,
            success: false,
            error: 'Duplicate request in progress'
        };
    }

    if (ctx.scanId && msg.scanId !== ctx.scanId) {
        return {
            type: 'report/actionResult',
            requestId,
            id: actionId,
            success: false,
            error: 'Stale action request rejected: report scan has changed'
        };
    }

    ctx.activeRequests.add(requestId);
    try {
        if (!Array.isArray(ctx.findings)) {
            return { type: 'report/actionResult', requestId, id: actionId, success: false, error: 'Findings not loaded in host context' };
        }

        if (msg.action === 'export') {
            if (!ctx.actionHandlers?.onExport) {
                return { type: 'report/actionResult', requestId, id: actionId, success: false, error: 'Export not supported' };
            }
            await ctx.actionHandlers.onExport();
            return { type: 'report/actionResult', requestId, id: actionId, success: true };
        }

        if (msg.action === 'exportSarif' || msg.action === 'importSarif') {
            const handler = msg.action === 'exportSarif'
                ? ctx.actionHandlers?.onExportSarif
                : ctx.actionHandlers?.onImportSarif;
            if (!handler) {
                return { type: 'report/actionResult', requestId, id: actionId, success: false,
                    error: `${msg.action === 'exportSarif' ? 'SARIF export' : 'SARIF import'} is not available.` };
            }
            await handler();
            return { type: 'report/actionResult', requestId, id: actionId, success: true };
        }

        if (!actionId) {
            return { type: 'report/actionResult', requestId, id: actionId, success: false, error: 'Missing finding ID for action' };
        }

        const matching = ctx.findings.filter(f => idOf(f) === actionId);
        if (matching.length === 0) {
            return { type: 'report/actionResult', requestId, id: actionId, success: false, error: `Unknown finding ID: ${actionId}` };
        }
        if (matching.length > 1) {
            return { type: 'report/actionResult', requestId, id: actionId, success: false, error: `Ambiguous finding ID: ${actionId}` };
        }
        const targetFinding = matching[0];

        if (msg.action === 'explain') {
            if (!ctx.actionHandlers?.onExplain) {
                return { type: 'report/actionResult', requestId, id: actionId, success: false, error: 'Explain not supported' };
            }
            await ctx.actionHandlers.onExplain(targetFinding);
            return { type: 'report/actionResult', requestId, id: actionId, success: true };
        }

        if (msg.action === 'verify') {
            if (!ctx.actionHandlers?.onVerify) {
                return { type: 'report/actionResult', requestId, id: actionId, success: false, error: 'Verify not supported' };
            }
            await ctx.actionHandlers.onVerify(targetFinding);
            return { type: 'report/actionResult', requestId, id: actionId, success: true };
        }

        if (msg.action === 'apply') {
            if (!ctx.actionHandlers?.onApply) {
                return { type: 'report/actionResult', requestId, id: actionId, success: false, error: 'Apply not supported' };
            }
            const res = await ctx.actionHandlers.onApply(targetFinding);
            return { type: 'report/actionResult', requestId, id: actionId, success: res.ok, message: res.message };
        }

        if (msg.action === 'preview') {
            if (!ctx.actionHandlers?.onPreview) {
                return { type: 'report/actionResult', requestId, id: actionId, success: false, error: 'Preview not supported' };
            }
            await ctx.actionHandlers.onPreview(targetFinding, msg.file, msg.line);
            return { type: 'report/actionResult', requestId, id: actionId, success: true };
        }

        if (msg.action === 'deepAnalyze') {
            if (!ctx.actionHandlers?.onDeepAnalyze) {
                return { type: 'report/actionResult', requestId, id: actionId, success: false, error: 'Deep analyze not supported' };
            }
            await ctx.actionHandlers.onDeepAnalyze(targetFinding);
            return { type: 'report/actionResult', requestId, id: actionId, success: true };
        }

        return { type: 'report/actionResult', requestId, id: actionId, success: false, error: `Unknown action: ${msg.action}` };
    } catch (err: any) {
        return { type: 'report/actionResult', requestId, id: actionId, success: false, error: err.message || String(err) };
    } finally {
        ctx.activeRequests.delete(requestId);
    }
}

export function reportShellHtml(scriptUri: string, styleUri: string, nonce: string): string {
    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}';">
<title>VulsDetector Results</title>
<link rel="stylesheet" href="${styleUri}" nonce="${nonce}">
</head>
<body>
<header id="provider-controls" hidden aria-label="Explanation and fix provider"></header>
<div id="root"></div>
<button class="ask-vulsdetector-fab" id="ask-vulsdetector" type="button" title="Open VulsDetector Assistant">Ask VulsDetector</button>
<script nonce="${nonce}" src="${scriptUri}"></script>
</body>
</html>`;
}

/**
 * The two evidence-ledger entry shapes this host has to reconcile. Legacy view
 * models use `{ text, file, line }`; the extension's ranking ledger uses
 * `{ source, effect, strength, reason, validator? }`. Both are admitted here,
 * and `toViewModelFinding` preserves their text and available metadata.
 *
 * Deliberately *not* `unknown`: this is the one field the host bridge exists to
 * translate, so the compiler should be the thing that notices if either side's
 * text field is renamed or stops being a string.
 */
export interface LedgerEntryLike {
    text?: string;
    reason?: string;
    file?: string;
    line?: number;
    source?: string;
    effect?: string;
    strength?: number;
    validator?: string;
}

/**
 * What the host accepts from `extension.ts`. Identical to `ViewModelFinding`
 * except for the widened `evidenceLedger`, so every `ViewModelFinding` is
 * already a valid `PanelFinding`.
 */
export type PanelFinding = Omit<ViewModelFinding, 'evidenceLedger'> & {
    evidenceLedger?: ReadonlyArray<LedgerEntryLike>;
};

export function toViewModelFinding(f: PanelFinding): ViewModelFinding {
    const evidenceLedger = (f.evidenceLedger || []).map(entry => ({
        // `text` is the one field whose silent absence would empty the detail
        // view's evidence list, so it keeps a runtime guard even though the type
        // now promises a string; `file`/`line` are trusted to the type.
        text: typeof entry.text === 'string' && entry.text
            ? entry.text
            : (typeof entry.reason === 'string' ? entry.reason : undefined),
        file: entry.file,
        line: entry.line,
        ...(entry.source !== undefined ? { source: entry.source } : {}),
        ...(entry.effect !== undefined ? { effect: entry.effect } : {}),
        ...(entry.strength !== undefined ? { strength: entry.strength } : {}),
        ...(entry.validator !== undefined ? { validator: entry.validator } : {})
    }));
    return { ...f, evidenceLedger };
}

/**
 * Pushes a freshly built report model into an already-mounted panel.
 *
 * The rebuilt client has a single update path — it replaces its in-memory model
 * on `report/model` and re-renders — so every live update (explain, deep
 * analysis, sanitizer confirmation, chat, PoC generation, background AI triage)
 * re-sends the whole model rather than patching one card's HTML.
 *
 * The panel's registered `HostContext` is mutated in place as well as posted, so
 * that a webview which reloads on tab hide/reshow is answered from the newest
 * model rather than the one captured at mount time. It is mutated rather than
 * replaced because `mountNewReportPanel`'s message handler closes over the
 * original object and has to see the change.
 *
 * Unlike `mountNewReportPanel` this touches nothing from the `vscode` runtime
 * value (only the `WebviewPanel` it is handed), so it needs no lazy `require`.
 */
export function postUpdatedModel(
    panel: vscode.WebviewPanel,
    findings: PanelFinding[],
    summary: ScanSummary,
    title: string
): void {
    const viewModelFindings = findings.map(toViewModelFinding);
    const entry = hostContexts.get(panel);
    const nextScanId = crypto.randomUUID();
    const model = buildReportModel(viewModelFindings, summary, title, entry?.changedLines, nextScanId);
    if (entry) {
        Object.assign(entry, { findings: viewModelFindings, model });
        entry.scanId = nextScanId;
    }
    panel.webview.postMessage({ type: 'report/model', model });
}

/**
 * Renders the rebuilt report into an existing panel and answers the client's
 * message protocol. This is the only part of the report stack that depends on
 * `vscode`; `handleClientMessage` stays pure so it can be tested without it,
 * which is also why `vscode` is required lazily here rather than at load time.
 */
export function mountNewReportPanel(
    panel: vscode.WebviewPanel,
    context: vscode.ExtensionContext,
    findings: PanelFinding[],
    summary: ScanSummary,
    title: string,
    changedLines?: Set<string>,
    actionHandlers?: ReportActionHandlers,
    scanId?: string
): void {
    // Loaded on demand so that requiring this module outside the extension host
    // (as the host protocol test does) does not fail on the absent 'vscode'.
    // eslint-disable-next-line @typescript-eslint/no-require-imports -- see the comment above: the lazy require is the point
    const vs = require('vscode') as typeof vscode;

    const viewModelFindings = findings.map(toViewModelFinding);
    const initialScanId = scanId || crypto.randomUUID();
    const model = buildReportModel(viewModelFindings, summary, title, changedLines, initialScanId);
    const hostContext: HostContext = {
        findings: viewModelFindings,
        model,
        changedLines,
        actionHandlers,
        scanId: initialScanId,
        activeRequests: new Set<string>(),
        providerSettings: {
            get: () => {
                const config = vs.workspace.getConfiguration('vulsdetector');
                const privacyMode = config.get<boolean>('privacyMode', false);
                const configured = config.get<string>('explainerProvider', 'ollama').toLowerCase();
                const provider = privacyMode ? 'ollama'
                    : configured === 'gemini' || configured === 'groq' || configured === 'auto' ? configured : 'ollama';
                return { provider, privacyMode };
            },
            set: async provider => {
                const config = vs.workspace.getConfiguration('vulsdetector');
                const current = config.inspect<string>('explainerProvider');
                // Update an existing override rather than saving a user setting
                // that the workspace would silently override.
                const target = current?.workspaceFolderValue !== undefined ? vs.ConfigurationTarget.WorkspaceFolder
                    : current?.workspaceValue !== undefined ? vs.ConfigurationTarget.Workspace : vs.ConfigurationTarget.Global;
                await config.update('explainerProvider', provider, target);
            }
        }
    };
    hostContexts.set(panel, hostContext);

    const nonce = crypto.randomBytes(16).toString('base64');
    const scriptUri = panel.webview.asWebviewUri(
        vs.Uri.joinPath(context.extensionUri, 'dist', 'reportClient.js')
    );
    // Built by esbuild into dist/ alongside the client bundle. It cannot be
    // served from src/, which .vscodeignore excludes from the packaged VSIX.
    const styleUri = panel.webview.asWebviewUri(
        vs.Uri.joinPath(context.extensionUri, 'dist', 'reportClient.css')
    );

    panel.webview.html = reportShellHtml(scriptUri.toString(), styleUri.toString(), nonce);

    const messages = panel.webview.onDidReceiveMessage(async msg => {
        if (msg?.type === 'report/openAssistant') {
            void vs.commands.executeCommand('vulsdetector.openAssistant');
            return;
        }
        const reply = await handleClientMessage(msg, hostContext);
        if (reply) {
            panel.webview.postMessage(reply);
        }
    });
    const configuration = vs.workspace.onDidChangeConfiguration(event => {
        if (!hostContext.providerUpdatePending && event.affectsConfiguration('vulsdetector')) {
            panel.webview.postMessage({ type: 'report/provider', state: hostContext.providerSettings!.get() });
        }
    });
    panel.onDidDispose(() => { messages.dispose(); configuration.dispose(); });
}
