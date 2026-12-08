import * as crypto from 'crypto';
import * as vscode from 'vscode';
import type { ChatMessage, ReportExportData } from '../findingTypes';
import type { EngineHealthRow } from '../ui/engineHealthProvider';
import { buildAssistantContextSnapshot } from './contextSnapshot';
import { buildAssistantSystemPrompt, extractPackageCatalog, type PackageCatalog } from './knowledge';
import { renderSafeMarkdown } from './markdown';

export const ASSISTANT_VIEW_ID = 'vulsdetector.assistant';
export const MAX_ASSISTANT_MESSAGE_LENGTH = 8000;

export interface AssistantSessionMessage {
    role: 'user' | 'assistant';
    content: string;
    html?: string;
}

export interface AssistantProviderDeps {
    packageJson: unknown;
    getLatestScanData: () => ReportExportData | undefined;
    getEngineHealthRows: () => EngineHealthRow[];
    getExplainerLabel: (config: vscode.WorkspaceConfiguration) => { label: string; privacyMode: boolean };
    askLlm: (
        config: vscode.WorkspaceConfiguration,
        messages: ChatMessage[],
        opts?: { maxTokens?: number; temperature?: number; jsonMode?: boolean; numPredict?: number }
    ) => Promise<string>;
}

const QUICK_CHIPS = [
    'How do I run a scan?',
    'Explain my results',
    'What should I do next?',
    'How do I export a report?'
];

export class VulsDetectorAssistantViewProvider implements vscode.WebviewViewProvider {
    public static readonly viewType = ASSISTANT_VIEW_ID;

    private view: vscode.WebviewView | undefined;
    private readonly catalog: PackageCatalog;
    private history: AssistantSessionMessage[] = [];
    private busy = false;

    constructor(private readonly deps: AssistantProviderDeps) {
        this.catalog = extractPackageCatalog(deps.packageJson);
    }

    resolveWebviewView(webviewView: vscode.WebviewView): void {
        this.view = webviewView;
        webviewView.webview.options = {
            enableScripts: true,
            localResourceRoots: []
        };
        webviewView.webview.html = this.getHtml();

        webviewView.onDidDispose(() => {
            if (this.view === webviewView) {
                this.view = undefined;
            }
        });

        webviewView.webview.onDidReceiveMessage(async (msg: { type?: string; text?: unknown } | undefined) => {
            if (!msg || typeof msg !== 'object') { return; }
            if (msg.type === 'ready') {
                await this.postState();
                return;
            }
            if (msg.type === 'clear') {
                if (this.busy) { return; }
                this.history = [];
                await this.postState();
                return;
            }
            if (msg.type === 'ask' && typeof msg.text === 'string') {
                await this.handleUserQuestion(msg.text);
            }
        });
    }

    private async postState(): Promise<void> {
        if (!this.view) { return; }
        await this.view.webview.postMessage({
            type: 'state',
            history: this.history,
            busy: this.busy
        });
    }

    private async handleUserQuestion(rawText: string): Promise<void> {
        if (this.busy) { return; }
        const question = rawText.trim();
        if (!question || question.length > MAX_ASSISTANT_MESSAGE_LENGTH) {
            vscode.window.showWarningMessage(
                `VulsDetector: Assistant messages must contain between 1 and ${MAX_ASSISTANT_MESSAGE_LENGTH.toLocaleString()} characters.`
            );
            return;
        }

        const userMsg: AssistantSessionMessage = { role: 'user', content: question };
        this.history.push(userMsg);
        this.busy = true;
        await this.postState();

        let replyText = '';
        try {
            const config = vscode.workspace.getConfiguration('vulsdetector', vscode.window.activeTextEditor?.document.uri);
            const { label: providerLabel, privacyMode } = this.deps.getExplainerLabel(config);
            const contextSnapshot = buildAssistantContextSnapshot({
                scanData: this.deps.getLatestScanData(),
                engineHealthRows: this.deps.getEngineHealthRows(),
                providerLabel,
                privacyMode
            });
            const systemPrompt = buildAssistantSystemPrompt(this.catalog, question, contextSnapshot);

            const conversation: ChatMessage[] = [
                { role: 'system', content: systemPrompt },
                ...this.history.slice(-10).map(item => ({ role: item.role, content: item.content }))
            ];

            const response = await this.deps.askLlm(config, conversation, {
                maxTokens: 1200,
                temperature: 0.4,
                jsonMode: false
            });
            replyText = response.trim() || 'No response was returned by the configured explainer provider.';
        } catch (err: unknown) {
            replyText = `Error: ${err instanceof Error ? err.message : String(err)}`;
        } finally {
            this.busy = false;
        }

        this.history.push({
            role: 'assistant',
            content: replyText,
            html: renderSafeMarkdown(replyText)
        });
        await this.postState();
    }

    private getHtml(): string {
        const nonce = crypto.randomBytes(16).toString('base64');
        const chipsHtml = QUICK_CHIPS
            .map(chip => `<button class="chip" type="button" data-prompt="${chip.replace(/"/g, '&quot;')}">${chip}</button>`)
            .join('');

        return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}';">
<title>VulsDetector Assistant</title>
<style nonce="${nonce}">
    * { box-sizing: border-box; }
    html, body {
        height: 100%;
        margin: 0;
        padding: 0;
        background: var(--vscode-sideBar-background, var(--vscode-editor-background));
        color: var(--vscode-foreground);
        font-family: var(--vscode-font-family);
        font-size: var(--vscode-font-size, 13px);
    }
    .shell {
        display: flex;
        flex-direction: column;
        height: 100%;
    }
    .header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding: 8px 10px;
        border-bottom: 1px solid var(--vscode-panel-border, var(--vscode-widget-border, transparent));
        gap: 8px;
    }
    .header-title {
        font-size: 11px;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.04em;
        color: var(--vscode-descriptionForeground);
    }
    .clear-btn {
        background: transparent;
        color: var(--vscode-textLink-foreground);
        border: 1px solid var(--vscode-panel-border, var(--vscode-widget-border, rgba(128,128,128,0.3)));
        border-radius: 3px;
        padding: 2px 8px;
        font-size: 11px;
        cursor: pointer;
    }
    .clear-btn:hover:not(:disabled) {
        background: var(--vscode-list-hoverBackground);
    }
    .clear-btn:disabled { opacity: 0.5; cursor: not-allowed; }
    .chips {
        display: flex;
        flex-wrap: wrap;
        gap: 6px;
        padding: 8px 10px;
        border-bottom: 1px solid var(--vscode-panel-border, var(--vscode-widget-border, transparent));
    }
    .chip {
        background: var(--vscode-button-secondaryBackground, var(--vscode-editorWidget-background));
        color: var(--vscode-button-secondaryForeground, var(--vscode-foreground));
        border: 1px solid var(--vscode-widget-border, rgba(128,128,128,0.25));
        border-radius: 12px;
        padding: 3px 9px;
        font-size: 11px;
        cursor: pointer;
        text-align: left;
    }
    .chip:hover:not(:disabled) {
        background: var(--vscode-button-secondaryHoverBackground, var(--vscode-list-hoverBackground));
    }
    .chip:disabled { opacity: 0.5; cursor: not-allowed; }
    .messages {
        flex: 1;
        overflow-y: auto;
        padding: 10px;
        display: flex;
        flex-direction: column;
        gap: 10px;
    }
    .empty {
        color: var(--vscode-descriptionForeground);
        font-size: 12px;
        line-height: 1.45;
        padding: 6px 2px;
    }
    .msg {
        padding: 8px 10px;
        border-radius: 6px;
        line-height: 1.45;
        word-break: break-word;
    }
    .msg.user {
        background: var(--vscode-input-background);
        border: 1px solid var(--vscode-input-border, var(--vscode-widget-border, transparent));
        align-self: flex-end;
        max-width: 92%;
        white-space: pre-wrap;
    }
    .msg.assistant {
        background: var(--vscode-editorWidget-background, var(--vscode-editor-background));
        border: 1px solid var(--vscode-widget-border, rgba(128,128,128,0.25));
        align-self: stretch;
    }
    .msg-role {
        font-size: 10px;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.04em;
        color: var(--vscode-descriptionForeground);
        margin-bottom: 4px;
    }
    .msg.assistant p { margin: 0 0 8px; }
    .msg.assistant p:last-child { margin-bottom: 0; }
    .msg.assistant ul, .msg.assistant ol { margin: 4px 0 8px; padding-left: 18px; }
    .msg.assistant li { margin-bottom: 3px; }
    .msg.assistant code {
        font-family: var(--vscode-editor-font-family, monospace);
        font-size: 12px;
        background: var(--vscode-textCodeBlock-background, rgba(128,128,128,0.18));
        padding: 1px 4px;
        border-radius: 3px;
    }
    .code-block {
        margin: 8px 0;
        border: 1px solid var(--vscode-widget-border, rgba(128,128,128,0.3));
        border-radius: 4px;
        overflow: hidden;
        background: var(--vscode-textCodeBlock-background, var(--vscode-editor-background));
    }
    .code-header {
        display: flex;
        justify-content: space-between;
        align-items: center;
        padding: 3px 8px;
        font-size: 11px;
        color: var(--vscode-descriptionForeground);
        border-bottom: 1px solid var(--vscode-widget-border, rgba(128,128,128,0.2));
    }
    .copy-code {
        background: transparent;
        color: var(--vscode-textLink-foreground);
        border: none;
        cursor: pointer;
        font-size: 11px;
        padding: 1px 4px;
    }
    .copy-code:hover { text-decoration: underline; }
    .code-block pre {
        margin: 0;
        padding: 8px;
        overflow-x: auto;
    }
    .code-block pre code {
        background: transparent;
        padding: 0;
    }
    .typing {
        display: none;
        padding: 4px 10px 8px;
        font-size: 12px;
        color: var(--vscode-descriptionForeground);
        font-style: italic;
    }
    .typing.visible { display: block; }
    .composer {
        display: flex;
        gap: 6px;
        padding: 8px 10px;
        border-top: 1px solid var(--vscode-panel-border, var(--vscode-widget-border, transparent));
        align-items: flex-end;
    }
    .composer textarea {
        flex: 1;
        resize: vertical;
        min-height: 34px;
        max-height: 120px;
        padding: 6px 8px;
        border-radius: 4px;
        background: var(--vscode-input-background);
        color: var(--vscode-input-foreground);
        border: 1px solid var(--vscode-input-border, var(--vscode-widget-border, transparent));
        font-family: inherit;
        font-size: inherit;
    }
    .composer textarea:focus {
        outline: 1px solid var(--vscode-focusBorder);
    }
    .send-btn {
        background: var(--vscode-button-background);
        color: var(--vscode-button-foreground);
        border: none;
        border-radius: 4px;
        padding: 7px 12px;
        font-weight: 600;
        cursor: pointer;
    }
    .send-btn:hover:not(:disabled) {
        background: var(--vscode-button-hoverBackground);
    }
    .send-btn:disabled { opacity: 0.5; cursor: not-allowed; }
</style>
</head>
<body>
<div class="shell">
    <div class="header">
        <span class="header-title">Advisory Help</span>
        <button class="clear-btn" id="clear-btn" type="button">Clear chat</button>
    </div>
    <div class="chips" id="chips">${chipsHtml}</div>
    <div class="messages" id="messages" aria-live="polite"></div>
    <div class="typing" id="typing">Thinking...</div>
    <div class="composer">
        <textarea id="prompt-input" rows="2" maxlength="${MAX_ASSISTANT_MESSAGE_LENGTH}" placeholder="Ask how to run scans, interpret labels, or configure VulsDetector..."></textarea>
        <button class="send-btn" id="send-btn" type="button">Send</button>
    </div>
</div>
<script nonce="${nonce}">
    const vscode = acquireVsCodeApi();
    const messagesEl = document.getElementById('messages');
    const typingEl = document.getElementById('typing');
    const inputEl = document.getElementById('prompt-input');
    const sendBtn = document.getElementById('send-btn');
    const clearBtn = document.getElementById('clear-btn');
    const chipsEl = document.getElementById('chips');

    function setBusy(busy) {
        typingEl.classList.toggle('visible', Boolean(busy));
        sendBtn.disabled = Boolean(busy);
        clearBtn.disabled = Boolean(busy);
        chipsEl.querySelectorAll('.chip').forEach(btn => { btn.disabled = Boolean(busy); });
    }

    function renderHistory(history) {
        messagesEl.innerHTML = '';
        if (!Array.isArray(history) || history.length === 0) {
            const empty = document.createElement('div');
            empty.className = 'empty';
            empty.textContent = 'Ask anything about VulsDetector setup, scanning, report labels, verification, or settings. Advisory only: I never hide findings or claim code is safe.';
            messagesEl.appendChild(empty);
            return;
        }
        for (const item of history) {
            const card = document.createElement('div');
            card.className = 'msg ' + (item.role === 'user' ? 'user' : 'assistant');
            const role = document.createElement('div');
            role.className = 'msg-role';
            role.textContent = item.role === 'user' ? 'You' : 'VulsDetector Assistant';
            card.appendChild(role);

            const body = document.createElement('div');
            if (item.role === 'assistant' && typeof item.html === 'string') {
                body.innerHTML = item.html;
            } else {
                body.textContent = item.content || '';
            }
            card.appendChild(body);
            messagesEl.appendChild(card);
        }
        messagesEl.scrollTop = messagesEl.scrollHeight;
    }

    function sendPrompt(text) {
        const trimmed = (text || '').trim();
        if (!trimmed) { return; }
        vscode.postMessage({ type: 'ask', text: trimmed });
        inputEl.value = '';
    }

    sendBtn.addEventListener('click', () => sendPrompt(inputEl.value));
    clearBtn.addEventListener('click', () => vscode.postMessage({ type: 'clear' }));
    inputEl.addEventListener('keydown', event => {
        if (event.key === 'Enter' && !event.shiftKey) {
            event.preventDefault();
            sendPrompt(inputEl.value);
        }
    });
    chipsEl.addEventListener('click', event => {
        const btn = event.target.closest('.chip');
        if (!btn || btn.disabled) { return; }
        sendPrompt(btn.getAttribute('data-prompt') || '');
    });
    messagesEl.addEventListener('click', async event => {
        const btn = event.target.closest('.copy-code');
        if (!btn) { return; }
        const codeEl = btn.closest('.code-block')?.querySelector('pre code');
        if (!codeEl) { return; }
        try {
            await navigator.clipboard.writeText(codeEl.textContent || '');
            btn.textContent = 'Copied';
            setTimeout(() => { btn.textContent = 'Copy'; }, 1200);
        } catch {
            btn.textContent = 'Copy failed';
            setTimeout(() => { btn.textContent = 'Copy'; }, 1200);
        }
    });

    window.addEventListener('message', event => {
        const msg = event.data;
        if (!msg || typeof msg !== 'object') { return; }
        if (msg.type === 'state') {
            renderHistory(msg.history);
            setBusy(msg.busy);
        }
    });

    vscode.postMessage({ type: 'ready' });
</script>
</body>
</html>`;
    }
}
