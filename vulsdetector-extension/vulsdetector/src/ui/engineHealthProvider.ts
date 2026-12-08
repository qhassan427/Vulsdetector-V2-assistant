import type * as vscode from 'vscode';

export type EngineHealthId = 'semgrep' | 'cppcheck' | 'codeql' | 'gcc-analyzer'
    | 'witness-compiler' | 'z3' | 'ai-provider' | 'mcp-server';
export type EngineHealthState = 'ready' | 'opt-in-disabled' | 'missing' | 'unavailable';

export interface EngineHealthCheck {
    enabled: boolean;
    available: boolean;
    state?: EngineHealthState;
    version?: string;
    detail?: string;
}

export interface EngineHealthRow {
    id: EngineHealthId;
    label: string;
    state: EngineHealthState;
    status: string;
    detail: string;
    setting: string;
}

const ENGINE_DEFINITIONS: Array<Pick<EngineHealthRow, 'id' | 'label' | 'setting'>> = [
    { id: 'semgrep', label: 'Semgrep', setting: 'vulsdetector.semgrepCommand' },
    { id: 'cppcheck', label: 'Cppcheck', setting: 'vulsdetector.cppcheckCommand' },
    { id: 'codeql', label: 'CodeQL', setting: 'vulsdetector.codeqlCommand' },
    { id: 'gcc-analyzer', label: 'GCC -fanalyzer', setting: 'vulsdetector.enableGccAnalyzer' },
    { id: 'witness-compiler', label: 'C/C++ Witness Compiler (Guard-Page/ASan)', setting: 'vulsdetector.cCompilerCommand' },
    { id: 'z3', label: 'Z3', setting: 'vulsdetector' },
    { id: 'ai-provider', label: 'AI Provider', setting: 'vulsdetector.explainerProvider' },
    { id: 'mcp-server', label: 'MCP Server', setting: 'vulsdetector' }
];

function rowState(check: EngineHealthCheck | undefined): EngineHealthState {
    if (!check) { return 'unavailable'; }
    if (check.state) { return check.state; }
    if (!check.enabled) { return 'opt-in-disabled'; }
    return check.available ? 'ready' : 'missing';
}

function stateLabel(state: EngineHealthState, version?: string): string {
    switch (state) {
        case 'ready': return version ? `Ready · ${version}` : 'Installed · Ready';
        case 'opt-in-disabled': return 'Opt-in Disabled';
        case 'missing': return 'Missing';
        case 'unavailable': return 'Unavailable';
    }
}

/** Fixed-order, deterministic status projection for all native health rows. */
export function projectEngineHealth(
    checks: Partial<Record<EngineHealthId, EngineHealthCheck>>
): EngineHealthRow[] {
    return ENGINE_DEFINITIONS.map(definition => {
        const check = checks[definition.id];
        const state = rowState(check);
        return {
            ...definition,
            state,
            status: stateLabel(state, check?.version),
            detail: check?.detail || (state === 'opt-in-disabled'
                ? 'Enable this optional engine in VulsDetector settings.'
                : state === 'ready' ? 'Ready to use.' : 'Check the configured executable and environment.')
        };
    });
}

export class EngineHealthTreeProvider implements vscode.TreeDataProvider<EngineHealthRow> {
    private readonly vs: typeof vscode;
    private readonly emitter: vscode.EventEmitter<EngineHealthRow | undefined>;
    readonly onDidChangeTreeData: vscode.Event<EngineHealthRow | undefined | null | void>;
    private rows: EngineHealthRow[] = projectEngineHealth({});

    constructor() {
        // eslint-disable-next-line @typescript-eslint/no-require-imports
        this.vs = require('vscode') as typeof vscode;
        this.emitter = new this.vs.EventEmitter<EngineHealthRow | undefined>();
        this.onDidChangeTreeData = this.emitter.event;
    }

    getChildren(): EngineHealthRow[] { return this.rows; }

    getTreeItem(row: EngineHealthRow): vscode.TreeItem {
        const item = new this.vs.TreeItem(row.label, this.vs.TreeItemCollapsibleState.None);
        item.id = `engine-health:${row.id}`;
        item.description = row.status;
        item.tooltip = `${row.label}: ${row.status}\n${row.detail}`;
        item.contextValue = `engineHealth.${row.state}`;
        item.iconPath = new this.vs.ThemeIcon(row.state === 'ready' ? 'check'
            : row.state === 'opt-in-disabled' ? 'circle-slash' : 'warning');
        item.command = {
            command: 'vulsdetector.configureEngine',
            title: `Configure ${row.label}`,
            arguments: [row.id, row.setting]
        };
        return item;
    }

    setChecks(checks: Partial<Record<EngineHealthId, EngineHealthCheck>>): void {
        this.rows = projectEngineHealth(checks);
        this.emitter.fire(undefined);
    }

    refresh(): void { this.emitter.fire(undefined); }
    dispose(): void { this.emitter.dispose(); }
}
