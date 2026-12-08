export type ReportPanelKind = 'legacy' | 'virtualized';

export interface ReportPanelSelectionInput {
    findingCount: number;
    explicitSetting?: boolean;
    autoThreshold?: number;
}

export interface ReportConfigInspection<T> {
    defaultValue?: T;
    globalValue?: T;
    workspaceValue?: T;
    workspaceFolderValue?: T;
    defaultLanguageValue?: T;
    globalLanguageValue?: T;
    workspaceLanguageValue?: T;
    workspaceFolderLanguageValue?: T;
}

export interface ReportConfigLike {
    get?<T>(section: string, defaultValue?: T): T | undefined;
    inspect?<T>(section: string): ReportConfigInspection<T> | undefined;
}

export const DEFAULT_VIRTUALIZED_REPORT_THRESHOLD = 300;

export interface VirtualizedReportSelectionInput {
    findingCount: number;
    explicitOverride?: boolean;
    threshold?: number;
}

/**
 * Selects the report panel implementation for a scan result.
 *
 * - If the user explicitly configured `vulsdetector.useNewReportPanel` (`true` or `false`)
 *   at any effective configuration scope, that explicit choice is honored.
 * - Otherwise, the virtualized panel is selected automatically at `>= 300` findings
 *   (default `autoThreshold`), and the legacy panel is used below the threshold.
 */
export function selectReportPanel(input: ReportPanelSelectionInput): ReportPanelKind {
    if (typeof input.explicitSetting === 'boolean') {
        return input.explicitSetting ? 'virtualized' : 'legacy';
    }
    const threshold = typeof input.autoThreshold === 'number' && Number.isFinite(input.autoThreshold) && input.autoThreshold >= 0
        ? Math.floor(input.autoThreshold)
        : DEFAULT_VIRTUALIZED_REPORT_THRESHOLD;
    return input.findingCount >= threshold ? 'virtualized' : 'legacy';
}

export function shouldUseVirtualizedReport(input: VirtualizedReportSelectionInput): boolean {
    return selectReportPanel({
        findingCount: input.findingCount,
        explicitSetting: input.explicitOverride,
        autoThreshold: input.threshold
    }) === 'virtualized';
}

/**
 * Uses VS Code configuration inspection to distinguish the manifest default (`false`)
 * from an explicit `true` or `false` set at Global, Workspace, WorkspaceFolder, or
 * language-specific scopes. Falls back to `config.get('useNewReportPanel', undefined)`
 * for lightweight test stubs that omit `inspect()`.
 */
export function resolveExplicitReportPanelSetting(config: ReportConfigLike | undefined): boolean | undefined {
    if (!config) {
        return undefined;
    }
    if (typeof config.inspect === 'function') {
        const inspected = config.inspect<boolean>('useNewReportPanel');
        if (inspected && typeof inspected === 'object') {
            const scoped =
                inspected.workspaceFolderLanguageValue
                ?? inspected.workspaceLanguageValue
                ?? inspected.globalLanguageValue
                ?? inspected.workspaceFolderValue
                ?? inspected.workspaceValue
                ?? inspected.globalValue;
            if (typeof scoped === 'boolean') {
                return scoped;
            }
            if (
                'defaultValue' in inspected
                || 'globalValue' in inspected
                || 'workspaceValue' in inspected
                || 'workspaceFolderValue' in inspected
                || 'globalLanguageValue' in inspected
                || 'workspaceLanguageValue' in inspected
                || 'workspaceFolderLanguageValue' in inspected
            ) {
                return undefined;
            }
        }
    }
    if (typeof config.get === 'function') {
        const raw = config.get<boolean | undefined>('useNewReportPanel', undefined);
        if (typeof raw === 'boolean') {
            return raw;
        }
    }
    return undefined;
}

export function selectReportPanelForConfig(
    config: ReportConfigLike | undefined,
    findingCount: number,
    autoThreshold?: number
): ReportPanelKind {
    return selectReportPanel({
        findingCount,
        explicitSetting: resolveExplicitReportPanelSetting(config),
        autoThreshold
    });
}
