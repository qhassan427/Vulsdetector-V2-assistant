import * as fs from 'fs';
import * as path from 'path';
import type { ReadonlyConfig } from '../analysisSettings';
import { normalizeConfiguredExecutable } from '../toolExecution';

export const DEFAULT_SEMGREP_COMMAND = 'semgrep';
export const DEFAULT_CPPCHECK_COMMAND = 'cppcheck';
export const DEFAULT_CODEQL_COMMAND = 'codeql';

export function getToolCommand(config: ReadonlyConfig, key: string, fallback: string): string {
    return (config.get<string | undefined>(key, undefined) || fallback).trim();
}

export function getSemgrepInvocation(config: ReadonlyConfig): { executable: string; prefixArgs: string[] } {
    const command = getToolCommand(config, 'semgrepCommand', DEFAULT_SEMGREP_COMMAND);
    const prefixArgs = (config.get<string[]>('semgrepCommandArgs', []) || [])
        .map(value => String(value).trim())
        .filter(Boolean);
    return {
        executable: normalizeConfiguredExecutable(command),
        prefixArgs
    };
}

export function resolveSemgrepRulesPath(extensionPath: string, config: ReadonlyConfig): string {
    const configuredRulesPath = config.get<string | undefined>('semgrepRulesPath', undefined) || '';
    const rulesetSelection = config.get<string | undefined>('rulesetSelection', undefined) || 'default';
    const defaultRulesPath = path.join(extensionPath, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
    const embeddedRulesPath = path.join(extensionPath, 'rules', 'vulsdetector-embedded-rules.yaml');

    let rulesPath = '';
    if (rulesetSelection === 'embedded') {
        rulesPath = embeddedRulesPath;
    } else if (rulesetSelection === 'custom') {
        rulesPath = configuredRulesPath;
    } else {
        rulesPath = defaultRulesPath;
    }

    if (!fs.existsSync(rulesPath)) {
        rulesPath = configuredRulesPath || (fs.existsSync(defaultRulesPath) ? defaultRulesPath : '');
    }

    return rulesPath;
}
