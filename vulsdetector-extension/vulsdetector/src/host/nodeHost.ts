import { execFile } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { promisify } from 'node:util';
import { createPlainHostSessionHost, type PlainHostOptions } from '../core/hostSession';
import type { CoreLogLevel, ReadonlyConfig } from '../core/types';

const runProcess = promisify(execFile);
const codeqlKeys = ['enableCodeQL', 'enableRepoCodeQL'];
const defaultCodeqlReason = 'CodeQL not run: no headless CodeQL adapter (disabled by default in CLI and MCP)';

interface NodeHostOptions extends Omit<PlainHostOptions, 'config' | 'openBuffers'> {
    projectPath: string;
    configPath?: string;
    overrides?: Readonly<Record<string, unknown>>;
    stderr?: Pick<NodeJS.WriteStream, 'write'>;
}

function readSettings(file: string): Record<string, unknown> {
    const value: unknown = JSON.parse(readFileSync(file, 'utf8').replace(/^\uFEFF/, ''));
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
        throw new Error(`Expected a JSON object in ${file}`);
    }
    return value as Record<string, unknown>;
}

export function readNodeProject(projectPath: string) {
    const manifestPath = resolve(projectPath, 'package.json');
    let manifest: Record<string, unknown>;
    try {
        manifest = readSettings(manifestPath);
    } catch (error) {
        throw new Error(`Could not read the extension manifest at ${manifestPath}`, { cause: error });
    }
    const version = manifest.version;
    if (typeof version !== 'string' || !version.trim()) {
        throw new Error(`Missing extension version in ${manifestPath}`);
    }
    const contributes = manifest.contributes as { configuration: { properties: Record<string, { default?: unknown }> } };
    return { version, defaults: contributes.configuration.properties };
}

function nodeSettings(defaults: ReturnType<typeof readNodeProject>['defaults'], configPath?: string, overrides?: Readonly<Record<string, unknown>>) {
    const configured = configPath ? readSettings(configPath) : {};
    const configuredValue = (key: string): unknown => {
        const qualified = `vulsdetector.${key}`;
        if (overrides && Object.hasOwn(overrides, key)) { return overrides[key]; }
        if (Object.hasOwn(configured, key)) { return configured[key]; }
        if (Object.hasOwn(configured, qualified)) { return configured[qualified]; }
        return undefined;
    };
    const config: ReadonlyConfig = {
        get<T>(key: string, fallback: T): T {
            const value = configuredValue(key);
            if (value !== undefined) { return value as T; }
            if (codeqlKeys.includes(key)) { return false as T; }
            return (defaults[`vulsdetector.${key}`]?.default ?? fallback) as T;
        }
    };
    const requested = codeqlKeys.some(key => config.get<boolean>(key, false) === true);
    const configuredCodeql = codeqlKeys.some(key => configuredValue(key) !== undefined);
    const codeql = requested
        ? { state: 'skipped' as const, reason: 'CodeQL skipped: no headless CodeQL adapter' }
        : { state: 'disabled' as const, reason: configuredCodeql ? 'CodeQL not run: disabled by configuration' : defaultCodeqlReason };
    return { config, engineStates: { codeql } };
}

export function createNodeHost(options: NodeHostOptions, project = readNodeProject(options.projectPath)) {
    const stderr = options.stderr ?? process.stderr;
    const log = (level: CoreLogLevel, message: string) => {
        stderr.write(`[vulsdetector] ${level}: ${message}\n`);
    };
    const { config, engineStates } = nodeSettings(project.defaults, options.configPath, options.overrides);
    const host = createPlainHostSessionHost({
        ...options,
        roots: options.roots.map(root => resolve(root)),
        config,
        warn: options.warn ?? (message => log('warn', message))
    });
    return {
        ...host,
        engineStates,
        log,
        exec: (file: string, args: string[], opts?: import('../core/types').ExecOptions) =>
            runProcess(file, args, { windowsHide: true, ...opts, encoding: 'utf8' })
    };
}
