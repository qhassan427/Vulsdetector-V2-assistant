import * as fs from 'fs';
import * as path from 'path';
import { execFile } from 'child_process';
import { promisify } from 'util';
import { performance } from 'perf_hooks';
import { KaggleSessionAdapterError, type KaggleSessionAdapter, type KaggleKernelStatus } from './kaggleSession';

const execute = promisify(execFile);
export const KAGGLE_MODEL = 'qwen3.8:27b-q4_K_M';
export const KAGGLE_MANIFEST = 'sha256:25b843619e944cd0ae6069f94ff4e5e26a16e109ccbc0a66a0f05979ed70098e';
export type KaggleMode = 'gpu' | 'cpu-dummy';
export interface KaggleRuntimeOptions {
    kernelId: string; endpoint: string; deploymentDirectory: string; cli: string;
    mode: KaggleMode; preflightPath: string; acceptancePath: string; automatic: boolean;
    gatesPath: string; token: () => Promise<string>; maxRuntimeSeconds?: number;
}

export function validateKaggleOptions(options: { kernelId: string; endpoint: string }): URL {
    if (!/^[a-zA-Z0-9_-]+\/[a-zA-Z0-9_-]+$/.test(options.kernelId)) {
        throw new Error('Kaggle kernel ID must have the form owner/kernel-slug.');
    }
    const endpoint = new URL(options.endpoint);
    if (endpoint.protocol !== 'https:') { throw new Error('Kaggle inference requires an HTTPS endpoint.'); }
    if (endpoint.username || endpoint.password || endpoint.search || endpoint.hash) {
        throw new Error('Kaggle endpoint must not contain credentials, query strings or fragments.');
    }
    if (endpoint.pathname !== '/' && endpoint.pathname !== '/api/chat') {
        throw new Error('Kaggle endpoint must use the origin or /api/chat.');
    }
    return endpoint;
}

export function parseKernelStatus(output: string): KaggleKernelStatus {
    let status: string | undefined;
    try {
        const json = JSON.parse(output);
        if (typeof json.status === 'string') { status = json.status; }
    } catch { /* Official CLI currently emits quoted status text. */ }
    status ||= output.match(/\bhas status\s+["']((?:KernelWorkerStatus\.)?[a-zA-Z_-]+)["']/i)?.[1];
    const normalized = status?.replace(/^KernelWorkerStatus\./, '').toLowerCase().replace(/[_-]/g, '');
    const states: Record<string, KaggleKernelStatus['state']> = {
        queued: 'queued', running: 'running', complete: 'complete', error: 'error',
        canceled: 'canceled', cancelled: 'canceled', cancelacknowledged: 'canceled',
        notstarted: 'not_started'
    };
    return { state: normalized && states[normalized] || 'unknown' };
}

export function assertKagglePreflight(input: any, mode: KaggleMode): void {
    const record = input.record || input;
    if (record.skip_policy_account_preflight === true) { return; }
    const required = ['policy_reviewed', 'kaggle_auth_confirmed', 'private_kernel_confirmed',
        'internet_enabled_confirmed', 'ngrok_plan_reviewed', 'ngrok_quota_confirmed', 'dummy_tunnel_test_passed'];
    if (mode === 'gpu') { required.push('secrets_attached_in_saved_run'); }
    const missing = required.filter(key => record[key] !== true);
    if (record.policy_decision !== 'allow') { missing.unshift('policy_decision'); }
    if (missing.length) { throw new Error(`Kaggle preflight is incomplete: ${missing.join(', ')}.`); }
}

/** Re-evaluate raw measurements against packaged gates; a bare passed flag grants nothing. */
export function checkAcceptanceReport(report: any, gates: any): void {
    if (!Array.isArray(report.samples) || !gates.warm_sample_metrics || report.model_manifest_digest !== KAGGLE_MANIFEST
        || report.explainer_prompt_version !== 2) {
        throw new Error('Kaggle acceptance evidence is missing or does not match the pinned model.');
    }
    const check = (row: any, rules: any) => {
        for (const [key, rawBounds] of Object.entries(rules)) {
            const bounds = rawBounds as { min?: number; max?: number };
            const value = row?.[key];
            if (typeof value !== 'number' || !Number.isFinite(value) || value < 0
                || bounds.min !== undefined && value < bounds.min || bounds.max !== undefined && value > bounds.max) {
                throw new Error(`Kaggle acceptance gate failed: ${key}.`);
            }
        }
    };
    const cases = gates.frozen_cases as Array<{ id: string }>;
    for (const item of cases) {
        const rows = report.samples.filter((row: any) => row.case_id === item.id && row.phase === 'warm');
        if (rows.length !== gates.repetitions.warm_runs_per_case) { throw new Error('Kaggle warm benchmark coverage is incomplete.'); }
        for (const row of rows) {
            if (row.http_status !== 200 || row.response_valid !== true) { throw new Error('Kaggle warm sample did not produce a valid successful explanation.'); }
            check(row, gates.warm_sample_metrics);
        }
    }
    if (report.samples.length !== cases.length * gates.repetitions.warm_runs_per_case) {
        throw new Error('Kaggle benchmark contains unexpected samples.');
    }
    check(report.lifecycle, gates.lifecycle_metrics);
    if (!Array.isArray(report.retry_samples) || !report.retry_samples.length) { throw new Error('Kaggle retry-path evidence is missing.'); }
    for (const row of report.retry_samples) { check(row, gates.retry_metrics); }
    const probes = report.gpu_probes;
    if (!Array.isArray(probes) || probes.length !== gates.gpu_probe.count) { throw new Error('Kaggle requires two GPU allocation probes.'); }
    const times = probes.map((probe: any) => {
        if (probe.gpu_model !== gates.gpu_probe.required_model || probe.gpu_count !== gates.gpu_probe.required_gpu_count) {
            throw new Error('Kaggle requires exactly two Tesla T4 GPUs.');
        }
        check(probe, { queue_seconds: { max: gates.gpu_probe.queue_seconds_max } });
        if (typeof probe.timestamp !== 'string' || !/(?:Z|[+-]\d\d:\d\d)$/.test(probe.timestamp)) {
            throw new Error('Kaggle GPU probe timestamp must include a timezone.');
        }
        const time = Date.parse(probe.timestamp);
        if (!Number.isFinite(time)) { throw new Error('Invalid GPU probe timestamp.'); }
        return time;
    }).sort((a: number, b: number) => a - b);
    if (times[1] - times[0] < gates.gpu_probe.minimum_spacing_hours * 3_600_000) {
        throw new Error('Kaggle GPU probes must be at least three hours apart.');
    }
}

export function validateDeployment(options: KaggleRuntimeOptions): void {
    const directory = path.resolve(options.deploymentDirectory);
    const metadata = JSON.parse(fs.readFileSync(path.join(directory, 'kernel-metadata.json'), 'utf8'));
    const isTrue = (value: unknown) => value === true || value === 'true';
    if (metadata.id !== options.kernelId || !isTrue(metadata.is_private) || !isTrue(metadata.enable_internet)
        || isTrue(metadata.enable_gpu) !== (options.mode === 'gpu')
        || options.mode === 'gpu' && metadata.machine_shape !== 'NvidiaTeslaT4') {
        throw new Error('Kaggle deployment metadata must match the selected private kernel, mode and accelerator.');
    }
    if (metadata.code_file !== 'notebook-entry.py' || metadata.kernel_type !== 'script') {
        throw new Error('Kaggle deployment must use the generated notebook-entry.py script.');
    }
    const script = path.join(directory, metadata.code_file);
    if (!fs.existsSync(script) || fs.statSync(script).size > 10 * 1024 * 1024) {
        throw new Error('Kaggle notebook artifact is missing or exceeds the output budget.');
    }
}

export interface KaggleRuntimeDependencies {
    execute?: (file: string, args: string[], options: any) => Promise<{ stdout: string | Buffer }>;
    fetch?: typeof fetch;
}

export function createKaggleAdapter(options: KaggleRuntimeOptions, dependencies: KaggleRuntimeDependencies = {}): KaggleSessionAdapter {
    const endpoint = validateKaggleOptions(options);
    const cli = options.cli || 'kaggle';
    if (/\.(cmd|bat)$/i.test(cli)) { throw new Error('Use the Kaggle executable rather than a batch wrapper.'); }
    const run = async (args: string[], signal?: AbortSignal) => {
        try {
            return await (dependencies.execute || execute)(cli, args, { encoding: 'utf8', windowsHide: true, timeout: 30_000,
                maxBuffer: 1024 * 1024, signal });
        } catch {
            throw new Error('Kaggle CLI failed. Check installation, authentication and notebook access; no duplicate launch was attempted.');
        }
    };
    const request = async (route: string, method: string, signal?: AbortSignal, sessionId?: string) => {
        const token = await options.token();
        if (!token) { throw new KaggleSessionAdapterError('Set the Kaggle inference token in SecretStorage before connecting.'); }
        const headers: Record<string, string> = { Authorization: `Bearer ${token}`, 'ngrok-skip-browser-warning': '1' };
        if (sessionId) { headers['X-VulsDetector-Session'] = sessionId; }
        let response: Response;
        try {
            const timeout = AbortSignal.timeout(5000);
            response = await (dependencies.fetch || fetch)(`${endpoint.origin}${route}`, { method, headers, redirect: 'error',
                signal: signal ? AbortSignal.any([signal, timeout]) : timeout });
            if ([401, 403, 429].includes(response.status)) {
                throw new KaggleSessionAdapterError(`Kaggle endpoint rejected authentication or quota (HTTP ${response.status}).`);
            }
            if (!response.ok) { return undefined; }
            const contentType = response.headers.get('content-type') || '';
            if (!contentType.includes('application/json')) { throw new KaggleSessionAdapterError('Kaggle endpoint returned an interstitial instead of JSON.'); }
            const reader = response.body?.getReader();
            const chunks: Uint8Array[] = [];
            let size = 0;
            if (reader) {
                while (true) {
                    const chunk = await reader.read();
                    if (chunk.done) { break; }
                    size += chunk.value.length;
                    if (size > 65_536) { await reader.cancel(); throw new KaggleSessionAdapterError('Kaggle health response exceeded its size limit.'); }
                    chunks.push(chunk.value);
                }
            }
            try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); }
            catch { throw new KaggleSessionAdapterError('Kaggle endpoint returned invalid JSON.'); }
        } catch (error: any) {
            if (signal?.aborted) { throw new Error('Kaggle operation cancelled.'); }
            if (error instanceof KaggleSessionAdapterError) { throw error; }
            return undefined;
        }
    };
    return {
        now: () => performance.now(),
        sleep: (ms, signal) => new Promise<void>((resolve, reject) => {
            if (signal?.aborted) { reject(new Error('Kaggle operation cancelled.')); return; }
            const abort = () => { clearTimeout(timer); reject(new Error('Kaggle operation cancelled.')); };
            const timer = setTimeout(() => { signal?.removeEventListener('abort', abort); resolve(); }, ms);
            signal?.addEventListener('abort', abort, { once: true });
        }),
        health: async (_endpoint, signal) => {
            const data = await request('/health', 'GET', signal);
            if (!data) { throw new Error('Kaggle service is unavailable.'); }
            if (data.kernel_id !== options.kernelId) { throw new KaggleSessionAdapterError('Kaggle endpoint belongs to another notebook.'); }
            if (data.dummy === false && (data.context_admission !== 'pinned_gguf_full_raw_render_no_truncation'
                || data.renderer_id !== 'qwen38-chatml-text-nonthinking-v1'
                || data.tokenizer_template_sha256 !== 'c3cf9e34abf4f9e36c2d72165aa9c132d3e2a725b6c2586aaa3a8af9d7a81041')) {
                throw new KaggleSessionAdapterError('Kaggle endpoint does not use the pinned tokenizer and renderer.');
            }
            return { model: data.model, manifestDigest: data.manifest_digest, sessionId: data.session_id,
                serviceVersion: data.service_version, contextTokens: data.context_tokens,
                outputTokenCap: data.output_token_cap, thinkingEnabled: data.thinking_enabled,
                busy: data.busy, draining: data.draining, dummy: data.dummy,
                gpuModel: data.gpu_model, gpuCount: data.gpu_count };
        },
        status: async (_kernel, signal) => parseKernelStatus(String((await run(['kernels', 'status', options.kernelId], signal)).stdout)),
        authorizeLaunch: () => {
            validateDeployment(options);
            assertKagglePreflight(JSON.parse(fs.readFileSync(options.preflightPath, 'utf8')), options.mode);
            if (options.automatic) {
                if (options.mode !== 'gpu') { throw new Error('Automatic inference cannot use a dummy session.'); }
                checkAcceptanceReport(JSON.parse(fs.readFileSync(options.acceptancePath, 'utf8')),
                    JSON.parse(fs.readFileSync(options.gatesPath, 'utf8')));
            }
            return Promise.resolve(true);
        },
        push: async (_kernel, signal) => {
            // Recheck immediately before the external mutation, even if called outside the manager.
            validateDeployment(options);
            const args = ['kernels', 'push', '-p', path.resolve(options.deploymentDirectory),
                '--timeout', String(options.maxRuntimeSeconds || 7200)];
            if (options.mode === 'gpu') { args.push('--accelerator', 'NvidiaTeslaT4'); }
            await run(args, signal);
        },
        shutdown: async (_kernel, sessionId, signal) => {
            const response = await request('/shutdown', 'POST', signal, sessionId);
            if (!response) { throw new Error('Kaggle shutdown endpoint is unreachable; verify cleanup through the CLI.'); }
        }
    };
}
