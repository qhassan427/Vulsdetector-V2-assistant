// LLM-provider error/response handling: rate-limit classification and retry
// timing for Groq/Gemini, Ollama-specific HTTP error and setup-hint text,
// a generic fetch-with-timeout wrapper, loopback-hostname detection (used to
// enforce privacy-mode restrictions on the Ollama endpoint), and the
// ExplainerOutput cache-marker helpers. Extracted from extension.ts as part
// of the Task 1.11 residual sweep (2026-08-31).
//
// isGroqRateLimitError, isGeminiRateLimitError, groqRetryDelayMs, and
// summarizeProviderError are bound by exact name in scripts/integration_test.cjs
// via its `module.exports.__test = {...}` block appended to the raw bundle
// text; since the whole function moves with no same-named wrapper left in
// extension.ts, this is a plain move -- extension.ts's import of these names
// keeps them in the bundle's top-level scope where the __test block expects
// them.
//
// EXPLAINER_MODEL moved here too: ollamaCreateHint is the only *moving*
// function that reads it, but the constant is a plain immutable string with
// no vscode reach, so it belongs in the provider-configuration domain rather
// than staying behind in extension.ts for a clean module to import back.
// extension.ts's other ~18 call sites (config resolution, COUPLED) import it
// back. DEFAULT_GROQ_EXPLAINER_MODEL and DEFAULT_GEMINI_EXPLAINER_MODEL are
// not read by any moved function and stay in extension.ts.

import type { ExplainerOutput } from './findingTypes';
import { remainingExplainTime, explainSignal, advisorySignal, EXPLAIN_MODEL_CALL_LIMIT_MS } from './explainDeadline';
import { isRepairEligible } from './explainerContract';

export const EXPLAINER_MODEL = 'vulsdetector-explainer';

export function cloneExplainerOutput(output: ExplainerOutput): ExplainerOutput {
    return JSON.parse(JSON.stringify(output)) as ExplainerOutput;
}

export function stripCachedMarker(label: string | undefined): string | undefined {
    return label?.replace(/(?:\s+\(cached\))+$/i, '');
}

export function normalizeCachedExplainerOutput(output: ExplainerOutput): ExplainerOutput {
    const normalized = cloneExplainerOutput(output);
    normalized.explainedBy = stripCachedMarker(normalized.explainedBy);
    if (normalized.schema_version === 2 && normalized.verdict === 'false_positive') {
        const hasEvidence = Array.isArray(normalized.evidence) && normalized.evidence.length > 0;
        if (!hasEvidence || normalized.groundingViolation) {
            normalized.verdict = 'uncertain';
            normalized.groundingViolation = true;
            normalized.groundingViolationReason = normalized.groundingViolationReason || 'no-citations';
            normalized.fix_suggestion = '';
            normalized.no_fix_reason = normalized.no_fix_reason
                || 'Cached false-positive assessment was downgraded to uncertain because it lacked valid evidence citations.';
            normalized.validation_warnings = [...(normalized.validation_warnings || [])];
            const warning = 'A false-positive verdict requires at least one valid evidence citation.';
            if (!normalized.validation_warnings.includes(warning)) {
                normalized.validation_warnings.push(warning);
            }
        }
    }
    if (normalized.schema_version === 2 && !isRepairEligible(normalized)) {
        delete normalized.fix_verification;
    }
    if (normalized.fix_verification) {
        delete normalized.fix_verification.certificate;
    }
    return normalized;
}

export function markExplanationFromCache(output: ExplainerOutput): ExplainerOutput {
    const cached = normalizeCachedExplainerOutput(output);
    cached.explanationSource = 'cache';
    cached.explainedBy = stripCachedMarker(cached.explainedBy) || 'Cache';
    if (cached.fix_verification) {
        cached.fix_verification = {
            ...cached.fix_verification,
            certificate: undefined,
            status: 'warning',
            warnings: ['Cached suggestion requires fresh verification.']
        };
    }
    return cached;
}

export function isGroqRateLimitError(message: string | undefined): boolean {
    return Boolean(message && /Groq returned HTTP 429|rate limit/i.test(message));
}

export function groqRetryDelayMs(message: string): number | undefined {
    const match = message.match(/try again in\s+([\d.]+)s/i);
    if (!match) { return undefined; }
    // Groq provides a precise recovery time. Keep retries bounded so a bad
    // response can never leave the VS Code command waiting indefinitely.
    return Math.min(30_000, Math.max(1_000, Math.ceil(Number(match[1]) * 1000) + 500));
}

export function delay(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
}

export function isGeminiRateLimitError(message: string | undefined): boolean {
    return Boolean(message && /Gemini returned HTTP 429|quota|rate limit/i.test(message));
}

export function summarizeProviderError(message: string): string {
    if (isGroqRateLimitError(message)) {
        return 'Groq rate limit reached for this model. VulsDetector will use fallback providers when available.';
    }
    if (isGeminiRateLimitError(message)) {
        return 'Gemini quota/rate limit reached for this model. Wait for the free-tier quota window to reset or use another fallback provider.';
    }
    return message.slice(0, 260);
}

export function ollamaCreateHint(model: string): string {
    if (model === EXPLAINER_MODEL) {
        return `ollama create ${EXPLAINER_MODEL} -f D:\\FYP\\models\\explainer\\Modelfile`;
    }
    return `ollama pull ${model}`;
}

export function summarizeOllamaHttpError(model: string, status: number, detail: string): string {
    if (status === 404) {
        return `Ollama model "${model}" is not registered locally. Run: ${ollamaCreateHint(model)}`;
    }

    const detailSuffix = detail.trim() ? ` ${detail.trim().slice(0, 180)}` : '';
    return `Ollama returned HTTP ${status}.${detailSuffix}`;
}

export async function fetchWithTimeout(
    url: string, init: RequestInit, timeoutMs: number, maxResponseBytes?: number
): Promise<Response> {
    const controller = new AbortController();
    const actionSignal = explainSignal();
    const triageSignal = advisorySignal();
    const signals = [controller.signal, init.signal, actionSignal, triageSignal].filter((signal): signal is AbortSignal => Boolean(signal));
    const timeout = setTimeout(() => controller.abort(), remainingExplainTime(actionSignal ? Math.min(timeoutMs, EXPLAIN_MODEL_CALL_LIMIT_MS) : timeoutMs));
    try {
        const response = await fetch(url, { ...init, signal: AbortSignal.any(signals) });
        // Ollama is non-streaming here. Keep cancellation active through the body,
        // since headers can arrive long before generation finishes.
        let body: ArrayBuffer;
        if (maxResponseBytes !== undefined && response.body) {
            const reader = response.body.getReader();
            const buffer = new ArrayBuffer(maxResponseBytes);
            const bytes = new Uint8Array(buffer);
            let length = 0;
            try {
                while (true) {
                    const { value, done } = await reader.read();
                    if (done) { break; }
                    if (length + value.byteLength > maxResponseBytes) {
                        controller.abort();
                        throw new Error('Provider response exceeds the response byte limit.');
                    }
                    bytes.set(value, length);
                    length += value.byteLength;
                }
            } finally {
                reader.releaseLock();
            }
            body = buffer.slice(0, length);
        } else {
            body = await response.arrayBuffer();
        }
        return new Response([204, 205, 304].includes(response.status) ? null : body,
            { status: response.status, statusText: response.statusText, headers: response.headers });
    } finally {
        clearTimeout(timeout);
    }
}

export function getOllamaTagsUrl(ollamaUrl: string): string {
    const parsed = new URL(ollamaUrl);
    return `${parsed.protocol}//${parsed.host}/api/tags`;
}

export function isLoopbackHostname(hostname: string): boolean {
    const normalized = hostname
        .trim()
        .toLowerCase()
        .replace(/^\[|\]$/g, '')
        .replace(/\.$/, '');
    return normalized === 'localhost'
        || normalized.endsWith('.localhost')
        || normalized === '::1'
        || /^127(?:\.\d{1,3}){3}$/.test(normalized)
        || /^::ffff:127(?:\.\d{1,3}){3}$/.test(normalized);
}

export function hasOllamaModel(models: string[], expected: string): boolean {
    return models.some(model => model === expected || model.startsWith(`${expected}:`));
}
