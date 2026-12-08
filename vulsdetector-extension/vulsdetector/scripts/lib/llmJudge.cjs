'use strict';
const path = require('path');
const { loadKeys } = require('./loadKeys.cjs');
const { parseAiTriageDecision } = require(path.resolve(__dirname, '..', '..', 'out', 'aiTriage.js'));

const GEMINI_URL = 'https://generativelanguage.googleapis.com/v1beta/openai/chat/completions';
const GROQ_URL = 'https://api.groq.com/openai/v1/chat/completions';
const DEEPSEEK_URL = 'https://api.deepseek.com/chat/completions';
const GEMINI_MODEL = 'gemini-3.1-flash-lite';
const GROQ_MODEL = 'openai/gpt-oss-120b';

// Every provider here speaks the OpenAI chat-completions shape, so switching
// judges is a URL + key + model swap and nothing else. `keys` is tried in
// order; a provider with no key present is skipped rather than failed, which
// is what lets the default chain fall through cleanly.
const PROVIDERS = {
    gemini: { url: GEMINI_URL, keys: ['GEMINI_API_KEY', 'GOOGLE_API_KEY'], defaultModel: GEMINI_MODEL },
    groq: { url: GROQ_URL, keys: ['GROQ_API_KEY'], defaultModel: GROQ_MODEL },
    deepseek: { url: DEEPSEEK_URL, keys: ['DEEPSEEK_API_KEY'], defaultModel: 'deepseek-v4-flash' }
};

// Accepts "<provider>:<model>", or a bare model name whose provider is
// inferred from its prefix. Returns null for undefined, meaning "use the
// default fallback chain" so existing runs are unaffected.
function resolveJudge(spec) {
    if (!spec) { return null; }
    let provider, model;
    if (spec.includes(':')) {
        // A colon is an explicit provider claim. If the prefix is not a known
        // provider it is a typo, and inferring one would silently run the arm
        // on the wrong vendor -- fail loudly instead.
        provider = spec.slice(0, spec.indexOf(':'));
        model = spec.slice(spec.indexOf(':') + 1);
    } else {
        model = spec;
        provider = /^gemini/.test(spec) ? 'gemini' : /^deepseek/.test(spec) ? 'deepseek' : 'groq';
    }
    if (!PROVIDERS[provider]) { throw new Error(`Unknown provider '${provider}' (known: ${Object.keys(PROVIDERS).join(', ')})`); }
    return { provider, model: model || PROVIDERS[provider].defaultModel };
}

function buildLlmJudgePrompt(alert) {
    const system = [
        'You are a security reviewer deciding whether a static-analysis alert is a TRUE POSITIVE (a real vulnerability) or a FALSE POSITIVE.',
        'Answer with strict JSON: {"verdict":"supports|refutes|needs_context","confidence":"high|medium|low","rationale":"...","evidence":["E1",...]}.',
        'verdict=supports means a true positive; verdict=refutes means a false positive; use needs_context ONLY when a decision is genuinely impossible from what is shown.',
        'Cite the evidence ids you relied on.'
    ].join('\n');
    const ev = (alert.contractEvidence || []).join('\n') || '(none)';
    const user = [
        `CWE: ${alert.cwe}   rule: ${alert.ruleId}   engine: ${alert.engine}`,
        `Message: ${alert.message || ''}`,
        `Sink:\n${alert.findingCode || ''}`,
        `Enclosing function:\n${alert.focusedCode || ''}`,
        `Deterministic evidence:\n${ev}`,
        alert.pendingCondition ? `Open question: ${alert.pendingCondition}` : '',
        'Is this alert a true positive? Answer with the JSON schema above.'
    ].filter(Boolean).join('\n\n');
    return { system, user };
}

function judgeVerdict(response, alert) {
    const evidenceIds = (alert.contractEvidence || []).map(s => s.split(':')[0].trim());
    let content = response.content;
    // The decisive schema (buildLlmJudgePrompt) asks the model to cite evidence
    // ids in a separate `evidence` array, and does not require `missing_context`
    // (that field is specific to the advisory triage prompt). The shared parser
    // (parseAiTriageDecision) was written against the advisory prompt's contract:
    // it requires `missing_context` to be present, and it looks for evidence
    // citations INLINE in the rationale text, not in a separate array. Rather
    // than reimplement any of that decision logic, normalize the envelope shape
    // here so the one shared parser can apply its verdict/confidence/grounding
    // rules unchanged: default a missing `missing_context`, and fold any
    // declared `evidence` ids into the rationale text so the inline-citation
    // grounding check can see them.
    try {
        const start = content.indexOf('{');
        const end = content.lastIndexOf('}');
        const parsed = JSON.parse(content.slice(start, end + 1));
        if (!Array.isArray(parsed.missing_context)) { parsed.missing_context = []; }
        // parseAiTriageDecision rejects a rationale over 400 chars — an aiTriage
        // PRODUCTION constraint. Here we are scoring the model's VERDICT, not the
        // length of its justification, so a verbose but valid decisive answer must
        // not be thrown away. Cap the model's prose (leaving room for the folded
        // evidence ids below to stay under the limit); the verdict is untouched.
        if (typeof parsed.rationale === 'string' && parsed.rationale.length > 340) {
            parsed.rationale = parsed.rationale.slice(0, 340).trimEnd() + '…';
        }
        if (Array.isArray(parsed.evidence) && typeof parsed.rationale === 'string') {
            const uncited = parsed.evidence.filter(id => typeof id === 'string' && !new RegExp(`\\b${id}\\b`).test(parsed.rationale));
            if (uncited.length) { parsed.rationale = `${parsed.rationale} (${uncited.join(', ')})`; }
        }
        content = JSON.stringify(parsed);
    } catch { /* malformed JSON: let parseAiTriageDecision raise the real error */ }
    return parseAiTriageDecision(content, response.provider, alert.alertId, evidenceIds);
}

const sleep = ms => new Promise(r => setTimeout(r, ms));

// Per-request cap. Without this, a stalled TCP connection (e.g. the machine
// sleeping/reconnecting mid-run) leaves `await fetch()` blocked forever with
// no error and no retry -- observed in practice: a batch run hung 10+ hours
// on a single call after a laptop sleep. AbortSignal.timeout turns that into
// a normal, retryable failure instead of an indefinite hang.
const REQUEST_TIMEOUT_MS = 30000;

// Retry a single provider call on HTTP 429 (honoring Retry-After when the
// provider sends one, exponential backoff otherwise) AND on a request-level
// failure (timeout, connection reset) which is usually transient. Returns
// the fetch Response on success (ok or a non-429 failure, so the caller can
// decide whether to fall through to the next provider); throws only once
// retries are exhausted on a network-level error.
async function fetchWithBackoff(url, opts, maxRetries) {
    let res, lastErr;
    for (let attempt = 0; attempt <= maxRetries; attempt++) {
        try {
            res = await fetch(url, { ...opts, signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
            lastErr = undefined;
        } catch (err) {
            lastErr = err;
            if (attempt === maxRetries) { throw err; }
            await sleep(2 ** attempt * 2000);
            continue;
        }
        if (res.status !== 429 || attempt === maxRetries) { return res; }
        const retryAfterHeader = Number(res.headers.get('retry-after'));
        const waitMs = (Number.isFinite(retryAfterHeader) && retryAfterHeader > 0 ? retryAfterHeader : 2 ** attempt * 2) * 1000;
        await sleep(waitMs);
    }
    if (lastErr) { throw lastErr; }
    return res;
}

// minDelayMs: minimum spacing between outgoing requests, enforced BEFORE
// each call, so a batch run stays under a provider's requests-per-minute
// quota by construction instead of discovering the limit via 429s. Actual
// Gemini free-tier RPM varies by model/tier; 4200ms (~14/min) is a
// conservative default that held clean in a 30-alert smoke test where the
// unpaced run had failed ~27% of calls to 429s.
// maxRetries: retries per provider on a 429 before giving up on it.
// judge: optional "<provider>:<model>" (or bare model name) pinning ONE
// specific judge instead of the default gemini->groq fallback chain. A named
// judge must not silently fall back to a different model: a baseline arm that
// quietly answered as some other vendor would corrupt the comparison, so an
// explicit judge fails loudly instead.
function makeCloudRequest({ minDelayMs = 4200, maxRetries = 3, judge } = {}) {
    loadKeys();
    const pinned = resolveJudge(judge);
    let lastCallAt = 0;
    async function pace() {
        const wait = minDelayMs - (Date.now() - lastCallAt);
        if (wait > 0) { await sleep(wait); }
        lastCallAt = Date.now();
    }
    async function call(providerName, model, messages) {
        const p = PROVIDERS[providerName];
        const key = p.keys.map(k => process.env[k]).find(Boolean);
        if (!key) { return { skipped: true }; }
        await pace();
        const res = await fetchWithBackoff(p.url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${key}` },
            body: JSON.stringify({ model, temperature: 0, response_format: { type: 'json_object' }, messages })
        }, maxRetries);
        if (!res.ok) { return { failed: `HTTP ${res.status}` }; }
        const d = await res.json();
        return { content: d.choices?.[0]?.message?.content || '', provider: providerName, model };
    }
    return async function request(system, user) {
        const messages = [{ role: 'system', content: system }, { role: 'user', content: user }];
        if (pinned) {
            const r = await call(pinned.provider, pinned.model, messages);
            if (r.skipped) { throw new Error(`No key for provider '${pinned.provider}' (expected one of ${PROVIDERS[pinned.provider].keys.join(', ')} in ~/.vulsdetector/keys.env).`); }
            if (r.failed) { throw new Error(`${pinned.provider}/${pinned.model} ${r.failed}`); }
            return r;
        }
        try {
            const r = await call('gemini', GEMINI_MODEL, messages);
            if (r.content !== undefined) { return r; }
        } catch { /* fall through to Groq */ }
        const r = await call('groq', GROQ_MODEL, messages);
        if (r.skipped) { throw new Error('No usable provider key (set GEMINI_API_KEY or GROQ_API_KEY, or ~/.vulsdetector/keys.env).'); }
        if (r.failed) { throw new Error(`Groq ${r.failed}`); }
        return r;
    };
}

module.exports = { buildLlmJudgePrompt, judgeVerdict, makeCloudRequest, resolveJudge, PROVIDERS };
