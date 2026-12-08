'use strict';
/**
 * LLM-judge baseline — judge vs. judge on the IDENTICAL alerts a dataset harness
 * already produced. The sound judge's verdict is read from the alert record; the
 * LLM judge decides the same alert with a decisive prompt. The point is not who
 * covers more — it is that only one carries a guarantee.
 *   node scripts/evaluate_llm_judge.cjs evaluation/results/<name>-audit.json [--limit=N] [--delay-ms=N] [--label=vulnerable]
 * --label filters to one alert label before scoring (e.g. PrimeVul's `alerts[]`
 * holds both 'vulnerable' and 'patched' halves of each pair; refutesOnVuln only
 * ever counts the 'vulnerable' half, so scoring 'patched' too just burns budget).
 * --delay-ms sets the minimum spacing between provider calls (default 4200ms,
 * ~14/min) to stay under free-tier rate limits by construction instead of
 * discovering them via 429s; only Gemini is configured in this environment,
 * so a 429 here has no working fallback (see makeCloudRequest in lib/llmJudge.cjs).
 */
const fs = require('fs');
const path = require('path');
const { buildLlmJudgePrompt, judgeVerdict, makeCloudRequest } = require('./lib/llmJudge.cjs');
const { DECISIVE } = require('./lib/datasetAudit.cjs');

async function scoreAlerts(alerts, request) {
    const sound = { decisive: 0, violation: 0, safety: 0, unresolved: 0, refutationsOnVuln: 0 };
    const llm = { decisive: 0, supports: 0, refutes: 0, needs_context: 0, refutesOnVuln: 0, failed: 0 };
    const agreement = { bothDecisive: 0, agree: 0, disagree: 0 };
    // The LLM's refutations on vulnerable functions, recorded so they can be
    // hand-checked against each function's CVE — the symmetric counterpart of the
    // sound judge's candidateUnsafeRefutations. An UPPER BOUND, like that list:
    // a vulnerable function holds many alerts, and refuting one unrelated to its
    // CVE is correct. The difference is the LLM's carry no checkable proof.
    const llmRefutationEntries = [];
    for (const a of alerts) {
        if (a.soundOutcome === 'violation-supported') { sound.violation++; }
        else if (a.soundOutcome === 'bounded-safety-evidenced') { sound.safety++; if (a.label === 'vulnerable') { sound.refutationsOnVuln++; } }
        else { sound.unresolved++; }
        if (DECISIVE.has(a.soundOutcome)) { sound.decisive++; }

        const prompts = buildLlmJudgePrompt(a);
        let verdict = 'needs_context';
        try { verdict = judgeVerdict(await request(prompts.system, prompts.user), a).verdict; }
        catch { llm.failed++; }
        llm[verdict]++;
        if (verdict === 'supports' || verdict === 'refutes') { llm.decisive++; }
        if (verdict === 'refutes' && a.label === 'vulnerable') {
            llm.refutesOnVuln++;
            llmRefutationEntries.push({
                alertId: a.alertId, cwe: a.cwe, labelledCwe: a.labelledCwe, ruleId: a.ruleId,
                line: a.startLine, sink: (a.findingCode || '').trim().slice(0, 120),
                soundOutcome: a.soundOutcome, statementHit: a.statementHit,
                project: a.project, cve: a.cve
            });
        }

        if (DECISIVE.has(a.soundOutcome) && (verdict === 'supports' || verdict === 'refutes')) {
            agreement.bothDecisive++;
            const soundSays = a.soundOutcome === 'violation-supported' ? 'supports' : 'refutes';
            if (soundSays === verdict) { agreement.agree++; } else { agreement.disagree++; }
        }
    }
    const total = alerts.length;
    return {
        total,
        sound: { ...sound, coverage: total ? sound.decisive / total : 0 },
        llm: { ...llm, coverage: total ? llm.decisive / total : 0 },
        agreement,
        guarantee: { sound: true, llm: false },
        llmRefutationsOnVuln: {
            count: llmRefutationEntries.length,
            caveat: 'UPPER BOUND, like the sound judge\'s candidates: refuting an alert unrelated to the function\'s CVE is correct. Unlike the sound judge, these carry no checkable proof — each needs a human read against the CVE to count as a confirmed unsafe refutation.',
            entries: llmRefutationEntries
        }
    };
}

async function main() {
    const inPath = process.argv[2];
    if (!inPath || !fs.existsSync(inPath)) { throw new Error('Pass a dataset result JSON (evaluation/results/<name>-audit.json).'); }
    const limitArg = process.argv.find(a => a.startsWith('--limit='));
    const limit = limitArg ? Number(limitArg.slice('--limit='.length)) : Infinity;
    const delayArg = process.argv.find(a => a.startsWith('--delay-ms='));
    const minDelayMs = delayArg ? Number(delayArg.slice('--delay-ms='.length)) : undefined;
    const labelArg = process.argv.find(a => a.startsWith('--label='));
    const label = labelArg ? labelArg.slice('--label='.length) : undefined;
    const judgeArg = process.argv.find(a => a.startsWith('--judge='));
    const judge = judgeArg ? judgeArg.slice('--judge='.length) : undefined;
    // A named judge writes its own file: overwriting the default arm's results
    // with a different model's verdicts would silently destroy the baseline
    // this comparison exists to make.
    const suffixArg = process.argv.find(a => a.startsWith('--out-suffix='));
    const outSuffix = suffixArg ? suffixArg.slice('--out-suffix='.length) : '';
    const data = JSON.parse(fs.readFileSync(inPath, 'utf8'));
    const filtered = label ? (data.alerts || []).filter(a => a.label === label) : (data.alerts || []);
    const alerts = filtered.slice(0, Number.isFinite(limit) ? limit : undefined);
    if (!alerts.length) { throw new Error('No alerts in the input JSON — run the dataset harness first.'); }
    const request = makeCloudRequest({ ...(minDelayMs !== undefined ? { minDelayMs } : {}), ...(judge ? { judge } : {}) });
    const result = await scoreAlerts(alerts, request);
    const name = path.basename(inPath).replace(/-audit\.json$/, '').replace(/\.json$/, '');
    const outJson = path.join(path.dirname(inPath), `${name}-llm-judge${outSuffix}.json`);
    fs.writeFileSync(outJson, `${JSON.stringify({ schemaVersion: 1, generatedAt: new Date().toISOString(), source: inPath, judge: judge || 'default(gemini-3.1-flash-lite->groq)', ...result }, null, 2)}\n`);
    console.log(`sound coverage=${(result.sound.coverage * 100).toFixed(1)}%  llm coverage=${(result.llm.coverage * 100).toFixed(1)}%  llm refutes-on-vuln (candidate FP refutations)=${result.llm.refutesOnVuln}  agree=${result.agreement.agree}/${result.agreement.bothDecisive}`);
    console.log(`wrote ${outJson}`);
}

if (require.main === module) { main().catch(e => { console.error(e); process.exit(1); }); }
module.exports = { scoreAlerts };
