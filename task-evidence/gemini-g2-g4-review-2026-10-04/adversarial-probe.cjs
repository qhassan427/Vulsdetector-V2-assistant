'use strict';
const fs = require('node:fs'), path = require('node:path'), crypto = require('node:crypto');
const product = 'D:/FYP-worktrees/recall-coverage-gemini-g2-g4/vulsdetector-extension/vulsdetector';
const {buildAnalysisSetupGuidance: guide} = require(path.join(product, 'out/setupAnalysisGuidance'));
const {readAnalysisSettings: read} = require(path.join(product, 'out/analysisSettings'));
const {resolveBuildProfiles, prepareAnalysisInvocation} = require(path.join(product, 'out/buildConfiguration'));
const {cases} = require(path.join(product, 'scripts/fixtures/build-config/setup_profiles.cjs'));
const results = [];
const record = (test, pass, actual) => results.push({test, pass, actual});
for (const code of ['future-unknown-code', 'constructor', 'toString', '__proto__', 'hasOwnProperty']) {
    const item = guide([], [{code, message: 'Future diagnostic'}])[0];
    record(`unknown-code:${code}`, item.severity === 'warning' && typeof item.nextAction === 'string' && !item.message.includes('undefined'), item);
}
const distinct = [{code: 'source-unavailable', file: '/workspace/a|b', message: 'c'}, {code: 'source-unavailable', file: '/workspace/a', message: 'b|c'}];
record('distinct-issues-containing-delimiters', guide([], distinct).length === 2, guide([], distinct));
const profile = {...cases[0].profiles[0], id: 'release', selected: true, workspaceTrusted: true,
    issues: [{code: 'multiple-build-profiles', message: 'Available configurations: debug, release. Selected: release. Other configurations are not automatically analyzed.'}]};
const selection = guide([profile], [])[0];
record('explicit-selection-does-not-claim-default', !selection.message.includes('default profile was selected'), selection);
const header = guide([], [{code: 'header-language-unknown', message: 'No unambiguous language context. Explicit owning TU required.'}])[0];
record('no-nonexistent-language-setting', !header.nextAction.includes('language in settings'), header);
const permission = guide([], [{code: 'compiler-not-allowed', message: 'Tool path denied.'}])[0];
record('no-nonexistent-tool-allowlist-setting', !permission.nextAction.includes('allowed compilers in settings'), permission);
const props = JSON.parse(fs.readFileSync(path.join(product, 'package.json'), 'utf8')).contributes.configuration.properties;
record('claimed-tool-and-language-settings-actually-exist', Object.keys(props).some(key => /allowedCompilers|fallbackLanguage|responseFileRoots/i.test(key)), Object.keys(props).filter(key => /allowedCompilers|fallbackLanguage|responseFileRoots/i.test(key)));
const inherited = JSON.parse(fs.readFileSync('D:/FYP-worktrees/recall-coverage-gemini-g2-g4/docs/recall-coverage-s3-handoff-2026-10-04/contract-receipt.json', 'utf8'));
const mismatches = inherited.contractHashes.filter(item => crypto.createHash('sha256').update(fs.readFileSync(path.join(product, item.file), 'utf8').replace(/\r\n/g, '\n')).digest('hex') !== item.sha256);
record('frozen-source-hashes', mismatches.length === 0, mismatches);
const modes = ['off','project','save'];
let settingsFailures = [];
for (const value of [undefined, null, NaN, Infinity, -Infinity, -1, 0, 1, 1000, 120000, 600000, 600001, 1.5, Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER + 1, '2']) {
    for (const key of ['parseRecovery.perFileTimeoutMs','parseRecovery.totalTimeoutMs','parseRecovery.concurrency','analysis.sourceAdmissionLimit']) {
        const data = {[key]: value}; const settings = read({get: (key, fallback) => Object.hasOwn(data,key) ? data[key] : fallback});
        const good = Number.isSafeInteger(settings.sourceAdmissionLimit) && settings.sourceAdmissionLimit >= 0
            && settings.perFileTimeoutMs >= 1000 && settings.perFileTimeoutMs <= 120000
            && settings.totalTimeoutMs >= settings.perFileTimeoutMs && settings.totalTimeoutMs <= 600000
            && settings.concurrency >= 1 && settings.concurrency <= 4 && modes.includes(settings.recoveryMode);
        if (!good) { settingsFailures.push({key, value: String(value), settings}); }
    }
}
record('settings-numeric-boundaries-64-cases', settingsFailures.length === 0, settingsFailures);
fs.writeFileSync(path.join(__dirname, 'adversarial-results.json'), JSON.stringify(results, null, 2));
for (const result of results) { console.log(`${result.pass ? 'PASS' : 'FAIL'} ${result.test}`); }
console.log(`${results.filter(result => !result.pass).length} review probes expose defects`);
