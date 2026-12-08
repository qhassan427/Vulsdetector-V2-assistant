'use strict';
/*
 * Root-cause probe: does the extension's OWN interprocedural lifetime
 * analyzer (which runs alongside Semgrep in every real scan, but was NOT
 * exercised by the earlier live_demo_driver.cjs, which only ran raw
 * semgrep) actually catch the same-function UAF / double-free patterns in
 * scratch/live_demo.c? If yes: does the sound judge then PROVE them?
 */
const fs = require('fs');
const path = require('path');
const root = path.resolve(__dirname, '..');
const { analyzeInterproceduralLifetime, buildFunctionSummaries, propagateFunctionSummaries } = require(path.join(root, 'out', 'functionSummaries.js'));
const { adjudicateAlert, extractEnclosingFunctionContext } = require(path.join(root, 'out', 'adjudication.js'));
const { buildVulnerabilityEvidenceContract } = require(path.join(root, 'out', 'evidenceContract.js'));

const demoFile = path.join(root, 'scratch', 'live_demo.c');
const source = fs.readFileSync(demoFile, 'utf8');

const { summaries, findings } = analyzeInterproceduralLifetime([{ file: demoFile, source }]);

console.log(`Function summaries built: ${summaries.length}`);
for (const s of summaries) {
    console.log(`  ${s.name}  incompleteReasons=${JSON.stringify(s.incompleteReasons)}  events=${s.events.length}`);
}

console.log(`\nanalyzeInterproceduralLifetime findings: ${findings.length}`);
for (const f of findings) {
    console.log(`  ${f.ruleId} @ ${path.basename(f.file)}:${f.startLine}  engine=${f.engine}  ${f.message}`);
}

const uaf = summaries.find(s => s.name === 'uaf_demo');
console.log(`\nRaw events for uaf_demo (the function with 6 events but 0 UAF findings):`);
for (const e of uaf.events) {
    console.log(`  line ${e.line}  kind=${e.kind}  subject=${e.subject}  expression=${e.expression || ''}  callee=${e.callee || ''}`);
}

if (!findings.length) {
    console.log('\nNo findings from the lifetime analyzer -> nothing for the judge to prove. Stopping here.');
    process.exit(0);
}

console.log('\nFeeding each finding through the real adjudicateAlert / buildVulnerabilityEvidenceContract...\n');
for (const f of findings) {
    const fc = extractEnclosingFunctionContext(source, f.startLine, f.endLine);
    const lines = source.split(/\r?\n/);
    const findingCode = lines.slice(f.startLine - 1, f.endLine).join('\n').trim();
    const alert = {
        engine: f.engine, ruleId: f.ruleId, cwe: f.cwe,
        file: f.file, startLine: f.startLine, endLine: f.endLine,
        message: f.message, code: fc.source, codeStartLine: fc.startLine, findingCode,
        pathNodes: f.pathNodes
    };
    const result = adjudicateAlert(alert);
    const contract = buildVulnerabilityEvidenceContract(alert);
    console.log(`${f.ruleId} @ line ${f.startLine}`);
    console.log(`  adjudicateAlert tier=${result.tier} score=${result.score.toFixed(3)}`);
    console.log(`  evidenceContract.outcome=${contract.outcome}`);
    console.log(`  summary: ${contract.summary}`);
    console.log('');
}
