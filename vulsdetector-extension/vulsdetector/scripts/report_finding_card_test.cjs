'use strict';
const assert = require('assert');
const { renderCardLayer1, renderCardLayers23 } = require('../out/report/client/findingCard.js');
const { summarizeEvidence } = require('../out/report/evidenceSummary.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

check('agreement distinguishes external scanners from built-in checks using source names', () => {
    const { summarizeEvidence } = require('../out/report/evidenceSummary.js');
    const input = { text: '4 independent engines corroborate the alert.', source: 'engine_agreement', effect: 'supports' };
    const mixed = summarizeEvidence({ ...input, analysisSources: ['semgrep', 'codeql', 'cppcheck', 'vulsdetector-lifetime', ' SEMGREP '] });
    assert.strictEqual(mixed.text, "3 scanners (Semgrep, CodeQL, Cppcheck) and VulsDetector's own memory check reported this alert.");
    assert.strictEqual(mixed.label, 'Analysis source agreement');
    assert.doesNotMatch(mixed.text, /4 scanners|independent/i);
    const external = summarizeEvidence({ ...input, analysisSources: ['codeql', 'semgrep', 'CODEQL'] });
    assert.strictEqual(external.text, '2 scanners (CodeQL, Semgrep) reported this alert.');
    const internal = summarizeEvidence({ ...input, analysisSources: ['vulsdetector-lifetime', 'vulsdetector-buffer-summary'] });
    assert.match(internal.text, /own memory check/);
    assert.match(internal.text, /buffer size check/);
    assert.doesNotMatch(internal.text, /scanner|independent/i);
    const unknown = summarizeEvidence({ ...input, analysisSources: ['constructor', 'toString'] });
    assert.match(unknown.text, /2 other analysis sources/);
    assert.doesNotMatch(unknown.text, /scanner|function Object/);
    const legacy = summarizeEvidence(input);
    assert.match(legacy.text, /4 analysis sources/);
    assert.doesNotMatch(legacy.text, /4 scanners|independent/i);
    const qualified = summarizeEvidence({ ...input, text: '4 independent engines corroborate the alert, but one is uncertain.', analysisSources: ['semgrep', 'cppcheck'] });
    assert.doesNotMatch(qualified.text, /2 scanners/);
});

check('finding details carry source provenance into rendered scanner agreement', () => {
    const { buildDetailModel } = require('../out/report/reportViewModel.js');
    const finding = { file: 'demo.cpp', startLine: 4, endLine: 4, cwe: 'CWE-416', ruleId: 'r', engine: 'semgrep',
        corroboratingEngines: ['semgrep', 'codeql', 'cppcheck', 'vulsdetector-lifetime'],
        evidenceLedger: [{ text: '4 analysis sources reported this alert.', source: 'engine_agreement', effect: 'supports' }] };
    const model = buildDetailModel(finding);
    assert.deepStrictEqual(model.analysisSources, ['semgrep', 'codeql', 'cppcheck', 'vulsdetector-lifetime']);
    const html = renderCardLayers23(model);
    assert.match(html, /3 scanners \(Semgrep, CodeQL, Cppcheck\)/);
    assert.match(html, /own memory check reported this alert/);
    assert.doesNotMatch(html, /4 scanners/);
    const legacy = buildDetailModel({ ...finding, corroboratingEngines: undefined });
    assert.strictEqual(legacy.analysisSources, undefined);
    assert.match(renderCardLayers23(legacy), /4 analysis sources reported this alert; their names were not recorded/);
    const hostile = buildDetailModel({ ...finding, corroboratingEngines: ['semgrep', '<script>evil</script>'] });
    const hostileHtml = renderCardLayers23(hostile);
    assert.doesNotMatch(hostileHtml, /<script>evil/);
    assert.match(hostileHtml, /&lt;script&gt;evil&lt;\/script&gt;/);
});

const row = { id: 'r1', file: 'lib/xwrap.c', startLine: 212, endLine: 212, functionName: 'xstrndup',
    cwe: 'CWE-787', ruleId: 'rules.write', engine: 'semgrep', status: 'proved-unsafe',
    headline: 'Writes up to 64 bytes into a 32-byte buffer.', priorityScore: 9, inChangedLines: false };

const detail = { id: 'r1', sourceCode: 'char b[32];', codeStartLine: 210,
    evidence: [{ text: 'buffer is 32 bytes', file: 'lib/xwrap.c', line: 210 }],
    technical: [{ key: 'outcome', value: 'violation-supported' }, { key: 'ruleId', value: 'rules.write' }] };

console.log('layer 1');
check('an undecided row shows its plain-language reason, not blank', () => {
    const undecidedRow = { ...row, status: 'undecided',
        undecidedReason: 'The code was read in full; the deciding value only exists at runtime.' };
    const html = renderCardLayer1(undecidedRow);
    assert.match(html, /card-why/);
    assert.match(html, /only exists at runtime/);
});
check('every unresolved row exposes review priority without implying exploit probability', () => {
    const html = renderCardLayer1({ ...row, status: 'undecided', priorityScore: 0.876 });
    assert.match(html, /pill-undecided">Code check unresolved<\/span>/);
    assert.match(html, />Review priority 88<\/span>/);
    assert.match(html, /Review priority 88/);
    assert.match(html, /not exploit probability/i);
    assert.doesNotMatch(html, /Risk 88/);
    assert.doesNotMatch(html, /Needs review/i);
});
check('escapes a hostile undecided reason', () => {
    const html = renderCardLayer1({ ...row, status: 'undecided', undecidedReason: '<script>y</script>' });
    assert.doesNotMatch(html, /<script>y/);
});
check('shows plain label, not the internal outcome string', () => {
    const html = renderCardLayer1(row);
    assert.match(html, /Violation supported/);
    assert.doesNotMatch(html, /violation-supported/);
});
check('shows location and headline', () => {
    const html = renderCardLayer1(row);
    assert.match(html, /lib\/xwrap\.c/);
    assert.match(html, /212/);
    assert.match(html, /32-byte buffer/);
});
check('escapes a hostile headline', () => {
    const html = renderCardLayer1({ ...row, headline: '<script>x</script>' });
    assert.doesNotMatch(html, /<script>x/);
});

console.log('layers 2 and 3');
check('layer 3 preserves the internal outcome verbatim', () => {
    const html = renderCardLayers23(detail);
    assert.match(html, /violation-supported/);
});
check('layer 2 links evidence to its source line', () => {
    const html = renderCardLayers23(detail);
    assert.match(html, /buffer is 32 bytes/);
    assert.match(html, /210/);
});
check('groups mixed ledger evidence and explains its limits in plain language', () => {
    const mixedDetail = {
        ...detail,
        evidence: [
            { text: 'items is released more than once', file: 'lib/items.c', line: 31, source: 'semantic', effect: 'supports', strength: 0.9, validator: 'double_free' },
            { text: 'no stale local null guard was established', file: 'lib/items.c', line: 31, source: 'semantic', effect: 'inconclusive', strength: 0.15, validator: 'pointer_guard' },
            { text: '3 independent engines corroborate the alert.', source: 'engine_agreement', effect: 'supports', strength: 0.7 },
            { text: 'Analyzer supplied a 2-node path.', source: 'analyzer_path', effect: 'supports', strength: 0.6 },
            { text: 'A narrow deterministic rule invariant increases review priority but does not prove likelihood.', source: 'policy', effect: 'priority_only', strength: 0.8 },
            { text: 'Finding is new relative to the previous workspace scan.', source: 'policy', effect: 'priority_only', strength: 0.75 }
        ],
        analyzerPath: { engine: 'codeql', steps: [
            { role: 'source', file: 'lib/items.c', startLine: 28 },
            { role: 'sink', file: 'lib/items.c', startLine: 31 }
        ] }
    };
    const html = renderCardLayers23(mixedDetail);
    const supportGroup = html.match(/<section[^>]*data-evidence-group="supporting"[\s\S]*?<\/section>/)?.[0] || '';
    const inconclusiveGroup = html.match(/<section[^>]*data-evidence-group="inconclusive"[\s\S]*?<\/section>/)?.[0] || '';
    const reviewGroup = html.match(/<section[^>]*data-evidence-group="review-context"[\s\S]*?<\/section>/)?.[0] || '';
    assert.match(html, /Why this alert was raised/);
    assert.match(supportGroup, /The code frees items more than once/);
    assert.match(supportGroup, /3 analysis sources reported this alert/);
    assert.match(supportGroup, /The analyzer traced 2 steps through the code; see path below/);
    assert.doesNotMatch(supportGroup, /null-check analysis|no null guard/i);
    assert.match(inconclusiveGroup, /A separate null-check analysis did not reach a conclusion here/);
    assert.doesNotMatch(inconclusiveGroup, /missing null guard|no null guard/i);
    assert.strictEqual(reviewGroup, '');
    const originalEntries = html.match(/<details class="evidence-ledger">[\s\S]*?<\/details>/)?.[0] || '';
    assert.match(originalEntries, /A narrow deterministic rule invariant increases review priority but does not prove likelihood/);
    assert.match(originalEntries, /Finding is new relative to the previous workspace scan/);
});
check('preserves the specific reason for an inconclusive pointer check', () => {
    const reason = 'the reported dereference of p occurs more than once, so the guarded occurrence may not be the reported one';
    const html = renderCardLayers23({ ...detail, evidence: [{
        text: reason, source: 'semantic', effect: 'inconclusive', strength: 0.2, validator: 'pointer_guard'
    }] });
    const inconclusiveGroup = html.match(/<section[^>]*data-evidence-group="inconclusive"[\s\S]*?<\/section>/)?.[0] || '';
    assert.ok(inconclusiveGroup.includes('A separate null-check analysis did not reach a conclusion here:'));
    assert.ok(inconclusiveGroup.includes(reason));
    assert.doesNotMatch(inconclusiveGroup, /The reported null check is missing/i);
    const staleGuardReason = 'no stale local null guard was established';
    const exactStaleHtml = renderCardLayers23({ ...detail, evidence: [{
        text: staleGuardReason, source: 'semantic', effect: 'inconclusive', validator: 'pointer_guard'
    }] });
    const exactStaleGroup = exactStaleHtml.match(/<section[^>]*data-evidence-group="inconclusive"[\s\S]*?<\/section>/)?.[0] || '';
    assert.match(exactStaleGroup, /A separate null-check analysis did not reach a conclusion here\./);
    const qualifiedStale = `${staleGuardReason} for this particular expression`;
    const qualifiedStaleHtml = renderCardLayers23({ ...detail, evidence: [{
        text: qualifiedStale, source: 'semantic', effect: 'inconclusive', validator: 'pointer_guard'
    }] });
    const qualifiedStaleGroup = qualifiedStaleHtml.match(/<section[^>]*data-evidence-group="inconclusive"[\s\S]*?<\/section>/)?.[0] || '';
    assert.ok(qualifiedStaleGroup.includes(`A separate null-check analysis did not reach a conclusion here: ${qualifiedStale}`));
});
check('labels all semantic validators in plain language and groups every semantic effect', () => {
    const semanticCases = [
        { validator: 'buffer', label: 'Buffer size', effect: 'supports', reason: 'constant copy length exceeds the proven source capacity', summary: 'The copy may read beyond the source buffer’s known capacity.' },
        { validator: 'buffer', label: 'Buffer size', effect: 'supports', reason: 'copy length exceeds the proven destination capacity', summary: 'The copy may write beyond the destination buffer’s known capacity.' },
        { validator: 'buffer', label: 'Buffer size', effect: 'refutes', reason: 'constant copy length fits within the proven compile-time source array', summary: 'This check found that the copy length fits within the known source array.' },
        { validator: 'buffer', label: 'Buffer size', effect: 'inconclusive', reason: 'buffer capacity or write extent could not be proven', summary: 'The analyzer could not establish the buffer size or how much data is written.' },
        { validator: 'string_termination', label: 'String ending', effect: 'supports', reason: 'the source literal fills or exceeds the destination limit, so strncpy does not append a terminator', summary: 'This copy may leave the destination text without the zero byte that marks its end.' },
        { validator: 'string_termination', label: 'String ending', effect: 'refutes', reason: 'the source literal is shorter than the destination limit, so strncpy pads with a terminator', summary: 'The source text is short enough for this call to add the zero byte that marks its end.' },
        { validator: 'string_termination', label: 'String ending', effect: 'inconclusive', reason: 'destination identity could not be proven', summary: 'The analyzer could not identify the destination buffer.' },
        { validator: 'guard_validity', label: 'Bounds check', effect: 'supports', reason: 'indexed memory write using index occurs without a preceding bounds guard', summary: 'A write using this index may happen without an earlier bounds check.' },
        { validator: 'guard_validity', label: 'Bounds check', effect: 'refutes', reason: 'memory access is protected by an active upper-bounds guard on index', summary: 'An earlier check limits the index used for this memory access.' },
        { validator: 'guard_validity', label: 'Bounds check', effect: 'inconclusive', reason: 'indexed write uses index, but the destination capacity is not locally provable', summary: 'The write uses an index, but the destination capacity is not known locally.' },
        { validator: 'pointer_guard', label: 'Null check', effect: 'supports', reason: 'items is dereferenced outside any active null guard block', summary: 'The analyzer found a read or write through this pointer without a check that it is not NULL.' },
        { validator: 'pointer_guard', label: 'Null check', effect: 'refutes', reason: 'items is safely guarded against null before dereference', summary: 'The analyzer found a check that this pointer is not NULL before reading or writing through it.' },
        { validator: 'pointer_guard', label: 'Null check', effect: 'inconclusive', reason: 'the reported dereference of pointer occurs more than once, so the guarded occurrence may not be the reported one', summary: 'A separate null-check analysis did not reach a conclusion here' },
        { validator: 'allocation_guard', label: 'Allocation size', effect: 'supports', reason: 'the allocation guard checked count, but count is reassigned before allocation', summary: 'The code checks count before reserving memory, but its value changes before the memory is reserved.' },
        { validator: 'allocation_guard', label: 'Allocation size', effect: 'refutes', reason: 'allocation multiplication uses sizeof(char), whose value is exactly one', summary: 'This check found that sizeof(char) has size 1, so it adds no larger multiplier.' },
        { validator: 'allocation_guard', label: 'Allocation size', effect: 'inconclusive', reason: 'allocation operand type was not locally established', summary: 'The analyzer could not establish the type used in the allocation size calculation.' },
        { validator: 'lifetime', label: 'Memory lifetime', effect: 'supports', reason: 'pointer is released more than once', summary: 'The code frees pointer more than once.' },
        { validator: 'lifetime', label: 'Memory lifetime', effect: 'supports', reason: 'pointer is dereferenced after release', summary: 'The code accesses pointer after it is released.' },
        { validator: 'lifetime', label: 'Memory lifetime', effect: 'supports', reason: 'pointer remains allocated on a local early-return path', summary: 'A local early-return path may leave pointer allocated.' },
        { validator: 'lifetime', label: 'Memory lifetime', effect: 'refutes', reason: 'items receives a fresh allocation before its later use and release', summary: 'This check found that the pointer receives new memory before it is used and freed again.' },
        { validator: 'lifetime', label: 'Memory lifetime', effect: 'inconclusive', reason: 'release operations for pointer occur in mutually exclusive control-flow branches', summary: 'The frees occur in branches that cannot both run, so this check did not establish a double free.' },
        { validator: 'command', label: 'Command input', effect: 'supports', reason: 'a non-literal value reaches a shell-interpreting process API without an evident strict allowlist', summary: 'The shell command uses a computed value; this check did not find a strict list of allowed values.' },
        { validator: 'command', label: 'Command input', effect: 'refutes', reason: 'shell sink receives a fixed string literal', summary: 'This check found that the shell command uses fixed text written in the code.' },
        { validator: 'command', label: 'Command input', effect: 'inconclusive', reason: 'a possible allowlist exists but shell invocation still requires path-sensitive review', summary: 'A possible list of allowed values exists; review which branches run before the shell command.' },
        { validator: 'path', label: 'File path', effect: 'supports', reason: 'externally influenced path reaches file access without evident canonical containment', summary: 'Input from outside the code affects the file path; this check did not find a check that keeps it inside the allowed folder.' },
        { validator: 'path', label: 'File path', effect: 'refutes', reason: 'the opened path safePath is the canonicalized one and a containment check rejects escapes before access', summary: 'This check found that the code resolves the file path and rejects paths outside the allowed folder before opening the file.' },
        { validator: 'path', label: 'File path', effect: 'inconclusive', reason: 'file access exists but external control was not established', summary: 'File access was found, but external control of the path was not established.' },
        { validator: 'generic', label: 'General code check', effect: 'inconclusive', reason: 'no specialized validator is available for this alert family', summary: 'No specialized code check is available for this alert type.' }
    ].map((item, index) => ({
        ...item,
        text: item.reason,
        source: 'semantic',
        strength: 0.5,
        file: `cases/${item.validator}-${item.effect}-${index}.c`,
        line: 300 + index
    }));
    const html = renderCardLayers23({ ...detail, evidence: semanticCases });
    const sectionFor = (id) => html.match(new RegExp(`<section[^>]*data-evidence-group="${id}"[\\s\\S]*?<\\/section>`))?.[0] || '';
    const sections = {
        supporting: sectionFor('supporting'),
        refuting: sectionFor('refuting'),
        inconclusive: sectionFor('inconclusive'),
        unavailable: sectionFor('unavailable')
    };
    const originalEntries = html.match(/<details class="evidence-ledger">[\s\S]*?<\/details>/)?.[0] || '';
    assert.match(html, /Evidence supporting this alert/);
    assert.match(html, /Evidence that may limit this alert/);
    assert.match(html, /Checks that did not reach a conclusion/);
    const groupForEffect = { supports: 'supporting', refutes: 'refuting', inconclusive: 'inconclusive' };
    for (const item of semanticCases) {
        const group = sections[item.validator === 'generic' ? 'unavailable' : groupForEffect[item.effect]];
        const renderedRows = group.match(/<li\b[^>]*>[\s\S]*?<\/li>/g) || [];
        const itemRow = renderedRows.find(candidate => candidate.includes(`${item.file}:${item.line}`)) || '';
        assert.ok(itemRow, `${item.validator}/${item.effect} must stay in its matching evidence group`);
        assert.ok(itemRow.includes(item.label), `${item.validator} must have a plain-language label`);
        assert.ok(itemRow.includes(item.summary), `${item.validator}/${item.effect} must show its expected plain-language summary`);
        assert.doesNotMatch(itemRow, /evidence-item-original|<summary>Original reason<\/summary>/, `${item.validator}/${item.effect} must show only the readable summary in its main row`);
        assert.ok(originalEntries.includes(item.reason), `${item.validator}/${item.effect} original reason must remain available`);
    }
    const qualified = semanticCases.flatMap((item, index) => [
        { ...item, text: `${item.reason}; however, this observation is conditional`, file: `qualified/${index}.c`, line: 600 + index },
        { ...item, text: `Not confirmed: ${item.reason}`, file: `negated/${index}.c`, line: 700 + index }
    ]);
    const qualifiedHtml = renderCardLayers23({ ...detail, evidence: qualified });
    const qualifiedSections = {
        supporting: qualifiedHtml.match(/<section[^>]*data-evidence-group="supporting"[\s\S]*?<\/section>/)?.[0] || '',
        refuting: qualifiedHtml.match(/<section[^>]*data-evidence-group="refuting"[\s\S]*?<\/section>/)?.[0] || '',
        inconclusive: qualifiedHtml.match(/<section[^>]*data-evidence-group="inconclusive"[\s\S]*?<\/section>/)?.[0] || ''
    };
    for (const item of qualified) {
        const group = qualifiedSections[groupForEffect[item.effect]];
        const itemRow = (group.match(/<li\b[^>]*>[\s\S]*?<\/li>/g) || [])
            .find(candidate => candidate.includes(`${item.file}:${item.line}`)) || '';
        assert.ok(itemRow, `${item.validator}/${item.effect} qualified reason must remain visible`);
        if (item.validator === 'pointer_guard' && item.effect === 'inconclusive') {
            assert.ok(itemRow.includes('A separate null-check analysis did not reach a conclusion here:'));
            assert.ok(itemRow.includes(item.text));
        } else if (item.validator === 'generic' && item.effect === 'inconclusive') {
            assert.ok(itemRow.includes('The general code check did not reach a conclusion.'));
        } else {
            assert.ok(!itemRow.includes(item.summary), `${item.validator}/${item.effect} qualified reason must not trigger the stronger special summary: ${itemRow}`);
        }
    }
});
check('handles every known effect and the lifetime alias without calling known classifications unknown', () => {
    const effects = ['supports', 'refutes', 'inconclusive', 'priority_only'];
    const validators = ['buffer', 'string_termination', 'guard_validity', 'pointer_guard', 'allocation_guard', 'lifetime', 'double_free', 'command', 'path', 'generic'];
    for (const source of ['semantic', 'scanner', 'analyzer_path', 'engine_agreement', 'policy']) {
        for (const validator of source === 'semantic' ? validators : ['']) {
            for (const effect of effects) {
                const result = summarizeEvidence({ source, validator, effect, text: 'A reason that needs review.' });
                assert.doesNotMatch(result.text, /unrecognized|not recognized|does not recognize/, `${source}/${validator}/${effect}`);
                assert.ok(result.text.length > 15, `${source}/${validator}/${effect} must have a useful summary`);
            }
        }
    }
    for (const effect of [...effects, 'future_effect']) {
        const input = { source: 'semantic', effect, text: 'items receives a fresh allocation before its later use and release' };
        assert.deepStrictEqual(summarizeEvidence({ ...input, validator: 'double_free' }), summarizeEvidence({ ...input, validator: 'lifetime' }));
    }
});
check('dynamic reason templates reject prose qualifications and retain exact originals beside neutral summaries', () => {
    const cases = [
        { validator: 'lifetime', effect: 'supports', text: 'It is unclear whether items is released more than once', forbidden: /The code frees/ },
        { validator: 'lifetime', effect: 'supports', text: 'Not confirmed: items is dereferenced after release', forbidden: /The code accesses/ },
        { validator: 'lifetime', effect: 'supports', text: 'It is unclear whether items remains allocated on a local early-return path', forbidden: /may leave/ },
        { validator: 'guard_validity', effect: 'refutes', text: 'memory access is protected by an active upper-bounds guard on index only if the value stays unchanged', forbidden: /An earlier check limits/ },
        { validator: 'guard_validity', effect: 'supports', text: 'indexed memory write using an unknown index occurs without a preceding bounds guard', forbidden: /A write using this index/ },
        { validator: 'allocation_guard', effect: 'supports', text: 'the allocation guard checked an unknown count, but an unknown count is reassigned before allocation', forbidden: /before reserving memory/ },
        { validator: 'path', effect: 'refutes', text: 'the opened path possibly safePath is the canonicalized one and a containment check rejects escapes before access', forbidden: /resolves the file path/ }
    ];
    for (const entry of cases) {
        const input = { source: 'semantic', ...entry };
        assert.doesNotMatch(summarizeEvidence(input).text, entry.forbidden);
        const html = renderCardLayers23({ ...detail, evidence: [input] });
        const originalEntries = html.match(/<details class="evidence-ledger">[\s\S]*?<\/details>/)?.[0] || '';
        assert.ok(originalEntries.includes(entry.text));
    }
});
check('uses the destination-copy wording emitted by the analyzer', () => {
    assert.match(summarizeEvidence({ source: 'semantic', validator: 'buffer', effect: 'refutes',
        text: 'constant copy length fits within the proven destination capacity' }).text, /copy fits within the known destination capacity/);
});
check('uses readable summaries for scanner, path, engine-agreement, and policy evidence', () => {
    const sourceCases = [
        { text: 'Scanner alert has no additional local supporting or refuting evidence.', source: 'scanner', effect: 'inconclusive', file: 'cases/scanner.c', line: 401 },
        { text: 'Analyzer supplied a 2-node path.', source: 'analyzer_path', effect: 'supports', file: 'cases/path.c', line: 402 },
        { text: '3 independent engines corroborate the alert.', source: 'engine_agreement', effect: 'supports', file: 'cases/agreement.c', line: 403 },
        { text: 'A narrow deterministic rule invariant increases review priority but does not prove likelihood.', source: 'policy', effect: 'priority_only', file: 'cases/priority.c', line: 404 },
        { text: 'Finding is new relative to the previous workspace scan.', source: 'policy', effect: 'priority_only', file: 'cases/history.c', line: 405 }
    ];
    const html = renderCardLayers23({
        ...detail,
        evidence: sourceCases,
        analyzerPath: { engine: 'codeql', steps: [
            { role: 'source', file: 'cases/path.c', startLine: 400 },
            { role: 'sink', file: 'cases/path.c', startLine: 402 }
        ] }
    });
    const supporting = html.match(/<section[^>]*data-evidence-group="supporting"[\s\S]*?<\/section>/)?.[0] || '';
    const inconclusive = html.match(/<section[^>]*data-evidence-group="inconclusive"[\s\S]*?<\/section>/)?.[0] || '';
    const reviewContext = html.match(/<section[^>]*data-evidence-group="review-context"[\s\S]*?<\/section>/)?.[0] || '';
    const originalEntries = html.match(/<details class="evidence-ledger">[\s\S]*?<\/details>/)?.[0] || '';
    assert.match(inconclusive, /The scanner reported this alert, but local analysis added no evidence either way/);
    assert.match(supporting, /The analyzer traced 2 steps through the code; see path below/);
    assert.match(supporting, /3 analysis sources reported this alert/);
    assert.ok(supporting.indexOf('3 analysis sources reported this alert') < supporting.indexOf('The analyzer traced 2 steps'), 'supporting entries should retain the source-priority order');
    assert.ok(originalEntries.indexOf('Analyzer supplied a 2-node path.') < originalEntries.indexOf('3 independent engines corroborate the alert.'), 'the original ledger should retain input order');
    assert.strictEqual(reviewContext, '');
    for (const item of sourceCases) {
        assert.ok(originalEntries.includes(item.text), `${item.source} original reason must remain available`);
    }
    const withoutPathSection = renderCardLayers23({
        ...detail,
        analyzerPath: undefined,
        evidence: [sourceCases[1]]
    });
    const withoutPathGroup = withoutPathSection.match(/<section[^>]*data-evidence-group="supporting"[\s\S]*?<\/section>/)?.[0] || '';
    assert.match(withoutPathGroup, /The analyzer traced 2 steps through the code/);
    assert.doesNotMatch(withoutPathGroup, /see path below/i);
});
check('qualified source reasons use neutral summaries and keep path links honest', () => {
    const qualifiedSources = [
        { text: '3 independent engines corroborate the alert, but one result is uncertain.', source: 'engine_agreement', effect: 'supports' },
        { text: 'Analyzer supplied a 2-node path, although the trace is incomplete.', source: 'analyzer_path', effect: 'supports' },
        { text: 'A narrow deterministic rule invariant increases review priority but does not prove likelihood, though this match is conditional.', source: 'policy', effect: 'priority_only' },
        { text: 'Finding is new relative to the previous workspace scan, if the baseline is current.', source: 'policy', effect: 'priority_only' },
        { text: 'Scanner alert has no additional local supporting or refuting evidence, but this result is conditional.', source: 'scanner', effect: 'inconclusive' }
    ];
    const html = renderCardLayers23({ ...detail, analyzerPath: undefined, evidence: qualifiedSources });
    const supporting = html.match(/<section[^>]*data-evidence-group="supporting"[\s\S]*?<\/section>/)?.[0] || '';
    const inconclusive = html.match(/<section[^>]*data-evidence-group="inconclusive"[\s\S]*?<\/section>/)?.[0] || '';
    const review = html.match(/<section[^>]*data-evidence-group="review-context"[\s\S]*?<\/section>/)?.[0] || '';
    assert.match(supporting, /supporting sources are unclear/);
    assert.doesNotMatch(supporting, /3 scanners reported this alert/);
    assert.match(supporting, /The analyzer recorded a path through the code: Analyzer supplied a 2-node path, although the trace is incomplete\./);
    assert.doesNotMatch(supporting, /see path below/i);
    assert.match(inconclusive, /scanner report did not establish a local evidence effect/);
    assert.strictEqual(review, '');
    const originalEntries = html.match(/<details class="evidence-ledger">[\s\S]*?<\/details>/)?.[0] || '';
    for (const item of qualifiedSources) { assert.ok(originalEntries.includes(item.text)); }
    assert.doesNotMatch(review, /specific code pattern matched|absent from the previous scan/i);
});
check('keeps unknown validator, source, and effect entries visible with a fallback', () => {
    const unknownEvidence = [
        { text: 'A future semantic check found an unfamiliar condition.', source: 'semantic', effect: 'supports', validator: 'future_validator', file: 'cases/unknown-validator.c', line: 501 },
        { text: 'A future evidence source reported an issue.', source: 'future_source', effect: 'refutes', validator: 'buffer', file: 'cases/unknown-source.c', line: 502 },
        { text: 'An unfamiliar effect entry remains available.', source: 'semantic', effect: 'pending_review', validator: 'generic', file: 'cases/unknown-effect.c', line: 503 },
        { text: 'A prototype-named source remains unclassified.', source: 'toString', effect: 'supports', validator: 'buffer', file: 'cases/prototype-source.c', line: 504 },
        { text: 'A prototype-named check remains unclassified.', source: 'semantic', effect: 'supports', validator: 'constructor', file: 'cases/prototype-validator.c', line: 505 },
        { text: 'Agreement effect is from a future version.', source: 'engine_agreement', effect: 'future_effect', file: 'cases/unknown-agreement-effect.c', line: 506 }
    ];
    const html = renderCardLayers23({ ...detail, evidence: unknownEvidence });
    const supporting = html.match(/<section[^>]*data-evidence-group="supporting"[\s\S]*?<\/section>/)?.[0] || '';
    const refuting = html.match(/<section[^>]*data-evidence-group="refuting"[\s\S]*?<\/section>/)?.[0] || '';
    const other = html.match(/<section[^>]*data-evidence-group="other"[\s\S]*?<\/section>/)?.[0] || '';
    const originalEntries = html.match(/<details class="evidence-ledger">[\s\S]*?<\/details>/)?.[0] || '';
    assert.ok(supporting.includes('cases/unknown-validator.c:501'));
    assert.match(supporting, /Unrecognized check type/i);
    assert.match(supporting, /This code check type is not recognized: A future semantic check found an unfamiliar condition/);
    assert.match(supporting, /Classification unavailable/);
    assert.match(supporting, /Evidence classification is unavailable: A prototype-named source remains unclassified/);
    assert.match(supporting, /A prototype-named check remains unclassified/);
    assert.ok(refuting.includes('cases/unknown-source.c:502'));
    assert.match(refuting, /Classification unavailable|Evidence source not recorded/i);
    assert.match(other, /Other evidence/);
    assert.ok(other.includes('cases/unknown-effect.c:503'));
    assert.match(other, /General code check has an effect this view does not recognize: An unfamiliar effect entry remains available/);
    assert.match(other, /Analysis source agreement was recorded, but its effect is unrecognized: Agreement effect is from a future version/);
    for (const item of unknownEvidence) {
        assert.ok(other.includes(item.text) || supporting.includes(item.text) || refuting.includes(item.text), `${item.file} summary must remain visible`);
        assert.ok(originalEntries.includes(item.text));
    }
    assert.ok(originalEntries.includes('future_validator'));
    assert.ok(originalEntries.includes('future_source'));
    assert.ok(originalEntries.includes('pending_review'));
});
check('retains verbatim ledger metadata and safely renders legacy hostile evidence', () => {
    const hostile = {
        ...detail,
        evidence: [{
            text: '<img src=x onerror=alert(1)>', file: '<script>bad</script>.c', line: 7,
            source: '<svg onload=alert(2)>', effect: 'unknown', strength: '<b>high</b>', validator: '<script>validator</script>'
        }, { text: 'Legacy evidence with no classification.' }]
    };
    const html = renderCardLayers23(hostile);
    assert.match(html, /Other evidence|classification unavailable/i);
    assert.match(html, /Legacy evidence with no classification\./);
    assert.match(html, /Original evidence entries/);
    assert.match(html, /&lt;img src=x onerror=alert\(1\)&gt;/);
    assert.match(html, /&lt;script&gt;bad&lt;\/script&gt;\.c/);
    assert.match(html, /&lt;svg onload=alert\(2\)&gt;/);
    assert.match(html, /&lt;b&gt;high&lt;\/b&gt;/);
    assert.match(html, /&lt;script&gt;validator&lt;\/script&gt;/);
    assert.doesNotMatch(html, /<img src=x|<script>bad|<svg onload=|<script>validator/);
    const other = html.match(/<section[^>]*data-evidence-group="other"[\s\S]*?<\/section>/)?.[0] || '';
    const hostileRow = (other.match(/<li\b[^>]*>[\s\S]*?<\/li>/g) || [])
        .find(candidate => candidate.includes('&lt;script&gt;bad&lt;\/script&gt;.c')) || '';
    assert.ok(hostileRow.includes('&lt;img src=x onerror=alert(1)&gt;'), 'summary is escaped in its evidence row');
    const originalEntries = html.match(/<details class="evidence-ledger">[\s\S]*?<\/details>/)?.[0] || '';
    assert.match(originalEntries, /<span class="tk">Original text:<\/span> &lt;img src=x onerror=alert\(1\)&gt;/, 'exact original reason remains escaped in technical details');
});
check('both layers are present so detail is at most two clicks away', () => {
    const html = renderCardLayers23(detail);
    assert.match(html, /data-layer="2"/);
    assert.match(html, /data-layer="3"/);
});
console.log('analyzer path');
const pathDetail = { ...detail, analyzerPath: { engine: 'codeql', steps: [
    { role: 'source', file: 'main.c', startLine: 40, message: 'user data enters at recv()' },
    { role: 'step', file: 'main.c', startLine: 55, message: 'flows through parse()' },
    { role: 'sink', file: 'io.c', startLine: 70, message: 'reaches memcpy' }
] } };
check('renders the path as an ordered source-to-sink list with locations', () => {
    const html = renderCardLayers23(pathDetail);
    assert.match(html, /Analyzer path/);
    assert.match(html, /source/);
    assert.match(html, /sink/);
    assert.match(html, /main\.c:40/);
    assert.match(html, /io\.c:70/);
});
check('escapes a hostile node message and a hostile node path', () => {
    const nasty = { ...detail, analyzerPath: { engine: 'codeql', steps: [
        { role: 'source', file: 'a.c', startLine: 1, message: '<img src=x onerror=alert(1)>' },
        { role: 'sink', file: '<img src=y onerror=alert(2)>', startLine: 2 }
    ] } };
    const html = renderCardLayers23(nasty);
    assert.doesNotMatch(html, /<img src=x/);
    assert.doesNotMatch(html, /<img src=y/);
    assert.match(html, /&lt;img/);
});
check('no analyzer-path section when the detail has none', () => {
    const html = renderCardLayers23(detail);
    assert.doesNotMatch(html, /Analyzer path/);
    assert.doesNotMatch(html, /analyzer-path/);
});

console.log('actions and explanations');
check('card layer 2/3 renders Explain & fix button by default', () => {
    const html = renderCardLayers23(detail);
    assert.match(html, /btn-explain/);
    assert.match(html, /Explain &amp; fix/);
    assert.match(html, /data-action="explain"/);
});
check('card layer 2/3 renders explanation summary and error when explainer fails', () => {
    const errorDetail = { ...detail, explanation: { summary: 'Attempting fix...', error: 'Provider quota exceeded', canApply: false } };
    const html = renderCardLayers23(errorDetail);
    assert.match(html, /explanation-error/);
    assert.match(html, /Provider quota exceeded/);
});
check('card layer 2/3 renders disabled apply button and reason when fix is unverified', () => {
    const unverifiedDetail = { ...detail, explanation: { summary: 'Suggested patch', remediation: 'x = 1;', canApply: false, applyDisabledReason: 'Fix did not pass verification.' } };
    const html = renderCardLayers23(unverifiedDetail);
    assert.match(html, /disabled/);
    assert.match(html, /Fix did not pass verification/);
    assert.match(html, /remediation-code/);
});
check('a pending CodeQL suggestion offers verification but keeps Apply disabled', () => {
    const html = renderCardLayers23({ ...detail, explanation: {
        summary: 'Use before delete.', remediation: 'int result = *value; delete value; return result;',
        canVerify: true, canApply: false, applyDisabledReason: 'Verification has not run.'
    } });
    assert.match(html, /data-action="verify"/);
    assert.match(html, /Verify fix with CodeQL/);
    assert.match(html, /Fix not ready to apply/);
    assert.doesNotMatch(html, /data-action="apply"/);
});
check('CodeQL verification progress is labelled as verification, not generation', () => {
    const html = renderCardLayers23({ ...detail, explanation: {
        summary: 'Use before delete.', remediation: 'int result = *value; delete value; return result;',
        error: 'Verifying suggested fix with CodeQL...', verificationPending: true, canApply: false
    } });
    assert.match(html, /Verifying with CodeQL/);
    assert.doesNotMatch(html, /Generating\.\.\./);
    assert.doesNotMatch(html, /data-action="verify"/);
});
check('card shows a completed CodeQL failure reason and leaves verification retryable', () => {
    const html = renderCardLayers23({ ...detail, explanation: {
        summary: 'Use before delete.', remediation: 'int result = *value; delete value; return result;',
        canVerify: true, canApply: false, canRegenerateSuggestion: true, verificationStatus: 'warning',
        verificationMessage: 'CodeQL verification failed: original alert remains.'
    } });
    assert.match(html, /explanation-verification-warning/);
    assert.match(html, /original alert remains/);
    assert.match(html, /data-action="verify"/);
    assert.match(html, /data-action="explain"/);
    assert.match(html, /Regenerate suggestion/);
    assert.match(html, /Fix not ready to apply/);
    assert.doesNotMatch(html, /data-action="apply"/);
});
check('card hides suggestion regeneration while verification is pending or proof passed', () => {
    const remediation = 'int result = *value; delete value; return result;';
    const pending = renderCardLayers23({ ...detail, explanation: {
        remediation, canVerify: false, canApply: false, verificationPending: true
    } });
    assert.doesNotMatch(pending, /Regenerate suggestion/);
    const passed = renderCardLayers23({ ...detail, explanation: {
        remediation, canApply: true, verificationStatus: 'passed',
        verificationMessage: 'Fix verification passed.'
    } });
    assert.doesNotMatch(passed, /Regenerate suggestion/);
});
check('card shows success only alongside an enabled certified Apply action', () => {
    const html = renderCardLayers23({ ...detail, explanation: {
        summary: 'Use before delete.', remediation: 'int result = *value; delete value; return result;',
        canApply: true, verificationStatus: 'passed',
        verificationMessage: 'Fix verification passed. The certified patch is ready to apply.'
    } });
    assert.match(html, /explanation-verification-passed/);
    assert.match(html, /Fix verification passed/);
    assert.match(html, /data-action="apply"/);
});
check('card layer 2/3 renders enabled apply and preview buttons with cert digest when verified', () => {
    const verifiedDetail = { ...detail, explanation: { summary: 'Verified patch', remediation: 'x = 1;', canApply: true, certificateDigest: 'abcdef1234567890', explainedBy: 'ollama' } };
    const html = renderCardLayers23(verifiedDetail);
    assert.match(html, /Apply verified fix/);
    assert.match(html, /data-action="apply"/);
    assert.match(html, /Preview diff/);
    assert.match(html, /data-action="preview"/);
    assert.match(html, /abcdef123456/);
    assert.match(html, /Explained by: ollama/);
});
check('card layer 2/3 renders Explain & fix button when explanation has prompt text but no remediation', () => {
    const promptDetail = { ...detail, explanation: { summary: '', error: 'Select Explain to request an evidence-grounded explanation and optional verified fix.', canApply: false } };
    const html = renderCardLayers23(promptDetail);
    assert.match(html, /btn-explain/);
    assert.match(html, /Explain &amp; fix/);
    assert.match(html, /data-action="explain"/);
});
check('card layer 2/3 renders disabled Generating... button while explanation is in progress', () => {
    const generatingDetail = { ...detail, explanation: { summary: '', error: 'Generating explanation and verifying any suggested fix...', canApply: false } };
    const html = renderCardLayers23(generatingDetail);
    assert.match(html, /btn-explain/);
    assert.match(html, /Generating\.\.\./);
    assert.match(html, /disabled/);
});

check('card-where renders as clickable preview target with file and line', () => {
    const html = renderCardLayer1(row);
    assert.match(html, /class="card-where clickable"/);
    assert.match(html, /data-action="preview"/);
    assert.match(html, /data-file="lib\/xwrap\.c"/);
    assert.match(html, /data-line="212"/);
});
check('card layer 2/3 renders Open in editor button when no remediation exists', () => {
    const html = renderCardLayers23(detail);
    assert.match(html, /Open in editor/);
    assert.match(html, /data-action="preview"/);
    assert.match(html, /data-id="r1"/);
});
check('card layer 2/3 renders condition question, verdict, and observed context', () => {
    const conditionDetail = {
        ...detail,
        condition: {
            premise: 'Is length checked before write?',
            ifTrue: 'bounded-safety-evidenced',
            observed: 'len is passed via argv[1]'
        }
    };
    const html = renderCardLayers23(conditionDetail);
    assert.match(html, /card-condition/);
    assert.match(html, /One question away/);
    assert.match(html, /Pending question:/);
    assert.match(html, /Is length checked before write\?/);
    assert.match(html, /Safety supported/);
    assert.match(html, /len is passed via argv\[1\]/);
});
check('card layer 2/3 renders deep CodeQL button when eligible', () => {
    const deepDetail = { ...detail, deepAnalyze: { eligible: true } };
    const html = renderCardLayers23(deepDetail);
    assert.match(html, /btn-deep/);
    assert.match(html, /Run deep CodeQL/);
    assert.match(html, /data-action="deepAnalyze"/);
    assert.doesNotMatch(html, /disabled/);
});
check('card layer 2/3 renders deep CodeQL disabled button when running', () => {
    const deepRunning = { ...detail, deepAnalyze: { eligible: true, status: 'running' } };
    const html = renderCardLayers23(deepRunning);
    assert.match(html, /btn-deep/);
    assert.match(html, /Running CodeQL\.\.\./);
    assert.match(html, /disabled/);
});
check('card layer 2/3 renders deep CodeQL disabled when not eligible', () => {
    const deepIneligible = { ...detail, deepAnalyze: { eligible: false, disabledReason: 'Not eligible' } };
    const html = renderCardLayers23(deepIneligible);
    assert.match(html, /btn-deep/);
    assert.match(html, /CodeQL not eligible/);
    assert.match(html, /disabled/);
});
check('renders path-loc as clickable preview target with file and line', () => {
    const html = renderCardLayers23(pathDetail);
    assert.match(html, /class="path-loc clickable"/);
    assert.match(html, /data-action="preview"/);
    assert.match(html, /data-file="main\.c"/);
    assert.match(html, /data-line="40"/);
});

check('card renders scanner-specific verify button label for Semgrep and Cppcheck', () => {
    const semgrepDetail = {
        ...detail,
        explanation: {
            summary: 'Semgrep alert',
            remediation: 'corrected_semgrep();',
            canVerify: true,
            verifyLabel: 'Verify fix with Semgrep',
            canApply: false,
            applyDisabledReason: 'Fix did not pass verification.'
        }
    };
    const htmlSemgrep = renderCardLayers23(semgrepDetail);
    assert.match(htmlSemgrep, /Verify fix with Semgrep/);
    assert.match(htmlSemgrep, /<span class="apply-disabled-reason">Fix did not pass verification\.<\/span>/);

    const cppcheckDetail = {
        ...detail,
        explanation: {
            summary: 'Cppcheck alert',
            remediation: 'corrected_cppcheck();',
            canVerify: true,
            verifyLabel: 'Verify fix with Cppcheck',
            canApply: false,
            applyDisabledReason: 'Originating Cppcheck verification required.'
        }
    };
    const htmlCppcheck = renderCardLayers23(cppcheckDetail);
    assert.match(htmlCppcheck, /Verify fix with Cppcheck/);
    assert.match(htmlCppcheck, /<span class="apply-disabled-reason">Originating Cppcheck verification required\.<\/span>/);
});

check('renders V2 assessments and keeps no-fix actions available without fix controls', () => {
    const { buildDetailModel } = require('../out/report/reportViewModel.js');
    const v2Finding = (verdict, extra = {}) => buildDetailModel({
        file: 'assessment.c', startLine: 7, endLine: 7, cwe: 'CWE-416', ruleId: 'v2', engine: 'semgrep',
        explanation: {
            schema_version: 2,
            verdict,
            explanation: 'Assessment summary.',
            evidence: [{ file: 'assessment.c', startLine: 2, endLine: 3, claim: '<b>Model evidence</b>' }],
            missing_context: ['<script>caller()</script>'],
            no_fix_reason: '<img src=x onerror="alert(1)">',
            validation_warnings: ['<svg onload="alert(2)">'],
            explanationSource: 'cache',
            ...extra
        }
    });
    const cases = [
        ['false_positive', 'Model considers this alert safe'],
        ['uncertain', 'Model is uncertain'],
        ['supported', 'Model supports this finding']
    ];
    for (const [verdict, label] of cases) {
        const html = renderCardLayers23(v2Finding(verdict));
        assert.ok(html.includes(label), `${verdict} label should render`);
        assert.match(html, /Model assessment/);
        assert.match(html, /Advisory assessment/);
        assert.match(html, /<button[^>]*data-action="explain"[^>]*>Reassess<\/button>/);
        assert.match(html, /data-action="preview"[^>]*>Open in editor<\/button>/);
        assert.doesNotMatch(html, /data-action="verify"|data-action="apply"|Preview diff|Fix not ready to apply|Fix verification failed|Verifying with CodeQL|Cert:/);
        assert.match(html, /&lt;img src=x onerror=&quot;alert\(1\)&quot;&gt;/);
        assert.match(html, /&lt;script&gt;caller\(\)&lt;\/script&gt;/);
        assert.match(html, /&lt;svg onload=&quot;alert\(2\)&quot;&gt;/);
        assert.match(html, /&lt;b&gt;Model evidence&lt;\/b&gt;/);
        assert.doesNotMatch(html, /<img src=x|<script>caller|<svg onload|<b>Model evidence/);
        assert.match(html, /Cached explanation/);
    }
});

check('expanded card layers 2/3 renders original raw vs recovered mode and named configuration', () => {
    const rawDetail = {
        ...detail,
        analysisProvenance: {
            sourceMode: 'raw',
            configurationId: 'debug-config',
            mapping: 'exact'
        }
    };
    const rawHtml = renderCardLayers23(rawDetail);
    assert.match(rawHtml, /Original raw source/);
    assert.match(rawHtml, /Configuration: <code>debug-config<\/code>/);
    assert.match(rawHtml, /Mapping: <code>exact<\/code>/);
    assert.doesNotMatch(rawHtml, /Recovered analysis read additional code/);

    const recDetail = {
        ...detail,
        analysisProvenance: {
            sourceMode: 'c-identifier-rewrite',
            configurationId: 'opt-config',
            mapping: 'unavailable'
        }
    };
    const recHtml = renderCardLayers23(recDetail);
    assert.match(recHtml, /Recovered \(c-identifier-rewrite\)/);
    assert.match(recHtml, /Configuration: <code>opt-config<\/code>/);
    assert.match(recHtml, /Mapping: <code>unavailable<\/code>/);
    assert.match(recHtml, /Recovered analysis read additional code; it does not imply all configurations or checks succeeded/);
});

console.log(`\n${passed} passed`);
