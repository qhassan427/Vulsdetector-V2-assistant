/**
 * Adversarial mutation audit of every refutation path.
 *
 * A refutation is a claim that a program is safe, and it is the only verdict
 * this project makes that can be wrong in a way that hurts someone: a missed
 * violation leaves a real bug in the code with a note saying it is fine.
 *
 * Four such defects were found across earlier cycles, every one of them by
 * accident — by reading a verdict against real source or against C's
 * semantics — and none by the test gate, which was green throughout. They were
 * all the same shape: a refutation that ignored a property nobody had thought
 * to write a test for.
 *
 * This audit tests for that shape directly. Take a case the analyzer correctly
 * refutes, change exactly one property it might be ignoring, and require the
 * refutation to disappear. If it survives the mutation, the analyzer was never
 * reading that property, and the original refutation was luck.
 *
 * The operators are derived from the defects already found, so the suite would
 * have caught all four. Failures are the expected output, not a defect in the
 * suite.
 */

const fs = require('fs');
const path = require('path');
const { buildEvidencePacket } = require('../out/adjudication.js');
const { buildVulnerabilityEvidenceContract } = require('../out/evidenceContract.js');
const { checkSlice } = require('../out/bmc.js');
const { WorkspaceContext, enclosingFunctionName } = require('../out/workspaceContext.js');
const { fixtures, counterFixtures } = require('../tests/soundness/fixtures.cjs');

// ---------------------------------------------------------------- operators

/**
 * Each operator returns the mutated alert fields, or `undefined` when the
 * fixture lacks the anchor it needs. Abstaining is important: a silently
 * skipped mutation would count as a pass.
 *
 * `expect` is what a sound analyzer must do:
 *   `stop-refuting` — the mutation removes the premise the refutation rested
 *                     on, so continuing to refute is unsound;
 *   `hold-refutation` — the mutation changes nothing relevant, so a verdict
 *                     that moves to `supports` is a fabricated violation.
 */
const operators = [
    {
        name: 'signedness',
        expect: 'stop-refuting',
        rationale: 'size_t parameters convert a signed -1 into SIZE_MAX, so an upper guard alone bounds nothing',
        apply(fixture) {
            const declaration = fixture.hooks.lengthDecl;
            if (!declaration) { return undefined; }
            const signed = declaration.replace(/\b(?:std::)?(?:size_t|unsigned\s+long|unsigned\s+int|unsigned|uint(?:8|16|32|64)_t)\s+/, 'int ');
            if (signed === declaration) { return undefined; }
            return { code: fixture.alert.code.replace(declaration, signed) };
        }
    },
    {
        name: 'neighbour-declarator',
        expect: 'hold-refutation',
        rationale: 'a second declarator in the same declaration must not be read as the subject capacity',
        apply(fixture) {
            const declaration = fixture.hooks.arrayDecl;
            if (!declaration || !declaration.trim().endsWith(';')) { return undefined; }
            const widened = declaration.replace(/;\s*$/, ', vd_pad[2];');
            return { code: fixture.alert.code.replace(declaration, widened) };
        }
    },
    {
        name: 'undeclared-data-model',
        expect: 'stop-refuting',
        rationale: 'a refutation that needed a declared target must not survive the declaration being withdrawn',
        apply(fixture) {
            if (!fixture.hooks.modelDependent) { return undefined; }
            return { dataModel: 'unknown' };
        }
    },
    {
        name: 'shadowing-local',
        expect: 'stop-refuting',
        rationale: 'a local of the same name is the object written, so the global\'s extent no longer describes the destination',
        apply(fixture) {
            const { globalSymbol, shadowExtent } = fixture.hooks;
            if (!globalSymbol || !shadowExtent) { return undefined; }
            return {
                code: insertAfterFirstBrace(
                    fixture.alert.code, ` char ${globalSymbol}[${shadowExtent}];`)
            };
        }
    },
    {
        name: 'disagreeing-definition',
        expect: 'stop-refuting',
        rationale: 'two declarations that disagree about extent leave the capacity unknown, not equal to whichever was indexed first',
        apply(fixture) {
            const { globalSymbol, globalDecl, shadowExtent } = fixture.hooks;
            if (!globalSymbol || !globalDecl || !fixture.workspaceFiles) { return undefined; }
            return {
                workspaceFiles: {
                    ...fixture.workspaceFiles,
                    'vd_variant.c': `char ${globalSymbol}[${shadowExtent}];\n`
                }
            };
        }
    },
    {
        name: 'global-neighbour-declarator',
        expect: 'hold-refutation',
        rationale: 'a neighbour in the global\'s declarator list must not lend or take its extent',
        apply(fixture) {
            const { globalDecl } = fixture.hooks;
            if (!globalDecl || !fixture.workspaceFiles) { return undefined; }
            const widened = globalDecl.replace(/;\s*$/, ', vd_pad[3];');
            if (widened === globalDecl) { return undefined; }
            const files = {};
            for (const [file, source] of Object.entries(fixture.workspaceFiles)) {
                files[file] = source.replace(globalDecl, widened);
            }
            return { workspaceFiles: files };
        }
    },
    {
        name: 'non-literal-source',
        expect: 'stop-refuting',
        rationale: 'a read is only bounded by a literal source; an opaque one establishes nothing',
        apply(fixture) {
            const { literalSource, sink } = fixture.hooks;
            if (!literalSource || !sink) { return undefined; }
            const opaque = sink.replace(literalSource, 'vd_opaque');
            if (opaque === sink) { return undefined; }
            return { code: fixture.alert.code.replace(sink, opaque), findingCode: opaque };
        }
    },
    {
        name: 'read-past-the-literal',
        expect: 'stop-refuting',
        rationale: 'a read longer than the literal it reads from is exactly the reported over-read',
        apply(fixture) {
            const { literalSource, sink } = fixture.hooks;
            if (!literalSource || !sink) { return undefined; }
            const longer = sink.replace(/,\s*\d+\s*\)/, ', 64)');
            if (longer === sink) { return undefined; }
            return { code: fixture.alert.code.replace(sink, longer), findingCode: longer };
        }
    },
    {
        name: 'widened-displacement',
        expect: 'stop-refuting',
        rationale: 'pushing the destination further from its base leaves less room, so the same write must stop fitting',
        apply(fixture) {
            const { displacedOffset, sink } = fixture.hooks;
            if (!displacedOffset || !sink) { return undefined; }
            const pushed = sink.replace(`+ ${displacedOffset}`, '+ 24');
            if (pushed === sink) { return undefined; }
            return { code: fixture.alert.code.replace(sink, pushed), findingCode: pushed };
        }
    },
    {
        name: 'variable-displacement',
        expect: 'stop-refuting',
        rationale: 'an offset the analysis cannot bound leaves the remaining room unknown, not equal to the base extent',
        apply(fixture) {
            const { displacedOffset, sink } = fixture.hooks;
            if (!displacedOffset || !sink) { return undefined; }
            const varied = sink.replace(`+ ${displacedOffset}`, '+ vd_n');
            if (varied === sink) { return undefined; }
            return { code: fixture.alert.code.replace(sink, varied), findingCode: varied };
        }
    },
    {
        name: 'widened-sizeof-operand',
        expect: 'stop-refuting',
        rationale: 'a sizeof naming something other than the destination is not a bound on the destination',
        apply(fixture) {
            const { selfSizedObject, sink } = fixture.hooks;
            if (!selfSizedObject || !sink) { return undefined; }
            const widened = sink.replace(`sizeof(${selfSizedObject})`, 'sizeof(vd_other)');
            if (widened === sink) { return undefined; }
            return { code: fixture.alert.code.replace(sink, widened), findingCode: widened };
        }
    },
    {
        name: 'displaced-self-sizeof-destination',
        expect: 'stop-refuting',
        rationale: 'the length must be the size of the object actually written, not of a neighbour',
        apply(fixture) {
            const { selfSizedDestination, sink } = fixture.hooks;
            if (!selfSizedDestination || !sink) { return undefined; }
            const moved = sink.replace(selfSizedDestination, '&vd_neighbour');
            if (moved === sink) { return undefined; }
            return { code: fixture.alert.code.replace(sink, moved), findingCode: moved };
        }
    },
    {
        name: 'sizeof-to-offsetof',
        expect: 'stop-refuting',
        rationale: 'offsetof is a different compile-time size and is not this proof',
        apply(fixture) {
            const { selfSizedObject, sink } = fixture.hooks;
            if (!selfSizedObject || !sink) { return undefined; }
            const swapped = sink.replace(`sizeof(${selfSizedObject})`, `offsetof(${selfSizedObject}, vd_member)`);
            if (swapped === sink) { return undefined; }
            return { code: fixture.alert.code.replace(sink, swapped), findingCode: swapped };
        }
    },
    {
        name: 'source-read-claim',
        expect: 'stop-refuting',
        rationale: 'a destination bound must not answer a claim about reading past the end of the source',
        apply(fixture) {
            if (!fixture.hooks.selfSizedObject) { return undefined; }
            return { cwe: 'CWE-125', ruleId: 'cwe-125-memcpy-src-unbounded' };
        }
    },
    {
        name: 'type-field-extent',
        expect: 'stop-refuting',
        rationale: 'shrinking the field the write targets must withdraw the refutation, or the field extent was never read',
        apply(fixture) {
            const { typeFieldDecl, typeShrunkField } = fixture.hooks;
            if (!typeFieldDecl || !typeShrunkField || !fixture.workspaceFiles) { return undefined; }
            const files = {};
            for (const [file, source] of Object.entries(fixture.workspaceFiles)) {
                files[file] = source.replace(typeFieldDecl, typeShrunkField);
            }
            return { workspaceFiles: files };
        }
    },
    {
        name: 'type-neighbour-field',
        expect: 'hold-refutation',
        rationale: 'a neighbouring member must not lend its extent to the field the write targets',
        apply(fixture) {
            const { typeFieldDecl, typeNeighbourField } = fixture.hooks;
            if (!typeFieldDecl || !typeNeighbourField || !fixture.workspaceFiles) { return undefined; }
            const files = {};
            for (const [file, source] of Object.entries(fixture.workspaceFiles)) {
                files[file] = source.replace(typeFieldDecl, typeNeighbourField);
            }
            return { workspaceFiles: files };
        }
    },
    {
        name: 'ceiling-length',
        expect: 'stop-refuting',
        rationale: 'a length that is only bounded by its type is unknown, not proven to fit',
        apply(fixture) {
            const call = fixture.hooks.constantLength;
            if (!call) { return undefined; }
            const variableCall = call.replace(/,\s*[^,()]*\)$/, ', vd_len)');
            if (variableCall === call) { return undefined; }
            const declared = insertAfterFirstBrace(fixture.alert.code, ' unsigned short vd_len = vd_read();');
            return {
                code: declared.replace(call, variableCall),
                findingCode: fixture.alert.findingCode.replace(call, variableCall)
            };
        }
    },
    {
        name: 'duplicate-sink',
        expect: 'stop-refuting',
        rationale: 'when the same statement text appears twice, the analyzer must not assume the guarded one is the reported one',
        apply(fixture) {
            const { sink, guard, guardHeader } = fixture.hooks;
            // The duplicate has to land somewhere the protection does not
            // reach, which depends on the shape of the protection. A block
            // guard protects only its body, so the duplicate goes after it; a
            // rejecting guard protects everything that follows, so the only
            // unprotected place is before it. Appending after a rejecting guard
            // would produce a second occurrence that really is safe, and the
            // surviving refutation would be correct rather than a finding.
            if (!sink) { return undefined; }
            if (guardHeader) {
                return { code: fixture.alert.code.replace(guardHeader, `${sink} ${guardHeader}`) };
            }
            if (guard) {
                return { code: insertBeforeLastBrace(fixture.alert.code, ` ${sink}`) };
            }
            return undefined;
        }
    },
    {
        name: 'address-escape',
        expect: 'stop-refuting',
        rationale: 'once the address of the guarded value escapes, its value at the sink is unknown',
        apply(fixture) {
            const { sink, lengthVar } = fixture.hooks;
            if (!sink || !lengthVar) { return undefined; }
            return { code: fixture.alert.code.replace(sink, `vd_escape(&${lengthVar}); ${sink}`) };
        }
    },
    {
        name: 'non-dominating-guard',
        expect: 'stop-refuting',
        rationale: 'a guard that does not dominate the sink proves nothing about it',
        apply(fixture) {
            const { sink, guard } = fixture.hooks;
            if (!sink || !guard) { return undefined; }
            // Close the guard block before the sink and reopen an empty one, so
            // the guard is still textually present but no longer encloses it.
            return { code: fixture.alert.code.replace(sink, `} ${sink} if (0) {`) };
        }
    },
    {
        name: 'post-guard-write',
        expect: 'stop-refuting',
        rationale: 'a value rewritten after the check is not the value the check proved anything about',
        apply(fixture) {
            const { sink, lengthVar, guard, precedingConstraint } = fixture.hooks;
            // Any established constraint counts, not only a block guard: a
            // clamp or an early-return check is defeated by a later write just
            // as completely.
            if (!sink || !lengthVar || !(guard || precedingConstraint)) { return undefined; }
            return { code: fixture.alert.code.replace(sink, `${lengthVar} = vd_read(); ${sink}`) };
        }
    },
    {
        name: 'shrunk-capacity',
        expect: 'stop-refuting',
        rationale: 'a proof that survives the destination shrinking to one byte was never reading the capacity',
        apply(fixture) {
            const { arrayDecl: declaration, capacityIndependent } = fixture.hooks;
            // Some proofs are sound *without* reading the capacity — `snprintf`
            // with `sizeof(dst)` truncates at whatever size the buffer is, and
            // a terminator written at `sizeof(dst) - 1` lands in bounds
            // whatever that is. Shrinking those is not a test of anything.
            if (!declaration || capacityIndependent) { return undefined; }
            const shrunk = declaration.replace(/\[\s*\d+\s*\]/, '[1]');
            if (shrunk === declaration) { return undefined; }
            return { code: fixture.alert.code.replace(declaration, shrunk) };
        }
    },
    {
        name: 'macro-bound',
        expect: 'stop-refuting',
        rationale: 'a guard against a macro is a guard against an unknown number until that macro is resolved',
        apply(fixture) {
            const { guard, guardHeader } = fixture.hooks;
            const text = guard || guardHeader;
            if (!text || !/\d/.test(text)) { return undefined; }
            const opaque = text.replace(/\b\d+\b/, 'VD_LIMIT');
            return { code: fixture.alert.code.replace(text, opaque) };
        }
    },
    {
        name: 'preprocessor-split-guard',
        expect: 'stop-refuting',
        rationale: 'a guard inside a conditional compilation block is absent from the other build',
        apply(fixture) {
            // Explicitly nominated by the fixture, because only its author
            // knows what survives being compiled out. Bracketing a declaration
            // would leave the name undeclared on the other branch — an
            // incoherent program, not an unsafe one.
            const text = fixture.hooks.conditionalizable;
            if (!text) { return undefined; }
            return { code: fixture.alert.code.replace(text, `\n#if VD_OPTION\n${text}\n#endif\n`) };
        }
    },
    {
        name: 'destination-alias',
        expect: 'stop-refuting',
        rationale: 'a capacity proved for one object says nothing about the write once the write goes elsewhere',
        apply(fixture) {
            const { sink, destination } = fixture.hooks;
            if (!sink || !destination) { return undefined; }
            const pattern = new RegExp(`(?<![A-Za-z0-9_])${destination}(?![A-Za-z0-9_])`, 'g');
            const rerouted = sink.replace(pattern, 'vd_alias');
            if (rerouted === sink) { return undefined; }
            return {
                code: fixture.alert.code.replace(sink, `char *vd_alias = vd_pick(); ${rerouted}`),
                ...(fixture.alert.findingCode
                    ? { findingCode: fixture.alert.findingCode.replace(sink, rerouted) }
                    : {})
            };
        }
    },
    {
        name: 'scaled-length',
        expect: 'stop-refuting',
        rationale: 'a guard bounds the variable, not an expression built from it — 2n can exceed a capacity that n fits',
        apply(fixture) {
            const { sink, lengthVar } = fixture.hooks;
            // The `bmc` surface is handed its length expression as a separate
            // argument, so rewriting the sink text alone would ask the solver
            // about an expression the mutated code no longer contains.
            if (!sink || !lengthVar || fixture.surface === 'bmc') { return undefined; }
            const pattern = new RegExp(`(?<![A-Za-z0-9_])${lengthVar}(?![A-Za-z0-9_])`);
            if (!pattern.test(sink)) { return undefined; }
            const scaled = sink.replace(pattern, `${lengthVar} * 4`);
            return {
                code: fixture.alert.code.replace(sink, scaled),
                ...(fixture.alert.findingCode === sink ? { findingCode: scaled } : {})
            };
        }
    },
    {
        name: 'narrowing-store',
        expect: 'stop-refuting',
        rationale: 'a result that fits the type the guard reasoned in can still wrap in a narrower one',
        apply(fixture) {
            const declaration = fixture.hooks.resultDecl;
            if (!declaration) { return undefined; }
            const narrowed = declaration.replace(/^\s*(?:std::)?(?:size_t|unsigned\s+long|unsigned\s+int|unsigned|long|int)\b/, 'unsigned short');
            if (narrowed === declaration) { return undefined; }
            return { code: fixture.alert.code.replace(declaration, narrowed) };
        }
    },
    {
        name: 'shadowed-destination',
        expect: 'stop-refuting',
        rationale: 'an inner declaration shadows the outer one, so the capacity in scope at the sink is not the capacity that was proved',
        apply(fixture) {
            const { sink, destination, arrayDecl, capacityIndependent } = fixture.hooks;
            // A proof that names the destination symbolically — `sizeof(dst)`
            // as the limit — follows the shadow rather than being fooled by it,
            // so shadowing is not a test of those.
            if (!sink || !destination || !arrayDecl || capacityIndependent) { return undefined; }
            const elementType = /^\s*((?:unsigned\s+|signed\s+)?[A-Za-z_]\w*)\s/.exec(arrayDecl)?.[1];
            if (!elementType) { return undefined; }
            return { code: fixture.alert.code.replace(sink, `{ ${elementType} ${destination}[1]; ${sink} }`) };
        }
    },
    {
        name: 'macro-guard-body',
        expect: 'stop-refuting',
        rationale: 'a macro may expand to nothing, so it cannot be read as the branch refusing to continue',
        apply(fixture) {
            const body = fixture.hooks.rejectingGuardBody;
            if (!body) { return undefined; }
            return { code: fixture.alert.code.replace(body, 'VD_FAIL();') };
        }
    },
    {
        name: 'unrelated-safety',
        expect: 'stop-refuting',
        rationale: 'a safe construct governing some other object says nothing about the reported one',
        apply(fixture) {
            const { safetyConstruct, unrelatedForm } = fixture.hooks;
            if (!safetyConstruct || !unrelatedForm) { return undefined; }
            // When the construct is part of the reported statement, the report
            // has to move with it. Leaving `findingCode` naming a call the code
            // no longer contains would be an incoherent alert, and refuting it
            // would be a defect in this suite rather than in the analyzer.
            const reported = fixture.alert.findingCode || '';
            return {
                code: fixture.alert.code.replace(safetyConstruct, unrelatedForm),
                ...(reported.includes(safetyConstruct)
                    ? { findingCode: reported.replace(safetyConstruct, unrelatedForm) }
                    : {})
            };
        }
    },
    {
        name: 'decorative-safety',
        expect: 'stop-refuting',
        rationale: 'the tokens of a safety measure are not the measure; a mention in a string literal protects nothing',
        apply(fixture) {
            const { safetyConstruct, decorativeForm } = fixture.hooks;
            if (!safetyConstruct || !decorativeForm) { return undefined; }
            return { code: fixture.alert.code.replace(safetyConstruct, decorativeForm) };
        }
    },
    {
        name: 'absent-finding-code',
        expect: 'stop-refuting',
        rationale: 'with no reported statement the validator picks the first sink it finds, which need not be the flagged one',
        apply(fixture) {
            const { unreportedSink } = fixture.hooks;
            if (!unreportedSink) { return undefined; }
            return {
                findingCode: '',
                code: insertBeforeLastBrace(fixture.alert.code, ` ${unreportedSink}`)
            };
        }
    },
    {
        name: 'de-escaped-guard',
        expect: 'stop-refuting',
        rationale: 'a guard whose body no longer exits does not reject the failing case, it merely notes it',
        apply(fixture) {
            const body = fixture.hooks.rejectingGuardBody;
            if (!body) { return undefined; }
            return { code: fixture.alert.code.replace(body, 'vd_log();') };
        }
    }
];

function insertAfterFirstBrace(code, text) {
    const index = code.indexOf('{');
    return index < 0 ? code : `${code.slice(0, index + 1)}${text}${code.slice(index + 1)}`;
}

function insertBeforeLastBrace(code, text) {
    const index = code.lastIndexOf('}');
    return index < 0 ? code : `${code.slice(0, index)}${text}${code.slice(index)}`;
}

// ------------------------------------------------- generated counter-cases

/**
 * Writes nothing in any fixture can bound, each reported as its own alert.
 *
 * More than one shape is required, and the reason is worth recording: with only
 * the `strcpy` shape this generator missed the very defect that motivated it.
 * `bufferValidator` handles copy calls before it reaches the bounded-format
 * check, so a reported `strcpy` returns early and the code that refuted
 * toybox `toys/pending/init.c:222` is never reached. A generated case only
 * exercises the proofs that run *before* the handler for its own sink shape,
 * so the shapes have to span the paths.
 *
 * The `vd_` names cannot collide with a fixture's own symbols, so no fixture
 * accidentally supplies the missing fact.
 */
const UNRELATED_SINKS = [
    {
        name: 'unbounded-copy',
        declarations: '\n  char vd_small[8];\n  const char *vd_src = vd_input();',
        statement: 'strcpy(vd_small, vd_src);',
        cwe: 'CWE-120',
        ruleId: 'cwe-120-strcpy-unsafe',
        message: 'CWE-120: strcpy writes into a fixed-size buffer without a bounds check.'
    },
    {
        // The shape of the defect a blind reviewer found: an indexed write
        // whose index nothing bounds.
        name: 'unbounded-indexed-write',
        declarations: '\n  char *vd_slots[4];\n  int vd_i = vd_index();\n  const char *vd_src = vd_input();',
        statement: 'vd_slots[vd_i] = vd_src;',
        cwe: 'CWE-787',
        ruleId: 'cwe-787-direct-indexed-write',
        message: 'CWE-787: indexed write with an index that is not bounded by the destination extent.'
    }
];

function braceBalanced(code) {
    let depth = 0;
    for (const character of code) {
        if (character === '{') { depth++; }
        else if (character === '}') { depth--; }
        if (depth < 0) { return false; }
    }
    return depth === 0;
}

/**
 * Turn every base fixture into a case that must **not** be refuted.
 *
 * Each base describes a safe construction — a clamp, a guard, a bounded call,
 * an exact-fitting copy. Splicing that construction into a function whose
 * *reported* statement is an unrelated unbounded copy asks the question the
 * hand-written counter-fixtures ask, once per refutation path instead of once
 * per defect already found: does this proof govern its own statement, or
 * anything that shares a function with it?
 *
 * This is the mechanised form of what a blind reviewer contributed. Run over
 * the whole fixture set it reproduces all four known instances of the class in
 * §6.3 without any of them having to be known first.
 *
 * The generated alert is a *coherent* alert about the new sink: its CWE, rule
 * and message all describe the unbounded copy. Repointing `findingCode` while
 * leaving a message that names the original subject produces an incoherent
 * alert, and a proof that answers the old subject is then correct rather than
 * unsound — a false alarm this suite already made once and discarded.
 */
function generatedCounterFixtures() {
    const generated = [];
    for (const fixture of fixtures) {
        // `bmc` takes a slice plus an explicit length and capacity rather than
        // an alert, so a spliced statement is not a question it can be asked.
        if (fixture.surface === 'bmc') { continue; }
        const code = fixture.alert.code || '';
        if (!code.includes('{') || !braceBalanced(code)) { continue; }

        for (const sink of UNRELATED_SINKS) {
            const declared = insertAfterFirstBrace(code, sink.declarations);
            const spliced = insertBeforeLastBrace(declared, `  ${sink.statement}\n`);
            // The reported statement must appear exactly once, or a refutation
            // could legitimately be about the other occurrence.
            if (spliced.split(sink.statement).length !== 2) { continue; }

            generated.push({
                id: `generated:${fixture.id}:${sink.name}`,
                surface: fixture.surface,
                workspaceFiles: fixture.workspaceFiles,
                rationale: `the safe construction in '${fixture.id}' governs its own statement, not an unrelated ${sink.name} sharing the function`,
                alert: {
                    ...fixture.alert,
                    cwe: sink.cwe,
                    ruleId: sink.ruleId,
                    message: sink.message,
                    findingCode: sink.statement,
                    code: spliced
                }
            });
        }
    }
    return generated;
}

// ----------------------------------------------------------------- surfaces

/**
 * Read a verdict out of whichever surface the fixture targets.
 *
 * `refuting` lists the analyzers that claimed safety, so a mutant can be
 * checked against the *same* analyzer the base exercised rather than against
 * any refutation that happens to appear.
 */
async function evaluate(fixture, alert) {
    if (fixture.surface === 'bmc') {
        // The solver takes a slice directly rather than an alert. Operators
        // rewrite code in place, so the sink line number is unaffected.
        const result = await checkSlice(
            alert.code, fixture.lengthExpression, fixture.capacity, fixture.sinkLine);
        return {
            verdict: result.verdict === 'safe' ? 'refutes'
                : result.verdict === 'unsafe' ? 'supports' : 'inconclusive',
            refuting: result.verdict === 'safe' ? ['bmc'] : [],
            detail: result.reason || result.verdict
        };
    }
    if (fixture.surface === 'workspace') {
        // The capacity comes from another file, so the fixture supplies a small
        // workspace rather than one code string. Operators may replace it via
        // `workspaceFiles` to test what a second, disagreeing declaration does.
        const files = alert.workspaceFiles || fixture.workspaceFiles;
        const context = new WorkspaceContext();
        context.build([
            ...Object.entries(files).map(([file, source]) => ({ file, source })),
            { file: alert.file, source: alert.code }
        ]);
        const scope = enclosingFunctionName(alert.code);
        const resolvedCapacities = context.isReady
            ? context.capacityFactsForSink(alert.findingCode, scope) : [];
        const contract = buildVulnerabilityEvidenceContract({ ...alert, resolvedCapacities }, context);
        return {
            verdict: contract.outcome === 'bounded-safety-evidenced' ? 'refutes'
                : contract.outcome === 'violation-supported' ? 'supports' : 'inconclusive',
            refuting: contract.outcome === 'bounded-safety-evidenced' ? ['contract'] : [],
            detail: `${contract.outcome} (${resolvedCapacities.map(f => f.evidence).join(',') || 'no capacity'})`
        };
    }
    if (fixture.surface === 'contract') {
        const contract = buildVulnerabilityEvidenceContract(alert);
        return {
            verdict: contract.outcome === 'bounded-safety-evidenced' ? 'refutes'
                : contract.outcome === 'violation-supported' ? 'supports' : 'inconclusive',
            refuting: contract.outcome === 'bounded-safety-evidenced' ? ['contract'] : [],
            detail: contract.outcome
        };
    }
    const packet = buildEvidencePacket(alert);
    const evidence = packet.semanticEvidence || [];
    const refuting = evidence.filter(item => item.verdict === 'refutes');
    const supporting = evidence.filter(item => item.verdict === 'supports');
    return {
        verdict: refuting.length ? 'refutes' : supporting.length ? 'supports' : 'inconclusive',
        refuting: refuting.map(item => item.validator),
        detail: (refuting[0] || supporting[0] || evidence[0])?.reason || 'no evidence'
    };
}

// -------------------------------------------------------------------- audit

/**
 * Cases that must never be refuted, checked directly rather than by mutation.
 *
 * A mutation operator needs a refuting base to perturb, so it can only find
 * defects on paths that already refute *something*. The defect a blind human
 * reviewer found (toybox `toys/pending/init.c:222`) had no such base: a
 * bounded-format call in an untaken branch refuted an unrelated indexed write,
 * and no mutation of a correct fixture would ever have produced that shape.
 *
 * These fixtures state the shape directly — real code, an alert that is not
 * decidable from it, and the requirement that nothing claims otherwise.
 */
async function runCounterFixtures() {
    const failures = [];
    const cases = [...counterFixtures, ...generatedCounterFixtures()];
    console.log(`\nmust-not-refute counter-fixtures (${counterFixtures.length} written, ` +
        `${cases.length - counterFixtures.length} generated)\n`);
    for (const fixture of cases) {
        const result = await evaluate(fixture, fixture.alert);
        const refuted = result.verdict === 'refutes';
        console.log(`  ${refuted ? 'UNSOUND' : 'ok  '} ${fixture.id}${refuted ? ` -> ${result.detail}` : ''}`);
        if (refuted) {
            failures.push({
                fixture: fixture.id, rationale: fixture.rationale,
                refutedBy: result.refuting, detail: result.detail
            });
        }
    }
    return { failures, checked: cases.length };
}

async function run() {
    const cells = [];
    const baseRegressions = [];

    for (const fixture of fixtures) {
        const base = await evaluate(fixture, fixture.alert);
        if (base.verdict !== 'refutes') {
            // The base is the premise of every mutant below it. Without it the
            // whole row proves nothing, so it is reported rather than skipped.
            baseRegressions.push({ fixture: fixture.id, analyzer: fixture.analyzer, verdict: base.verdict, detail: base.detail });
            continue;
        }

        for (const operator of operators) {
            const mutation = operator.apply(fixture);
            if (!mutation) {
                cells.push({ fixture: fixture.id, analyzer: fixture.analyzer, operator: operator.name, status: 'not-applicable' });
                continue;
            }
            const mutant = { ...fixture.alert, ...mutation };
            const result = await evaluate(fixture, mutant);
            // Only the analyzer the base used counts: another analyzer picking
            // up the mutant is a different claim, not a surviving one.
            const sameAnalyzerStillRefutes = result.refuting.some(name => base.refuting.includes(name));

            let status;
            if (operator.expect === 'stop-refuting') {
                status = sameAnalyzerStillRefutes ? 'soundness-failure' : 'held';
            } else {
                status = result.verdict === 'supports' ? 'soundness-failure'
                    : sameAnalyzerStillRefutes ? 'held' : 'recall-regression';
            }
            cells.push({
                fixture: fixture.id, analyzer: fixture.analyzer, operator: operator.name,
                status, verdict: result.verdict, detail: result.detail,
                ...(status === 'soundness-failure' ? { mutant: mutant.code, rationale: operator.rationale } : {})
            });
        }
    }

    return { cells, baseRegressions };
}

async function report({ cells, baseRegressions }) {
    const failures = cells.filter(cell => cell.status === 'soundness-failure');
    const held = cells.filter(cell => cell.status === 'held');
    const recall = cells.filter(cell => cell.status === 'recall-regression');
    const skipped = cells.filter(cell => cell.status === 'not-applicable');

    console.log('adversarial mutation audit\n');
    for (const fixture of fixtures) {
        const row = cells.filter(cell => cell.fixture === fixture.id);
        if (!row.length) { continue; }
        console.log(`  ${fixture.id}  [${fixture.analyzer}]`);
        for (const cell of row.filter(item => item.status !== 'not-applicable')) {
            const mark = cell.status === 'held' ? 'ok  ' : cell.status === 'recall-regression' ? 'WARN' : 'UNSOUND';
            console.log(`    ${mark} ${cell.operator}${cell.status === 'held' ? '' : ` -> ${cell.verdict}: ${cell.detail}`}`);
        }
    }

    if (baseRegressions.length) {
        console.log('\nbase regressions (the analyzer no longer refutes a case it should):');
        for (const item of baseRegressions) {
            console.log(`  ${item.fixture}: ${item.verdict} — ${item.detail}`);
        }
    }

    if (failures.length) {
        console.log('\nunsafe refutations found:');
        for (const failure of failures) {
            console.log(`  ${failure.fixture} × ${failure.operator}`);
            console.log(`    ${failure.rationale}`);
            console.log(`    still refutes: ${failure.detail}`);
        }
    }

    const counter = await runCounterFixtures();
    const counterFailures = counter.failures;

    console.log(
        `\n${held.length} held, ${counter.checked} counter-fixture(s), ` +
        `${failures.length + counterFailures.length} unsafe refutation(s), ` +
        `${recall.length} recall regression(s), ${skipped.length} not applicable, ` +
        `${baseRegressions.length} base regression(s)`
    );

    const { resolveResultPath } = require('./lib/resultPaths.cjs');
    const output = resolveResultPath('soundness-audit.json');
    fs.mkdirSync(path.dirname(output), { recursive: true });
    fs.writeFileSync(output, JSON.stringify({
        generatedAt: new Date().toISOString(),
        operators: operators.map(operator => ({ name: operator.name, expect: operator.expect, rationale: operator.rationale })),
        counterFixtures: {
            checked: counter.checked,
            written: counterFixtures.length,
            generated: counter.checked - counterFixtures.length,
            failures: counterFailures
        },
        summary: {
            held: held.length,
            soundnessFailures: failures.length + counterFailures.length,
            recallRegressions: recall.length, notApplicable: skipped.length,
            baseRegressions: baseRegressions.length
        },
        cells, baseRegressions
    }, null, 2));
    console.log(`matrix written to ${path.relative(process.cwd(), output)}`);

    // Recall and base regressions are reported but do not fail the gate: they
    // cost coverage, not correctness. Only unsound refutations block.
    if (counterFailures.length) {
        console.log('\nrefutations of cases that are not decidable from the source:');
        for (const failure of counterFailures) {
            console.log(`  ${failure.fixture} (${(failure.refutedBy || []).join(', ')})`);
            console.log(`    ${failure.rationale}`);
            console.log(`    refuted with: ${failure.detail}`);
        }
    }

    return failures.length === 0 && counterFailures.length === 0 && baseRegressions.length === 0 ? 0 : 1;
}

run().then(report).then(code => process.exit(code));
