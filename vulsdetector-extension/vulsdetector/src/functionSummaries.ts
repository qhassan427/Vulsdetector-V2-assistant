import { maskCppLexicalText } from './adjudication';
import type { CompilerFunctionFact, StructuralNode } from './compilerStructure';
import { sourceIdentity } from './scanOutcome';

export interface FunctionIdentity {
    declarationId: string; file: string; linkage: 'internal' | 'external'; configurationId: string; symbol: string;
}
export interface FunctionEffectSummary {
    schemaVersion: 1; identity: FunctionIdentity; body: StructuralNode;
    returnOwnership: 'allocated' | 'parameter' | 'unknown';
    parameterOwnership: Array<{index:number; effects:Array<'free'|'use'|'unknown'>}>;
    readWriteExtents: StructuralNode[]; guards: StructuralNode[]; aliases: StructuralNode[];
    calls: StructuralNode[]; returns: StructuralNode[]; incompleteReasons: string[];
}

/** Ordered AST effects keep their guards; consumers must not flatten them into definite effects. */
export function compilerEffectSummary(fn: CompilerFunctionFact): FunctionEffectSummary {
    const summary:FunctionEffectSummary={schemaVersion:1,identity:{declarationId:fn.declarationId,file:sourceIdentity(fn.file),
        linkage:fn.linkage,configurationId:fn.configurationId,symbol:fn.symbol},body:fn.body,returnOwnership:'unknown',
        parameterOwnership:fn.parameters.map((_,index)=>({index,effects:[]})),readWriteExtents:[],guards:[],aliases:[],calls:[],returns:[],incompleteReasons:[]};
    const unwrap=(node:StructuralNode):StructuralNode=>/^(ImplicitCastExpr|ParenExpr|CStyleCastExpr)$/.test(node.kind)&&node.children.length===1?unwrap(node.children[0]):node;
    const parameter=(node:StructuralNode):number=>fn.parameters.findIndex(p=>p.id===unwrap(node).reference?.id);
    const add=(index:number,effect:'free'|'use'|'unknown'):void=>{if(index>=0&&!summary.parameterOwnership[index].effects.includes(effect)){summary.parameterOwnership[index].effects.push(effect);}};
    const visit=(node:StructuralNode):void=>{
        if(node.kind==='IfStmt') { summary.guards.push(node); }
        if(node.opcode==='=') { summary.aliases.push(node); }
        if(node.kind==='ReturnStmt') {
            summary.returns.push(node);const expression=node.children[0]?unwrap(node.children[0]):undefined;
            if(expression&&parameter(expression)>=0){summary.returnOwnership='parameter';}
            if(expression?.kind==='CallExpr'&&unwrap(expression.children[0]).reference?.libraryModel&&['malloc','calloc'].includes(unwrap(expression.children[0]).reference?.name||'')){summary.returnOwnership='allocated';}
        }
        if(node.kind==='UnaryOperator'&&node.opcode==='*'||node.kind==='ArraySubscriptExpr') { add(parameter(node.children[0]),'use'); }
        if(node.kind==='CallExpr') {
            summary.calls.push(node);const name=unwrap(node.children[0]).reference?.name;
            if(name==='free') { add(parameter(node.children[1]),'free'); }
            if(name==='memcpy'||name==='memmove') { summary.readWriteExtents.push(node);add(parameter(node.children[1]),'use');add(parameter(node.children[2]),'use'); }
        }
        if(/^(ForStmt|WhileStmt|DoStmt|SwitchStmt|GotoStmt|CXX|Lambda)/.test(node.kind)) { summary.incompleteReasons.push('unsupported-control'); }
        for(const child of node.children) { visit(child); }
    };visit(fn.body);
    if(summary.returns.length!==1) { summary.returnOwnership='unknown'; }
    return summary;
}

/** Compatibility is one-way: old text summaries remain advisory and cannot fabricate compiler identities. */
export function legacySummaryAdapter(summary: FunctionSummary): {schemaVersion:0; summary:FunctionSummary; incompleteReasons:string[]} {
    return {schemaVersion:0,summary,incompleteReasons:['Compiler declaration identity and branch structure unavailable.']};
}

export interface SummaryEvent {
    kind: 'allocate' | 'free' | 'use' | 'assign' | 'call' | 'write' | 'return';
    line: number;
    subject?: string;
    callee?: string;
    arguments?: string[];
    expression?: string;
}

export interface FunctionSummary {
    file: string;
    name: string;
    linkage?: 'internal' | 'external';
    startLine: number;
    endLine: number;
    parameters: string[];
    events: SummaryEvent[];
    freesParameters: number[];
    usesParameters: number[];
    returnsParameter?: number;
    writes: Array<{
        sink: string;
        destinationParameter?: number;
        sourceParameter?: number;
        lengthParameter?: number;
        constantLength?: number;
        lengthExpression?: string;
        line: number;
    }>;
    preconditions: Array<{ line: number; referencedNames: string[] }>;
    incompleteReasons: string[];
}

export interface LifetimeFinding {
    file: string;
    startLine: number;
    endLine: number;
    cwe: 'CWE-415' | 'CWE-416';
    ruleId: 'vulsdetector-interprocedural-double-free' | 'vulsdetector-interprocedural-use-after-free';
    engine: 'vulsdetector-lifetime';
    confidence: 'HIGH';
    message: string;
    pathNodes: Array<{ file: string; startLine: number; endLine: number; message: string }>;
}

export interface InterproceduralBufferFinding {
    file: string;
    startLine: number;
    endLine: number;
    cwe: 'CWE-125' | 'CWE-787';
    ruleId: 'vulsdetector-interprocedural-source-overread' | 'vulsdetector-interprocedural-destination-overflow';
    engine: 'vulsdetector-buffer-summary';
    confidence: 'HIGH';
    message: string;
    pathNodes: Array<{ file: string; startLine: number; endLine: number; message: string }>;
}

interface ParsedFunction {
    name: string;
    parameters: string[];
    startLine: number;
    endLine: number;
    source: string;
}

function lineAt(source: string, offset: number): number {
    return source.slice(0, offset).split(/\r?\n/).length;
}

function closingBrace(source: string, openOffset: number): number | undefined {
    let depth = 0;
    let state: 'code' | 'string' | 'character' | 'line-comment' | 'block-comment' = 'code';
    let escaped = false;
    for (let index = openOffset; index < source.length; index++) {
        const char = source[index];
        const next = source[index + 1];
        if (state === 'line-comment') {
            if (char === '\n') { state = 'code'; }
            continue;
        }
        if (state === 'block-comment') {
            if (char === '*' && next === '/') {
                state = 'code';
                index++;
            }
            continue;
        }
        if (state === 'string' || state === 'character') {
            if (escaped) { escaped = false; }
            else if (char === '\\') { escaped = true; }
            else if ((state === 'string' && char === '"') || (state === 'character' && char === "'")) { state = 'code'; }
            continue;
        }
        if (char === '/' && next === '/') {
            state = 'line-comment';
            index++;
        } else if (char === '/' && next === '*') {
            state = 'block-comment';
            index++;
        } else if (char === '"') {
            state = 'string';
        } else if (char === "'") {
            state = 'character';
        } else if (char === '{') {
            depth++;
        } else if (char === '}' && --depth === 0) {
            return index;
        }
    }
    return undefined;
}

function parameterName(value: string): string | undefined {
    const withoutDefault = value.split('=')[0].trim();
    if (!withoutDefault || withoutDefault === 'void' || withoutDefault === '...') { return undefined; }
    return /([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*$/.exec(withoutDefault)?.[1];
}

export function parseFunctions(file: string, source: string): ParsedFunction[] {
    const functions: ParsedFunction[] = [];
    // The separator between the return type and the name is whitespace *or* a
    // pointer star. Requiring whitespace after the star missed every
    // `char *name(...)` definition — the dominant spelling in C — and an
    // unparsed function is an unindexed one, whose locals a name lookup then
    // fills in from some other file.
    const signature = /(?:^|\n)[ \t]*(?:template\s*<[^;{}]+>\s*)?(?:static\s+|inline\s+|extern\s+|virtual\s+|constexpr\s+)*(?:[~A-Za-z_]\w*(?:::[A-Za-z_]\w*)*(?:\s*[*&]+\s*|\s+))+([~A-Za-z_]\w*)\s*\(([^;{}]*)\)\s*(?:const\s*)?(?:noexcept\s*)?\{/g;
    for (const match of source.matchAll(signature)) {
        const matchOffset = (match.index || 0) + (match[0].startsWith('\n') ? 1 : 0);
        const open = (match.index || 0) + match[0].lastIndexOf('{');
        const close = closingBrace(source, open);
        if (close === undefined) { continue; }
        functions.push({
            name: match[1],
            parameters: match[2].split(',').map(parameterName).filter(Boolean) as string[],
            startLine: lineAt(source, matchOffset),
            endLine: lineAt(source, close),
            source: source.slice(matchOffset, close + 1)
        });
    }
    return functions;
}

function callArguments(value: string): string[] {
    const argumentsList: string[] = [];
    let current = '';
    let depth = 0;
    for (const char of value) {
        if (char === ',' && depth === 0) {
            argumentsList.push(current.trim());
            current = '';
            continue;
        }
        if ('([{<'.includes(char)) {depth++;}
        if (')]}>' .includes(char)) {depth--;}
        current += char;
    }
    if (current.trim()) {argumentsList.push(current.trim());}
    return argumentsList;
}

function identifiers(value: string): string[] {
    return [...new Set(value.match(/\b[A-Za-z_]\w*\b/g) || [])];
}

function subjectIdentifier(expression: string): string | undefined {
    return /(?:^|[&*(\s])([A-Za-z_]\w*)/.exec(expression.trim())?.[1];
}

function summarizeFunction(file: string, parsed: ParsedFunction): FunctionSummary {
    const { codeOnly } = maskCppLexicalText(parsed.source);
    // Statement fragments retain physical lines while preserving order within the same line.
    const opening=codeOnly.indexOf('{');
    const body=codeOnly.slice(0,opening+1).replace(/[^\r\n]/g,' ')+codeOnly.slice(opening+1);
    const fragments=[...body.matchAll(/[^\n;]*(?:;|\n|$)/g)].filter(match=>match[0].length>0);
    const lines=fragments.map(match=>match[0]);
    const fragmentLines:number[]=[];let currentLine=parsed.startLine;
    for(const text of lines) { fragmentLines.push(currentLine);currentLine+=text.split('\n').length-1; }
    const events: SummaryEvent[] = [];
    const preconditions: FunctionSummary['preconditions'] = [];
    const writes: FunctionSummary['writes'] = [];
    const incompleteReasons = new Set<string>();
    /*
     * Use-event detection below needs every locally-allocated pointer's name
     * up front, not just the function's parameters — otherwise a pointer
     * declared inside the function (the common `char *p = malloc(...)`
     * shape) is invisible to the same-function use-after-free check no
     * matter how it is later dereferenced. A quick pre-scan for the same
     * allocate/free subjects the main loop already finds is enough; only
     * `parsed.parameters` feeds the cross-function propagation arrays
     * (`usesParameters`/`freesParameters`) below, so widening this set does
     * not affect those.
     */
    const localSubjects = new Set<string>();
    for (const rawText of lines) {
        const localAllocation = /\b([A-Za-z_]\w*)\s*=\s*(?:\([^;=]*\)\s*)?(?:malloc|calloc|realloc|new\b)/.exec(rawText);
        if (localAllocation) { localSubjects.add(localAllocation[1]); }
        for (const localFree of rawText.matchAll(/\bfree\s*\(\s*([A-Za-z_]\w*)\s*\)|\bdelete(?:\s*\[\s*\])?\s+([A-Za-z_]\w*)/g)) {
            const subject = localFree[1] || localFree[2];
            if (subject) { localSubjects.add(subject); }
        }
    }
    const useCandidates = [...new Set([...parsed.parameters, ...localSubjects])];
    for (let index = 0; index < lines.length; index++) {
        const text = index === 0 && lines[index].includes('{')
            ? lines[index].slice(lines[index].indexOf('{') + 1)
            : lines[index];
        const line = fragmentLines[index];
        if (/^\s*#/.test(text)) {incompleteReasons.add('preprocessor-control-flow');}
        if (/\b(?:goto|setjmp|longjmp)\b/.test(text)) {incompleteReasons.add('unsupported-control-flow');}
        const hasStructuredControl = /\b(?:if|else|for|while|switch|case|do)\b|\?/.test(text);
        const sideEffectFreeEarlyReturnGuard = /^\s*if\s*\([^{};]+\)\s*(?:\{\s*)?return(?:\s+[^;]+)?;\s*(?:\}\s*)?$/.test(text);
        if (hasStructuredControl && !sideEffectFreeEarlyReturnGuard) {
            incompleteReasons.add('unmodeled-structured-control-flow');
        }
        const guard = /\b(?:if|while)\s*\((.*)\)/.exec(text);
        if (guard) {preconditions.push({ line, referencedNames: identifiers(guard[1]) });}
        const allocation = /\b([A-Za-z_]\w*)\s*=\s*(?:\([^;=]*\)\s*)?(?:malloc|calloc|realloc|new\b)/.exec(text);
        if(text.includes(',')&&/\bfree\s*\(/.test(text)) { incompleteReasons.add('unmodeled-sequencing'); }
        if (allocation) {events.push({ kind: 'allocate', line, subject: allocation[1], expression: text.trim() });}
        for (const free of text.matchAll(/\bfree\s*\(\s*([A-Za-z_]\w*)\s*\)|\bdelete(?:\s*\[\s*\])?\s+([A-Za-z_]\w*)/g)) {
            events.push({ kind: 'free', line, subject: free[1] || free[2], expression: free[0] });
        }
        const assignment = /^\s*([A-Za-z_]\w*)\s*=\s*([^=][^;]*)\s*;/.exec(text);
        if (assignment && !allocation) {
            events.push({ kind: 'assign', line, subject: assignment[1], expression: assignment[2].trim() });
        }
        const returnMatch = /\breturn\s+([A-Za-z_]\w*)\s*;/.exec(text);
        if (returnMatch) {events.push({ kind: 'return', line, subject: returnMatch[1] });}
        for (const call of text.matchAll(/\b([A-Za-z_]\w*)\s*\(([^;()]*)\)/g)) {
            if (['if', 'while', 'for', 'switch', 'sizeof', 'free'].includes(call[1])) {continue;}
            const args = callArguments(call[2]);
            events.push({ kind: 'call', line, callee: call[1], arguments: args, expression: call[0] });
            if (['memcpy', 'memmove', 'memset', 'strcpy', 'strncpy', 'strcat', 'read', 'recv'].includes(call[1])) {
                const destination = subjectIdentifier(args[0] || '');
                const source = call[1] === 'memset' ? undefined : subjectIdentifier(args[1] || '');
                const lengthExpression = args[2]?.trim();
                const lengthName = lengthExpression ? eventArgumentName(lengthExpression) : undefined;
                const constantLength = lengthExpression && /^\d+$/.test(lengthExpression)
                    ? Number(lengthExpression)
                    : undefined;
                events.push({ kind: 'write', line, subject: destination, expression: args[2] });
                writes.push({
                    sink: call[1],
                    destinationParameter: destination ? parsed.parameters.indexOf(destination) : undefined,
                    sourceParameter: source ? parsed.parameters.indexOf(source) : undefined,
                    lengthParameter: lengthName ? parsed.parameters.indexOf(lengthName) : undefined,
                    constantLength,
                    lengthExpression,
                    line
                });
            }
        }
        for (const subject of useCandidates) {
            const escaped = subject.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
            const directUse = new RegExp(`(?:\\*\\s*${escaped}\\b|\\b${escaped}\\s*(?:->|\\[))`).test(text);
            const readCall = new RegExp(`\\b(?:strlen|wcslen|puts|printf|print[A-Za-z_]*|memcmp|strcmp|read|recv)\\s*\\([^;]*\\b${escaped}\\b`).test(text);
            if (directUse || readCall) {events.push({ kind: 'use', line, subject, expression: text.trim() });}
        }
    }
    const freesParameters = [...new Set(events
        .filter(event => event.kind === 'free' && event.subject)
        .map(event => parsed.parameters.indexOf(event.subject!))
        .filter(index => index >= 0))];
    const usesParameters = [...new Set(events
        .filter(event => event.kind === 'use' && event.subject)
        .map(event => parsed.parameters.indexOf(event.subject!))
        .filter(index => index >= 0))];
    const returned = events.find(event => event.kind === 'return' && event.subject && parsed.parameters.includes(event.subject));
    return {
        file,
        name: parsed.name,
        linkage: /\bstatic\b/.test(parsed.source.slice(0,parsed.source.indexOf('{'))) ? 'internal' : 'external',
        startLine: parsed.startLine,
        endLine: parsed.endLine,
        parameters: parsed.parameters,
        events,
        freesParameters,
        usesParameters,
        returnsParameter: returned?.subject ? parsed.parameters.indexOf(returned.subject) : undefined,
        writes,
        preconditions,
        incompleteReasons: [...incompleteReasons]
    };
}

export function buildFunctionSummaries(sources: Array<{ file: string; source: string }>): FunctionSummary[] {
    return sources.flatMap(item => parseFunctions(item.file, item.source).map(parsed => summarizeFunction(item.file, parsed)));
}

function eventArgumentName(expression: string | undefined): string | undefined {
    if (!expression) {return undefined;}
    return /^&?\s*([A-Za-z_]\w*)$/.exec(expression)?.[1];
}

function resolveLegacyCallee(summaries:FunctionSummary[],caller:FunctionSummary,name:string):FunctionSummary|undefined {
    const local=summaries.filter(summary=>summary.name===name&&sourceIdentity(summary.file)===sourceIdentity(caller.file));
    if(local.length) { return local.length===1?local[0]:undefined; }
    const external=summaries.filter(summary=>summary.name===name&&summary.linkage!=='internal');
    return external.length===1?external[0]:undefined;
}

export function propagateFunctionSummaries(summaries: FunctionSummary[]): FunctionSummary[] {
    for (let iteration = 0; iteration < 4; iteration++) {
        let changed = false;
        for (const summary of summaries) {
            if (summary.incompleteReasons.length) {continue;}
            for (const event of summary.events.filter(item => item.kind === 'call' && item.callee)) {
                const callee = resolveLegacyCallee(summaries,summary,event.callee!);
                if (!callee || callee.incompleteReasons.length) {continue;}
                for (const calleeIndex of callee.freesParameters) {
                    const callerArgument = eventArgumentName(event.arguments?.[calleeIndex]);
                    const callerIndex = callerArgument ? summary.parameters.indexOf(callerArgument) : -1;
                    if (callerIndex >= 0 && !summary.freesParameters.includes(callerIndex)) {
                        summary.freesParameters.push(callerIndex);
                        changed = true;
                    }
                }
                for (const calleeIndex of callee.usesParameters) {
                    const callerArgument = eventArgumentName(event.arguments?.[calleeIndex]);
                    const callerIndex = callerArgument ? summary.parameters.indexOf(callerArgument) : -1;
                    if (callerIndex >= 0 && !summary.usesParameters.includes(callerIndex)) {
                        summary.usesParameters.push(callerIndex);
                        changed = true;
                    }
                }
            }
        }
        if (!changed) {break;}
    }
    return summaries;
}

export function analyzeInterproceduralLifetime(
    sources: Array<{ file: string; source: string }>
): { summaries: FunctionSummary[]; findings: LifetimeFinding[] } {
    const summaries = propagateFunctionSummaries(buildFunctionSummaries(sources));
    const findings: LifetimeFinding[] = [];
    for (const summary of summaries) {
        if (summary.incompleteReasons.length) {continue;}
        const states = new Map<string, { state: 'live' | 'freed' | 'unknown' | 'null'; event?: SummaryEvent }>();
        for (const parameter of summary.parameters) {states.set(parameter, { state: 'live' });}
        for (const event of summary.events.sort((left, right) => left.line - right.line)) {
            if (event.kind === 'allocate' && event.subject) {
                states.set(event.subject, { state: 'live', event });
            } else if (event.kind === 'assign' && event.subject) {
                states.set(event.subject, { state: event.expression && /^(?:NULL|nullptr|0)$/.test(event.expression) ? 'null' : 'live', event });
            } else if (event.kind === 'free' && event.subject) {
                const previous = states.get(event.subject);
                if(previous?.state==='null') { continue; }
                if (previous?.state === 'freed' && previous.event) {
                    findings.push({
                        file: summary.file,
                        startLine: event.line,
                        endLine: event.line,
                        cwe: 'CWE-415',
                        ruleId: 'vulsdetector-interprocedural-double-free',
                        engine: 'vulsdetector-lifetime',
                        confidence: 'HIGH',
                        message: `${event.subject} is released twice without reassignment.`,
                        pathNodes: [
                            { file: summary.file, startLine: previous.event.line, endLine: previous.event.line, message: `First release of ${event.subject}` },
                            { file: summary.file, startLine: event.line, endLine: event.line, message: `Second release of ${event.subject}` }
                        ]
                    });
                }
                states.set(event.subject, { state: 'freed', event });
            } else if (event.kind === 'use' && event.subject) {
                const previous = states.get(event.subject);
                if (previous?.state === 'freed' && previous.event) {
                    findings.push({
                        file: summary.file,
                        startLine: event.line,
                        endLine: event.line,
                        cwe: 'CWE-416',
                        ruleId: 'vulsdetector-interprocedural-use-after-free',
                        engine: 'vulsdetector-lifetime',
                        confidence: 'HIGH',
                        message: `${event.subject} is used after release without reassignment.`,
                        pathNodes: [
                            { file: summary.file, startLine: previous.event.line, endLine: previous.event.line, message: `Release of ${event.subject}` },
                            { file: summary.file, startLine: event.line, endLine: event.line, message: `Use of released ${event.subject}` }
                        ]
                    });
                }
            } else if (event.kind === 'call' && event.callee) {
                const callee = resolveLegacyCallee(summaries,summary,event.callee);
                if (!callee || callee.incompleteReasons.length) {continue;}
                const statesBeforeCall = new Map(states);
                for (const parameterIndex of callee.usesParameters) {
                    const subject = eventArgumentName(event.arguments?.[parameterIndex]);
                    const previous = subject ? statesBeforeCall.get(subject) : undefined;
                    if (subject && previous?.state === 'freed' && previous.event) {
                        findings.push({
                            file: summary.file,
                            startLine: event.line,
                            endLine: event.line,
                            cwe: 'CWE-416',
                            ruleId: 'vulsdetector-interprocedural-use-after-free',
                            engine: 'vulsdetector-lifetime',
                            confidence: 'HIGH',
                            message: `${event.callee} uses ${subject} after it was released.`,
                            pathNodes: [
                                { file: summary.file, startLine: previous.event.line, endLine: previous.event.line, message: `Release of ${subject}` },
                                { file: callee.file, startLine: callee.startLine, endLine: callee.endLine, message: `${callee.name} uses parameter ${parameterIndex + 1}` },
                                { file: summary.file, startLine: event.line, endLine: event.line, message: `Released pointer passed to ${event.callee}` }
                            ]
                        });
                    }
                }
                for (const parameterIndex of callee.freesParameters) {
                    const subject = eventArgumentName(event.arguments?.[parameterIndex]);
                    if (!subject) {continue;}
                    const previous = states.get(subject);
                    if(previous?.state==='null') { continue; }
                    if (previous?.state === 'freed' && previous.event) {
                        findings.push({
                            file: summary.file,
                            startLine: event.line,
                            endLine: event.line,
                            cwe: 'CWE-415',
                            ruleId: 'vulsdetector-interprocedural-double-free',
                            engine: 'vulsdetector-lifetime',
                            confidence: 'HIGH',
                            message: `${event.callee} releases ${subject}, which was already released.`,
                            pathNodes: [
                                { file: summary.file, startLine: previous.event.line, endLine: previous.event.line, message: `Earlier release of ${subject}` },
                                { file: callee.file, startLine: callee.startLine, endLine: callee.endLine, message: `${callee.name} releases parameter ${parameterIndex + 1}` },
                                { file: summary.file, startLine: event.line, endLine: event.line, message: `Second release through ${event.callee}` }
                            ]
                        });
                    }
                    states.set(subject, { state: 'freed', event });
                }
            }
        }
    }
    const unique = new Map(findings.map(finding => [
        [finding.file, finding.startLine, finding.cwe, finding.message].join('|'),
        finding
    ]));
    return { summaries, findings: [...unique.values()] };
}

function localByteCapacities(summary: FunctionSummary, source: string): Map<string, number> {
    const capacities = new Map<string, number>();
    const functionSource = source.split(/\r?\n/).slice(summary.startLine - 1, summary.endLine).join('\n');
    for (const match of functionSource.matchAll(/\b(?:unsigned\s+char|signed\s+char|char|uint8_t|int8_t)\s+([A-Za-z_]\w*)\s*\[\s*(\d+)\s*\]/g)) {
        capacities.set(match[1], Number(match[2]));
    }
    return capacities;
}

export function analyzeInterproceduralBuffers(
    sources: Array<{ file: string; source: string }>
): { summaries: FunctionSummary[]; findings: InterproceduralBufferFinding[] } {
    const summaries = propagateFunctionSummaries(buildFunctionSummaries(sources));
    const sourceByFile = new Map(sources.map(item => [item.file, item.source]));
    const findings: InterproceduralBufferFinding[] = [];
    for (const caller of summaries) {
        if (caller.incompleteReasons.length) {continue;}
        const source = sourceByFile.get(caller.file);
        if (!source) {continue;}
        const capacities = localByteCapacities(caller, source);
        for (const event of caller.events.filter(item => item.kind === 'call' && item.callee)) {
            const callee = resolveLegacyCallee(summaries,caller,event.callee!);
            if (!callee || callee.incompleteReasons.length) {continue;}
            for (const write of callee.writes) {
                if (write.destinationParameter === undefined || write.destinationParameter < 0) {continue;}
                const destination = eventArgumentName(event.arguments?.[write.destinationParameter]);
                const sourceName = write.sourceParameter !== undefined && write.sourceParameter >= 0
                    ? eventArgumentName(event.arguments?.[write.sourceParameter])
                    : undefined;
                const lengthArgument = write.lengthParameter !== undefined && write.lengthParameter >= 0
                    ? event.arguments?.[write.lengthParameter]?.trim()
                    : undefined;
                const length = write.constantLength ?? (lengthArgument && /^\d+$/.test(lengthArgument)
                    ? Number(lengthArgument)
                    : undefined);
                if (!destination || length === undefined) {continue;}
                const destinationCapacity = capacities.get(destination);
                const sourceCapacity = sourceName ? capacities.get(sourceName) : undefined;
                const violation = destinationCapacity !== undefined && length > destinationCapacity
                    ? {
                        cwe: 'CWE-787' as const,
                        ruleId: 'vulsdetector-interprocedural-destination-overflow' as const,
                        message: `${event.callee} writes ${length} bytes through ${destination}, whose caller-owned extent is ${destinationCapacity} bytes.`
                    }
                    : sourceName && sourceCapacity !== undefined && length > sourceCapacity
                        ? {
                            cwe: 'CWE-125' as const,
                            ruleId: 'vulsdetector-interprocedural-source-overread' as const,
                            message: `${event.callee} reads ${length} bytes through ${sourceName}, whose caller-owned extent is ${sourceCapacity} bytes.`
                        }
                        : undefined;
                if (!violation) {continue;}
                findings.push({
                    file: caller.file,
                    startLine: event.line,
                    endLine: event.line,
                    cwe: violation.cwe,
                    ruleId: violation.ruleId,
                    engine: 'vulsdetector-buffer-summary',
                    confidence: 'HIGH',
                    message: violation.message,
                    pathNodes: [
                        {
                            file: caller.file,
                            startLine: caller.startLine,
                            endLine: caller.endLine,
                            message: `Caller owns ${destinationCapacity !== undefined ? `${destinationCapacity}-byte ${destination}` : `${sourceCapacity}-byte ${sourceName}`} extent`
                        },
                        {
                            file: callee.file,
                            startLine: write.line,
                            endLine: write.line,
                            message: `${callee.name} performs ${write.sink} with length ${length}`
                        },
                        {
                            file: caller.file,
                            startLine: event.line,
                            endLine: event.line,
                            message: `Caller passes the smaller object to ${callee.name}`
                        }
                    ]
                });
            }
        }
    }
    const unique = new Map(findings.map(finding => [
        [finding.file, finding.startLine, finding.ruleId, finding.message].join('|'),
        finding
    ]));
    return { summaries, findings: [...unique.values()] };
}
