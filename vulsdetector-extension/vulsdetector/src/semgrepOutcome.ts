import * as crypto from 'crypto';
import type { Finding } from './findingTypes';
import {
    SCANNER_COORDINATE_UNITS,
    bindFindingLocationToSource,
    lookupFileEntry,
    positiveInt,
    sanitizeScannerSnippet,
    type SarifMappingOptions
} from './sarifMapping';
import { sourceIdentity, worstAnalysisState, type AnalysisIssue, type AnalysisState, type EngineFileOutcome, type ScanReceipt } from './scanOutcome';

/** Resolve only an exact path or unique relative suffix. Equal basenames remain ambiguous. */
function expectedPath(raw: unknown, files: string[]): string|undefined {
    if (typeof raw !== 'string' || !raw) {return undefined;}
    const identity = sourceIdentity(raw).replace(/^\.\//, '');
    const exact = files.filter(file => sourceIdentity(file) === identity);
    if (exact.length === 1) {return exact[0];}
    if (/^(?:\/|[a-z]:\/|[a-z]+:\/\/)/i.test(identity)) {return undefined;}
    const suffix = files.filter(file => {
        const candidate = sourceIdentity(file);
        const relative = /^(?:[a-z]:\/|\/\/)/i.test(candidate) ? identity.toLowerCase() : identity;
        return candidate.endsWith(`/${relative}`);
    });
    return suffix.length === 1 ? suffix[0] : undefined;
}
function numberLine(value: unknown): number|undefined {
    return typeof value === 'number' && Number.isInteger(value) && value > 0 ? value : undefined;
}
function validHexSha256(value: unknown): string | undefined {
    return typeof value === 'string' && /^[a-f0-9]{64}$/i.test(value) ? value : undefined;
}

export function normalizeSemgrepOutcome(
    raw: unknown,
    expectedFiles: string[],
    receiptFor: (file:string)=>ScanReceipt,
    options?: SarifMappingOptions
): EngineFileOutcome[] {
    const files = [...new Map(expectedFiles.map(file=>[sourceIdentity(file),file])).values()];
    const outcomes: EngineFileOutcome[] = files.map(file=>({file,engine:'semgrep',configurationId:receiptFor(file).configurationId,
        state:'unknown',sourceMode:'raw',receipt:receiptFor(file),issues:[],findings:[],mapping:'exact'}));
    const byFile = new Map(outcomes.map(outcome=>[sourceIdentity(outcome.file),outcome]));
    const mark = (targets: EngineFileOutcome[], state: AnalysisState, issue: AnalysisIssue) => {
        for (const target of targets) {
            target.state = worstAnalysisState([target.state,state]);
            target.issues.push({...issue,file:target.file});
        }
    };
    if (typeof raw === 'string') {
        try {raw=JSON.parse(raw);} catch {raw=undefined;}
    }
    const result = raw as any;
    if (!result || typeof result !== 'object' || !Array.isArray(result.results)) {
        for (const outcome of outcomes) {outcome.state='failed';}
        mark(outcomes,'failed',{code:'scanner-invalid-output',message:'Semgrep output is absent or malformed.'});
        return outcomes;
    }
    const scanned = Array.isArray(result.paths?.scanned) ? result.paths.scanned : [];
    const invalidErrors = !Array.isArray(result.errors);
    for (const outcome of outcomes) {
        if (typeof result.version === 'string' && /^\d+\.\d+\.\d+(?:[-+].*)?$/.test(result.version)) {
            outcome.receipt = {...outcome.receipt, toolIdentity: `semgrep@${result.version}`};
        }
        outcome.state = invalidErrors ? 'failed'
            : scanned.some((rawPath:unknown)=>expectedPath(rawPath,files)===outcome.file) ? 'complete' : 'unknown';
        if (invalidErrors) {
            outcome.issues.push({code:'scanner-invalid-output',file:outcome.file,message:'Scanner error metadata is absent or malformed; valid findings were retained.'});
        }
    }
    for (const skip of (Array.isArray(result.paths?.skipped) ? result.paths.skipped : [])) {
        const file=expectedPath(skip?.path,files);
        const target=file ? byFile.get(sourceIdentity(file)) : undefined;
        if (target) {
            target.state=invalidErrors?'failed':'skipped';target.issues.push({code:'scanner-skipped-target',message:String(skip.reason??'Semgrep skipped this target.'),file:target.file});
        } else {mark(outcomes,'partial',{code:'scanner-unmapped-skip',message:'A skipped target could not be mapped to the expected inventory.'});}
    }
    for (const observation of result.results) {
        const file=expectedPath(observation?.path,files);
        const target=file ? byFile.get(sourceIdentity(file)) : undefined;
        const startLine=numberLine(observation?.start?.line),endLine=numberLine(observation?.end?.line);
        if (!target || !startLine || !endLine || endLine<startLine || typeof observation?.check_id!=='string') {
            mark(outcomes,'partial',{code:'scanner-unmapped-finding',message:'A scanner finding has no unambiguous valid source span.'});
            continue;
        }
        const startColumn = positiveInt(observation.start?.col);
        const endColumn = positiveInt(observation.end?.col);
        const source = lookupFileEntry(options?.sourcesByFile, [target.file, observation?.path]);
        const providedSha = validHexSha256(lookupFileEntry(options?.sourceSha256ByFile, [target.file, observation?.path]))
            ?? (source !== undefined ? crypto.createHash('sha256').update(source, 'utf8').digest('hex') : validHexSha256(target.receipt.sourceSha256));
        const cwes=observation.extra?.metadata?.cwe;
        const cweText=Array.isArray(cwes) ? cwes.join(' ') : String(cwes??'');
        const finding: Finding={file:target.file,startLine,endLine,
            startColumn,endColumn,
            coordinateUnit: SCANNER_COORDINATE_UNITS.semgrep,
            scannerSnippet: sanitizeScannerSnippet(observation.extra?.lines),
            sourceSha256: providedSha,
            mappingQuality: startColumn !== undefined ? 'exact' : 'line-only',
            matchId:typeof observation.extra?.fingerprint==='string'?observation.extra.fingerprint:undefined,
            engine:'semgrep',ruleId:observation.check_id,
            cwe:(cweText || observation.check_id).match(/CWE-\d+/i)?.[0].toUpperCase()??'CWE-UNKNOWN',
            confidence:observation.extra?.metadata?.confidence,message:String(observation.extra?.message??'')};
        if (source !== undefined) {
            bindFindingLocationToSource(finding, source, providedSha, false);
        }
        target.findings.push(finding);
    }
    for (const error of (Array.isArray(result.errors) ? result.errors : [])) {
        const variants=Array.isArray(error?.type) ? error.type : [error?.type];
        const kind=String(variants[0]??'Unknown');
        const spans=variants.slice(1).flat(Infinity).filter((span:any)=>span && typeof span==='object');
        if (Array.isArray(error?.spans)) {
            spans.push(...error.spans.map((span:any)=>({...span,path:span?.path??span?.file})));
        }
        const paths=[error?.path,...spans.map((span:any)=>span.path)].filter(Boolean);
        const mapped=paths.map(rawPath=>expectedPath(rawPath,files));
        const attributable=mapped.length>0 && mapped.every(Boolean);
        const targets=attributable ? outcomes.filter(outcome=>mapped.includes(outcome.file)) : outcomes;
        const state: AnalysisState=/syntax error|lexical error|internal|fatal/i.test(kind) ? 'failed' : 'partial';
        const code=/partialparsing/i.test(kind) ? 'scanner-partial-parse' : /syntax error|lexical error/i.test(kind)
            ? 'scanner-total-parse' : /timeout/i.test(kind) ? 'scanner-rule-timeout' : /internal/i.test(kind)
                ? 'scanner-internal-error' : 'scanner-error';
        for (const target of targets) {
            const matching = new Map<string, any>();
            for (const span of spans.filter((s:any)=>expectedPath(s.path,files)===target.file)) {
                matching.set(JSON.stringify([span.start?.line,span.end?.line]), span);
            }
            for (const span of matching.size ? matching.values() : [undefined]) {
                mark([target],state,{code,message:String(error?.message??kind),ruleId:error?.rule_id,
                    startLine:numberLine(span?.start?.line),endLine:numberLine(span?.end?.line)});
            }
        }
    }
    for (const outcome of outcomes) {
        if (outcome.state==='unknown') {outcome.issues.push({code:'scanner-missing-target',file:outcome.file,
            message:'No scanned-target receipt was returned for this expected file.'});}
    }
    return outcomes;
}
