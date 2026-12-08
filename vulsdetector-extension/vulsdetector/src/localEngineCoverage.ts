import { randomUUID } from 'crypto';
import type { Finding } from './findingTypes';
import type { AnalysisIssue, EngineFileOutcome, ScanReceipt } from './scanOutcome';
import { sourceIdentity } from './scanOutcome';
import { snapshotHash } from './scanSnapshot';
import { analyzeIntegerIntervals, functionRanges } from './intervalAnalyzer';
import { analyzeInterproceduralBuffers, analyzeInterproceduralLifetime, parseFunctions, type FunctionSummary } from './functionSummaries';
import { scanTextForSecrets } from './secretScan';
import type { LegacyEngineRun } from './scanCampaign';
import type { LocalAnalysisLoadSkip } from './localAnalysisBudget';

export type CapturedLocalSource = { file: string; text: string; receipt: ScanReceipt };

function makeOutcome(
    engine: string,
    file: string,
    baseReceipt: ScanReceipt,
    state: EngineFileOutcome['state'],
    items: Finding[],
    issues: AnalysisIssue[]
): EngineFileOutcome {
    const receipt: ScanReceipt = {
        ...baseReceipt,
        toolIdentity: `${engine}:bounded-text-v1`,
        analysisVersion: 'bounded-text-v1'
    };
    return {
        file,
        engine,
        configurationId: receipt.configurationId,
        state,
        sourceMode: 'raw',
        mapping: 'exact',
        receipt,
        findings: items,
        issues
    };
}

function buildPerFileRun(
    engine: 'vulsdetector-interval' | 'secrets',
    sources: readonly CapturedLocalSource[],
    signal?: AbortSignal
): LegacyEngineRun {
    const findings: Finding[] = [];
    const outcomes: EngineFileOutcome[] = [];
    let failure: string | undefined;

    if (!signal?.aborted) {
        try {
            for (const source of sources) {
                try {
                    findings.push(...(engine === 'secrets'
                        ? scanTextForSecrets(source.file, source.text)
                        : analyzeIntegerIntervals(source.file, source.text)));
                } catch (error) {
                    const msg = String(error).slice(0, 1200);
                    outcomes.push(makeOutcome(engine, source.file, source.receipt, 'failed', [], [
                        { code: `${engine}-failed`, file: source.file, message: msg }
                    ]));
                }
            }
        } catch (error) {
            failure = String(error);
        }
    }

    for (const source of sources) {
        if (outcomes.some(outcome => sourceIdentity(outcome.file) === sourceIdentity(source.file))) {
            continue;
        }
        const items = findings.filter(finding => sourceIdentity(finding.file) === sourceIdentity(source.file));
        let state: EngineFileOutcome['state'] = 'complete';
        const reasons: string[] = [];
        if (signal?.aborted) {
            state = 'cancelled';
            reasons.push('Local check cancelled.');
        } else if (failure) {
            state = 'failed';
            reasons.push(failure);
        } else if (snapshotHash(source.text) !== source.receipt.sourceSha256) {
            state = 'unknown';
            reasons.push('Captured text does not match its source receipt.');
        } else if (
            engine === 'vulsdetector-interval'
            && (/\b(class|template|namespace|goto|setjmp|longjmp)\b|^\s*#\s*(if|ifdef|ifndef|define)\b/m.test(source.text))
        ) {
            state = 'partial';
            reasons.push('Source contains constructs outside the bounded text interval check.');
        }
        if (
            state === 'complete'
            && engine === 'vulsdetector-interval'
            && (parseFunctions(source.file, source.text).length > functionRanges(source.text).length
                || (!functionRanges(source.text).length && /\{/.test(source.text)))
        ) {
            state = 'partial';
            reasons.push('Some source function bodies are outside the supported text interval signatures.');
        }
        const issues: AnalysisIssue[] = reasons.map(message => ({
            code: `${engine}-${state}`,
            file: source.file,
            message: message.slice(0, 1200)
        }));
        outcomes.push(makeOutcome(engine, source.file, source.receipt, state, items, issues));
    }

    return { engine, enabled: true, status: 'recorded bounded text checks', findings, outcomes };
}

/** Runs per-file local checks (`vulsdetector-interval` and `secrets`) on a captured batch. */
export function runPerFileLocalEngines(
    sources: readonly CapturedLocalSource[],
    signal?: AbortSignal
): LegacyEngineRun[] {
    return (['vulsdetector-interval', 'secrets'] as const).map(engine => buildPerFileRun(engine, sources, signal));
}

export interface InterproceduralLocalEngineInput {
    admittedFiles: readonly string[];
    selectedSources: readonly CapturedLocalSource[];
    skippedOrFailed?: readonly LocalAnalysisLoadSkip[];
    receiptsByFile?: ReadonlyMap<string, ScanReceipt>;
    signal?: AbortSignal;
}

function findReceipt(
    file: string,
    receiptsByFile?: ReadonlyMap<string, ScanReceipt>
): ScanReceipt {
    if (receiptsByFile) {
        const direct = receiptsByFile.get(file) ?? receiptsByFile.get(sourceIdentity(file));
        if (direct) {
            return direct;
        }
        for (const [k, v] of receiptsByFile.entries()) {
            if (sourceIdentity(k) === sourceIdentity(file) || sourceIdentity(v.sourceUri) === sourceIdentity(file)) {
                return v;
            }
        }
    }
    return {
        id: randomUUID(),
        sourceUri: file,
        sourceSha256: '',
        configurationId: 'default',
        rulesSha256: '',
        toolIdentity: 'unrecorded',
        dependencyState: 'unknown',
        analysisVersion: 'bounded-text-v1'
    };
}

/**
 * Runs interprocedural local summary checks (`vulsdetector-lifetime`, `vulsdetector-buffer-summary`)
 * across a budgeted selection of sources while emitting explicit outcomes for every admitted file.
 * Whenever any admitted file is omitted from the interprocedural selection, selected files are marked
 * `partial` with `local-analysis-partial-scope` because cross-file summaries were computed on a partial set.
 */
export function runInterproceduralLocalEngines(input: InterproceduralLocalEngineInput): LegacyEngineRun[] {
    const selectedByIdentity = new Map<string, CapturedLocalSource>();
    for (const source of input.selectedSources) {
        selectedByIdentity.set(sourceIdentity(source.file), source);
    }
    const skippedByIdentity = new Map<string, LocalAnalysisLoadSkip>();
    for (const skip of input.skippedOrFailed ?? []) {
        skippedByIdentity.set(sourceIdentity(skip.file), skip);
    }

    const admittedIdentities = new Set(input.admittedFiles.map(f => sourceIdentity(f)));
    const hasOmittedAdmittedFiles = (input.skippedOrFailed?.length ?? 0) > 0
        || [...admittedIdentities].some(id => !selectedByIdentity.has(id));

    const summaryInputs = input.selectedSources.map(source => ({ file: source.file, source: source.text }));

    return (['vulsdetector-lifetime', 'vulsdetector-buffer-summary'] as const).map(engine => {
        let findings: Finding[] = [];
        let summaries: FunctionSummary[] | undefined;
        let failure: string | undefined;

        if (!input.signal?.aborted && summaryInputs.length > 0) {
            try {
                const result = engine === 'vulsdetector-lifetime'
                    ? analyzeInterproceduralLifetime(summaryInputs)
                    : analyzeInterproceduralBuffers(summaryInputs);
                summaries = result.summaries;
                findings = result.findings.map(finding => ({
                    ...finding,
                    dataFlow: {
                        engine,
                        source: 'summary-path',
                        nodes: finding.pathNodes
                    }
                }));
            } catch (error) {
                failure = String(error);
            }
        }

        const outcomes: EngineFileOutcome[] = [];
        const seen = new Set<string>();
        for (const file of input.admittedFiles) {
            const id = sourceIdentity(file);
            if (seen.has(id)) {
                continue;
            }
            seen.add(id);

            const selected = selectedByIdentity.get(id);
            if (!selected) {
                const skip = skippedByIdentity.get(id);
                const receipt = findReceipt(file, input.receiptsByFile);
                if (input.signal?.aborted) {
                    outcomes.push(makeOutcome(engine, file, receipt, 'cancelled', [], [
                        { code: `${engine}-cancelled`, file, message: 'Local check cancelled.' }
                    ]));
                } else if (skip) {
                    outcomes.push(makeOutcome(engine, file, receipt, skip.state, [], [
                        { code: skip.code, file, message: skip.message.slice(0, 1200) }
                    ]));
                } else {
                    outcomes.push(makeOutcome(engine, file, receipt, 'skipped', [], [
                        {
                            code: 'local-analysis-file-limit',
                            file,
                            message: 'File was not selected within the interprocedural local summary budget.'
                        }
                    ]));
                }
                continue;
            }

            const items = findings.filter(finding => sourceIdentity(finding.file) === id);
            let state: EngineFileOutcome['state'] = 'complete';
            const reasons: string[] = [];
            const extraIssues: AnalysisIssue[] = [];

            if (input.signal?.aborted) {
                state = 'cancelled';
                reasons.push('Local check cancelled.');
            } else if (failure) {
                state = 'failed';
                reasons.push(failure);
            } else if (snapshotHash(selected.text) !== selected.receipt.sourceSha256) {
                state = 'unknown';
                reasons.push('Captured text does not match its source receipt.');
            } else {
                if (summaries) {
                    const own = summaries.filter(summary => sourceIdentity(summary.file) === id);
                    reasons.push(...new Set(own.flatMap(summary => summary.incompleteReasons)));
                    if (!own.length && /\{/.test(selected.text)) {
                        reasons.push('No supported text function body was recognized.');
                    }
                    if (/^\s*#\s*(if|ifdef|ifndef|define)\b/m.test(selected.text)) {
                        reasons.push('Preprocessor configuration is outside the text summary check.');
                    }
                    if (/\b(class|template|namespace|goto|setjmp|longjmp)\b/.test(selected.text)) {
                        reasons.push('Source contains constructs outside the bounded text summary check.');
                    }
                    if (reasons.length) {
                        state = 'partial';
                    }
                }
                if (hasOmittedAdmittedFiles) {
                    state = 'partial';
                    extraIssues.push({
                        code: 'local-analysis-partial-scope',
                        file: selected.file,
                        message: 'Interprocedural summary analysis ran on a budgeted subset of admitted repository files.'
                    });
                }
            }

            const issues: AnalysisIssue[] = [
                ...reasons.map(message => ({
                    code: `${engine}-${state}`,
                    file: selected.file,
                    message: message.slice(0, 1200)
                })),
                ...extraIssues
            ];
            outcomes.push(makeOutcome(engine, selected.file, selected.receipt, state, items, issues));
        }

        return { engine, enabled: true, status: 'recorded bounded text checks', findings, outcomes };
    });
}

/** Receipts describe execution of bounded text checks, never universal C/C++ coverage. */
export function runCapturedLocalEngines(sources: Array<{ file: string; text: string; receipt: ScanReceipt }>, signal?: AbortSignal): LegacyEngineRun[] {
    const perFile = runPerFileLocalEngines(sources, signal);
    const receiptsByFile = new Map<string, ScanReceipt>(sources.map(s => [sourceIdentity(s.file), s.receipt]));
    const interproc = runInterproceduralLocalEngines({
        admittedFiles: sources.map(s => s.file),
        selectedSources: sources,
        skippedOrFailed: [],
        receiptsByFile,
        signal
    });
    const byEngine = new Map<string, LegacyEngineRun>([...perFile, ...interproc].map(r => [r.engine, r]));
    return ['vulsdetector-interval', 'vulsdetector-lifetime', 'vulsdetector-buffer-summary', 'secrets']
        .map(engine => byEngine.get(engine)!);
}
