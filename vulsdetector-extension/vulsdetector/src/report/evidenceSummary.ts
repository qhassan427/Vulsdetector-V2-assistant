export interface EvidenceSummaryInput {
    text?: unknown;
    source?: unknown;
    effect?: unknown;
    validator?: unknown;
    analyzerPathSteps?: number;
    analysisSources?: unknown;
}

export interface EvidenceSummary {
    label: string;
    text: string;
}

/** Only a recorded lack of an available check belongs in this group. */
export function isUnavailableEvidence(input: EvidenceSummaryInput): boolean {
    return input.source === 'semantic' && input.validator === 'generic'
        && input.effect === 'inconclusive' && typeof input.text === 'string'
        && /^no specialized validator is available for this alert family\.?$/i.test(input.text.trim());
}

type SummaryBuilder = (text: string, input: EvidenceSummaryInput) => string;

const VALIDATOR_LABELS: Record<string, string> = {
    buffer: 'Buffer size check',
    string_termination: 'String ending check',
    guard_validity: 'Bounds check',
    pointer_guard: 'Null check',
    allocation_guard: 'Allocation size check',
    lifetime: 'Memory lifetime check',
    double_free: 'Memory lifetime check',
    command: 'Command input check',
    path: 'File path check',
    generic: 'General code check'
};

const SOURCE_LABELS: Record<string, string> = {
    analyzer_path: 'Analyzer path',
    engine_agreement: 'Analysis source agreement',
    scanner: 'Scanner report',
    policy: 'Review note'
};

function classificationKey(source: string, validator: string, effect: string): string {
    return `${source}\u0000${validator}\u0000${effect}`;
}

function ownValue<T>(map: Record<string, T>, key: string): T | undefined {
    return Object.prototype.hasOwnProperty.call(map, key) ? map[key] : undefined;
}

const SCANNER_NAMES: Record<string, string> = {
    semgrep: 'Semgrep', codeql: 'CodeQL', cppcheck: 'Cppcheck'
};

const BUILT_IN_CHECK_NAMES: Record<string, string> = {
    'vulsdetector-lifetime': "VulsDetector's own memory check",
    'vulsdetector-buffer-summary': "VulsDetector's buffer size check",
    'vulsdetector-interval': "VulsDetector's numeric range check",
    'secret-detector': "VulsDetector's secret check"
};

function joinDescriptions(parts: string[]): string {
    return parts.length <= 2 ? parts.join(' and ')
        : `${parts.slice(0, -1).join(', ')}, and ${parts[parts.length - 1]}`;
}

function describeAnalysisSources(value: unknown): string | undefined {
    if (!Array.isArray(value)) { return undefined; }
    const sources = [...new Set(value.filter((source): source is string => typeof source === 'string')
        .map(source => source.trim().toLowerCase()).filter(Boolean))];
    if (!sources.length) { return undefined; }
    const scanners: string[] = [];
    const checks: string[] = [];
    const others: string[] = [];
    for (const source of sources) {
        const scanner = ownValue(SCANNER_NAMES, source);
        const check = ownValue(BUILT_IN_CHECK_NAMES, source);
        if (scanner) { scanners.push(scanner); }
        else if (check) { checks.push(check); }
        else { others.push(source); }
    }
    const parts: string[] = [];
    if (scanners.length) {
        parts.push(`${scanners.length} ${scanners.length === 1 ? 'scanner' : 'scanners'} (${scanners.join(', ')})`);
    }
    parts.push(...checks);
    if (others.length) {
        parts.push(`${others.length} other analysis ${others.length === 1 ? 'source' : 'sources'} (${others.join(', ')})`);
    }
    return joinDescriptions(parts);
}

function sameReason(text: string, expected: string): boolean {
    return text.trim().toLowerCase() === expected.trim().toLowerCase();
}

function withOriginalReason(prefix: string, text: string): string {
    return text ? `${prefix}: ${text}` : `${prefix}.`;
}

const summarizeLifetimeSupport: SummaryBuilder = text => {
    const freedMoreThanOnce = text.match(/^([A-Za-z_]\w*) is released more than once\.?$/i);
    if (freedMoreThanOnce) {
        return `The code frees ${freedMoreThanOnce[1]} more than once.`;
    }
    const accessedAfterRelease = text.match(/^([A-Za-z_]\w*) is dereferenced after release\.?$/i);
    if (accessedAfterRelease) {
        return `The code accesses ${accessedAfterRelease[1]} after it is released.`;
    }
    const earlyReturnLeak = text.match(/^([A-Za-z_]\w*) remains allocated on a local early-return path\.?$/i);
    if (earlyReturnLeak) {
        return `A local early-return path may leave ${earlyReturnLeak[1]} allocated.`;
    }
    return 'The memory-lifetime check found a possible issue on this path.';
};

const SUMMARIES: Record<string, SummaryBuilder> = {
    [classificationKey('semantic', 'buffer', 'supports')]: text => {
        if (/^constant copy length exceeds the proven source capacity\.?$/i.test(text)) {
            return 'The copy may read beyond the source buffer’s known capacity.';
        }
        if (/^copy length exceeds the proven destination capacity\.?$/i.test(text)) {
            return 'The copy may write beyond the destination buffer’s known capacity.';
        }
        return 'The buffer-size check found a possible capacity mismatch.';
    },
    [classificationKey('semantic', 'buffer', 'refutes')]: text => {
        if (/^constant copy length fits within the proven compile-time source array\.?$/i.test(text)) {
            return 'This check found that the copy length fits within the known source array.';
        }
        if (/^(?:constant )?copy length fits within the proven destination capacity\.?$/i.test(text)) {
            return 'This check found that the copy fits within the known destination capacity.';
        }
        return 'The buffer-size check found a result that may limit this alert.';
    },
    [classificationKey('semantic', 'buffer', 'inconclusive')]: text =>
        /^buffer capacity or write extent could not be proven\.?$/i.test(text)
            ? 'The analyzer could not establish the buffer size or how much data is written.'
            : 'The buffer-size check did not reach a conclusion.',

    [classificationKey('semantic', 'string_termination', 'supports')]: text =>
        /^the source literal fills or exceeds the destination limit, so strncpy does not append a terminator\.?$/i.test(text)
            ? 'This copy may leave the destination text without the zero byte that marks its end.'
            : 'The string-ending check found a possible concern.',
    [classificationKey('semantic', 'string_termination', 'refutes')]: text =>
        /^the source literal is shorter than the destination limit, so strncpy pads with a terminator\.?$/i.test(text)
            ? 'The source text is short enough for this call to add the zero byte that marks its end.'
            : 'The string-ending check found a result that may limit this alert.',
    [classificationKey('semantic', 'string_termination', 'inconclusive')]: text =>
        /^destination identity could not be proven\.?$/i.test(text)
            ? 'The analyzer could not identify the destination buffer.'
            : 'The string-ending check did not reach a conclusion.',

    [classificationKey('semantic', 'guard_validity', 'supports')]: text =>
        /^indexed memory write using [A-Za-z_]\w* occurs without a preceding bounds guard\.?$/i.test(text)
            ? 'A write using this index may happen without an earlier bounds check.'
            : 'The bounds check reported a possible concern.',
    [classificationKey('semantic', 'guard_validity', 'refutes')]: text =>
        /^memory access is protected by an active upper-bounds guard on [A-Za-z_]\w*\.?$/i.test(text)
            ? 'An earlier check limits the index used for this memory access.'
            : 'The bounds check found a result that may limit this alert.',
    [classificationKey('semantic', 'guard_validity', 'inconclusive')]: text =>
        /^indexed write uses [A-Za-z_]\w*, but the destination capacity is not locally provable\.?$/i.test(text)
            ? 'The write uses an index, but the destination capacity is not known locally.'
            : 'The bounds check did not reach a conclusion.',

    [classificationKey('semantic', 'pointer_guard', 'supports')]: text =>
        /^[A-Za-z_]\w* is dereferenced outside any active null guard block\.?$/i.test(text)
            ? 'The analyzer found a read or write through this pointer without a check that it is not NULL.'
            : 'The null-check analysis found a possible concern when reading or writing through this pointer.',
    [classificationKey('semantic', 'pointer_guard', 'refutes')]: text =>
        /^[A-Za-z_]\w* is safely guarded against null before dereference\.?$/i.test(text)
            ? 'The analyzer found a check that this pointer is not NULL before reading or writing through it.'
            : 'The null-check analysis found a result that may limit this alert.',
    [classificationKey('semantic', 'pointer_guard', 'inconclusive')]: text => {
        if (sameReason(text, 'no stale local null guard was established')) {
            return 'A separate null-check analysis did not reach a conclusion here.';
        }
        return withOriginalReason('A separate null-check analysis did not reach a conclusion here', text || 'No reason was recorded.');
    },

    [classificationKey('semantic', 'allocation_guard', 'supports')]: text => {
        const reassignedCount = text.match(/^the allocation guard checked ([A-Za-z_]\w*), but \1 is reassigned before allocation\.?$/i);
        return reassignedCount
            ? `The code checks ${reassignedCount[1]} before reserving memory, but its value changes before the memory is reserved.`
            : 'The allocation-size check found a possible concern.';
    },
    [classificationKey('semantic', 'allocation_guard', 'refutes')]: text =>
        /^allocation multiplication uses sizeof\(char\), whose value is exactly one\.?$/i.test(text)
            ? 'This check found that sizeof(char) has size 1, so it adds no larger multiplier.'
            : 'The allocation-size check found a result that may limit this alert.',
    [classificationKey('semantic', 'allocation_guard', 'inconclusive')]: text =>
        /^allocation operand type was not locally established\.?$/i.test(text)
            ? 'The analyzer could not establish the type used in the allocation size calculation.'
            : 'The allocation-size check did not reach a conclusion.',

    [classificationKey('semantic', 'lifetime', 'supports')]: summarizeLifetimeSupport,
    [classificationKey('semantic', 'lifetime', 'refutes')]: text =>
        /^[A-Za-z_]\w* receives a fresh allocation before its later use and release\.?$/i.test(text)
            ? 'This check found that the pointer receives new memory before it is used and freed again.'
            : 'The memory-lifetime check found a result that may limit this alert.',
    [classificationKey('semantic', 'lifetime', 'inconclusive')]: text =>
        /^release operations for [A-Za-z_]\w* occur in mutually exclusive control-flow branches\.?$/i.test(text)
            ? 'The frees occur in branches that cannot both run, so this check did not establish a double free.'
            : 'The memory-lifetime check did not reach a conclusion on this path.',

    [classificationKey('semantic', 'command', 'supports')]: text =>
        /^a non-literal value reaches a shell-interpreting process api without an evident strict allowlist\.?$/i.test(text)
            ? 'The shell command uses a computed value; this check did not find a strict list of allowed values.'
            : 'The command-input check found a possible concern.',
    [classificationKey('semantic', 'command', 'refutes')]: text =>
        /^shell sink receives a fixed string literal\.?$/i.test(text)
            ? 'This check found that the shell command uses fixed text written in the code.'
            : 'The command-input check found a result that may limit this alert.',
    [classificationKey('semantic', 'command', 'inconclusive')]: text =>
        /^a possible allowlist exists but shell invocation still requires path-sensitive review\.?$/i.test(text)
            ? 'A possible list of allowed values exists; review which branches run before the shell command.'
            : 'The command-input check did not reach a conclusion.',

    [classificationKey('semantic', 'path', 'supports')]: text =>
        /^externally influenced path reaches file access without evident canonical containment\.?$/i.test(text)
            ? 'Input from outside the code affects the file path; this check did not find a check that keeps it inside the allowed folder.'
            : 'The file-path check found a possible concern.',
    [classificationKey('semantic', 'path', 'refutes')]: text =>
        /^the opened path [A-Za-z_]\w* is the canonicalized one and a containment check rejects escapes before access\.?$/i.test(text)
            ? 'This check found that the code resolves the file path and rejects paths outside the allowed folder before opening the file.'
            : 'The file-path check found a result that may limit this alert.',
    [classificationKey('semantic', 'path', 'inconclusive')]: text =>
        /^file access exists but external control was not established\.?$/i.test(text)
            ? 'File access was found, but external control of the path was not established.'
            : 'The file-path check did not reach a conclusion.',

    [classificationKey('semantic', 'generic', 'supports')]: () =>
        'A general code check found a concern for this alert.',
    [classificationKey('semantic', 'generic', 'refutes')]: () =>
        'A general code check recorded evidence that may limit this alert.',
    [classificationKey('semantic', 'generic', 'inconclusive')]: text =>
        /^no specialized validator is available for this alert family\.?$/i.test(text)
            ? 'No specialized code check is available for this alert type.'
            : 'The general code check did not reach a conclusion.',

    [classificationKey('scanner', '*', 'supports')]: () =>
        'A scanner reported this alert; that result is one input to the review.',
    [classificationKey('scanner', '*', 'refutes')]: () =>
        'The scanner result may limit this alert.',
    [classificationKey('scanner', '*', 'inconclusive')]: text =>
        sameReason(text, 'Scanner alert has no additional local supporting or refuting evidence.')
            ? 'The scanner reported this alert, but local analysis added no evidence either way.'
            : withOriginalReason('The scanner report did not establish a local evidence effect', text),
    [classificationKey('scanner', '*', '*')]: text =>
        withOriginalReason('The scanner entry’s effect is unrecognized', text),

    [classificationKey('engine_agreement', '*', 'supports')]: (text, input) => {
        const count = text.match(/^(\d+) (?:independent engines? corroborate the alert|analysis sources? reported this alert)\.?$/i)?.[1];
        if (!count) {
            return withOriginalReason('Analysis source agreement was recorded, but the supporting sources are unclear', text);
        }
        const sources = describeAnalysisSources(input.analysisSources);
        return sources ? `${sources} reported this alert.`
            : `${count} analysis ${Number(count) === 1 ? 'source' : 'sources'} reported this alert; their names were not recorded.`;
    },
    [classificationKey('engine_agreement', '*', '*')]: text =>
        withOriginalReason('Analysis source agreement was recorded, but its effect is unrecognized', text),

    [classificationKey('analyzer_path', '*', 'supports')]: (text, input) => {
        const nodeCount = text.match(/^analyzer supplied a (\d+)-node path\.?$/i)?.[1];
        const hasPathSection = input.analyzerPathSteps !== undefined;
        const steps = hasPathSection ? input.analyzerPathSteps : (nodeCount ? Number(nodeCount) : undefined);
        if (steps && Number.isFinite(steps)) {
            const pathSuffix = hasPathSection ? '; see path below' : '';
            return `The analyzer traced ${steps} ${steps === 1 ? 'step' : 'steps'} through the code${pathSuffix}.`;
        }
        return hasPathSection
            ? 'The analyzer recorded a path through the code; see path below.'
            : withOriginalReason('The analyzer recorded a path through the code', text);
    },
    [classificationKey('analyzer_path', '*', '*')]: text =>
        withOriginalReason('The analyzer path effect is unrecognized; a path is context for review', text),

    [classificationKey('policy', '*', 'priority_only')]: text => {
        if (sameReason(text, 'Finding is new relative to the previous workspace scan.')) {
            return 'This alert was absent from the previous scan.';
        }
        if (sameReason(text, 'Evidence changed relative to the previous workspace scan.')
            || sameReason(text, 'Finding evidence changed relative to the previous workspace scan.')) {
            return 'The evidence changed since the previous scan.';
        }
        if (sameReason(text, 'Finding is already present in the previous workspace scan.')
            || sameReason(text, 'Finding was already present in the previous workspace scan.')) {
            return 'This alert was already present in the previous scan.';
        }
        if (sameReason(text, 'A narrow deterministic rule invariant increases review priority but does not prove likelihood.')) {
            return 'A specific code pattern matched, so this alert appears earlier in the review list; this is not an attack probability.';
        }
        if (sameReason(text, 'Generic syntax lead receives a reduced priority score; property-specific unresolved leads with stronger evidence still rank above it, though a syntax lead with strong ladder evidence of its own may still outrank a weaker property-specific one.')) {
            return 'This alert starts from a broad syntax pattern, which lowers its review priority. Stronger recorded evidence can still move it ahead of other alerts.';
        }
        return withOriginalReason('A review-order note was recorded; it does not decide whether this alert is valid', text || 'No reason was recorded.');
    },
    [classificationKey('policy', '*', '*')]: text =>
        withOriginalReason('The review note’s effect is unrecognized', text)
};

export function summarizeEvidence(input: EvidenceSummaryInput): EvidenceSummary {
    const text = typeof input.text === 'string' ? input.text : '';
    const source = typeof input.source === 'string' ? input.source : '';
    const rawValidator = typeof input.validator === 'string' ? input.validator : '';
    const validator = rawValidator === 'double_free' ? 'lifetime' : rawValidator;
    const effect = typeof input.effect === 'string' ? input.effect : '';
    const validatorLabel = ownValue(VALIDATOR_LABELS, validator);
    const sourceLabel = ownValue(SOURCE_LABELS, source);
    const label = source === 'semantic'
        ? validatorLabel || 'Unrecognized check type'
        : sourceLabel || 'Classification unavailable';
    const exactKey = classificationKey(source, validator, effect);
    const sourceEffectKey = classificationKey(source, '*', effect);
    const sourceFallbackKey = classificationKey(source, '*', '*');
    const builder = ownValue(SUMMARIES, exactKey) || ownValue(SUMMARIES, sourceEffectKey);
    const knownEffectText = ownValue({
        supports: 'This entry is recorded as supporting the alert; review its original reason',
        refutes: 'This entry is recorded as evidence that may limit the alert; review its original reason',
        inconclusive: 'This entry did not reach a conclusion; review its original reason',
        priority_only: 'This entry affects review order; it does not establish whether the alert is valid'
    }, effect);
    const knownClassification = source === 'semantic' ? Boolean(validatorLabel) : Boolean(sourceLabel);
    const knownEffectFallback = knownClassification && knownEffectText
        ? withOriginalReason(knownEffectText, text) : undefined;
    const sourceFallback = ownValue(SUMMARIES, sourceFallbackKey);
    const fallbackText = source === 'semantic'
        ? withOriginalReason(
            validatorLabel
                ? `${validatorLabel} has an effect this view does not recognize`
                : 'This code check type is not recognized',
            text
        )
        : sourceLabel
            ? withOriginalReason(`${sourceLabel} has an effect this view does not recognize`, text)
            : withOriginalReason('Evidence classification is unavailable', text);

    return {
        label,
        text: builder ? builder(text, input)
            : knownEffectFallback || (sourceFallback ? sourceFallback(text, input) : fallbackText)
    };
}
