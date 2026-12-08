// Extracted from extension.ts (Phase 1, Task 1.11): rule-identity primitives --
// mapping a raw ruleId/message to a CWE, normalizing a ruleId for display or
// comparison across engines, and producing rule-specific remediation guidance text.
//
// These four were left in extension.ts through Tasks 1.9/1.10 specifically because
// patchVerify.ts and reportRender.ts both needed comparableRuleId/displayRuleId --
// an injected-dependency workaround, documented at the time as a deliberate
// deferral to this task. The shared-helper policy (clause b) forbids leaving a
// helper in extension.ts for clean modules to import back, so it moves here now
// and patchVerify.ts/reportRender.ts import it directly instead of receiving it
// as a deps callback. extractCwe and getRuleGuidance join it as the rest of the
// same small rule-identity community (comparableRuleId calls displayRuleId
// directly; extractCwe and getRuleGuidance have no cross-calls into the others
// but share the same domain and no other existing module owns it).
//
// Adjudication-identifier hard-stop grep (sound|refute|judge|adjudicat, case
// insensitive) against all 4 bodies: zero hits -- these format/map rule
// identifiers and text, they do not decide anything.
import type { Finding } from './findingTypes';

export function extractCwe(text: string): string {
    if (!text) { return 'CWE-unknown'; }

    // Direct CWE match (Semgrep style)
    const match = text.match(/CWE-\d+/i);
    if (match) { return match[0].toUpperCase(); }

    // CodeQL rule ID -> CWE mapping
    const codeqlCweMap: Record<string, string> = {
        'cpp/use-after-free': 'CWE-416',
        'cpp/double-free': 'CWE-415',
        'cpp/uncontrolled-format-string': 'CWE-134',
        'cpp/overrunning-write': 'CWE-120',
        'cpp/very-likely-overrunning-write': 'CWE-120',
        'cpp/unbounded-write': 'CWE-120',
        'cpp/badly-bounded-write': 'CWE-120',
        'cpp/uninitialized-local': 'CWE-457',
        'cpp/tainted-path': 'CWE-22',
        'cpp/command-line-injection': 'CWE-78',
        'cpp/sql-injection': 'CWE-89',
        'cpp/integer-overflow-tainted': 'CWE-190',
        'cpp/integer-multiplication-cast-to-long': 'CWE-190',
        'cpp/cleartext-transmission': 'CWE-319',
        'cpp/dangerous-function-overflow': 'CWE-676',
        'cpp/return-stack-allocated-memory': 'CWE-562',
        'cpp/new-free-mismatch': 'CWE-762',
        'cpp/invalid-pointer-deref': 'CWE-787',
        'cpp/unsafe-strcat': 'CWE-120',
        'cpp/unsafe-strcpy': 'CWE-120',
        'cpp/unsafe-sprintf': 'CWE-120',
        'cpp/unused-local-variable': 'CWE-563',
        'cpp/new-array-delete-mismatch': 'CWE-762',
        'cpp/path-injection': 'CWE-22',
        'cpp/incorrect-allocation-error-handling': 'CWE-391',
    };

    if (codeqlCweMap[text]) { return codeqlCweMap[text]; }

    return 'CWE-unknown';
}

export function displayRuleId(ruleId: string): string {
    const cweIndex = ruleId.toLowerCase().lastIndexOf('cwe-');
    return cweIndex >= 0 ? ruleId.slice(cweIndex) : ruleId;
}

export function comparableRuleId(ruleId: string): string {
    return displayRuleId(ruleId).trim().toLowerCase();
}

export function getRuleGuidance(finding: Finding): string {
    const ruleId = finding.ruleId.toLowerCase();
    const flagged = (finding.findingCode || '').trim();

    if (ruleId.includes('cwe-121-alloca-unbounded')) {
        return `Rule-specific guidance:
- Vulnerability: stack exhaustion / stack-based overflow risk from unbounded alloca size.
- Exact sink: ${flagged || 'alloca(size)'}.
- Source: the size expression passed to alloca, if it is derived from a parameter or external input.
- Propagator: missing validation that constrains the allocation size to a safe upper bound.
- Good fix: reject non-positive and overly large sizes before allocation; prefer heap allocation with malloc/calloc plus null check and free, or use a fixed-size bounded stack buffer.`;
    }

    if (ruleId.includes('cwe-787-memset-overflow')) {
        return `Rule-specific guidance:
- Vulnerability: out-of-bounds write risk when memset count is not proven bounded by the destination buffer capacity.
- Exact sink: ${flagged || 'memset(destination, value, count)'}.
- Source: the count expression passed to memset, if it is derived from a parameter or external input.
- Propagator: missing validation that count <= destination buffer size.
- Good fix: validate the count against the actual destination capacity before memset, or allocate the destination based on the validated count and check allocation success.`;
    }

    if (ruleId.includes('memcpy')) {
        return `Rule-specific guidance:
- Vulnerability: unchecked copy size can exceed destination capacity.
- Exact sink: ${flagged || 'memcpy(destination, source, size)'}.
- Source: the copy size or source data if controlled externally.
- Propagator: missing validation that copy size <= destination capacity.
- Good fix: validate or clamp the copy size, null-check allocated buffers, and terminate strings when treating copied bytes as text.`;
    }

    return `Rule-specific guidance:
- Use the exact flagged line as the sink.
- Explain only the vulnerability shown in the provided code and static-analysis message.
- Make the smallest safe fix that addresses the flagged line.`;
}
