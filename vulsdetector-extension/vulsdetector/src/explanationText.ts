// Extracted from extension.ts (Phase 1, Task 1.6): non-decisive triage text --
// rule-based fallback explanations and the deterministic threat-model fallback
// document. Neither touches vscode or soundness; this is why the plan calls it
// a safe rehearsal for the larger Task 1.10 move.
//
// getRuleBasedExplanation is fully self-contained (no injected deps, no wrapper:
// it is not bound by name in any of scripts/integration_test.cjs,
// scripts/unresolved_ranking_integration_test.cjs, or scripts/smoke_test.cjs).
//
// buildThreatModelFallbackPure is named with a `Pure` suffix, not its original
// bare name: scripts/smoke_test.cjs binds `buildThreatModelFallback` by name
// through a `module.exports.__test = {...}` block appended to the raw bundle
// text (this is easy to miss -- an earlier pass of
// scripts/refactor/audit_free_vars.mjs miscategorized smoke_test.cjs as
// existence-only; it is not). A same-named wrapper stays in extension.ts under
// the exact original five-argument signature. countBy is still injected -- it
// is also called from buildScanDashboard in extension.ts, which has no home of
// its own yet. sanitizePocComment (Task 1.11 continuation) is no longer
// injected: it moved to pocGeneration.ts, its actual domain, so this module
// imports it directly instead of receiving it as a callback.
import * as path from 'path';
import type { ScanCampaign } from './scanOutcome';
import { buildThreatModelCoverageNotes } from './coverageExport';
import type { Finding, ExplainerOutput, DashboardItem } from './findingTypes';
import { sanitizePocComment } from './pocGeneration';

export function getRuleBasedExplanation(finding: Finding): ExplainerOutput | null {
    const ruleId = finding.ruleId.toLowerCase();
    const flagged = (finding.findingCode || '').trim();

    if (ruleId.includes('cwe-121-alloca-unbounded')) {
        return {
            cwe: 'CWE-121',
            explanation: 'The function allocates a stack buffer using an untrusted or insufficiently bounded size, which can exhaust the stack or create a stack-based overflow condition.',
            taint_flow: {
                source: 'record_size is accepted as a function parameter and may be attacker-controlled.',
                propagator: 'record_size is used directly as the allocation size without a strict upper bound.',
                sink: flagged || 'alloca(record_size)'
            },
            fix_suggestion: `#define MAX_RECORD_SIZE 4096

void process_record(int record_size) {
    if (record_size <= 0 || record_size > MAX_RECORD_SIZE) {
        fprintf(stderr, "Invalid record size: %d\\n", record_size);
        return;
    }

    char *buf = (char *)calloc((size_t)record_size, 1);
    if (!buf) {
        fprintf(stderr, "Memory allocation failed\\n");
        return;
    }

    printf("Record size: %d\\n", record_size);
    free(buf);
}`
        };
    }

    if (ruleId.includes('cwe-787-memset-overflow')) {
        return {
            cwe: 'CWE-787',
            explanation: 'The memset call writes a caller-controlled number of bytes, and the code does not prove that this count is within the destination buffer capacity.',
            taint_flow: {
                source: 'record_size is accepted as a function parameter and controls the number of bytes written.',
                propagator: 'record_size reaches memset without a validated upper bound tied to the buffer capacity.',
                sink: flagged || 'memset(buf, 0, record_size)'
            },
            fix_suggestion: `#define MAX_RECORD_SIZE 4096

void process_record(int record_size) {
    if (record_size <= 0 || record_size > MAX_RECORD_SIZE) {
        fprintf(stderr, "Invalid record size: %d\\n", record_size);
        return;
    }

    char *buf = (char *)malloc((size_t)record_size);
    if (!buf) {
        fprintf(stderr, "Memory allocation failed\\n");
        return;
    }

    memset(buf, 0, (size_t)record_size);
    printf("Record size: %d\\n", record_size);
    free(buf);
}`
        };
    }

    if (ruleId.includes('memcpy')) {
        return {
            cwe: finding.cwe,
            explanation: 'The memcpy call copies a length that is not proven to fit inside the destination buffer, which can overwrite memory past the allocated object.',
            taint_flow: {
                source: 'The copy length comes from a function argument or external input.',
                propagator: 'The length reaches memcpy without being checked against the destination capacity.',
                sink: flagged || 'memcpy(destination, source, size)'
            },
            fix_suggestion: `void process_packet(const char *data, size_t len) {
    char *buf = (char *)malloc(64);
    if (!buf) {
        return;
    }

    if (len > 63) {
        len = 63;
    }

    memcpy(buf, data, len);
    buf[len] = '\\0';
    printf("Packet: %s\\n", buf);
    free(buf);
}`
        };
    }

    if (ruleId.includes('cwe-78') || finding.cwe === 'CWE-78') {
        const isDirectCommand = /system\s*\(\s*command\.c_str\s*\(/i.test(flagged) || /command/i.test(flagged);
        return {
            cwe: 'CWE-78',
            explanation: 'The function passes attacker-controlled text to a shell command path. Shell metacharacters can change the intended command and execute attacker-chosen operations.',
            taint_flow: {
                source: isDirectCommand ? 'command parameter' : 'query parameter',
                propagator: isDirectCommand ? 'command reaches system() without a strict allowlist' : 'query is concatenated into a shell command string',
                sink: flagged || 'system(command.c_str())'
            },
            fix_suggestion: isDirectCommand ? `void executeSystemCommand(const std::string& command) {
    std::cout << "Executing Command: " << command << std::endl;

    if (command == "ls -l" || command == "whoami") {
        std::system(command.c_str());
        return;
    }

    std::cerr << "Rejected unsafe command." << std::endl;
}` : `void executeSQLQuery(const std::string& query) {
    std::cout << "Executing SQL Query: " << query << std::endl;
    std::cout << "Rejected shell execution. Use a database client library with parameterized queries instead." << std::endl;
}`
        };
    }

    if (ruleId.includes('cwe-415') || finding.cwe === 'CWE-415') {
        return {
            cwe: 'CWE-415',
            explanation: 'The same pointer is released twice. After the first delete/free, the pointer no longer owns a valid object, so releasing it again can corrupt allocator state.',
            taint_flow: {
                source: 'heap allocation assigned to a raw pointer',
                propagator: 'the pointer remains in scope after the first release',
                sink: 'second delete/free of the same pointer'
            },
            fix_suggestion: `void doubleFreeExample() {
    std::cout << "\\n--- Double Free Example ---\\n";

    int* ptr2 = new int(10);
    std::cout << *ptr2 << std::endl;

    delete ptr2;
    ptr2 = nullptr;
}`
        };
    }

    if (ruleId.includes('cwe-416') || finding.cwe === 'CWE-416') {
        return {
            cwe: 'CWE-416',
            explanation: 'The pointer is dereferenced after its object has been deleted. Once delete/free runs, the pointer is dangling and any later read or write is undefined behavior.',
            taint_flow: {
                source: 'heap allocation assigned to a raw pointer',
                propagator: 'the pointer is deleted but remains available for later use',
                sink: flagged || 'dereference after delete/free'
            },
            fix_suggestion: `void useAfterFreeExample() {
    std::cout << "\\n--- Use After Free Example ---\\n";

    int* ptr = new int(10);
    std::cout << "Value before free: " << *ptr << std::endl;

    *ptr = 20;
    std::cout << "Value before cleanup: " << *ptr << std::endl;

    delete ptr;
    ptr = nullptr;
}`
        };
    }

    return null;
}

export function buildThreatModelFallbackPure(
    files: string[],
    findings: Finding[],
    semgrepFailures: number,
    secretFailures: number,
    llmError: string | undefined,
    deps: {
        countBy: (findings: Finding[], getKey: (finding: Finding) => string) => DashboardItem[];
    }
): string {
    const cweCounts = deps.countBy(findings, finding => finding.cwe || 'CWE-unknown');
    const engineCounts = deps.countBy(findings, finding => finding.engine || 'unknown');
    const topFiles = deps.countBy(findings, finding => path.basename(finding.file || 'unknown')).slice(0, 8);
    const highRisk = findings.filter(f =>
        /CWE-(78|119|120|121|122|134|190|415|416|476|787|798)/i.test(f.cwe)
        || /HIGH|ERROR/i.test(`${f.confidence || ''} ${f.message || ''}`)
    );

    const list = (items: DashboardItem[], empty: string) =>
        items.length > 0
            ? items.map(item => `- ${item.label}: ${item.count}`).join('\n')
            : `- ${empty}`;

    const highRiskLines = highRisk.slice(0, 12).map(f =>
        `- ${f.cwe} in ${path.basename(f.file)}:${f.startLine} - ${sanitizePocComment(f.message || f.ruleId, f.ruleId)}`
    ).join('\n') || '- No high-risk findings were separated from the scan results.';

    const attackVectors = cweCounts.map(item => {
        if (/CWE-78/i.test(item.label)) { return '- Command injection through shell calls built from non-literal or user-controlled input.'; }
        if (/CWE-(119|120|121|122|787)/i.test(item.label)) { return '- Memory corruption through unchecked copy, write, or allocation-size paths.'; }
        if (/CWE-134/i.test(item.label)) { return '- Format-string abuse through user-controlled formatting arguments.'; }
        if (/CWE-190/i.test(item.label)) { return '- Integer wraparound causing undersized allocation or incorrect bounds logic.'; }
        if (/CWE-(415|416)/i.test(item.label)) { return '- Lifetime misuse such as double-free or use-after-free.'; }
        if (/CWE-798/i.test(item.label)) { return '- Hardcoded credential exposure in source code or staged changes.'; }
        return `- ${item.label} attack path requires review of the flagged sink and surrounding validation.`;
    });
    const uniqueAttackVectors = Array.from(new Set(attackVectors));

    return `# VulsDetector Threat Model

## Executive Summary

VulsDetector scanned ${files.length} C/C++ source file(s) and found ${findings.length} static-analysis finding(s). This document was generated from scanner evidence${llmError ? ` after the selected LLM threat-model provider failed: ${sanitizePocComment(llmError)}.` : '.'}

## Scan Coverage

- Files scanned: ${files.length}
- Total findings: ${findings.length}
- Semgrep failures: ${semgrepFailures}
- Secret scan failures: ${secretFailures}

## CWE Breakdown

${list(cweCounts, 'No CWE counts available.')}

## Engine Breakdown

${list(engineCounts, 'No engine counts available.')}

## Flagged Locations to Review

${highRiskLines}

## Top Files

${list(topFiles, 'No file concentration detected.')}

## Threat Hypotheses Requiring Review

${uniqueAttackVectors.length > 0 ? uniqueAttackVectors.join('\n') : '- No attack vectors could be inferred from the scan results.'}

## Mitigation Strategies

- Prioritize high-confidence memory-safety, command-injection, lifetime, and hardcoded-secret findings.
- Add bounds checks tied to the real destination capacity before copy/write operations.
- Avoid shell command construction from user input; use safe APIs or strict allowlists.
- Replace raw ownership patterns with RAII containers such as std::vector, std::string, and smart pointers.
- Move credentials to environment variables or a secret manager and rotate any committed secrets.
- Re-run VulsDetector after fixes and export JSON/CSV/Markdown evidence for comparison.
`;
}

// Task 1.11 continuation: bound by exact name in scripts/smoke_test.cjs's
// `__test` block (`api.buildThreatModelReportDocument(...)`); the whole
// function moved with no wrapper left behind, so extension.ts's import keeps
// the bundle's top-level scope resolving the bound name -- same pattern as
// every other bound-name move in this sweep.
export function buildThreatModelReportDocument(
    content: string,
    metadata: {
        generatedAt: string;
        workspace: string;
        relativeReportPath: string;
        provider: string;
        filesScanned: number;
        findings: number;
        semgrepFailures: number;
        secretFailures: number;
        usedFallback: boolean;
        coverageOnly?: boolean;
        campaign?: ScanCampaign;
    }
): string {
    const header = [
        '> **VulsDetector threat-model metadata**',
        `> - Generated: ${metadata.generatedAt}`,
        `> - Workspace: ${metadata.workspace}`,
        `> - Report: ${metadata.relativeReportPath}`,
        `> - Generator: ${metadata.coverageOnly ? 'deterministic coverage report' : metadata.usedFallback ? 'deterministic scanner fallback' : metadata.provider}`,
        '',
        buildThreatModelCoverageNotes(metadata.campaign),
        '',
        `> - Files scanned: ${metadata.filesScanned}`,
        `> - Raw findings: ${metadata.findings}`,
        `> - Semgrep failures: ${metadata.semgrepFailures}`,
        `> - Secret-scan failures: ${metadata.secretFailures}`,
        '',
        content.trimStart()
    ];
    return `${header.join('\n').trimEnd()}\n`;
}
