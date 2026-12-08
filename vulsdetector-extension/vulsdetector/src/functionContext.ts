// Extracted from extension.ts (Phase 1, Task 1.8; extended in Task 1.11): function-
// and line-range-context primitives -- locating a function's name and its
// enclosing/exact source text at a given line.
//
// This is the SAFE remainder of what the refactor plan called "the 32-symbol
// function-context community": measurement (BFS over the current call graph,
// restricted to the SAFE subgraph) showed that community has shrunk to just these
// 4 leaf functions since the plan was written -- most of the rest already moved
// into workspaceContext.ts/adjudication.ts/triageContext.ts in earlier tasks, and
// the remainder (buildWorkspaceContext, collectRequestedTriageContext,
// diagnosticsInScope, extractCodeContext, runFixContextVerification) is COUPLED
// (reaches vscode transitively) and stays in extension.ts. Confirmed via
// scripts/refactor/audit_free_vars.mjs + a bidirectional call-graph BFS limited to
// the SAFE class before moving anything.
//
// Dependency-direction check (per the plan's Task 1.8 instruction, before moving):
// verifySuggestedFix (patch verification, Task 1.9's target) calls
// getReplacementFunctionWarning, which calls extractFunctionName -- context is
// called BY patch-verification, never the reverse. The plan's inferred Task
// 1.8-before-1.9 ordering is confirmed correct; no swap needed.
//
// Adjudication-identifier hard-stop grep (sound|refute|judge|adjudicat, case
// insensitive) against all 4 bodies: zero hits. Clear to move without manual
// review, despite extractFunctionSource/extractFunctionContext calling into
// extractEnclosingFunctionSource/extractEnclosingFunctionContext from
// ./adjudication -- those two are pure text-slicing helpers, not judge/refute
// logic, and this module only imports them, it does not touch adjudication.ts.
//
// extractFunctionSource keeps its exact original name and three-argument
// signature (no deps injection needed): integration_test.cjs binds
// `extractFunctionSource` by name through a `module.exports.__test = {...}`
// block appended to the raw bundle text (9 call sites). Since the signature is
// unchanged, extension.ts imports this export directly under its own name with no
// wrapper. extractFunctionContext, extractFunctionName, and
// getReplacementFunctionWarning have zero hits across all three by-name binder
// files (integration_test.cjs, unresolved_ranking_integration_test.cjs,
// smoke_test.cjs), so they also move with their bare names and no wrapper.
//
// Task 1.11 added extractLineRangeSource: same source-slicing domain (unlike
// extractFunctionSource/extractFunctionContext it takes an explicit line range
// rather than locating an enclosing function), and it was previously left in
// extension.ts only because patchVerify.ts (Task 1.9) needed it too -- an
// injected-dependency workaround the shared-helper policy (clause b) forbids
// once a real owning module exists. patchVerify.ts now imports it directly.
import * as fs from 'fs';
import { extractEnclosingFunctionContext, extractEnclosingFunctionSource } from './adjudication';
import { hasMeaningfulCodeChange } from './explainerContract';

export function extractFunctionSource(filePath: string, startLine: number, endLine: number): string {
    return extractEnclosingFunctionSource(fs.readFileSync(filePath, 'utf8'), startLine, endLine);
}

export function extractFunctionContext(filePath: string, startLine: number, endLine: number): { source: string; startLine: number; endLine: number } {
    return extractEnclosingFunctionContext(fs.readFileSync(filePath, 'utf8'), startLine, endLine);
}

export function extractFunctionName(code: string): string | null {
    const match = code.match(/(?:^|\n)\s*(?:[\w:<>~*&[\],]+\s+)+\**\s*([A-Za-z_]\w*)\s*\([^;{}]*\)\s*(?:const\s*)?(?:noexcept\s*)?\{/);
    return match?.[1] || null;
}

export function getReplacementFunctionWarning(fix: string, originalCode: string): string | null {
    const originalFunctionName = extractFunctionName(originalCode);
    if (!originalFunctionName) {
        return 'Could not identify the original function name, so the fix cannot be safely applied automatically.';
    }

    const replacementFunctionName = extractFunctionName(fix);
    if (!replacementFunctionName) {
        return 'The fix is a code fragment, not a complete replacement function.';
    }

    if (replacementFunctionName !== originalFunctionName) {
        return `The fix defines ${replacementFunctionName}(), but it must replace the original ${originalFunctionName}() function.`;
    }

    const escapedName = originalFunctionName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    if (!new RegExp(`\\b${escapedName}\\s*\\([^;{}]*\\)\\s*(?:const\\s*)?(?:noexcept\\s*)?\\{`).test(fix)) {
        return `The fix does not contain a complete replacement for ${originalFunctionName}().`;
    }

    const signaturePattern = new RegExp(`(?:^|\\n)\\s*((?:[\\w:<>~*&[\\],]+\\s+)+\\**${escapedName}\\s*\\([^;{}]*\\)\\s*(?:const\\s*)?(?:noexcept\\s*)?)\\{`);
    const originalSignature = signaturePattern.exec(originalCode)?.[1];
    const replacementSignature = signaturePattern.exec(fix)?.[1];
    if (!originalSignature || !replacementSignature || hasMeaningfulCodeChange(originalSignature, replacementSignature)) {
        return 'The suggested fix changes or cannot preserve the original function signature (return type or parameters).';
    }

    return null;
}

export function extractLineRangeSource(filePath: string, startLine: number, endLine: number): string {
    const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
    const start = Math.max(0, startLine - 1);
    const end = Math.min(lines.length, Math.max(startLine, endLine));
    return lines.slice(start, end).join('\n');
}
