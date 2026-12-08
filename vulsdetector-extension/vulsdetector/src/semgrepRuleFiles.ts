// Extracted from extension.ts (Phase 1, Task 1.11): the semgrep custom-rule-file
// community -- surfacing files semgrep could not parse, generating a new rule
// from LLM output and validating its shape, and appending it to (or reading rule
// ids out of) the on-disk custom-rules YAML. Nothing here talks to vscode or a
// specific analyzer's SARIF/JSON result shape beyond semgrep's own -- that keeps
// it a sibling of sarifMapping.ts (SARIF/result mapping) and reportRender.ts
// (dashboard/report rendering), not a merge into either.
//
// stripMarkdownFence and indentYamlBlock are private to normalizeGeneratedSemgrepRule
// and appendCustomSemgrepRule -- confirmed by grep, no caller outside this
// community -- so they move unexported.
//
// The legacy parse-error view uses expected full-path identity and refuses
// ambiguous basename matches. Detailed engine outcomes retain unattributed issues.
import * as fs from 'fs';
import * as path from 'path';
import { stripCommonIndent } from './textNormalize';
import type { UnanalyzedFile } from './report/model';
import { sourceIdentity } from './scanOutcome';

/**
 * Files Semgrep could not fully parse, read out of the `errors` array it
 * returns alongside `results`.
 *
 * Semgrep reports these at `level: "warn"` and still exits successfully, which
 * is why they were previously dropped on the floor. They are not cosmetic: a
 * rule matching a *sequence* of statements needs a complete syntax tree, so on
 * an unparsed file every such rule silently stops matching while single-call
 * rules keep working. The user sees a shorter list, not an error.
 */
export function mapSemgrepParseErrors(result: any, filePaths: string[]): UnanalyzedFile[] {
    const byFile = new Map<string, UnanalyzedFile>();
    for (const error of (result?.errors || [])) {
        // `type` is either a string ("Syntax error") or an array whose head is
        // the kind and whose tail carries the unparsed spans ("PartialParsing").
        const kind = Array.isArray(error?.type) ? String(error.type[0]) : String(error?.type || '');
        if (!/syntax error|partialparsing|lexical error/i.test(kind)) { continue; }

        const severity: UnanalyzedFile['severity'] = /partialparsing/i.test(kind) ? 'partial' : 'total';
        const paths: string[] = [];
        if (error?.path) { paths.push(String(error.path)); }
        if (Array.isArray(error?.type)) {
            for (const span of error.type.slice(1).flat(Infinity)) {
                if (span && span.path) { paths.push(String(span.path)); }
            }
        }
        if (Array.isArray(error?.spans)) {
            for (const span of error.spans) { if (span?.path || span?.file) { paths.push(String(span.path || span.file)); } }
        }
        if (paths.length === 0 && filePaths.length === 1) { paths.push(filePaths[0]); }

        for (const raw of paths) {
            const id = sourceIdentity(raw);
            const exact = filePaths.find(file => sourceIdentity(file) === id);
            const relative = !/^(?:[a-z]:\/|\/)/i.test(id)
                ? filePaths.filter(file => sourceIdentity(file).endsWith(`/${id}`)) : [];
            const file = !filePaths.length ? raw : exact || (relative.length === 1 ? relative[0] : undefined);
            if (!file) { continue; } // Detailed outcomes retain an unattributed issue; this legacy view cannot guess.
            const existing = byFile.get(file);
            // A total failure outranks a partial one for the same file.
            if (existing && !(existing.severity === 'partial' && severity === 'total')) { continue; }
            byFile.set(file, {
                file,
                severity,
                reason: severity === 'total'
                    ? 'the scanner could not parse this file at all'
                    : 'the scanner skipped part of this file'
            });
        }
    }
    return [...byFile.values()];
}

// Private to normalizeGeneratedSemgrepRule -- moves with it, unexported.
function stripMarkdownFence(raw: string): string {
    const trimmed = raw.trim();
    const fenced = trimmed.match(/^```(?:yaml|yml)?\s*([\s\S]*?)\s*```$/i);
    return (fenced ? fenced[1] : trimmed).trim();
}

// Private to normalizeGeneratedSemgrepRule and appendCustomSemgrepRule -- moves
// with them, unexported.
function indentYamlBlock(block: string): string {
    return block
        .replace(/\r\n/g, '\n')
        .split('\n')
        .map(line => line.trim().length > 0 ? `  ${line}` : line)
        .join('\n');
}

export function normalizeGeneratedSemgrepRule(raw: string): { document: string; appendBlock: string } {
    const cleaned = stripMarkdownFence(raw);
    const withoutRulesHeader = cleaned.replace(/^\s*rules\s*:\s*/i, '');
    const ruleList = stripCommonIndent(withoutRulesHeader);

    if (!/(^|\n)\s*-\s*id\s*:/i.test(ruleList)) {
        throw new Error('Generated output did not contain a Semgrep rule list item with "- id:".');
    }
    if (!/(^|\n)\s*(patterns?|pattern-[a-z-]+)\s*:/i.test(ruleList)) {
        throw new Error('Generated output did not contain a Semgrep pattern.');
    }
    if (!/(^|\n)\s*message\s*:/i.test(ruleList)) {
        throw new Error('Generated output did not contain a message.');
    }
    if (!/(^|\n)\s*languages\s*:/i.test(ruleList)) {
        throw new Error('Generated output did not contain languages.');
    }

    const appendBlock = indentYamlBlock(ruleList);
    return {
        document: `rules:\n${appendBlock}\n`,
        appendBlock
    };
}

export function appendCustomSemgrepRule(rulesPath: string, appendBlock: string, document: string): void {
    fs.mkdirSync(path.dirname(rulesPath), { recursive: true });
    if (!fs.existsSync(rulesPath)) {
        fs.writeFileSync(rulesPath, document, 'utf8');
        return;
    }

    const existing = fs.readFileSync(rulesPath, 'utf8').trimEnd();
    if (/^\s*rules\s*:/m.test(existing)) {
        fs.writeFileSync(rulesPath, `${existing}\n\n${appendBlock}\n`, 'utf8');
        return;
    }

    fs.writeFileSync(rulesPath, `rules:\n${indentYamlBlock(existing)}\n\n${appendBlock}\n`, 'utf8');
}

export function readSemgrepRuleIds(rulesPath: string): string[] {
    try {
        const yaml = fs.readFileSync(rulesPath, 'utf8');
        return [...yaml.matchAll(/^\s*-\s+id:\s*["']?([^\s#"']+)/gm)].map(match => match[1]);
    } catch {
        return [];
    }
}
