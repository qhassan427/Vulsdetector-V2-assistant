/**
 * What the developer just changed.
 *
 * Meta measured the same analyser producing roughly a **70% fix rate when a
 * warning lands on the diff under review, against near zero on a batch
 * dashboard** ("Scaling static analyses at Facebook", CACM 2019,
 * `10.1145/3338112`); Google's Tricorder reports the same effect and holds
 * review-time analyses to under a 10% false-positive rate
 * (`10.1145/3188720`). The variable is *when* the warning arrives, not how many
 * there are.
 *
 * This project ships the batch dashboard: a scan produces ~1600 alerts in a
 * panel. That is the configuration measured at near zero. So findings carry a
 * flag for whether they touch the working tree's own changes, and the panel can
 * show that slice alone.
 *
 * **It filters, it never decides.** Every alert keeps its verdict and its card;
 * a finding outside the diff is hidden from one view, not downgraded. Nothing
 * here can affect soundness, which is why it needs no gate beyond its own tests.
 */

import { execFile } from 'child_process';
import { promisify } from 'util';

const execFileAsync = promisify(execFile);

export interface ChangedRange {
    /** Workspace-relative, forward slashes. */
    file: string;
    startLine: number;
    endLine: number;
}

export interface DiffScope {
    /** Undefined when no diff could be read — the caller must not claim scope. */
    ranges?: readonly ChangedRange[];
    files: ReadonlySet<string>;
    reason?: string;
}

/** `a/src/foo.c` and `b/src/foo.c` both name `src/foo.c`. */
function stripPrefix(pathText: string): string {
    return pathText.replace(/^[ab]\//, '').replace(/\\/g, '/').trim();
}

/**
 * Parse `git diff --unified=0` output into the line ranges it touched.
 *
 * Only the **new** side matters: a finding is reported at a line in the file as
 * it exists now, so the `+` side of each hunk is what a finding can fall inside.
 * Deletions produce a zero-length hunk (`+12,0`), which is recorded as the
 * single line the deletion sits between — a warning next to removed code is
 * still a warning the change is responsible for.
 */
export function parseUnifiedDiff(diffText: string): ChangedRange[] {
    const ranges: ChangedRange[] = [];
    let file: string | undefined;
    for (const line of (diffText || '').split(/\r?\n/)) {
        const header = /^\+\+\+ (?:b\/)?(.+)$/.exec(line);
        if (header) {
            const name = stripPrefix(header[1]);
            file = name === '/dev/null' ? undefined : name;
            continue;
        }
        if (/^diff --git /.test(line)) { file = undefined; continue; }
        const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/.exec(line);
        if (!hunk || !file) { continue; }
        const start = Number(hunk[1]);
        const count = hunk[2] === undefined ? 1 : Number(hunk[2]);
        ranges.push({ file, startLine: start, endLine: count === 0 ? start : start + count - 1 });
    }
    return ranges;
}

export function buildDiffScope(diffText: string | undefined, reason?: string): DiffScope {
    if (diffText === undefined) {
        return { files: new Set(), reason: reason || 'no diff was available' };
    }
    const ranges = parseUnifiedDiff(diffText);
    return { ranges, files: new Set(ranges.map(range => range.file)) };
}

/**
 * Is a finding part of what changed?
 *
 * `margin` widens each hunk by a few lines, because a change three lines above a
 * sink is very often the reason the sink is now wrong. Widening can only ever
 * show the developer more of their own work, never hide any of it.
 */
export function isInChangedScope(
    scope: DiffScope,
    file: string,
    startLine: number,
    endLine: number = startLine,
    margin = 3
): boolean {
    if (!scope.ranges) { return false; }
    const normalised = (file || '').replace(/\\/g, '/').replace(/^\.\//, '');
    for (const range of scope.ranges) {
        if (range.file !== normalised) { continue; }
        if (startLine <= range.endLine + margin && endLine >= range.startLine - margin) { return true; }
    }
    return false;
}

/**
 * The line ranges this working tree has changed, or an unavailable scope.
 *
 * Staged and unstaged edits both count, and so do untracked source files: a file
 * the developer just wrote is entirely their change. Any failure — git missing,
 * not a repository, no commits yet — returns an unavailable scope, and the
 * toolbar then omits the control rather than offering a filter that would empty
 * the list and read as "your changes are clean".
 */
export async function readDiffScope(root: string): Promise<DiffScope> {
    const run = async (args: string[]): Promise<string | undefined> => {
        try {
            const { stdout } = await execFileAsync('git', args, { cwd: root, maxBuffer: 32 * 1024 * 1024 });
            return stdout;
        } catch {
            return undefined;
        }
    };
    // `HEAD` covers staged and unstaged together. `--unified=0` keeps the hunks
    // tight, so the margin in isInChangedScope is the only widening applied and
    // it stays explicit.
    const tracked = await run(['diff', '--unified=0', 'HEAD']);
    if (tracked === undefined) {
        return buildDiffScope(undefined, 'no git diff is available for this workspace');
    }
    const untracked = await run(['ls-files', '--others', '--exclude-standard']);
    const wholeNewFiles = (untracked || '')
        .split(/\r?\n/)
        .map(name => name.trim())
        .filter(name => /\.(?:c|cc|cpp|cxx|h|hh|hpp|hxx)$/i.test(name))
        .map(name => `+++ b/${name}\n@@ -0,0 +1,1000000 @@`)
        .join('\n');
    return buildDiffScope(wholeNewFiles ? `${tracked}\n${wholeNewFiles}` : tracked);
}

export type DiagnosticScopeMode = 'all' | 'changed';

/**
 * Does this finding belong in the Problems panel under `mode`?
 *
 * **A proven violation is always reported.** The `changed` mode exists to cut
 * noise, and a bug this project has actually proved is not noise — scoping one
 * away because the developer is editing elsewhere would turn a presentation
 * setting into a silent suppression of a real finding. Only abstentions and
 * refutations follow the diff.
 *
 * With no diff available the mode cannot be honoured, so everything is reported:
 * failing open shows too much, failing closed hides bugs.
 */
export function isReportableDiagnostic(
    scope: DiffScope | undefined,
    mode: DiagnosticScopeMode,
    finding: { file: string; startLine: number; endLine?: number; provenViolation?: boolean },
    margin = 3
): boolean {
    if (mode !== 'changed') { return true; }
    if (!scope?.ranges) { return true; }
    if (finding.provenViolation) { return true; }
    return isInChangedScope(scope, finding.file, finding.startLine, finding.endLine ?? finding.startLine, margin);
}

/** How many of `findings` fall inside the diff, for the toolbar's count. */
export function countInScope<T extends { file: string; startLine: number; endLine?: number }>(
    scope: DiffScope,
    findings: readonly T[],
    margin = 3
): number {
    return findings.reduce(
        (total, finding) => total + (isInChangedScope(scope, finding.file, finding.startLine, finding.endLine ?? finding.startLine, margin) ? 1 : 0),
        0
    );
}
