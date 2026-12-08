import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import type { Finding } from './findingTypes';

export const TEAM_TRIAGE_FILE = '.vulsdetector-triage.json';
export const TEAM_TRIAGE_PROVENANCE = 'manual-review-unverified' as const;
export const TEAM_TRIAGE_STATUSES = ['confirmed', 'false-positive', 'needs-review', 'wont-fix', 'accepted-risk'] as const;
export type TeamTriageStatus = typeof TEAM_TRIAGE_STATUSES[number];

export interface TeamTriageEntry {
    status: TeamTriageStatus;
    provenance: typeof TEAM_TRIAGE_PROVENANCE;
    note?: string;
    reviewer?: string;
    updatedAt?: string;
}

export interface TeamTriageStore {
    schemaVersion: 1;
    entries: Record<string, TeamTriageEntry>;
    readError?: string;
}

export interface TeamTriageEntryInput {
    status: TeamTriageStatus;
    provenance?: string;
    note?: string;
    reviewer?: string;
    updatedAt?: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
    return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function isStatus(value: unknown): value is TeamTriageStatus {
    return typeof value === 'string' && (TEAM_TRIAGE_STATUSES as readonly string[]).includes(value);
}

function triagePath(rootOrFile: string): string {
    const resolved = path.resolve(rootOrFile);
    return path.basename(resolved) === TEAM_TRIAGE_FILE ? resolved : path.join(resolved, TEAM_TRIAGE_FILE);
}

function emptyStore(readError?: string): TeamTriageStore {
    return { schemaVersion: 1, entries: {}, ...(readError ? { readError } : {}) };
}

function normalizeEntry(raw: unknown): TeamTriageEntry | undefined {
    if (!isRecord(raw) || !isStatus(raw.status)) { return undefined; }
    const note = typeof raw.note === 'string' ? raw.note.slice(0, 8000) : undefined;
    const reviewer = typeof raw.reviewer === 'string' ? raw.reviewer.slice(0, 200) : undefined;
    const updatedAt = typeof raw.updatedAt === 'string' && Number.isFinite(Date.parse(raw.updatedAt)) ? raw.updatedAt : undefined;
    return {
        status: raw.status,
        provenance: TEAM_TRIAGE_PROVENANCE,
        ...(note ? { note } : {}),
        ...(reviewer ? { reviewer } : {}),
        ...(updatedAt ? { updatedAt } : {})
    };
}

function entriesFrom(store: TeamTriageStore | Record<string, TeamTriageEntry>): Record<string, TeamTriageEntry> {
    const candidate: Record<string, unknown> = isRecord(store) && isRecord(store.entries)
        ? store.entries
        : store as unknown as Record<string, unknown>;
    const entries: Record<string, TeamTriageEntry> = {};
    for (const key of Object.keys(candidate).sort()) {
        if (key === 'schemaVersion' || key === 'entries') { continue; }
        const normalized = normalizeEntry(candidate[key]);
        if (normalized) { entries[key] = normalized; }
    }
    return entries;
}

/** Missing or malformed files produce a visible empty store with a diagnostic. */
export function readTeamTriageFile(rootOrFile: string): TeamTriageStore {
    const file = triagePath(rootOrFile);
    if (!fs.existsSync(file)) { return emptyStore(); }
    let parsed: unknown;
    try {
        parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as unknown;
    } catch (error) {
        return emptyStore(`Could not parse ${TEAM_TRIAGE_FILE}: ${error instanceof Error ? error.message : String(error)}`);
    }
    if (!isRecord(parsed)) { return emptyStore(`${TEAM_TRIAGE_FILE} must contain a JSON object.`); }
    const rawEntries = isRecord(parsed.entries) ? parsed.entries : parsed;
    const entries: Record<string, TeamTriageEntry> = {};
    for (const key of Object.keys(rawEntries).sort()) {
        if (key === 'schemaVersion' || key === 'entries') { continue; }
        const normalized = normalizeEntry(rawEntries[key]);
        if (normalized) { entries[key] = normalized; }
    }
    return { schemaVersion: 1, entries };
}

/** Return a new store; triage is annotation only and never edits a Finding. */
export function setTeamTriageEntry(
    store: TeamTriageStore | Record<string, TeamTriageEntry>,
    findingId: string,
    input: TeamTriageEntryInput
): TeamTriageStore {
    if (!isStatus(input?.status)) {
        throw new TypeError(`Invalid team triage status: ${String(input?.status)}.`);
    }
    if (typeof findingId !== 'string' || !findingId.trim()) { throw new TypeError('A non-empty finding ID is required.'); }
    const entries = entriesFrom(store);
    const note = typeof input.note === 'string' ? input.note.trim().slice(0, 8000) : '';
    const reviewer = typeof input.reviewer === 'string' ? input.reviewer.trim().slice(0, 200) : '';
    entries[findingId] = {
        status: input.status,
        provenance: TEAM_TRIAGE_PROVENANCE,
        ...(note ? { note } : {}),
        ...(reviewer ? { reviewer } : {}),
        updatedAt: input.updatedAt && Number.isFinite(Date.parse(input.updatedAt)) ? input.updatedAt : new Date().toISOString()
    };
    return { schemaVersion: 1, entries: Object.fromEntries(Object.keys(entries).sort().map(key => [key, entries[key]])) };
}

export function clearTeamTriageEntry(store: TeamTriageStore, findingId: string): TeamTriageStore {
    const entries = { ...store.entries };
    delete entries[findingId];
    return { schemaVersion: 1, entries: Object.fromEntries(Object.keys(entries).sort().map(key => [key, entries[key]])) };
}

/** Write a sorted, stable JSON document atomically within the workspace. */
export function writeTeamTriageFile(rootOrFile: string, store: TeamTriageStore | Record<string, TeamTriageEntry>): string {
    const file = triagePath(rootOrFile);
    const entries = entriesFrom(store);
    const ordered = Object.fromEntries(Object.keys(entries).sort().map(key => [key, entries[key]]));
    const body = `${JSON.stringify({ schemaVersion: 1, entries: ordered }, null, 2)}\n`;
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const temp = `${file}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    try {
        fs.writeFileSync(temp, body, { encoding: 'utf8', flag: 'wx' });
        fs.renameSync(temp, file);
    } finally {
        try { if (fs.existsSync(temp)) { fs.unlinkSync(temp); } } catch { /* The atomic rename already committed the file. */ }
    }
    return file;
}

/** Apply one change under a cross-process lock so concurrent windows do not lose entries. */
export async function updateTeamTriageFile(
    rootOrFile: string,
    findingId: string,
    input: TeamTriageEntryInput | null
): Promise<string> {
    const file = triagePath(rootOrFile);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const lockPath = `${file}.lock`;
    const lockDeadline = performance.now() + 15000;
    let lockDescriptor: number | undefined;

    while (lockDescriptor === undefined) {
        try {
            lockDescriptor = fs.openSync(lockPath, 'wx', 0o600);
        } catch (error) {
            if ((error as NodeJS.ErrnoException).code !== 'EEXIST') { throw error; }
            if (performance.now() >= lockDeadline) {
                throw new Error(`Timed out waiting to update ${TEAM_TRIAGE_FILE}. Lock: ${lockPath}.`);
            }
            if (!recoverStaleTeamTriageLock(lockPath)) {
                await new Promise(resolve => setTimeout(resolve, 20));
            }
        }
    }

    try {
        fs.writeFileSync(lockDescriptor, JSON.stringify({ pid: process.pid, hostname: os.hostname(), createdAt: Date.now() }));
        const store = readTeamTriageFile(file);
        const updated = input
            ? setTeamTriageEntry(store, findingId, input)
            : clearTeamTriageEntry(store, findingId);
        return writeTeamTriageFile(file, updated);
    } finally {
        releaseTeamTriageLock(lockPath, lockDescriptor);
    }
}

function hasDeadLocalLockOwner(lockPath: string): boolean {
    let lock: unknown;
    try {
        lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
    } catch (error) {
        // The owner may still be writing its record. Without a PID we cannot
        // distinguish an abandoned lock from one whose owner is paused.
        if (error instanceof SyntaxError || (error as NodeJS.ErrnoException).code === 'ENOENT') { return false; }
        throw error;
    }
    return isRecord(lock) && lock.hostname === os.hostname()
        && typeof lock.createdAt === 'number' && Number.isFinite(lock.createdAt) && Date.now() - lock.createdAt > 30000
        && typeof lock.pid === 'number' && Number.isSafeInteger(lock.pid) && lock.pid > 0 && !isProcessAlive(lock.pid);
}

function recoverStaleTeamTriageLock(lockPath: string): boolean {
    if (!hasDeadLocalLockOwner(lockPath)) { return false; }
    const recoveryPath = `${lockPath}.recovery`;
    let recoveryDescriptor: number;
    try {
        recoveryDescriptor = fs.openSync(recoveryPath, 'wx', 0o600);
    } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'EEXIST') { return false; }
        throw error;
    }
    try {
        // Two waiters may have seen the same abandoned lock. Look again after
        // acquiring the recovery lock so neither removes a new owner's lock.
        if (!hasDeadLocalLockOwner(lockPath)) { return false; }
        fs.unlinkSync(lockPath);
        return true;
    } finally {
        releaseTeamTriageLock(recoveryPath, recoveryDescriptor);
    }
}

function releaseTeamTriageLock(lockPath: string, descriptor: number): void {
    try {
        fs.closeSync(descriptor);
    } finally {
        fs.unlinkSync(lockPath);
    }
}

function isProcessAlive(pid: number): boolean {
    try {
        process.kill(pid, 0);
        return true;
    } catch (error) {
        return (error as NodeJS.ErrnoException).code !== 'ESRCH';
    }
}

function markdownText(value: unknown): string {
    const text = typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean' ? String(value) : '';
    return Array.from(text.replace(/\r?\n/g, ' '), character =>
        '\\`*_{}[]()#+!|<>'.includes(character) ? `\\${character}` : character
    ).join('').trim();
}

function markdownCode(value: unknown): string {
    const text = (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean' ? String(value) : '')
        .replace(/\r?\n/g, ' ');
    const longestRun = Math.max(0, ...Array.from(text.matchAll(/`+/g), match => match[0].length));
    const delimiter = '`'.repeat(longestRun + 1);
    const padded = text.startsWith('`') || text.endsWith('`') ? ` ${text} ` : text;
    return `${delimiter}${padded}${delimiter}`;
}

/** Format a GitHub Security Issue draft; the disclosure is always explicit. */
export function formatSecurityIssueMarkdown(
    finding: Finding,
    entry: TeamTriageEntryInput | TeamTriageEntry,
    rootPath?: string
): string {
    const status = isStatus(entry?.status) ? entry.status : 'needs-review';
    // Prefer a workspace-relative path so a draft does not leak local absolute paths.
    let displayFile = finding.file;
    if (rootPath && path.isAbsolute(finding.file)) {
        const rel = path.relative(rootPath, finding.file);
        if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) { displayFile = rel; }
    }
    const relative = displayFile.replace(/\\/g, '/');
    const location = `${relative}:${Math.max(1, Number.isFinite(finding.startLine) ? finding.startLine : 1)}`;
    const summary = markdownText(finding.message || finding.findingCode || finding.ruleId || 'Security finding');
    return [
        `## ${markdownText(finding.cwe || 'Security finding')}: ${summary}`,
        '',
        '| Field | Value |',
        '| --- | --- |',
        `| Status | ${markdownText(status)} |`,
        `| Provenance | ${TEAM_TRIAGE_PROVENANCE} |`,
        `| Location | ${markdownCode(location)} |`,
        `| Rule | ${markdownCode(finding.ruleId)} |`,
        `| Engine | ${markdownText(finding.engine)} |`,
        `| Evidence contract | ${markdownText(finding.evidenceContract?.outcome || 'unresolved')} |`,
        ...(entry.note ? [`| Reviewer note | ${markdownText(entry.note)} |`] : []),
        ...(entry.reviewer ? [`| Reviewer | ${markdownText(entry.reviewer)} |`] : []),
        '',
        '> This team triage record is manual review only. It is not a verified symbolic verdict, does not alter the evidence contract, and does not suppress the finding from reports.'
    ].join('\n');
}

/** Stable ID used by the report host and persistence layer. */
export function teamTriageFindingId(finding: Finding): string {
    return finding.fingerprint || `${finding.file}:${finding.startLine}:${finding.ruleId}`;
}

/** Finding-id -> manual status for display badges only; never used to filter or re-verdict findings. */
export function teamTriageStatusMap(rootOrFile: string): Record<string, TeamTriageStatus> {
    const result: Record<string, TeamTriageStatus> = {};
    for (const [id, entry] of Object.entries(readTeamTriageFile(rootOrFile).entries)) { result[id] = entry.status; }
    return result;
}
