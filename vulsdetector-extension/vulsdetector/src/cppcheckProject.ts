import * as fs from 'node:fs';
import * as path from 'node:path';
import { sourceIdentity } from './scanOutcome';

const MAX_DATABASE_BYTES = 16 * 1024 * 1024;
const READ_CHUNK_BYTES = 64 * 1024;

type JsonRecord = Record<string, unknown>;

function isRecord(value: unknown): value is JsonRecord {
    return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function readBoundedText(file: string): string | undefined {
    let descriptor: number | undefined;
    try {
        const pathStats = fs.statSync(file);
        if (!pathStats.isFile() || pathStats.size > MAX_DATABASE_BYTES) { return undefined; }
        descriptor = fs.openSync(file, 'r');
        const stats = fs.fstatSync(descriptor);
        if (!stats.isFile() || stats.size > MAX_DATABASE_BYTES) { return undefined; }

        const chunks: Buffer[] = [];
        let total = 0;
        while (true) {
            const remaining = MAX_DATABASE_BYTES + 1 - total;
            if (remaining <= 0) { return undefined; }
            const chunk = Buffer.allocUnsafe(Math.min(READ_CHUNK_BYTES, remaining));
            const count = fs.readSync(descriptor, chunk, 0, chunk.length, null);
            if (count === 0) { break; }
            total += count;
            if (total > MAX_DATABASE_BYTES) { return undefined; }
            chunks.push(chunk.subarray(0, count));
        }
        return Buffer.concat(chunks, total).toString('utf8');
    } catch {
        return undefined;
    } finally {
        if (descriptor !== undefined) {
            try { fs.closeSync(descriptor); } catch { /* Ignore close errors while falling back. */ }
        }
    }
}

function stableJson(value: unknown): string {
    if (Array.isArray(value)) { return `[${value.map(stableJson).join(',')}]`; }
    if (value && typeof value === 'object') {
        const record = value as JsonRecord;
        return `{${Object.keys(record).sort().map(key => `${JSON.stringify(key)}:${stableJson(record[key])}`).join(',')}}`;
    }
    return JSON.stringify(value) ?? 'null';
}

function normalizedEntry(value: unknown, database: string): JsonRecord | undefined {
    if (!isRecord(value) || typeof value.directory !== 'string' || !value.directory.trim()
        || value.directory.includes('\0') || typeof value.file !== 'string' || !value.file.trim()
        || value.file.includes('\0')) { return undefined; }

    const directory = path.resolve(path.dirname(database), value.directory);
    const file = path.resolve(directory, value.file);
    const hasArguments = Array.isArray(value.arguments) && value.arguments.length > 0
        && value.arguments.every(argument => typeof argument === 'string' && !argument.includes('\0'))
        && typeof value.arguments[0] === 'string' && value.arguments[0].trim().length > 0;
    const hasCommand = typeof value.command === 'string' && value.command.trim().length > 0
        && !value.command.includes('\0');
    if (!hasArguments && !hasCommand) { return undefined; }

    const result: JsonRecord = { ...value, directory, file };
    if (hasArguments) {
        result.arguments = [...value.arguments as string[]];
        delete result.command;
    } else {
        delete result.arguments;
    }
    return result;
}

/**
 * Filters compilation database rows to admitted source files. It reads JSON only;
 * compiler command strings and argument vectors are preserved as data, never run.
 */
export function planCppcheckProject(
    root: string,
    configuredPaths: readonly string[],
    filePaths: readonly string[]
): { entries: object[]; projectFiles: string[]; fallbackFiles: string[] } {
    const absoluteRoot = path.resolve(root);
    const admitted = new Map<string, string>();
    for (const candidate of filePaths) {
        if (typeof candidate !== 'string' || !candidate.trim() || candidate.includes('\0')) { continue; }
        const absoluteFile = path.resolve(absoluteRoot, candidate);
        const identity = sourceIdentity(absoluteFile);
        if (!admitted.has(identity)) { admitted.set(identity, absoluteFile); }
    }
    if (admitted.size === 0) { return { entries: [], projectFiles: [], fallbackFiles: [] }; }

    const paths = configuredPaths.length > 0
        ? configuredPaths
        : ['compile_commands.json', path.join('build', 'compile_commands.json')];
    const databases: string[] = [];
    const seenDatabases = new Set<string>();
    for (const configuredPath of paths) {
        if (typeof configuredPath !== 'string' || !configuredPath.trim() || configuredPath.includes('\0')) { continue; }
        const database = path.resolve(absoluteRoot, configuredPath);
        const identity = sourceIdentity(database);
        if (!seenDatabases.has(identity)) {
            seenDatabases.add(identity);
            databases.push(database);
        }
    }

    const entries: object[] = [];
    const includedFiles = new Set<string>();
    const seenEntries = new Set<string>();
    for (const database of databases) {
        const text = readBoundedText(database);
        if (text === undefined) { continue; }
        let parsed: unknown;
        try { parsed = JSON.parse(text.replace(/^\uFEFF/, '')); } catch { continue; }
        if (!Array.isArray(parsed)) { continue; }

        for (const value of parsed) {
            try {
                const entry = normalizedEntry(value, database);
                if (!entry) { continue; }
                const identity = sourceIdentity(entry.file as string);
                if (!admitted.has(identity)) { continue; }
                const key = stableJson(entry);
                if (seenEntries.has(key)) { continue; }
                seenEntries.add(key);
                entries.push(entry);
                includedFiles.add(identity);
            } catch {
                // A malformed row cannot make the rest of a candidate unsafe to use.
            }
        }
    }

    const projectFiles: string[] = [];
    const fallbackFiles: string[] = [];
    for (const [identity, file] of admitted) {
        (includedFiles.has(identity) ? projectFiles : fallbackFiles).push(file);
    }
    return { entries, projectFiles, fallbackFiles };
}
