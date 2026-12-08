import * as fs from 'fs';
import { randomUUID } from 'crypto';
import { sourceIdentity, type ScanReceipt } from './scanOutcome';
import { snapshotHash } from './scanSnapshot';

export interface LocalAnalysisCandidate {
    file: string;
    bytes?: number;
    hasFindings: boolean;
}

export interface LocalAnalysisSelection {
    files: string[];
    selectedBytes: number;
    skipped: Array<{ file: string; reason: string }>;
}

export interface LocalAnalysisBudget {
    maxFiles: number;
    maxTotalBytes: number;
}

export interface LoadedLocalAnalysisSource {
    file: string;
    text: string;
    receipt: ScanReceipt;
}

export interface LocalAnalysisLoadSkip {
    file: string;
    code: string;
    message: string;
    state: 'skipped' | 'failed';
}

export interface LoadedLocalAnalysisResult {
    loaded: LoadedLocalAnalysisSource[];
    loadedBytes: number;
    skippedOrFailed: LocalAnalysisLoadSkip[];
}

export interface OpenAnalysisMetadata {
    bytes?: number;
    oversized?: boolean;
}

export interface LoadLocalAnalysisSourcesOptions {
    receiptsByFile: ReadonlyMap<string, ScanReceipt>;
    openTextByIdentity?: ReadonlyMap<string, string>;
    resolveOpenText?: (file: string, key: string) => Promise<{ text?: string; unavailable?: string; grew?: boolean } | undefined>;
    maxTotalBytes: number;
    maxSingleFileBytes?: number;
    signal?: AbortSignal;
    defaultRulesSha256?: string;
}

/**
 * Pure priority selector for interprocedural local summary analysis.
 * Prioritizes finding-bearing files first, then canonical path order, within maxFiles and maxTotalBytes.
 */
export function selectLocalAnalysisSources(
    candidates: readonly LocalAnalysisCandidate[],
    budget: LocalAnalysisBudget
): LocalAnalysisSelection {
    const maxFiles = Math.max(0, Math.floor(budget.maxFiles));
    const maxTotalBytes = Math.max(0, Math.floor(budget.maxTotalBytes));

    const deduped = new Map<string, LocalAnalysisCandidate>();
    for (const candidate of candidates) {
        const key = sourceIdentity(candidate.file);
        const existing = deduped.get(key);
        const validBytes = typeof candidate.bytes === 'number' && Number.isSafeInteger(candidate.bytes) && candidate.bytes >= 0
            ? candidate.bytes
            : undefined;
        if (!existing) {
            deduped.set(key, {
                file: candidate.file,
                bytes: validBytes,
                hasFindings: Boolean(candidate.hasFindings)
            });
        } else {
            deduped.set(key, {
                file: existing.file,
                bytes: existing.bytes !== undefined ? existing.bytes : validBytes,
                hasFindings: existing.hasFindings || Boolean(candidate.hasFindings)
            });
        }
    }

    const ordered = [...deduped.values()].sort((a, b) => {
        if (a.hasFindings !== b.hasFindings) {
            return a.hasFindings ? -1 : 1;
        }
        return sourceIdentity(a.file).localeCompare(sourceIdentity(b.file)) || a.file.localeCompare(b.file);
    });

    const files: string[] = [];
    const skipped: Array<{ file: string; reason: string }> = [];
    let selectedBytes = 0;

    for (const candidate of ordered) {
        if (candidate.bytes === undefined) {
            skipped.push({ file: candidate.file, reason: 'local-analysis-unknown-size' });
            continue;
        }
        if (files.length >= maxFiles) {
            skipped.push({ file: candidate.file, reason: 'local-analysis-file-limit' });
            continue;
        }
        if (candidate.bytes > maxTotalBytes || selectedBytes + candidate.bytes > maxTotalBytes || maxTotalBytes === 0) {
            skipped.push({ file: candidate.file, reason: 'local-analysis-byte-limit' });
            continue;
        }
        files.push(candidate.file);
        selectedBytes += candidate.bytes;
    }

    return { files, selectedBytes, skipped };
}

/**
 * Collects candidate size metadata without reading deferred file contents.
 * Uses open document UTF-8 byte lengths when open in the editor, and fs.promises.stat(file).size on disk.
 */
export async function collectLocalAnalysisCandidates(
    files: readonly string[],
    findingFiles: ReadonlySet<string> | readonly string[],
    openTextByIdentity?: ReadonlyMap<string, string>,
    openMetaByIdentity?: ReadonlyMap<string, OpenAnalysisMetadata>
): Promise<LocalAnalysisCandidate[]> {
    const findingSet = new Set<string>();
    for (const file of findingFiles) {
        findingSet.add(sourceIdentity(file));
    }

    const candidates: LocalAnalysisCandidate[] = [];
    for (const file of files) {
        const key = sourceIdentity(file);
        const hasFindings = findingSet.has(key);
        const openText = openTextByIdentity?.get(key);
        if (openText !== undefined) {
            candidates.push({
                file,
                bytes: Buffer.byteLength(openText, 'utf8'),
                hasFindings
            });
            continue;
        }
        const openMeta = openMetaByIdentity?.get(key);
        if (openMeta !== undefined) {
            candidates.push({
                file,
                bytes: openMeta.oversized ? undefined : openMeta.bytes,
                hasFindings
            });
            continue;
        }
        try {
            const stat = await fs.promises.stat(file);
            candidates.push({
                file,
                bytes: stat.isFile() && Number.isSafeInteger(stat.size) && stat.size >= 0 ? stat.size : undefined,
                hasFindings
            });
        } catch {
            candidates.push({
                file,
                bytes: undefined,
                hasFindings
            });
        }
    }
    return candidates;
}

function lookupReceipt(
    file: string,
    receiptsByFile: ReadonlyMap<string, ScanReceipt>
): ScanReceipt | undefined {
    const direct = receiptsByFile.get(file);
    if (direct) {
        return direct;
    }
    const key = sourceIdentity(file);
    const byId = receiptsByFile.get(key);
    if (byId) {
        return byId;
    }
    for (const [k, receipt] of receiptsByFile.entries()) {
        if (sourceIdentity(k) === key || sourceIdentity(receipt.sourceUri) === key) {
            return receipt;
        }
    }
    return undefined;
}

/**
 * Reads only the selected files using bounded descriptor reads and UTF-8 byte measurement.
 * A file that grew on disk between stat and read beyond its single-file or remaining aggregate byte cap
 * is skipped with `local-analysis-source-grew` BEFORE adding to `loadedBytes`, so subsequent selected files are not starved.
 */
export async function loadSelectedLocalAnalysisSources(
    selection: LocalAnalysisSelection,
    options: LoadLocalAnalysisSourcesOptions
): Promise<LoadedLocalAnalysisResult> {
    const maxTotalBytes = Math.max(0, Math.floor(options.maxTotalBytes));
    const maxSingleFileBytes = Math.max(1, Math.floor(options.maxSingleFileBytes ?? 16 * 1024 * 1024));
    const loaded: LoadedLocalAnalysisSource[] = [];
    let loadedBytes = 0;

    const skippedOrFailed: LocalAnalysisLoadSkip[] = selection.skipped.map(entry => ({
        file: entry.file,
        code: entry.reason,
        message: entry.reason === 'local-analysis-file-limit'
            ? 'Interprocedural local summary file budget reached.'
            : entry.reason === 'local-analysis-byte-limit'
                ? 'Interprocedural local summary byte budget reached.'
                : 'Source size could not be determined before interprocedural local summary selection.',
        state: 'skipped'
    }));

    for (const file of selection.files) {
        if (options.signal?.aborted) {
            break;
        }
        const remainingBytes = maxTotalBytes - loadedBytes;
        if (remainingBytes <= 0 && maxTotalBytes === 0) {
            skippedOrFailed.push({
                file,
                code: 'local-analysis-byte-limit',
                message: 'Interprocedural local summary byte budget reached.',
                state: 'skipped'
            });
            continue;
        }
        const key = sourceIdentity(file);
        const directOpenText = options.openTextByIdentity?.get(key);
        let resolvedOpen: { text?: string; unavailable?: string; grew?: boolean } | undefined;
        if (directOpenText === undefined && options.resolveOpenText) {
            resolvedOpen = await options.resolveOpenText(file, key);
            if (resolvedOpen?.grew) {
                skippedOrFailed.push({
                    file,
                    code: 'local-analysis-source-grew',
                    message: 'Open source exceeded the interprocedural local summary byte budget during load.',
                    state: 'skipped'
                });
                continue;
            }
            if (resolvedOpen?.unavailable !== undefined) {
                skippedOrFailed.push({
                    file,
                    code: 'local-analysis-read-failed',
                    message: resolvedOpen.unavailable,
                    state: 'failed'
                });
                continue;
            }
        }
        const openText = directOpenText ?? resolvedOpen?.text;
        let text: string | undefined;
        let bytes = 0;

        if (openText !== undefined) {
            bytes = Buffer.byteLength(openText, 'utf8');
            if (bytes > maxSingleFileBytes || bytes > remainingBytes) {
                skippedOrFailed.push({
                    file,
                    code: 'local-analysis-source-grew',
                    message: 'Open source exceeded the interprocedural local summary byte budget during load.',
                    state: 'skipped'
                });
                continue;
            }
            text = openText;
        } else {
            let handle: fs.promises.FileHandle | undefined;
            try {
                handle = await fs.promises.open(file, 'r');
                const stat = await handle.stat();
                const readCap = Math.min(maxSingleFileBytes, Math.max(0, remainingBytes));
                if (!stat.isFile()) {
                    skippedOrFailed.push({
                        file,
                        code: 'local-analysis-read-failed',
                        message: 'Selected interprocedural local source is not a regular file.',
                        state: 'failed'
                    });
                    continue;
                }
                if (stat.size > readCap) {
                    skippedOrFailed.push({
                        file,
                        code: 'local-analysis-source-grew',
                        message: 'Source grew beyond the remaining interprocedural local summary byte budget before read.',
                        state: 'skipped'
                    });
                    continue;
                }
                const buffer = Buffer.alloc(readCap + 1);
                let offset = 0;
                while (offset < buffer.length) {
                    const { bytesRead } = await handle.read(buffer, offset, buffer.length - offset, offset);
                    if (!bytesRead) {
                        break;
                    }
                    offset += bytesRead;
                }
                if (offset > readCap) {
                    skippedOrFailed.push({
                        file,
                        code: 'local-analysis-source-grew',
                        message: 'Source grew while being read for interprocedural local summary analysis.',
                        state: 'skipped'
                    });
                    continue;
                }
                text = buffer.subarray(0, offset).toString('utf8');
                bytes = Buffer.byteLength(text, 'utf8');
                if (bytes > maxSingleFileBytes || bytes > remainingBytes) {
                    skippedOrFailed.push({
                        file,
                        code: 'local-analysis-source-grew',
                        message: 'Decoded UTF-8 source exceeded the remaining interprocedural local summary byte budget.',
                        state: 'skipped'
                    });
                    continue;
                }
            } catch (error) {
                skippedOrFailed.push({
                    file,
                    code: 'local-analysis-read-failed',
                    message: error instanceof Error ? error.message : String(error),
                    state: 'failed'
                });
                continue;
            } finally {
                await handle?.close().catch(() => {});
            }
        }

        const existingReceipt = lookupReceipt(file, options.receiptsByFile);
        const receipt: ScanReceipt = existingReceipt ?? {
            id: randomUUID(),
            sourceUri: file,
            sourceSha256: snapshotHash(text),
            configurationId: 'default',
            rulesSha256: options.defaultRulesSha256 ?? '',
            toolIdentity: 'local-summary:bounded-text-v1',
            dependencyState: 'unknown',
            analysisVersion: 'bounded-text-v1'
        };
        loaded.push({ file, text, receipt });
        loadedBytes += bytes;
    }

    return { loaded, loadedBytes, skippedOrFailed };
}
