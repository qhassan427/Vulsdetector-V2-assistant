// Blind calibration review: JSONL packet/review I/O helpers, the reviewer
// markdown document builder, review-file path derivation, and Cohen's kappa
// inter-rater agreement. Extracted from extension.ts as part of the Task
// 1.11 residual sweep (2026-08-31).
//
// None of these four are bound by name in any test script. The COUPLED
// (vscode-touching) callers left in extension.ts -- openCalibrationPacket,
// reviewCalibrationBatch, generateCalibrationAgreementReport -- import these
// back. readCalibrationJsonl is fully generic (`<T>`) and needs no type
// import; calibrationReviewPath is a pure string helper. The still-local
// CalibrationReview interface in extension.ts is never referenced inside any
// of these four function bodies, so it did not need to move or be exported.

import * as fs from 'fs';
import * as path from 'path';
import type { CalibrationPacket, CalibrationDecision } from './findingTypes';

export function readCalibrationJsonl<T>(filePath: string): T[] {
    return fs.readFileSync(filePath, 'utf8')
        .split(/\r?\n/)
        .filter(line => line.trim().length > 0)
        .map((line, index) => {
            try {
                return JSON.parse(line) as T;
            } catch (error) {
                throw new Error(`Invalid JSONL at line ${index + 1}: ${error instanceof Error ? error.message : String(error)}`);
            }
        });
}

export function calibrationReviewPath(packetPath: string, reviewer: string): string {
    const safeReviewer = reviewer.trim().replace(/[^A-Za-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '');
    if (!safeReviewer) { throw new Error('Reviewer identifier must contain a letter or number.'); }
    const extension = path.extname(packetPath);
    return `${packetPath.slice(0, -extension.length)}.review-${safeReviewer}${extension}`;
}

export function calibrationPacketDocument(packet: CalibrationPacket): string {
    return [
        `# Blind calibration review: ${packet.review_id}`,
        '',
        `- Engine: ${packet.engine}`,
        `- Rule: ${packet.rule_id}`,
        `- CWE: ${(packet.reported_cwes || []).join(', ') || 'unknown'}`,
        `- Severity: ${packet.severity || 'unknown'}`,
        `- Repository group: ${packet.repository_group || 'unknown'}`,
        `- Source: ${packet.source_path || 'unknown'}:${packet.start_line || '?'}`,
        `- Analyzer message: ${packet.message || 'none'}`,
        '',
        '## Flagged code',
        '```cpp', packet.flagged_code || '(not supplied)', '```',
        '', '## Context', '```cpp', packet.code || '(not supplied)', '```',
        '', '## Vulnerable-to-fixed patch context', '```diff', packet.patch || '(not supplied)', '```',
        '',
        '## Reviewer rule',
        'Decide intrinsic security validity in this revision. Do not treat patch persistence, severity, or the batch source as a label.'
    ].join('\n');
}

export function cohenKappa(left: CalibrationDecision[], right: CalibrationDecision[]): number | undefined {
    if (!left.length || left.length !== right.length) { return undefined; }
    const labels: CalibrationDecision[] = ['true_positive', 'false_positive', 'uncertain'];
    const observed = left.filter((value, index) => value === right[index]).length / left.length;
    const expected = labels.reduce((sum, label) => {
        const leftRate = left.filter(value => value === label).length / left.length;
        const rightRate = right.filter(value => value === label).length / right.length;
        return sum + leftRate * rightRate;
    }, 0);
    return expected === 1 ? undefined : (observed - expected) / (1 - expected);
}
