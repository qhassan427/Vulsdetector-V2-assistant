'use strict';
const path = require('path');

/**
 * Converts a SARIF artifactLocation.uri into a filesystem path anchored at
 * rootPath. Mirrors src/extension.ts's sarifUriToPath: this module cannot
 * import that file directly (it pulls in the `vscode` module, which only
 * exists inside the extension host — every other headless eval script in
 * this repo re-implements what it needs rather than requiring extension.js).
 */
function sarifUriToPath(rootPath, uri) {
    let decoded = uri || '';
    try {
        decoded = decodeURIComponent(decoded);
    } catch {
        // Malformed percent-escape: keep the original URI.
    }

    let withoutFileScheme = decoded.replace(/^file:\/\//i, '');
    const wslPath = withoutFileScheme.match(/^\/?mnt\/([a-z])\/(.*)$/i);
    if (wslPath) {
        return path.normalize(`${wslPath[1].toUpperCase()}:\\${wslPath[2].replace(/\//g, '\\')}`);
    }
    if (/^\/[a-z]:[\\/]/i.test(withoutFileScheme)) {
        withoutFileScheme = withoutFileScheme.slice(1);
    }
    if (/^[a-z]:[\\/]/i.test(withoutFileScheme) || path.isAbsolute(withoutFileScheme)) {
        return path.normalize(withoutFileScheme);
    }
    return path.normalize(path.join(rootPath, withoutFileScheme));
}

function cleanText(value) {
    return (value || '').replace(/\s+/g, ' ').trim();
}

/**
 * Pulls the longest >=2-node threadFlow out of a SARIF result's codeFlows,
 * or undefined if every threadFlow on this result has fewer than 2 nodes.
 * Mirrors src/extension.ts's extractCodeQLPathEvidence (same >=2-node
 * threshold Option 1 uses to decide whether a finding gets an analyzer-path
 * section on the report card), minus the file-path dedup extension.ts does
 * for consecutive identical nodes — not needed here since this spike only
 * cares about node count and the first/last node's location.
 */
function extractPathFromResult(rootPath, result) {
    const candidatePaths = [];
    for (const codeFlow of result.codeFlows || []) {
        for (const threadFlow of codeFlow.threadFlows || []) {
            const nodes = [];
            for (const threadLocation of threadFlow.locations || []) {
                const location = threadLocation.location || threadLocation;
                const physical = location.physicalLocation;
                if (!physical) { continue; }
                const region = physical.region || {};
                nodes.push({
                    file: sarifUriToPath(rootPath, physical.artifactLocation?.uri || ''),
                    startLine: region.startLine || 1,
                    endLine: region.endLine || region.startLine || 1,
                    message: cleanText(location.message?.text || threadLocation.message?.text || '') || undefined
                });
            }
            if (nodes.length >= 2) { candidatePaths.push(nodes); }
        }
    }
    if (!candidatePaths.length) { return undefined; }
    candidatePaths.sort((left, right) => right.length - left.length);
    return candidatePaths[0];
}

/**
 * True when a SARIF result at (resultFile, resultLine) is plausibly the
 * same alert site as an undecided alert at (alertFile, alertLine): the
 * same file (path-normalized, case-insensitive) and within toleranceLines
 * of each other. The tolerance absorbs SARIF vs. semgrep line-anchoring
 * differences on the same statement (e.g. a macro expansion, or a
 * multi-line call CodeQL anchors at the open paren but semgrep anchors at
 * the argument).
 */
function matchesAlert(alertFile, alertLine, resultFile, resultLine, toleranceLines) {
    const a = path.normalize(alertFile).toLowerCase();
    const r = path.normalize(resultFile).toLowerCase();
    if (a !== r) { return false; }
    return Math.abs(alertLine - resultLine) <= toleranceLines;
}

module.exports = { sarifUriToPath, extractPathFromResult, matchesAlert, cleanText };
