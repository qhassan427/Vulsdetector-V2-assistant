'use strict';
const fs = require('fs');
const path = require('path');

/** Loads the alerts recorded as undecided ('unresolved') in a juliet-static-tools-shaped evaluation JSON's evidenceRows. */
function loadUndecidedAlerts(evidenceJsonPath) {
    const data = JSON.parse(fs.readFileSync(evidenceJsonPath, 'utf8'));
    const rows = data.evidenceRows || [];
    return rows
        .filter(row => row.evidenceOutcome === 'unresolved')
        .map(row => ({
            family: row.family,
            file: row.file,
            function: row.function,
            line: row.line,
            cwe: row.cwe,
            ruleId: row.ruleId,
            engine: row.engine
        }));
}

const SPLIT_FILE_SUFFIX = /^(.*_\d+)[a-d](\.c)$/i;

/**
 * Groups alert files into CodeQL-buildable compile units. Juliet's
 * split-flow variants (..._22a.c / ..._22b.c / ...) put the source and
 * sink in different files that must be compiled into the same database to
 * see a cross-file taint path; every other file is its own single-file
 * testcase. Every group also gets testcasesupport/io.c, which every Juliet
 * testcase needs at link time for printLine (compiling with -c never
 * links, but CodeQL's extractor still needs the file present to resolve
 * the #include in std_testcase.h's callers).
 */
function groupIntoTestcases(alerts, corpusRoot) {
    const supportFile = path.join(corpusRoot, 'testcasesupport', 'io.c');
    const groups = new Map();

    for (const alert of alerts) {
        const absFile = path.join(corpusRoot, alert.file);
        const dir = path.dirname(absFile);
        const base = path.basename(absFile);
        const splitMatch = base.match(SPLIT_FILE_SUFFIX);
        const groupKey = splitMatch ? path.join(dir, `${splitMatch[1]}*${splitMatch[2]}`) : absFile;

        let group = groups.get(groupKey);
        if (!group) {
            let sourceFiles;
            if (splitMatch) {
                sourceFiles = ['a', 'b', 'c', 'd']
                    .map(letter => path.join(dir, `${splitMatch[1]}${letter}${splitMatch[2]}`))
                    .filter(candidate => fs.existsSync(candidate));
            } else {
                sourceFiles = [absFile];
            }
            group = { id: groupKey, sourceFiles: [...sourceFiles, supportFile], alerts: [] };
            groups.set(groupKey, group);
        }
        group.alerts.push({ ...alert, absFile });
    }

    return [...groups.values()];
}

module.exports = { loadUndecidedAlerts, groupIntoTestcases };
