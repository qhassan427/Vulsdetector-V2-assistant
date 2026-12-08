'use strict';
// Batching for the external-repository scan harness.
//
// A batch killed by the run() timeout used to be swallowed by a bare
// `continue`, so the harness silently dropped every finding in it and still
// wrote an ordinary-looking report (the discarded unseen-c v50/v51 scans lost
// ~1443 toybox findings that way). Here a killed batch is split and retried,
// and whatever still cannot be scanned is named in `unscanned` so the caller
// can refuse to publish a partial measurement.
//
// `runBatch` is injected: it takes a list of files and returns a spawnSync-like
// { status, stdout, stderr, durationMs }.

function batches(values, size) {
    const result = [];
    for (let index = 0; index < values.length; index += size) {
        result.push(values.slice(index, index + size));
    }
    return result;
}

function scanInBatches(files, runBatch, options = {}) {
    const batchSize = options.batchSize || 250;
    const payloads = [];
    const errors = [];
    const unscanned = [];
    let durationMs = 0;

    const attempt = (batch) => {
        if (batch.length === 0) {
            return;
        }
        const result = runBatch(batch);
        durationMs += result.durationMs || 0;

        let parsed;
        try {
            parsed = JSON.parse(result.stdout);
        } catch {
            // status === null means the process was killed, which is what the
            // run() timeout does. That is transient — a smaller batch may well
            // complete. Any other exit is a real failure (a broken rules file,
            // a bad flag), and subdividing it would just repeat the same error
            // once per file.
            //
            // `result.error` is a spawn failure (a missing binary), which also
            // reports status === null but will never succeed on a smaller
            // batch — so it must not be subdivided either.
            const killed = result.status === null && !result.error;
            if (killed && batch.length > 1) {
                const mid = Math.ceil(batch.length / 2);
                attempt(batch.slice(0, mid));
                attempt(batch.slice(mid));
                return;
            }
            const reason = result.error
                ? `semgrep could not be started: ${result.error.message}`
                : killed
                    ? `semgrep timed out / was killed on a batch of ${batch.length}`
                    : `semgrep failed (exit ${result.status}): ${(result.stderr || result.stdout).slice(-800)}`;
            errors.push(reason);
            for (const file of batch) {
                unscanned.push({ file, reason });
            }
            return;
        }

        for (const error of parsed.errors || []) {
            errors.push(JSON.stringify(error));
        }
        payloads.push(parsed);
    };

    for (const batch of batches(files, batchSize)) {
        attempt(batch);
    }
    return { payloads, errors, unscanned, durationMs };
}

// The publish gate. A scan either measures every file or produces nothing: a
// partial scan that writes a report is indistinguishable from a real one at a
// glance, which is exactly how the v50/v51 numbers looked ordinary.
function unscannedReport(repositoryReports) {
    const offenders = repositoryReports
        .map(item => ({ repository: item.repository, unscanned: item.unscanned || [] }))
        .filter(item => item.unscanned.length > 0);
    const total = offenders.reduce((sum, item) => sum + item.unscanned.length, 0);
    return { publishable: total === 0, total, offenders };
}

module.exports = { scanInBatches, batches, unscannedReport };
