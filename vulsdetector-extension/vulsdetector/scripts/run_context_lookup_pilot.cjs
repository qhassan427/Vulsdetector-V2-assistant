'use strict';
/**
 * scripts/run_context_lookup_pilot.cjs
 *
 * Standalone runner for Phase 3 Staged Gemini Flash Context-Lookup Pilot.
 * Strictly caps evaluation at 3 alerts, capturing telemetry and saving evidence
 * to task-evidence/middle-pipeline/pilot-stage1-<timestamp>/.
 */

const fs = require('fs');
const path = require('path');
const os = require('os');
const {
    runContextLookupPilot,
    selectPilotAlerts
} = require(path.join(__dirname, '..', 'out', 'contextLookup.js'));
const {
    WorkspaceContext
} = require(path.join(__dirname, '..', 'out', 'workspaceContext.js'));

function parseArgs() {
    const args = process.argv.slice(2);
    const options = {
        maxAlerts: 3,
        outputDir: '',
        model: 'gemini-3.1-flash-lite',
        mock: true, // Standalone runner is strictly mock/synthetic
        repoRoot: path.resolve(__dirname, '..', '..', '..')
    };

    for (const arg of args) {
        if (arg.startsWith('--max-alerts=')) {
            const val = parseInt(arg.split('=')[1], 10);
            if (val > 3) {
                console.error(`Error: --max-alerts cannot exceed 3 (received ${val}). Phase 3 pilot is strictly bound to Stage 1 (max 3 alerts).`);
                process.exit(1);
            }
            options.maxAlerts = val || 3;
        } else if (arg.startsWith('--output-dir=')) {
            options.outputDir = path.resolve(arg.split('=')[1]);
        } else if (arg.startsWith('--model=')) {
            options.model = arg.split('=')[1];
        } else if (arg.startsWith('--api-key=')) {
            console.error('Error: Live Gemini API keys are not accepted by CLI. Standalone runner is mock-only. Live execution must be initiated through VS Code SecretStorage.');
            process.exit(1);
        } else if (arg === '--mock' || arg === '--dry-run') {
            options.mock = true;
        }
    }

    if (!options.outputDir) {
        const timestamp = new Date().toISOString().replace(/[-:TZ.]/g, '').slice(0, 14);
        options.outputDir = path.join(options.repoRoot, 'task-evidence', 'middle-pipeline', `mocked-synthetic-stage1-${timestamp}`);
    }

    return options;
}

async function main() {
    const options = parseArgs();
    console.log('=============================================================');
    console.log('  VulsDetector: Phase 3 Mocked Synthetic Pilot Runner');
    console.log('=============================================================');
    console.log(`Max Alerts:   ${options.maxAlerts} (Stage 1 strict bound)`);
    console.log(`Model:        ${options.model}`);
    console.log(`Output Dir:   ${options.outputDir}`);
    console.log('Mode:         Mocked Synthetic (CLI is mock-only; live runs require SecretStorage)');
    console.log('-------------------------------------------------------------');

    // Build workspace context from repository C/C++ sample files or test files
    const wsContext = new WorkspaceContext();

    // Create realistic pilot alert candidate corpus
    const sampleCFile = path.join(options.outputDir, 'sample_pilot_buffer.c');
    fs.mkdirSync(options.outputDir, { recursive: true });
    fs.writeFileSync(sampleCFile, [
        '#include <string.h>',
        '#include <stdlib.h>',
        '#define PACKET_MAX 1024',
        'char network_rx_buffer[PACKET_MAX];',
        'char session_token_buf[64];',
        '',
        'void handle_network_packet(const char *raw_data, size_t len) {',
        '    char local_payload[256];',
        '    memcpy(local_payload, raw_data, len);',
        '    memcpy(network_rx_buffer, raw_data, 512);',
        '    strcpy(session_token_buf, raw_data);',
        '}'
    ].join('\n'), 'utf8');

    wsContext.addSource(fs.readFileSync(sampleCFile, 'utf8'), sampleCFile);

    const pilotCandidates = [
        {
            file: sampleCFile, startLine: 9, endLine: 9,
            ruleId: 'cwe-120-memcpy-unbounded', cwe: 'CWE-120', engine: 'semgrep',
            code: 'memcpy(local_payload, raw_data, len);',
            findingCode: 'memcpy(local_payload, raw_data, len);',
            rootBuffer: 'local_payload',
            evidenceContract: {
                outcome: 'unresolved',
                condition: { premise: 'capacity of local_payload >= len' }
            }
        },
        {
            file: sampleCFile, startLine: 10, endLine: 10,
            ruleId: 'cwe-119-memcpy-rx', cwe: 'CWE-119', engine: 'semgrep',
            code: 'memcpy(network_rx_buffer, raw_data, 512);',
            findingCode: 'memcpy(network_rx_buffer, raw_data, 512);',
            rootBuffer: 'network_rx_buffer',
            evidenceContract: {
                outcome: 'unresolved',
                condition: { premise: 'capacity of network_rx_buffer >= 512' }
            }
        },
        {
            file: sampleCFile, startLine: 11, endLine: 11,
            ruleId: 'cwe-121-strcpy-token', cwe: 'CWE-121', engine: 'semgrep',
            code: 'strcpy(session_token_buf, raw_data);',
            findingCode: 'strcpy(session_token_buf, raw_data);',
            rootBuffer: 'session_token_buf',
            evidenceContract: {
                outcome: 'unresolved',
                condition: { premise: 'capacity of session_token_buf >= strlen(raw_data)' }
            }
        }
    ];

    const selected = selectPilotAlerts(pilotCandidates, options.maxAlerts);
    console.log(`Selected ${selected.length} alerts for Phase 3 Pilot:`);
    selected.forEach((a, i) => {
        console.log(`  [${i + 1}] ${a.cwe} (${a.ruleId}) at ${path.basename(a.file)}:${a.startLine}`);
        console.log(`      Premise: "${a.evidenceContract.condition.premise}"`);
    });
    console.log('-------------------------------------------------------------');

    const useMockTransport = options.mock || !options.apiKey;
    let customTransport;

    if (useMockTransport) {
        customTransport = async (prompt) => {
            // Find candidate C1
            const symMatch = /ID:\s*(C\d+)\s*\|\s*kind:\s*declaration\s*\|\s*symbol:\s*(\w+)/.exec(prompt);
            const candId = symMatch ? symMatch[1] : 'C1';
            const candSym = symMatch ? symMatch[2] : 'network_rx_buffer';

            const proposal = {
                schemaVersion: 1,
                decision: 'lookup',
                requests: [{
                    kind: 'declaration',
                    candidateId: candId,
                    symbol: candSym,
                    reason: `Candidate declaration for ${candSym}`
                }]
            };

            // Simulate realistic Gemini Flash response time (45-90ms local mock)
            await new Promise(r => setTimeout(r, 65));

            return {
                rawResponse: JSON.stringify(proposal),
                latencyMs: 65,
                usage: { promptTokens: 320, completionTokens: 42 },
                model: options.model
            };
        };
    }

    const scanGenId = 'pilot-run-' + Date.now();
    const result = await runContextLookupPilot({
        findings: selected,
        workspaceRoot: options.outputDir,
        config: { privacyMode: false, targetDataModel: 'LP64' },
        apiKey: '',
        model: options.model,
        maxAlerts: options.maxAlerts,
        workspaceContext: wsContext,
        scanGenerationId: scanGenId,
        sourceFiles: [sampleCFile],
        outputDir: options.outputDir,
        deps: {
            customTransport,
            getCurrentFindings: () => selected,
            getCurrentScanGeneration: () => scanGenId
        }
    });

    console.log('\nPilot Execution Summary:');
    console.log(`  Total Alerts Selected: ${result.totalAlertsSelected}`);
    console.log(`  Requests Dispatched:   ${result.requestsSent}`);
    console.log(`  Cache Hits:            ${result.cacheHits}`);
    console.log(`  Cache Misses:          ${result.cacheMisses}`);
    console.log(`  Facts Verified:        ${result.acceptedFacts}`);
    console.log(`  Proposals Rejected:    ${result.rejectedProposals}`);
    console.log(`  Contract Transitions:  ${result.contractTransitions}`);
    console.log(`  Rate-Limited Count:    ${result.rateLimitedCount}`);
    console.log(`  Average Latency:       ${result.averageLatencyMs} ms`);
    console.log(`  Evidence Manifest:     ${path.join(options.outputDir, 'pilot_manifest.json')}`);
    console.log(`  Evidence Results:      ${path.join(options.outputDir, 'pilot_results.json')}`);
    console.log('-------------------------------------------------------------');

    if (result.runs.length > 0) {
        console.log('Alert Run Results:');
        result.runs.forEach((r, idx) => {
            console.log(`  [Alert ${idx + 1}] ${r.cwe} (${r.ruleId}):`);
            console.log(`     Disposition:    ${r.disposition}`);
            console.log(`     Decision:       ${r.proposalDecision || 'n/a'}`);
            console.log(`     Verified Facts: ${r.verifiedFactsCount}`);
            console.log(`     Latency:        ${r.latencyMs} ms`);
            if (r.contractTransition) {
                console.log(`     Outcome:        ${r.contractTransition.baselineOutcome} -> ${r.contractTransition.enrichedOutcome}`);
            }
            if (r.commitResult) {
                console.log(`     Commit Guard:   ${r.commitResult.ok ? 'PASSED' : 'REJECTED (' + r.commitResult.reason + ')'}`);
            }
        });
    }

    console.log('=============================================================');
    console.log('Phase 3 Pilot completed successfully within 3-alert stage cap.');
    console.log('=============================================================');
}

main().catch(err => {
    console.error('Pilot execution failed:', err);
    process.exit(1);
});
