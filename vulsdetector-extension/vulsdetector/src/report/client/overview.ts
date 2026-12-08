import { ReportModel, FACET_ORDER } from '../model';
import { TriageFilter } from './filter';
import { describeFacet } from '../evidenceVocabulary';
import { buildCoveragePresentation } from '../coveragePresentation';
import { summarizeCampaignCoverage, sourceIdentity } from '../../scanOutcome';

export interface Door { filter: TriageFilter; label: string; count: number; hint: string; }

export function escapeHtml(s: string): string {
    return s.replace(/[&<>"']/g, c =>
        ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c] as string));
}

export function overviewDoors(model: ReportModel): Door[] {
    return [
        { filter: 'all', label: 'Alerts ranked by review priority', count: model.rows.length, hint: 'highest priority first' }
    ];
}

function scanNotice(model: ReportModel): string {
    if (model.summary?.campaign) {
        const pres = buildCoveragePresentation(model.summary.campaign);
        const receiptErr = model.summary.campaign.persistedReceiptError
            ? `Coverage receipt could not be saved (${escapeHtml(model.summary.campaign.persistedReceiptError)}).`
            : '';
        if (pres.status === 'complete' && !receiptErr) { return ''; }
        const reasons = [
            !pres.discoveryComplete ? 'File discovery was incomplete.' : '',
            pres.counts.failedFiles ? 'Some scanners failed.' : '',
            pres.counts.cancelledFiles ? 'Some checks were cancelled.' : '',
            pres.counts.unknownFiles || !pres.scopeKnown ? 'Some checks could not be verified.' : ''
        ].filter(Boolean);
        if (!reasons.length && pres.status !== 'complete') { reasons.push('Some files could not be fully checked.'); }
        const incompleteNote = pres.status !== 'complete' ? `${reasons.join(' ')} Results are incomplete.` : '';
        return `<p class="overview-line" role="status">${[incompleteNote, receiptErr].filter(Boolean).join(' ')}</p>`;
    }
    const c = model.coverage;
    if (c && c.total > 0) {
        return `<p class="overview-line" role="status">${c.total} files were not fully read. These are not clean results.</p>`;
    }
    return c?.fullyRead ? '' : '<p class="overview-line" role="status">Some checks could not be verified. Results are incomplete.</p>';
}

/**
 * Substitutes the captured subject back into the band's generic detail
 * sentence, so "type '…' is not defined" becomes "type 'png_struct' is not
 * defined". `abstention.ts` only strips the *exact* subject occurrence out of
 * the original scanner-generated text, so any other quoted, scan-derived
 * value elsewhere in the same sentence (e.g. a function or field name read
 * straight from the scanned source) survives untouched in `detail` -- it is
 * not just the subject that is untrusted here. The split happens on the *raw*
 * string before either side is escaped: escaping first and then searching for
 * the literal `'…'` marker would silently fail to find it (escapeHtml turns
 * `'` into `&#39;`), dropping the substitution instead of merely leaving it
 * unescaped. Splitting first and escaping each half independently keeps every
 * byte of `detail` escaped while still finding the marker.
 */
function renderDetail(detail: string, subject: string | undefined): string {
    if (!subject) { return escapeHtml(detail); }
    const marker = "'…'";
    const at = detail.indexOf(marker);
    if (at === -1) { return escapeHtml(detail); }
    const before = escapeHtml(detail.slice(0, at));
    const after = escapeHtml(detail.slice(at + marker.length));
    return `${before}'<strong>${escapeHtml(subject)}</strong>'${after}`;
}

/**
 * Renders the named gaps behind the "not-read" facet: each one substitutes its
 * captured subject back into the band's generic detail sentence, so "type '…'
 * is not defined" becomes "type 'png_struct' is not defined" without the
 * client needing to know anything about the sentence's shape.
 */
function renderGapGroups(gapGroups: ReportModel['gapGroups']): string {
    if (gapGroups.length === 0) { return ''; }
    const items = gapGroups.map(g => `<li class="gap-group">
            <span class="gap-detail">${renderDetail(g.detail, g.subject)}</span>
            <span class="gap-count">${g.count.toLocaleString()}</span>
        </li>`).join('');
    return `<ul class="gap-groups">${items}</ul>`;
}

/**
 * The "Couldn't decide" door's destination. The largest number in the report
 * becomes a map of where sound analysis runs out -- four facets in review
 * order, question-first, rather than a flat pile of prose reasons.
 */
export function renderUndecidedFacets(model: ReportModel): string {
    if (model.counts['undecided'] === 0) { return ''; }
    const items = FACET_ORDER.map(f => {
        const gaps = f === 'not-read' ? renderGapGroups(model.gapGroups) : '';
        return `<li><button class="facet" data-facet="${f}">
            <span class="facet-count">${model.facetCounts[f].toLocaleString()}</span>
            <span class="facet-text">${escapeHtml(describeFacet(f).label)}</span>
        </button>${gaps}</li>`;
    }).join('');
    return `<section class="undecided-reasons">
        <h2>Why we couldn't decide</h2>
        <ul>${items}</ul>
    </section>`;
}

export function engineLabel(engine:string):string {
    const names:Record<string,string> = {semgrep:'Semgrep',cppcheck:'Cppcheck',codeql:'CodeQL','gcc-analyzer':'GCC analyzer','imported-sarif':'Imported SARIF','vulsdetector-structural':'Compiler structural','vulsdetector-interval':'Integer intervals','vulsdetector-lifetime':'Lifetime summaries','vulsdetector-buffer-summary':'Buffer summaries',secrets:'Secrets'};
    return names[engine] || engine || 'Unknown engine';
}
export function renderEngineBadges(model: ReportModel): string {
    const campaign = model.summary.campaign;
    const inventory = new Set([...(campaign?.availableEngines || ['semgrep','cppcheck','codeql']), ...(campaign?.enabledEngines || []), ...model.rows.flatMap(row=>row.contributingEngines || [row.engine || 'unknown'])]);
    const badges = [...inventory].map(engine=>{
        const count=model.rows.filter(row=>(row.engine || 'unknown')===engine).length;
        const supporting=model.rows.filter(row=>row.engine!==engine && row.contributingEngines?.includes(engine)).length;
        const outcomes=campaign?.outcomes.filter(outcome=>outcome.engine===engine) || [];
        const enabled=campaign?.enabledEngines.includes(engine);
        const states=[...new Set(outcomes.map(outcome=>outcome.state))];
        if (enabled && (!outcomes.length || campaign!.discovery.includedFiles.some(file=>campaign!.requestedConfigurationIds.some(configuration=>!outcomes.some(outcome=>sourceIdentity(outcome.file)===sourceIdentity(file) && outcome.configurationId===configuration))))) { states.push('unknown'); }
        const health=campaign ? (enabled ? states.join(', ') || 'unknown' : 'disabled') : 'coverage unknown';
        return `<button class="engine-pill" data-engine="${escapeHtml(engine)}" title="Filter ${escapeHtml(engineLabel(engine))} findings">
            <span class="engine-name">${escapeHtml(engineLabel(engine))}</span>
            <span class="engine-status ${states.includes('failed') ? 'status-failed' : 'status-active'}">${count} findings${supporting ? ` + ${supporting} supporting` : ''} · ${escapeHtml(health)}</span>
        </button>`;
    }).join('');
    return `<section class="engine-section"><h2>Multi-Scanner Breakdown</h2><p>Primary finding counts explain the total. Supporting engine counts may overlap.</p><div class="engine-pills">${badges}</div></section>`;
}

export const CWE_DEFINITIONS: Record<string, { title: string; summary: string }> = {
    'CWE-78': { title: 'OS Command Injection', summary: 'Constructing shell commands using untrusted input without neutralization.' },
    'CWE-119': { title: 'Improper Memory Bounds', summary: 'Performing operations on a memory buffer without verifying bounds.' },
    'CWE-120': { title: 'Classic Buffer Overflow', summary: 'Copying buffer without checking input size (e.g. unbounded strcpy/strcat).' },
    'CWE-121': { title: 'Stack-based Buffer Overflow', summary: 'Writing data past the boundary of a buffer allocated on the stack.' },
    'CWE-122': { title: 'Heap-based Buffer Overflow', summary: 'Writing data past the boundary of a buffer allocated on the heap.' },
    'CWE-125': { title: 'Out-of-bounds Read', summary: 'Reading data past the end or before the beginning of the intended buffer.' },
    'CWE-126': { title: 'Buffer Over-read', summary: 'Reading more data from a buffer than is actually present.' },
    'CWE-131': { title: 'Incorrect Buffer Size', summary: 'Allocating a buffer with incorrect size calculation or sizeof misuse.' },
    'CWE-134': { title: 'Format String Vulnerability', summary: 'Passing untrusted user input directly as the format argument to printf/sprintf.' },
    'CWE-170': { title: 'Improper Null Termination', summary: 'String or buffer missing a terminating null character (\'\\0\').' },
    'CWE-190': { title: 'Integer Overflow', summary: 'Arithmetic operation produces a value exceeding the integer type capacity.' },
    'CWE-191': { title: 'Integer Underflow', summary: 'Subtraction wraps below minimum integer value, often leading to huge allocations.' },
    'CWE-362': { title: 'Race Condition', summary: 'Concurrent execution modifying shared resources without adequate synchronization.' },
    'CWE-401': { title: 'Memory Leak', summary: 'Allocated memory is never deallocated after its lifetime ends.' },
    'CWE-415': { title: 'Double Free', summary: 'Deallocating a memory pointer that has already been freed.' },
    'CWE-416': { title: 'Use After Free', summary: 'Accessing memory using a pointer after the memory block was deallocated.' },
    'CWE-457': { title: 'Uninitialized Variable', summary: 'Reading or dereferencing a variable before it has been initialized.' },
    'CWE-467': { title: 'sizeof() on Pointer', summary: 'Calling sizeof on a pointer instead of the underlying buffer or array.' },
    'CWE-476': { title: 'NULL Pointer Dereference', summary: 'Dereferencing a pointer that evaluates to NULL, leading to crash or denial of service.' },
    'CWE-672': { title: 'Operation on Expired Resource', summary: 'Operating on a resource (file handle, socket, memory) after expiration or release.' },
    'CWE-686': { title: 'Argument Type Mismatch', summary: 'Passing an argument of an incorrect type to a function.' },
    'CWE-690': { title: 'Unchecked Return Value for NULL', summary: 'Dereferencing a pointer from a memory allocation without checking for NULL.' },
    'CWE-787': { title: 'Out-of-bounds Write', summary: 'Writing data past the end or before the beginning of the buffer.' },
    'CWE-788': { title: 'Access After Buffer End', summary: 'Reading or writing past the end of a buffer.' },
    'CWE-789': { title: 'Memory Allocation with Excessive Size', summary: 'Allocating uncontrolled or attacker-influenced buffer sizes.' },
    'CWE-798': { title: 'Hardcoded Credentials', summary: 'Hardcoded cryptographic keys, passwords, or secrets embedded in source code.' },
    'CWE-22': { title: 'Path Traversal', summary: 'Using external input to construct a file path without verifying bounds (\'../\').' },
    'CWE-89': { title: 'SQL Injection', summary: 'Improper neutralization of special elements in database queries.' }
};

export function getCweDescription(cwe: string): { title: string; summary: string } {
    const key = cwe.toUpperCase().trim();
    if (CWE_DEFINITIONS[key]) {
        return CWE_DEFINITIONS[key];
    }
    if (/^\d+$/.test(key) && CWE_DEFINITIONS[`CWE-${key}`]) {
        return CWE_DEFINITIONS[`CWE-${key}`];
    }
    return {
        title: key,
        summary: 'Security vulnerability category'
    };
}

export function renderCweCloud(model: ReportModel): string {
    if (model.rows.length === 0) { return ''; }
    const counts = new Map<string, number>();
    for (const r of model.rows) {
        const cwe = r.cwe ? r.cwe.trim() : 'Other';
        counts.set(cwe, (counts.get(cwe) || 0) + 1);
    }
    const sorted = Array.from(counts.entries()).sort((a, b) => b[1] - a[1]);
    const tags = sorted.map(([cwe, count]) => {
        const info = getCweDescription(cwe);
        const tooltipTitle = escapeHtml(info.title);
        const tooltipSummary = escapeHtml(info.summary);
        const cweEscaped = escapeHtml(cwe);
        return `
        <button class="cwe-tag" data-cwe="${cweEscaped}" title="${cweEscaped} &mdash; ${tooltipTitle}: ${tooltipSummary} (Click to filter)">
            <span class="cwe-name">${cweEscaped}</span>
            <span class="cwe-badge">${count}</span>
            <span class="cwe-tooltip" role="tooltip">
                <strong class="cwe-tooltip-title">${tooltipTitle}</strong>
                <span class="cwe-tooltip-desc">${tooltipSummary}</span>
                <span class="cwe-tooltip-action">Click to filter worklist &rarr;</span>
            </span>
        </button>`;
    }).join('');

    return `<section class="cwe-section">
        <h2>Alerts by category</h2>
        <div class="cwe-tags">${tags}</div>
    </section>`;
}

export function renderOverview(model: ReportModel, _options?: { coverageOpen?: boolean; visibleIssueCount?: number }): string {
    const s = model.summary;
    const doors = overviewDoors(model).map(d => `
        <button class="door" data-filter="${d.filter}">
            <span class="door-count">${d.count.toLocaleString()}</span>
            <span class="door-label">${escapeHtml(d.label)}</span>
            <span class="door-hint">${escapeHtml(d.hint)} &rarr;</span>
        </button>`).join('');

    let filesLine: string;
    if (s?.campaign) {
        const cov = summarizeCampaignCoverage(s.campaign);
        const receiptNote = s.campaign.persistedReceiptPath
            ? ` &middot; Receipt: <code>${escapeHtml(s.campaign.persistedReceiptPath)}</code>`
            : '';
        const coverageLabel = cov.cppcheckFilteredFindings === undefined
            ? 'nothing hidden'
            : `${cov.cppcheckFilteredFindings.toLocaleString()} Cppcheck diagnostics filtered by Security Only`;
        filesLine = `${cov.analyzedFiles} of ${cov.includedFiles} files analyzed &middot;
           ${model.rows.length.toLocaleString()} alerts &middot; ${coverageLabel}${receiptNote}`;
    } else if (s?.scannedFiles !== undefined) {
        filesLine = `${s.scannedFiles} files scanned &middot;
           ${model.rows.length.toLocaleString()} alerts &middot; nothing hidden`;
    } else {
        filesLine = `${model.rows.length.toLocaleString()} alerts &middot; nothing hidden`;
    }

    return `<section class="overview">
        <header class="overview-header">
            <h1>VulsDetector &mdash; ${escapeHtml(model.title.replace(/^VulsDetector\s*(?:—|-)\s*/i, '').replace(/^VulsDetector\s+Repo\s*(?:—|-)\s*/i, 'Repository — '))}</h1>
            <div class="overview-toolbar">
                <button class="btn-action btn-export" data-action="export">Export Report</button>
                <button class="btn-action btn-export-sarif" data-action="exportSarif">Export SARIF 2.1.0</button>
                <button class="btn-action btn-import-sarif" data-action="importSarif">Import SARIF</button>
            </div>
        </header>
        <p class="overview-line">${filesLine}</p>
        <div class="doors">${doors}</div>
        ${scanNotice(model)}
        ${renderEngineBadges(model)}
        ${renderCweCloud(model)}
    </section>`;
}
