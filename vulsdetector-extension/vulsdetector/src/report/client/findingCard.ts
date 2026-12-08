import { RowModel, DetailModel, RowStatus } from '../model';
import { summarizeEvidence, isUnavailableEvidence } from '../evidenceSummary';
import { escapeHtml } from './overview';

const STATUS_LABEL: Record<RowStatus, string> = {
    'proved-unsafe': 'Violation supported',
    'proved-safe': 'Safety supported within stated bounds',
    'undecided': 'Code check unresolved',
    'not-analysed': 'Analysis unavailable'
};

export function renderCardLayer1(row: RowModel): string {
    const parts = row.file.replace(/\\/g, '/').split('/');
    const basename = parts.pop() || row.file;
    const parent = parts.pop() || '';
    const where = `<span class="location-directory">${escapeHtml(parent)}/</span><span class="location-tail">${escapeHtml(basename)}:${row.startLine}</span>`;
    const fn = row.functionName ? ` &middot; <code>${escapeHtml(row.functionName)}()</code>` : '';
    const why = row.status === 'undecided' && row.undecidedReason
        ? `<p class="card-why">${escapeHtml(row.undecidedReason)}</p>` : '';
    const risk = Number.isFinite(row.priorityScore)
        ? Math.round(Math.max(0, Math.min(1, row.priorityScore)) * 100)
        : 0;
    const pinned = row.untouchedViolationPinned
        ? '<span class="untouched-violation-label">Untouched violation (pinned)</span>' : '';
    return `<article class="card status-${row.status}" data-id="${escapeHtml(row.id)}">
        <header>
            <span class="pill pill-${row.status}">${escapeHtml(STATUS_LABEL[row.status])}</span>
            ${pinned}
            <span class="card-risk" title="Review priority determines inspection order; it is not exploit probability." aria-label="Review priority ${risk} out of 100; determines inspection order, not exploit probability.">Review priority ${risk}</span>
            <code class="card-where clickable" data-action="preview" data-id="${escapeHtml(row.id)}" data-file="${escapeHtml(row.file)}" data-line="${row.startLine}" title="${escapeHtml(row.file)}:${row.startLine} — Open file in editor" aria-label="${escapeHtml(row.file)}:${row.startLine}" tabindex="0" role="button">${where}</code>${fn}
            <span class="card-cwe">${escapeHtml(row.cwe)}</span>
        </header>
        <p class="card-headline">${escapeHtml(row.headline)}</p>
        ${why}
        <button aria-expanded="false" aria-controls="evidence-${escapeHtml(row.id)}" class="card-expand" data-action="expand" data-id="${escapeHtml(row.id)}">Show the evidence</button>
        <div id="evidence-${escapeHtml(row.id)}" class="card-evidence" role="region" aria-label="Alert evidence" hidden></div>
    </article>`;
}

type EvidenceItem = DetailModel['evidence'][number];
type EvidenceGroupId = 'supporting' | 'refuting' | 'inconclusive' | 'unavailable' | 'other';

const EVIDENCE_GROUPS: Array<{ id: EvidenceGroupId; title: string; note?: string }> = [
    { id: 'supporting', title: 'Evidence supporting this alert', note: 'Scanner and path evidence supports the candidate alert; contract adjudication and repair verification are separate stages.' },
    { id: 'refuting', title: 'Evidence that may limit this alert' },
    { id: 'inconclusive', title: 'Checks that did not reach a conclusion', note: 'An inconclusive adjudicator does not erase supporting scanner evidence and does not verify a repair.' },
    { id: 'unavailable', title: 'Specialized checks unavailable', note: 'These checks were not available for this type of alert.' },
    { id: 'other', title: 'Other evidence' }
];

function evidenceGroup(item: EvidenceItem): EvidenceGroupId {
    if (isUnavailableEvidence(item)) { return 'unavailable'; }
    switch (item.effect) {
        case 'supports': return 'supporting';
        case 'refutes': return 'refuting';
        case 'inconclusive': return 'inconclusive';
        default: return 'other';
    }
}

function evidenceLocation(item: EvidenceItem): string {
    const file = typeof item.file === 'string' ? item.file : '';
    const line = typeof item.line === 'number' && Number.isFinite(item.line) ? String(item.line) : '';
    if (file && line) { return `<code>${escapeHtml(file)}:${escapeHtml(line)}</code>`; }
    if (file) { return `<code>${escapeHtml(file)}</code>`; }
    if (line) { return `<code>line ${escapeHtml(line)}</code>`; }
    return '';
}

function orderEvidence(group: EvidenceGroupId, items: EvidenceItem[]): EvidenceItem[] {
    if (group !== 'supporting') { return items; }
    const sourceOrder: Record<string, number> = {
        semantic: 0,
        scanner: 1,
        engine_agreement: 2,
        analyzer_path: 3,
        policy: 4
    };
    const orderOf = (source: string | undefined): number =>
        source && Object.prototype.hasOwnProperty.call(sourceOrder, source) ? sourceOrder[source] : 5;
    return items.map((item, index) => ({ item, index }))
        .sort((a, b) => orderOf(a.item.source) - orderOf(b.item.source)
            || (Number(b.item.strength) || 0) - (Number(a.item.strength) || 0)
            || a.index - b.index)
        .map(entry => entry.item);
}

function renderEvidenceGroups(detail: DetailModel, items: EvidenceItem[]): string {
    const groups = new Map<EvidenceGroupId, EvidenceItem[]>();
    for (const group of EVIDENCE_GROUPS) { groups.set(group.id, []); }
    for (const item of items) {
        // Ranking and scan-history notes remain in the original technical ledger.
        if (item.effect === 'priority_only') { continue; }
        groups.get(evidenceGroup(item))?.push(item);
    }
    const rendered = EVIDENCE_GROUPS.map(group => {
        const entries = orderEvidence(group.id, groups.get(group.id) || []);
        if (!entries.length) { return ''; }
        const rows = entries.map((item, index) => {
            const prominent = group.id === 'supporting' && index === 0 ? ' evidence-item-primary' : '';
            const summary = summarizeEvidence({
                text: item.text,
                source: item.source,
                validator: item.validator,
                effect: item.effect,
                analysisSources: detail.analysisSources,
                analyzerPathSteps: detail.analyzerPath?.steps.length
            });
            const location = evidenceLocation(item);
            return `<li class="evidence-item evidence-item-${group.id}${prominent}">
                <div class="evidence-item-source">${escapeHtml(summary.label)}</div>
                <p class="evidence-item-text">${escapeHtml(summary.text)}</p>
                ${location ? `<div class="evidence-item-location">${location}</div>` : ''}
            </li>`;
        }).join('');
        return `<section class="evidence-group evidence-group-${group.id}" data-evidence-group="${group.id}">
            <h5>${group.title}</h5>
            ${group.note ? `<p class="evidence-group-note">${group.note}</p>` : ''}
            <ul>${rows}</ul>
        </section>`;
    }).join('');
    return rendered || '<p class="evidence-empty">No code evidence was supplied for this alert.</p>';
}

function renderVerbatimEvidence(items: EvidenceItem[]): string {
    if (!items.length) { return ''; }
    const rows = items.map(item => {
        const strength = item.strength === undefined ? 'not provided' : String(item.strength);
        const location = [item.file, item.line].filter(value => value !== undefined).map(String).join(':') || 'not provided';
        return `<li>
            <div><span class="tk">Original text:</span> ${escapeHtml(typeof item.text === 'string' ? item.text : '')}</div>
            <div class="ledger-metadata"><span class="tk">Source:</span> ${escapeHtml(item.source === undefined ? 'not provided' : String(item.source))}
                <span class="tk">Effect:</span> ${escapeHtml(item.effect === undefined ? 'not provided' : String(item.effect))}
                <span class="tk">Strength:</span> ${escapeHtml(strength)}
                <span class="tk">Validator:</span> ${escapeHtml(item.validator === undefined ? 'not provided' : String(item.validator))}
                <span class="tk">Location:</span> ${escapeHtml(location)}</div>
        </li>`;
    }).join('');
    return `<details class="evidence-ledger"><summary>Original evidence entries</summary><ol>${rows}</ol></details>`;
}

function renderAssessmentEvidence(items: NonNullable<NonNullable<DetailModel['explanation']>['assessmentEvidence']>): string {
    if (!items.length) { return ''; }
    const rows = items.map(item => {
        const claim = typeof item.claim === 'string' ? item.claim : '';
        const file = typeof item.file === 'string' ? item.file : '';
        const startLine = typeof item.startLine === 'number' && Number.isFinite(item.startLine) ? item.startLine : undefined;
        const endLine = typeof item.endLine === 'number' && Number.isFinite(item.endLine) ? item.endLine : undefined;
        const location = file
            ? `${file}${startLine === undefined ? '' : `:${startLine}${endLine !== undefined && endLine !== startLine ? `-${endLine}` : ''}`}`
            : startLine === undefined ? '' : `line ${startLine}${endLine !== undefined && endLine !== startLine ? `-${endLine}` : ''}`;
        return `<li>${claim ? `<p>${escapeHtml(claim)}</p>` : ''}${location ? `<code>${escapeHtml(location)}</code>` : ''}</li>`;
    }).join('');
    return `<section class="model-evidence"><h5>Model evidence references</h5><ul>${rows}</ul></section>`;
}

function renderAssessmentList(className: string, title: string, values: string[] | undefined): string {
    if (!values?.length) { return ''; }
    return `<section class="${className}"><h5>${title}</h5><ul>${values.map(value => `<li>${escapeHtml(value)}</li>`).join('')}</ul></section>`;
}

function renderProvenanceSection(detail: DetailModel): string {
    const prov = detail.analysisProvenance;
    const sourceMode = prov?.sourceMode || detail.technical?.find(t => t.key === 'sourceMode')?.value;
    const configId = prov?.configurationId || detail.technical?.find(t => t.key === 'configurationId')?.value;
    const mapping = prov?.mapping || detail.technical?.find(t => t.key === 'mapping')?.value;

    if (!sourceMode && !configId) {
        return '';
    }

    const isRaw = sourceMode === 'raw';
    const recovered = sourceMode === 'preprocessed' || sourceMode === 'c-identifier-rewrite';
    const modeLabel = isRaw ? 'Original raw source' : sourceMode === 'compiler-ast' ? 'Compiler AST' : recovered ? `Recovered (${sourceMode})` : 'Analysis mode unknown';
    const configPart = configId ? ` &middot; Configuration: <code>${escapeHtml(configId)}</code>` : '';
    const mappingPart = mapping ? ` &middot; Mapping: <code>${escapeHtml(mapping)}</code>` : '';
    const notePart = recovered
        ? '<p class="provenance-note">Recovered analysis read additional code; it does not imply all configurations or checks succeeded.</p>'
        : '';

    return `<div class="analysis-provenance mode-${escapeHtml(sourceMode || 'unknown')}">
        <span class="provenance-badge">${escapeHtml(modeLabel)}</span>${configPart}${mappingPart}
        ${notePart}
    </div>`;
}

export function renderCardLayers23(detail: DetailModel): string {
    const provenanceSection = renderProvenanceSection(detail);
    const evidenceItems: EvidenceItem[] = detail.evidence || [];
    const evidence = renderEvidenceGroups(detail, evidenceItems);
    const verbatimEvidence = renderVerbatimEvidence(evidenceItems);
    const technical = detail.technical
        .map(t => `<div><span class="tk">${escapeHtml(t.key)}</span>: <code>${escapeHtml(t.value)}</code></div>`)
        .join('');
    const path = detail.analyzerPath;
    const analyzerPath = path ? `
        <section class="analyzer-path" data-layer="2">
            <h4>Analyzer path &middot; ${path.steps.length} steps</h4>
            <p class="path-explanation">The analyzer traced these steps through the code. A path is context, not proof by itself.</p>
            <ol>${path.steps.map(s => {
                const loc = `${escapeHtml(s.file)}:${s.startLine}`;
                const msg = s.message ? ` &mdash; ${escapeHtml(s.message)}` : '';
                return `<li><span class="path-role path-role-${s.role}">${s.role}</span> <code class="path-loc clickable" data-action="preview" data-id="${escapeHtml(detail.id)}" data-file="${escapeHtml(s.file)}" data-line="${s.startLine}" title="Jump to step in editor">${loc}</code>${msg}</li>`;
            }).join('')}</ol>
        </section>` : '';

    const conditionSection = detail.condition ? `
        <div class="card-condition" data-layer="2">
            <div class="condition-badge-line">
                <span class="condition-pill">One question away</span>
                <span class="condition-if-true">Resolves to: <strong>${detail.condition.ifTrue === 'bounded-safety-evidenced' ? 'Safety supported' : 'Violation supported'}</strong></span>
            </div>
            <div class="condition-question"><strong>Pending question:</strong> ${escapeHtml(detail.condition.premise)}</div>
            ${detail.condition.observed ? `<div class="condition-observed"><span class="tk">Already established:</span> ${escapeHtml(detail.condition.observed)}</div>` : ''}
        </div>` : '';

    let deepBtn = '';
    if (detail.deepAnalyze) {
        const da = detail.deepAnalyze;
        if (da.status === 'running') {
            deepBtn = `<button class="btn-action btn-deep" disabled data-action="deepAnalyze" data-id="${escapeHtml(detail.id)}">Running CodeQL...</button>`;
        } else if (da.status === 'resolved-by-codeql') {
            deepBtn = `<button class="btn-action btn-deep" disabled title="${escapeHtml('CodeQL supplied analysis evidence for this alert. This status does not mean a repair was verified.' + (da.detail ? ` Recorded analysis detail: ${da.detail}` : ''))}">CodeQL analysis complete</button>`;
        } else if (da.eligible) {
            deepBtn = `<button class="btn-action btn-deep" data-action="deepAnalyze" data-id="${escapeHtml(detail.id)}">Run deep CodeQL</button>`;
        } else {
            deepBtn = `<button class="btn-action btn-deep" disabled title="${escapeHtml(da.disabledReason || 'Selective CodeQL escalation is limited to unresolved memory, arithmetic, and lifetime alerts.')}">CodeQL not eligible</button>`;
        }
    }

    let actionSection = '';
    if (detail.explanation) {
        const exp = detail.explanation;
        const summary = exp.summary ? `<p class="explanation-summary">${escapeHtml(exp.summary)}</p>` : '';
        const modelOnlyAssessment = exp.assessmentLabel !== undefined && exp.repairEligible === false;
        const assessment = exp.assessmentLabel !== undefined
            ? `<p class="model-assessment-label">Advisory assessment: <strong>${escapeHtml(exp.assessmentLabel)}</strong></p>`
            : '';
        const noFix = exp.noFixReason
            ? `<section class="assessment-no-fix"><h5>No local fix suggested</h5><p>${escapeHtml(exp.noFixReason)}</p></section>`
            : '';
        const assessmentEvidence = renderAssessmentEvidence(exp.assessmentEvidence || []);
        const repairPlan = exp.repairPlan
            ? `<section class="assessment-repair-plan"><h5>Repair plan (advisory, not verification)</h5><ul><li>Root cause: ${escapeHtml(exp.repairPlan.root_cause)}</li><li>Fix site: ${escapeHtml(exp.repairPlan.fix_site)}</li><li>Invariant to enforce: ${escapeHtml(exp.repairPlan.invariant_to_enforce)}</li></ul></section>`
            : '';
        const missingContext = renderAssessmentList('assessment-missing-context', 'Missing context', exp.missingContext);
        const assessmentWarnings = renderAssessmentList('assessment-warnings', 'Validation warnings', exp.assessmentWarnings);
        const assessmentDisagreement = exp.assessmentDisagreement
            ? `<p class="assessment-disagreement">${escapeHtml(exp.assessmentDisagreement)}</p>`
            : '';
        const remediation = exp.remediation
            ? `<div class="remediation-block">
                <h5>Suggested fix</h5>
                <pre class="remediation-code">${escapeHtml(exp.remediation)}</pre>
               </div>`
            : '';
        const error = exp.error ? `<p class="explanation-error">${escapeHtml(exp.error)}</p>` : '';
        const verificationOutcome = !modelOnlyAssessment && exp.verificationMessage
            ? `<p class="explanation-verification explanation-verification-${escapeHtml(exp.verificationStatus || 'warning')}">${escapeHtml(exp.verificationMessage)}</p>`
            : '';
        const author = exp.explainedBy ? `<span class="explained-by">Explained by: ${escapeHtml(exp.explainedBy)}</span>` : '';
        const cachedLabel = exp.explanationSource === 'cache'
            ? `<span class="explanation-cached-label">Cached explanation</span>`
            : '';
        const cert = !modelOnlyAssessment && exp.certificateDigest ? `<span class="cert-digest">Cert: <code>${escapeHtml(exp.certificateDigest.slice(0, 12))}</code></span>` : '';

        const isGenerating = Boolean(
            exp.error && (
                exp.error.includes('Generating') ||
                exp.error.includes('generating') ||
                exp.error.includes('Explaining') ||
                exp.error.includes('Verifying')
            )
        );
        const explainBtn = modelOnlyAssessment
            ? `<button class="btn-action btn-explain" data-action="explain" data-id="${escapeHtml(detail.id)}">Reassess</button>`
            : exp.canRegenerateSuggestion
            ? `<button class="btn-action btn-explain" data-action="explain" data-id="${escapeHtml(detail.id)}">Regenerate suggestion</button>`
            : exp.suggestionRegenerationPending
                ? `<button class="btn-action btn-explain" disabled data-id="${escapeHtml(detail.id)}">Regenerating suggestion...</button>`
                : !exp.remediation
                    ? (isGenerating
                        ? `<button class="btn-action btn-explain" data-action="explain" disabled data-id="${escapeHtml(detail.id)}">${exp.verificationPending ? (exp.verifyLabel ? exp.verifyLabel.replace(/^Verify fix/, 'Verifying') + '...' : 'Verifying with CodeQL...') : 'Generating...'}</button>`
                        : `<button class="btn-action btn-explain" data-action="explain" data-id="${escapeHtml(detail.id)}">Explain &amp; fix</button>`)
                    : '';
        const verifyBtn = !modelOnlyAssessment && exp.canVerify
            ? `<button class="btn-action btn-verify" data-action="verify" data-id="${escapeHtml(detail.id)}">${escapeHtml(exp.verifyLabel || 'Verify fix with CodeQL')}</button>`
            : !modelOnlyAssessment && exp.verificationPending
                ? `<button class="btn-action btn-verify" disabled>${escapeHtml(exp.verifyLabel ? exp.verifyLabel.replace(/^Verify fix/, 'Verifying') + '...' : 'Verifying with CodeQL...')}</button>`
                : '';

        const applyDisabledReasonText = !modelOnlyAssessment && exp.applyDisabledReason ? `<span class="apply-disabled-reason">${escapeHtml(exp.applyDisabledReason)}</span>` : '';
        const applyBtn = !modelOnlyAssessment && exp.remediation
            ? (exp.canApply
                ? `<button class="btn-action btn-apply" data-action="apply" data-id="${escapeHtml(detail.id)}">Apply verified fix</button>`
                : `<button class="btn-action btn-apply" disabled title="${escapeHtml(exp.applyDisabledReason || 'Fix not verified')}">Fix not ready to apply</button>${applyDisabledReasonText}`)
            : '';
        const previewBtn = `<button class="btn-action btn-preview" data-action="preview" data-id="${escapeHtml(detail.id)}">${exp.remediation ? 'Preview diff' : 'Open in editor'}</button>`;

        const metaParts = [author, cachedLabel, cert].filter(Boolean);
        const meta = metaParts.length ? `<div class="explanation-meta">${metaParts.join(' ')}</div>` : '';

        actionSection = `
        <section class="card-explanation" data-layer="2">
            <h4>${exp.assessmentLabel !== undefined ? 'Model assessment' : 'Analysis &amp; Remediation'}</h4>
            ${assessment}
            ${summary}
            ${noFix}
            ${missingContext}
            ${assessmentWarnings}
            ${assessmentEvidence}
            ${repairPlan}
            ${assessmentDisagreement}
            ${remediation}
            ${error}
            ${verificationOutcome}
            ${meta}
            <div class="card-action-bar">
                ${explainBtn}
                ${verifyBtn}
                ${applyBtn}
                ${previewBtn}
                ${deepBtn}
            </div>
        </section>`;
    } else {
        const previewBtn = `<button class="btn-action btn-preview" data-action="preview" data-id="${escapeHtml(detail.id)}">Open in editor</button>`;
        actionSection = `
        <section class="card-actions-initial" data-layer="2">
            <button class="btn-action btn-explain" data-action="explain" data-id="${escapeHtml(detail.id)}">Explain &amp; fix</button>
            ${previewBtn}
            ${deepBtn}
        </section>`;
    }

    return `<div class="card-detail">
        <section data-layer="2">
            <h4>Why this alert was raised</h4>
            <p class="evidence-intro">The scanner reported a possible issue at this location. Supporting evidence is not proof of exploitability.</p>
            ${provenanceSection}
            ${evidence}
            ${conditionSection}
            <h5 class="source-heading">Code at this location</h5>
            <pre class="source">${escapeHtml(detail.sourceCode)}</pre>
        </section>
        ${analyzerPath}
        ${actionSection}
        <details data-layer="3">
            <summary>Technical detail</summary>
            <div class="technical">${technical}</div>
            ${verbatimEvidence}
        </details>
    </div>`;
}
