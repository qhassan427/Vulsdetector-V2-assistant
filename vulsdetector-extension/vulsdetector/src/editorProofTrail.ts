import * as path from 'path';
import type * as vscode from 'vscode';
import type { Finding } from './findingTypes';
import type { BoundsAnnotationFact } from './boundsAnnotations';
import { buildProofTrail, sameProofTrailFile, type ProofTrail, type ProofTrailStep } from './proofTrail';

const VSCODE_MODULE = 'vscode';
const ROLE_DECORATIONS = ['source', 'capacity', 'guard', 'sink'] as const;
type DecorationRole = typeof ROLE_DECORATIONS[number];

export interface BoundsAnnotationQuickFix {
    title: string;
    file: string;
    line: number;
    attribute: string;
    assumptionText: string;
    provenance: BoundsAnnotationFact['provenance'];
}

export interface EditorProofTrailRegistration {
    disposable: vscode.Disposable;
    setFindings(findings: readonly Finding[]): void;
    activateFinding(finding: Finding, preferredFile?: string, preferredLine?: number, reportRoot?: string): void;
}

export interface ProofTrailCodeLensDescriptor {
    line: number;
    title: string;
    command: string;
}

/** Pure CodeLens projection for the currently active proof step. */
export function buildProofTrailCodeLenses(
    trail: ProofTrail | undefined,
    activeIndex: number,
    documentUri: string | { fsPath?: string; path?: string; workspaceRoot?: string }
): ProofTrailCodeLensDescriptor[] {
    if (!trail || !Number.isInteger(activeIndex) || activeIndex < 0 || activeIndex >= trail.steps.length) { return []; }
    const documentPath = typeof documentUri === 'string'
        ? documentUri
        : documentUri.fsPath || documentUri.path || '';
    if (!documentPath) { return []; }
    const root = typeof documentUri === 'string' ? undefined : documentUri.workspaceRoot;
    const step = trail.steps[activeIndex];
    if (!sameProofTrailFile(step.file, documentPath, root)) { return []; }
    return [
        { line: step.startLine - 1, title: `Proof Trail Step ${activeIndex + 1}/${trail.steps.length}: Prev`, command: 'vulsdetector.prevProofTrailStep' },
        { line: step.startLine - 1, title: 'Next', command: 'vulsdetector.nextProofTrailStep' },
        { line: step.startLine - 1, title: 'Clear Trail', command: 'vulsdetector.clearProofTrail' }
    ];
}

export function buildBoundsAnnotationQuickFixes(finding: Finding): BoundsAnnotationQuickFix[] {
    return (finding.compilerFacts?.boundsAnnotations || [])
        .filter(fact => typeof fact.file === 'string'
            && Number.isFinite(fact.line) && fact.line >= 1
            && typeof fact.assumptionText === 'string'
            && fact.assumptionText.includes(`${fact.file}:${fact.line}`))
        .map(fact => ({
            title: `Review ${fact.attribute} compiler bounds assumption`,
            file: fact.file,
            line: fact.line,
            attribute: fact.attribute,
            assumptionText: fact.assumptionText,
            provenance: fact.provenance
        }));
}

/**
 * A quick-fix helper intentionally points at an existing compiler annotation.
 * It never invents or inserts a bound and never changes finding status: the
 * annotation's author remains responsible for the precondition it represents.
 */
export function buildBoundsAnnotationQuickFix(finding: Finding): BoundsAnnotationQuickFix | undefined {
    return buildBoundsAnnotationQuickFixes(finding)[0];
}

export function boundsAnnotationQuickFixesAtRange(
    finding: Finding,
    documentFile: string,
    startLine: number,
    endLine: number,
    workspaceRoot?: string
): BoundsAnnotationQuickFix[] {
    const findingLocationMatches = sameProofTrailFile(finding.file, documentFile, workspaceRoot)
        && finding.startLine <= endLine && finding.endLine >= startLine;
    return buildBoundsAnnotationQuickFixes(finding).filter(fix =>
        findingLocationMatches || (sameProofTrailFile(fix.file, documentFile, workspaceRoot) && fix.line >= startLine && fix.line <= endLine)
    );
}

function workspaceRoot(vs: typeof vscode, document: vscode.TextDocument): string | undefined {
    return vs.workspace.getWorkspaceFolder(document.uri)?.uri.fsPath;
}

function findingWorkspaceRoot(vs: typeof vscode, finding: Finding, document?: vscode.TextDocument): string | undefined {
    if (path.isAbsolute(finding.file)) {
        return vs.workspace.getWorkspaceFolder(vs.Uri.file(finding.file))?.uri.fsPath ?? path.dirname(finding.file);
    }
    if (document) { return workspaceRoot(vs, document); }
    const folders = vs.workspace.workspaceFolders;
    return folders?.length === 1 ? folders[0].uri.fsPath : undefined;
}

function decorationRole(role: ProofTrailStep['role']): DecorationRole {
    if (role === 'source') { return 'source'; }
    if (role === 'capacity' || role === 'allocation' || role === 'extent') { return 'capacity'; }
    if (role === 'guard' || role === 'assignment' || role === 'path') { return 'guard'; }
    return 'sink';
}

function clearDecorations(vs: typeof vscode, decorations: Record<DecorationRole, vscode.TextEditorDecorationType>): void {
    for (const editor of vs.window.visibleTextEditors) {
        for (const role of ROLE_DECORATIONS) { editor.setDecorations(decorations[role], []); }
    }
}

function applyDecorations(
    vs: typeof vscode,
    trail: ProofTrail | undefined,
    decorations: Record<DecorationRole, vscode.TextEditorDecorationType>,
    root?: string
): void {
    for (const editor of vs.window.visibleTextEditors) {
        const lineSets: Record<DecorationRole, Set<number>> = {
            source: new Set(), capacity: new Set(), guard: new Set(), sink: new Set()
        };
        for (const step of trail?.steps ?? []) {
            if (sameProofTrailFile(step.file, editor.document.uri.fsPath, root)) {
                lineSets[decorationRole(step.role)].add(step.startLine);
            }
        }
        for (const role of ROLE_DECORATIONS) {
            editor.setDecorations(decorations[role], [...lineSets[role]]
                .map(line => new vs.Range(line - 1, 0, line - 1, 0)));
        }
    }
}

async function openStep(
    vs: typeof vscode,
    step: ProofTrailStep,
    root: string | undefined,
    isCurrent = (): boolean => true
): Promise<boolean> {
    const file = step.file.replace(/[\\/]/g, path.sep);
    const resolved = path.isAbsolute(file) ? file : root && path.resolve(root, file);
    if (!resolved) {
        await vs.window.showInformationMessage('VulsDetector: Could not locate the workspace for this proof step.');
        return false;
    }
    try {
        const document = await vs.workspace.openTextDocument(vs.Uri.file(resolved));
        if (!isCurrent()) { return false; }
        const visibleEditor = vs.window.visibleTextEditors.find(editor =>
            sameProofTrailFile(editor.document.uri.fsPath, resolved));
        const editor = await vs.window.showTextDocument(document, {
            preview: false,
            viewColumn: visibleEditor?.viewColumn
        });
        if (!isCurrent()) { return false; }
        const position = new vs.Position(step.startLine - 1, 0);
        const range = new vs.Range(position, position);
        editor.selection = new vs.Selection(position, position);
        editor.revealRange(range, vs.TextEditorRevealType.InCenterIfOutsideViewport);
        return true;
    } catch {
        if (isCurrent()) {
            await vs.window.showInformationMessage(`VulsDetector: Could not open proof step at ${resolved}:${step.startLine}.`);
        }
        return false;
    }
}

/** Register the proof CodeLens, four inline highlights, and cross-file stepper. */
export function registerEditorProofTrail(context: vscode.ExtensionContext): EditorProofTrailRegistration {
    // Keep the runtime dependency inside registration so pure callers can load
    // proof-trail helpers under Node without a VS Code host.
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const vs = require(VSCODE_MODULE) as typeof vscode;
    let findings: Finding[] = [];
    type Selection = { finding: Finding; trail: ProofTrail; index: number; root?: string };
    let active: Selection | undefined;
    let navigation: symbol | undefined;
    const emitter = new vs.EventEmitter<void>();
    const decorations: Record<DecorationRole, vscode.TextEditorDecorationType> = {
        source: vs.window.createTextEditorDecorationType({ isWholeLine: true, backgroundColor: new vs.ThemeColor('diffEditor.insertedTextBackground') }),
        capacity: vs.window.createTextEditorDecorationType({ isWholeLine: true, backgroundColor: new vs.ThemeColor('editorInfo.background') }),
        guard: vs.window.createTextEditorDecorationType({ isWholeLine: true, backgroundColor: new vs.ThemeColor('editorWarning.background') }),
        sink: vs.window.createTextEditorDecorationType({ isWholeLine: true, backgroundColor: new vs.ThemeColor('editorError.background') })
    };
    async function navigate(selection: Selection, index: number): Promise<boolean> {
        const request = Symbol();
        navigation = request;
        const isCurrent = (): boolean => active === selection && navigation === request;
        if (!await openStep(vs, selection.trail.steps[index], selection.root, isCurrent) || !isCurrent()) {
            return false;
        }
        selection.index = index;
        applyDecorations(vs, selection.trail, decorations, selection.root);
        emitter.fire();
        return true;
    }

    const provider: vscode.CodeLensProvider = {
        onDidChangeCodeLenses: emitter.event,
        provideCodeLenses(document) {
            const findingLenses = findings.filter(finding => sameProofTrailFile(finding.file, document.uri.fsPath, workspaceRoot(vs, document))).map(finding => {
                const stepCount = buildProofTrail(finding).steps.length;
                const line = Math.max(0, (finding.startLine || 1) - 1);
                return new vs.CodeLens(new vs.Range(line, 0, line, 0), {
                    title: `VulsDetector: Proof trail (${stepCount} steps)`,
                    command: 'vulsdetector.showProofTrail',
                    arguments: [finding]
                });
            });
            const stepLenses = active ? buildProofTrailCodeLenses(active.trail, active.index, {
                fsPath: document.uri.fsPath,
                workspaceRoot: active.root
            }).map(lens => new vs.CodeLens(
                new vs.Range(lens.line, 0, lens.line, 0),
                { title: lens.title, command: lens.command }
            )) : [];
            return [...findingLenses, ...stepLenses];
        }
    };
    const codeLensRegistration = vs.languages.registerCodeLensProvider(
        [{ scheme: 'file', language: 'c' }, { scheme: 'file', language: 'cpp' }],
        provider
    );
    const showTrail = vs.commands.registerCommand('vulsdetector.showProofTrail', async (finding?: Finding) => {
        const editor = vs.window.activeTextEditor;
        const target = finding || findings.find(item => editor
            && sameProofTrailFile(item.file, editor.document.uri.fsPath, workspaceRoot(vs, editor.document)));
        if (!target) {
            await vs.window.showInformationMessage('VulsDetector: No finding is available for a proof trail in this file.');
            return;
        }
        const trail = buildProofTrail(target);
        const selection = { finding: target, trail, index: -1, root: findingWorkspaceRoot(vs, target, editor?.document) };
        active = selection;
        applyDecorations(vs, trail, decorations, selection.root);
        emitter.fire();
        if (trail.steps.length === 0) {
            active = undefined;
            emitter.fire();
            await vs.window.showInformationMessage('VulsDetector: No source-linked proof steps were recorded for this finding.');
            return;
        }
        const selected = await vs.window.showQuickPick(trail.steps.map((step, index) => ({
            label: `${index + 1}. ${step.role}`,
            description: `${step.file}:${step.startLine}`,
            detail: step.statement,
            index
        })), { placeHolder: 'Choose a proof step; declarations may be in another file.' });
        if (!selected) {
            if (active === selection) {
                active = undefined;
                clearDecorations(vs, decorations);
                emitter.fire();
            }
            return;
        }
        if (active !== selection || selection.index !== -1) { return; }
        if (!await navigate(selection, selected.index) && active === selection && selection.index === -1) {
            active = undefined;
            clearDecorations(vs, decorations);
            emitter.fire();
        }
    });
    const nextTrailStep = vs.commands.registerCommand('vulsdetector.nextProofTrailStep', async () => {
        const selection = active;
        if (!selection || selection.index < 0 || selection.index + 1 >= selection.trail.steps.length) { return; }
        await navigate(selection, selection.index + 1);
    });
    const prevTrailStep = vs.commands.registerCommand('vulsdetector.prevProofTrailStep', async () => {
        const selection = active;
        if (!selection || selection.index <= 0) { return; }
        await navigate(selection, selection.index - 1);
    });
    const clearTrail = vs.commands.registerCommand('vulsdetector.clearProofTrail', () => {
        active = undefined;
        clearDecorations(vs, decorations);
        emitter.fire();
    });
    const openBoundsAnnotation = vs.commands.registerCommand('vulsdetector.showBoundsAnnotation', async (fix?: BoundsAnnotationQuickFix, root?: string) => {
        if (!fix) { return; }
        const document = vs.window.activeTextEditor?.document;
        const step: ProofTrailStep = { role: 'capacity', file: fix.file, startLine: fix.line, endLine: fix.line, statement: fix.assumptionText };
        if (await openStep(vs, step, root ?? (document && workspaceRoot(vs, document)))) {
            await vs.window.showInformationMessage(`${fix.assumptionText}. Review this declaration's compiler contract before relying on it.`);
        }
    });
    const codeActions = vs.languages.registerCodeActionsProvider(
        [{ scheme: 'file', language: 'c' }, { scheme: 'file', language: 'cpp' }],
        {
            provideCodeActions(document, range) {
                return findings.flatMap(finding => {
                    const root = findingWorkspaceRoot(vs, finding, document);
                    const fixes = boundsAnnotationQuickFixesAtRange(finding, document.uri.fsPath, range.start.line + 1, range.end.line + 1, root);
                    return fixes.map(fix => {
                        const action = new vs.CodeAction(fix.title, vs.CodeActionKind.QuickFix);
                        action.command = { command: 'vulsdetector.showBoundsAnnotation', title: fix.title, arguments: [fix, root] };
                        action.isPreferred = false;
                        return action;
                    });
                });
            }
        },
        { providedCodeActionKinds: [vs.CodeActionKind.QuickFix] }
    );
    const onDocumentChanged = vs.workspace.onDidChangeTextDocument(event => {
        const selection = active;
        if (selection && (sameProofTrailFile(selection.finding.file, event.document.uri.fsPath, selection.root)
            || selection.trail.steps.some(step => sameProofTrailFile(step.file, event.document.uri.fsPath, selection.root)))) {
            active = undefined;
            clearDecorations(vs, decorations);
        }
        emitter.fire();
    });
    const onEditorsChanged = vs.window.onDidChangeVisibleTextEditors(() => {
        applyDecorations(vs, active?.trail, decorations, active?.root);
    });

    const disposable = vs.Disposable.from(
        emitter,
        codeLensRegistration,
        showTrail,
        nextTrailStep,
        prevTrailStep,
        clearTrail,
        openBoundsAnnotation,
        codeActions,
        onDocumentChanged,
        onEditorsChanged,
        ...Object.values(decorations)
    );
    context.subscriptions.push(disposable);
    return {
        disposable,
        setFindings(nextFindings: readonly Finding[]): void {
            findings = [...nextFindings];
            if (active && !findings.includes(active.finding)) {
                active = undefined;
                clearDecorations(vs, decorations);
            }
            emitter.fire();
        },
        activateFinding(finding: Finding, preferredFile?: string, preferredLine?: number, reportRoot?: string): void {
            const trail = buildProofTrail(finding);
            if (!trail.steps.length) { return; }
            const preferredRoot = preferredFile && path.isAbsolute(preferredFile)
                ? vs.workspace.getWorkspaceFolder(vs.Uri.file(preferredFile))?.uri.fsPath
                : undefined;
            const root = reportRoot ?? preferredRoot ?? findingWorkspaceRoot(vs, finding);
            const matching = trail.steps.findIndex(step => preferredFile
                && sameProofTrailFile(step.file, preferredFile, root)
                && (preferredLine === undefined || step.startLine === preferredLine));
            const sameFile = trail.steps.findIndex(step => preferredFile && sameProofTrailFile(step.file, preferredFile, root));
            const index = matching >= 0 ? matching : sameFile >= 0 ? sameFile : trail.steps.length - 1;
            active = { finding, trail, index, root };
            applyDecorations(vs, trail, decorations, root);
            emitter.fire();
        }
    };
}
