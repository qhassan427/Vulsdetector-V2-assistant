export interface PreviewApplication {
    sourceText: string;
    sourceVersion: number;
    content: string;
    failureReason: string;
    isTrusted(): boolean;
    isCurrent(): boolean;
    readSource(): Promise<{ text: string; version: number }>;
    verifiedPatchId(): string | undefined;
    confirmManual(reason: string): Promise<boolean>;
    applyVerified(id: string): Promise<{ ok: boolean; message: string }>;
    applyManual(content: string): Promise<boolean>;
    afterManualApply(): Promise<void>;
}

export interface PreviewApplyResult {
    ok: boolean;
    state: 'rejected' | 'cancelled' | 'verified-apply' | 'manually-applied-unverified';
    message: string;
}

/** Preview-bound intent, independent of the certified patch store. Never issues certificates. */
export class PreviewApplications {
    private readonly entries = new Map<string, { application: PreviewApplication; busy: boolean; applied?: string }>();

    add(id: string, application: PreviewApplication): void {
        this.entries.set(id, { application, busy: false });
    }

    remove(id: string): void { this.entries.delete(id); }

    label(id: string): string | undefined {
        const entry = this.entries.get(id);
        if (!entry) { return undefined; }
        if (entry.applied) { return entry.applied; }
        return entry.application.verifiedPatchId() ? 'Apply verified fix' : 'Apply manually anyway…';
    }

    async apply(id: string): Promise<PreviewApplyResult> {
        const entry = this.entries.get(id);
        const reject = (message: string): PreviewApplyResult => ({ ok: false, state: 'rejected', message });
        if (!entry || entry.busy || entry.applied) {
            return reject('This preview is closed, already applied, or an application is in progress.');
        }
        entry.busy = true;
        const application = entry.application;
        const current = async () => {
            const source = await application.readSource();
            return this.entries.get(id) === entry && application.isTrusted() && application.isCurrent()
                && source.version === application.sourceVersion && source.text === application.sourceText;
        };
        try {
            if (!await current()) { return reject('The source or suggestion changed, or the workspace is untrusted. Open a fresh preview.'); }
            const patchId = application.verifiedPatchId();
            if (patchId) {
                const result = await application.applyVerified(patchId);
                if (result.ok) { entry.applied = 'Verified fix applied'; }
                return { ...result, state: 'verified-apply' };
            }
            if (!await application.confirmManual(application.failureReason)) {
                return { ok: false, state: 'cancelled', message: 'Manual application cancelled.' };
            }
            if (!await current()) { return reject('The source or suggestion changed while confirmation was open. Open a fresh preview.'); }
            if (!await application.applyManual(application.content)) { return reject('The editor could not apply the previewed change.'); }
            entry.applied = 'Manually applied, unverified';
            const message = 'Manually applied, unverified. No verification certificate was issued. Use Undo to revert the edit.';
            try {
                await application.afterManualApply();
                return { ok: true, state: 'manually-applied-unverified', message };
            } catch (error) {
                // The source edit already succeeded. Never offer another application after a save/rescan error.
                return { ok: true, state: 'manually-applied-unverified', message: `${message} Follow-up failed: ${error instanceof Error ? error.message : String(error)}` };
            }
        } finally {
            entry.busy = false;
        }
    }
}
