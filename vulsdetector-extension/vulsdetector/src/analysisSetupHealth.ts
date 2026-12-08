import { readAnalysisSettings, type ReadonlyConfig } from './analysisSettings';
import { resolveBuildProfiles, type BuildProfile } from './buildConfiguration';
import { buildAnalysisSetupGuidance, type SetupGuidance } from './setupAnalysisGuidance';
import type { AnalysisIssue } from './scanOutcome';

export interface AnalysisSetupInput {
    config: ReadonlyConfig;
    roots: string[];
    workspaceTrusted: boolean;
    file?: string;
    scheme?: string;
    dirty?: boolean;
    fallbackCompiler?: string;
}
export interface AnalysisSetupHealth {
    profiles: BuildProfile[];
    guidance: SetupGuidance[];
    notes: string[];
}

/** Local metadata only. Does not compile, scan, generate headers or contact a provider. */
export async function collectAnalysisSetupHealth(input: AnalysisSetupInput): Promise<AnalysisSetupHealth> {
    const settings = readAnalysisSettings(input.config);
    const issues: AnalysisIssue[] = [...settings.issues];
    const notes = ['Build-context check only; no compiler invocation, vulnerability scan or project build was run by this check.'];
    let profiles: BuildProfile[] = [];
    if (!input.file) {
        notes.push('Open a local C/C++ file and run Check Setup Health to inspect its build context. Settings were checked for the current scope only.');
    } else if (input.scheme !== 'file') {
        issues.push({ code: 'unsupported-filesystem', file: input.file,
            message: 'The active document is not a local file URI; no build metadata was read for it.' });
    } else {
        notes.push(`Inspected file: ${input.file}. This is not a repository-wide coverage check.`);
        if (input.dirty) { notes.push('The active editor has unsaved changes. Build metadata and source availability were checked against the saved files on disk.'); }
        try {
            profiles = await resolveBuildProfiles(input.file, {
                roots: input.roots,
                workspaceTrusted: input.workspaceTrusted,
                compileDatabasePaths: settings.compileDatabasePaths,
                configurationIds: settings.configurationIds,
                fallbackCompiler: input.fallbackCompiler
            });
        } catch (error) {
            issues.push({ code: 'analysis-setup-unavailable', file: input.file,
                message: `Build context could not be inspected: ${error instanceof Error ? error.message : String(error)}` });
        }
        notes.push(`Selected profile IDs: ${profiles.filter(profile => profile.selected).map(profile => profile.id).join(', ') || '(none)'}.`);
        for (const profile of profiles) {
            notes.push(`Profile ${profile.id}: ${profile.selected ? 'selected' : 'available, not selected'}; ${profile.driver}; ${profile.compiler}; origin=${profile.origin}; dependencies=${profile.dependencyState}.`);
        }
    }
    return { profiles, guidance: buildAnalysisSetupGuidance(profiles, issues), notes };
}
