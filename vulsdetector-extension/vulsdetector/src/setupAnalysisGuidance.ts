import type { BuildProfile } from './buildConfiguration';
import type { AnalysisIssue } from './scanOutcome';

export interface SetupGuidance {
    code: string;
    severity: 'info' | 'warning' | 'error';
    message: string;
    nextAction: string;
    documentationLink?: string;
}

interface IssueTemplate {
    severity: 'info' | 'warning' | 'error';
    description: string;
    remedy: string;
    anchor: string;
}

const DOC_BASE = 'docs/BUILD_AWARE_ANALYSIS.md';

const GUIDANCE_TEMPLATES: Record<string, IssueTemplate> = {
    'analysis-setup-unavailable': {
        severity: 'error',
        description: 'Build context inspection failed. No build profile or analysis coverage was established by this check.',
        remedy: 'Check the recorded error, local file access and build settings, then run Check Setup Health again.',
        anchor: '#file-access'
    },
    'workspace-untrusted': {
        severity: 'error',
        description: 'Workspace Trust is not granted. Compiler execution is blocked.',
        remedy: 'Review the project before granting trust through the VS Code Manage Workspace Trust command.',
        anchor: '#workspace-trust'
    },
    'unsupported-filesystem': {
        severity: 'error',
        description: 'The workspace or file uses an unsupported URI filesystem scheme. This build-context check requires local filesystem access.',
        remedy: 'Open the repository from a local drive path or clone the project locally.',
        anchor: '#filesystem-support'
    },
    'build-file-outside-roots': {
        severity: 'error',
        description: 'The source file in the compilation database is outside the configured workspace roots.',
        remedy: 'Add the directory containing the file as a workspace folder or adjust workspace root settings.',
        anchor: '#workspace-roots'
    },
    'source-unavailable': {
        severity: 'error',
        description: 'The source file cannot be read from disk for compiler preprocessing or AST extraction.',
        remedy: 'Verify that the source file exists on disk and has appropriate read permissions.',
        anchor: '#file-access'
    },
    'build-cwd-unavailable': {
        severity: 'error',
        description: 'The build working directory specified in the compilation database is missing or inaccessible.',
        remedy: 'Run your build system configuration step to create the build directory, or update compile_commands.json.',
        anchor: '#compilation-database'
    },
    'build-database-missing': {
        severity: 'info',
        description: 'No compilation database (compile_commands.json) was found. The resolver reports fallback flags, which do not establish the project build context.',
        remedy: "Generate a compilation database using your existing toolchain and a supported build generator; configure 'vulsdetector.analysis.compileDatabasePaths' for this setup check. See the guide for CMake generator requirements.",
        anchor: '#generating-compile-commands'
    },
    'build-database-invalid': {
        severity: 'error',
        description: 'The compilation database is invalid JSON or does not contain an array of build commands.',
        remedy: 'Regenerate compile_commands.json using your build tool and verify the JSON file syntax.',
        anchor: '#compilation-database'
    },
    'build-database-too-large': {
        severity: 'error',
        description: 'The compilation database exceeds the safe 16 MB memory read limit.',
        remedy: 'Filter or split compile_commands.json to include only relevant target files, or configure specific database paths.',
        anchor: '#database-size-limits'
    },
    'build-file-not-found': {
        severity: 'warning',
        description: 'This file is not indexed in the compilation database. Fallback flags do not establish the project build context.',
        remedy: 'Include this source file in your build system targets and regenerate compile_commands.json.',
        anchor: '#unindexed-files'
    },
    'build-command-invalid': {
        severity: 'error',
        description: 'The command line in the compilation database could not be tokenized into valid compiler arguments.',
        remedy: 'Inspect the command line entry for this file in compile_commands.json and re-run your build configuration tool.',
        anchor: '#build-commands'
    },
    'compiler-driver-unsupported': {
        severity: 'error',
        description: 'The compiler specified in the compilation database is not recognized as a supported driver. Supported drivers: Clang, GCC, clang-cl, MSVC.',
        remedy: 'Verify the exported command identifies the actual project compiler. If that driver is unsupported, retain available raw scanners and report this capability limitation.',
        anchor: '#supported-compilers'
    },
    'compiler-unavailable': {
        severity: 'error',
        description: 'The required project compiler executable was not found on PATH or at the specified path.',
        remedy: 'Install the compiler or add its directory to your system PATH.',
        anchor: '#compiler-requirements'
    },
    'compiler-not-allowed': {
        severity: 'error',
        description: 'The compiler executable path is not permitted by workspace security policy.',
        remedy: 'Verify the project compiler comes from a trusted system installation on PATH. There is currently no user-facing allowed-compilers setting.',
        anchor: '#compiler-security'
    },
    'build-argument-unsupported': {
        severity: 'error',
        description: 'The compiler command line contains unsupported options that modify outputs, link, or conflict with analysis.',
        remedy: 'Configure your build system to omit linking or conflicting output options when exporting the compilation database.',
        anchor: '#compiler-flags'
    },
    'response-file-outside-roots': {
        severity: 'error',
        description: 'A compiler response file (@file) is located outside the workspace roots.',
        remedy: 'Use the documented build configuration to generate response files inside the owning workspace. There is currently no user-facing response-file-roots setting.',
        anchor: '#response-files'
    },
    'response-file-cycle': {
        severity: 'error',
        description: 'A circular dependency was detected during compiler response file (@file) expansion.',
        remedy: 'Resolve the circular reference in the compiler response files.',
        anchor: '#response-files'
    },
    'response-file-limit': {
        severity: 'error',
        description: 'Response file expansion exceeded maximum recursion depth (8) or size limit (256 KB).',
        remedy: 'Flatten or reduce the size of compiler response files in your build setup.',
        anchor: '#response-files'
    },
    'build-dependency-missing': {
        severity: 'error',
        description: 'A required build dependency or generated header is missing on disk.',
        remedy: "Run your project's documented build or code-generation step to generate required headers before analysis. Do not invent header contents.",
        anchor: '#missing-headers'
    },
    'build-dependency-limit': {
        severity: 'error',
        description: 'A build dependency or context header exceeds the 16 MB read size limit.',
        remedy: 'Review unusually large generated files and exclude non-source or oversized assets.',
        anchor: '#dependency-limits'
    },
    'dependency-closure-unknown': {
        severity: 'info',
        description: 'Declared context is captured, but the transitive header dependency closure is unknown without compiler execution.',
        remedy: 'Ensure all required header search paths (-I, -isystem) are included in compile_commands.json.',
        anchor: '#dependency-closure'
    },
    'multiple-build-profiles': {
        severity: 'info',
        description: 'Multiple build profiles matched this file. Check the selected profile IDs listed by the setup check; other configurations are not automatically analyzed.',
        remedy: "Set 'vulsdetector.analysis.configurationIds' in settings if you wish to analyze a specific build configuration.",
        anchor: '#configuration-selection'
    },
    'configuration-not-found': {
        severity: 'error',
        description: "The configuration ID specified in 'vulsdetector.analysis.configurationIds' was not found in the compilation database.",
        remedy: 'Copy an available profile ID from the setup output into the configurationIds setting for this workspace folder.',
        anchor: '#configuration-selection'
    },
    'configuration-id-collision': {
        severity: 'error',
        description: 'Multiple build entries in the compilation database share the same configuration ID.',
        remedy: 'Ensure build entries have distinct identifiers or disambiguate them in the build generator.',
        anchor: '#configuration-selection'
    },
    'configuration-not-selected': {
        severity: 'error',
        description: 'This build profile was excluded by the active configuration filter.',
        remedy: "Adjust 'vulsdetector.analysis.configurationIds' in settings to include this configuration.",
        anchor: '#configuration-selection'
    },
    'header-language-unknown': {
        severity: 'error',
        description: 'This header has ambiguous language and lacks explicit language or owning translation-unit context. Compiler invocation is blocked.',
        remedy: 'Inspect an owning .c or .cpp source file instead. Header-owner and fallback-language controls are not yet exposed in settings; do not guess the language.',
        anchor: '#header-analysis'
    },
    'header-owner-context': {
        severity: 'info',
        description: 'Header metadata comes from an owning source translation unit. Header-only AST facts remain withheld until source-origin filtering is available.',
        remedy: 'Verify that the owning translation unit provides the intended preprocessor macro and include context.',
        anchor: '#header-analysis'
    },
    'driver-mode-unsupported': {
        severity: 'error',
        description: 'The requested compiler mode is unsupported by the selected driver (for example, JSON AST on GCC). Other modes require their own readiness checks.',
        remedy: 'Keep the project compiler. Use its supported preprocessing or syntax modes only when the profile passes readiness checks; retain available raw scanners when compiler facts are unavailable.',
        anchor: '#supported-compilers'
    },
    'analysis-setting-invalid': {
        severity: 'warning',
        description: 'An analysis setting has an invalid type or value and was reset to its documented default.',
        remedy: "Review settings under 'vulsdetector.analysis.*' and 'vulsdetector.parseRecovery.*' and provide valid values.",
        anchor: '#analysis-settings'
    },
    'analysis-setting-clamped': {
        severity: 'info',
        description: 'An analysis setting value was outside allowed boundaries and was clamped into the valid range.',
        remedy: 'Adjust timeout or concurrency settings to fall within documented ranges if desired.',
        anchor: '#analysis-settings'
    },
    'analysis-settings-inconsistent': {
        severity: 'warning',
        description: 'Parse recovery per-file timeout exceeded total scan timeout; perFileTimeoutMs was reduced to totalTimeoutMs.',
        remedy: "Increase 'vulsdetector.parseRecovery.totalTimeoutMs' or decrease 'vulsdetector.parseRecovery.perFileTimeoutMs'.",
        anchor: '#analysis-settings'
    }
};

/**
 * Pure adapter that translates build and configuration issues into plain-language setup guidance.
 * Preserves the original diagnostic message alongside clear limitations and concrete next actions.
 * Never executes compiler builds, installs tools, or mutates input objects.
 */
export function buildAnalysisSetupGuidance(
    profiles: BuildProfile[],
    issues: AnalysisIssue[]
): SetupGuidance[] {
    const allIssues: AnalysisIssue[] = [];

    // Safely collect without mutating inputs
    if (Array.isArray(issues)) {
        for (const iss of issues) {
            if (iss && typeof iss.code === 'string') {
                allIssues.push(iss);
            }
        }
    }

    if (Array.isArray(profiles)) {
        for (const profile of profiles) {
            if (profile && Array.isArray(profile.issues)) {
                for (const iss of profile.issues) {
                    if (iss && typeof iss.code === 'string') {
                        allIssues.push(iss);
                    }
                }
            }
        }
    }

    // Encode the complete diagnostic identity; delimiters can occur in paths/messages.
    const seen = new Set<string>();
    const uniqueIssues: AnalysisIssue[] = [];
    for (const iss of allIssues) {
        const key = JSON.stringify([iss.code, iss.file, iss.message, iss.ruleId, iss.startLine, iss.endLine]);
        if (!seen.has(key)) {
            seen.add(key);
            uniqueIssues.push(iss);
        }
    }

    const result: SetupGuidance[] = [];
    for (const iss of uniqueIssues) {
        const template = Object.hasOwn(GUIDANCE_TEMPLATES, iss.code) ? GUIDANCE_TEMPLATES[iss.code] : undefined;
        if (template) {
            const diagSuffix = iss.message ? ` (${iss.message})` : '';
            const filePrefix = iss.file ? `[${iss.file}] ` : '';
            result.push({
                code: iss.code,
                severity: template.severity,
                message: `${filePrefix}${template.description}${diagSuffix} Basic scanning depends on separately installed and enabled scanners.`,
                nextAction: template.remedy,
                documentationLink: `${DOC_BASE}${template.anchor}`
            });
        } else {
            // Conservative fallback for unfamiliar / future issue codes
            const diagSuffix = iss.message ? ` (${iss.message})` : '';
            const filePrefix = iss.file ? `[${iss.file}] ` : '';
            result.push({
                code: iss.code,
                severity: 'warning',
                message: `${filePrefix}An unrecognized analysis issue was reported; compiler-assisted analysis may be limited.${diagSuffix} Basic scanning depends on separately installed and enabled scanners.`,
                nextAction: 'Review extension diagnostic logs and project build configuration for details regarding this issue.',
                documentationLink: DOC_BASE
            });
        }
    }

    return result;
}
