export interface CommandDoc {
    command: string;
    title: string;
}

export interface SettingDoc {
    key: string;
    description: string;
    defaultValue: string;
    type?: string;
}

export interface PackageCatalog {
    commands: CommandDoc[];
    settings: SettingDoc[];
}

const KEYWORD_SYNONYMS: Record<string, string[]> = {
    privacy: ['privacymode', 'local', 'ollama'],
    offline: ['privacymode', 'ollama'],
    key: ['apikey', 'groq', 'gemini', 'secret'],
    api: ['apikey', 'groq', 'gemini'],
    secret: ['apikey', 'secretlint'],
    export: ['export', 'report', 'sarif'],
    report: ['report', 'panel', 'usenewreportpanel', 'export'],
    install: ['command', 'checksetup', 'health', 'semgrep', 'cppcheck', 'codeql'],
    setup: ['checksetup', 'health', 'command'],
    health: ['health', 'checksetup', 'refresh'],
    scan: ['scanfile', 'scanrepository', 'enable', 'live'],
    verify: ['repair', 'compiler', 'witness', 'certificate'],
    fix: ['apply', 'repair', 'autoexplain'],
    provider: ['explainerprovider', 'ollama', 'groq', 'gemini', 'auto'],
    model: ['explainermodel', 'ollama', 'groq', 'gemini'],
    baseline: ['enablefindingbaseline'],
    diff: ['diagnostics.scope', 'changed'],
    coverage: ['codeql', 'cppcheck', 'contextresolution'],
};

export const CURATED_KNOWLEDGE = `## How VulsDetector Works (Grounded Reference)

### End-to-End Workflow
1. Open a C or C++ file (\`.c\`, \`.cpp\`, \`.h\`, \`.hpp\`).
2. Run **VulsDetector: Scan File** (\`vulsdetector.scanFile\`) or **VulsDetector: Scan Repository** (\`vulsdetector.scanRepository\`).
3. Review findings in the **Findings** sidebar tree or the **VulsDetector Results** panel. Every scanner finding stays visible; nothing is silently suppressed.
4. Click **Explain and suggest fix** on a finding to generate an advisory explanation and candidate patch.
5. **Verification**: Candidate fixes must pass independent deterministic verification (C/C++ syntax check, originating-rule replay, full-rules no-new-findings check, property invariant replay, and optional configured test/witness replay) to earn a Version-2 **Verification Certificate**.
6. Click **Apply Suggested Fix** (or **Fix All Verified** for certified patches). Applying runs a post-save compile/rescan check and rolls back on failure.
7. Click **Export Report** (writes JSON, CSV, and Markdown) or **Export SARIF** to save results.

### Required & Optional Tools
- **Semgrep** (primary pattern scanner): controlled by \`vulsdetector.semgrepCommand\`, \`vulsdetector.semgrepCommandArgs\`, and \`vulsdetector.rulesetSelection\` (\`default\`, \`embedded\`, or \`custom\` with \`vulsdetector.semgrepRulesPath\`).
- **Cppcheck** (enabled by default): controlled by \`vulsdetector.enableCppcheck\`, \`vulsdetector.cppcheckCommand\`, \`vulsdetector.cppcheckSecurityOnly\`, and \`vulsdetector.cppcheckIncludePaths\`.
- **CodeQL** (optional deep dataflow): controlled by \`vulsdetector.enableCodeQL\`, \`vulsdetector.askBeforeCodeQL\`, \`vulsdetector.enableRepoCodeQL\`, \`vulsdetector.askBeforeRepoCodeQL\`, \`vulsdetector.codeqlCommand\`, and \`vulsdetector.codeQLScanProfile\`.
- **C/C++ Compilers (GCC/G++)**: controlled by \`vulsdetector.cCompilerCommand\` and \`vulsdetector.cppCompilerCommand\` (used for syntax checks, repair verification, and CodeQL builds).
- **Explainer LLM**: controlled by \`vulsdetector.explainerProvider\` (defaults to \`"ollama"\`; also supports \`"groq"\`, \`"gemini"\`, or \`"auto"\` which tries Groq then Gemini). Set cloud keys securely via **VulsDetector: Set Groq API Key** or **VulsDetector: Set Gemini API Key**. Strict Privacy Mode (\`vulsdetector.privacyMode\`) blocks cloud providers and forces local loopback Ollama.

### UI & Report Label Meanings
- **Violations** (\`violation-supported\` / *Proved Unsafe*): Deterministic evidence-contract analysis proved the property is violated.
- **Safe** (\`bounded-safety-evidenced\` / *Proved Safe*): Deterministic bounded evidence proved the property holds under the recorded assumptions; the finding remains visible.
- **Unresolved / Evidence Unresolved** (\`unresolved\`): The evidence contract abstained because it could not prove violation or safety. Sorted by reviewable facets: *Question* (Conditional), *Not Read*, *Nothing Established*, and *Collapsed*.
- **Conditional**: An unresolved finding with a concrete named premise showing what would make it unsafe or safe.
- **Priority %**: Deterministic review-priority score. Ranking orders alerts for review and never hides findings.
- **Baseline NEW**: Finding fingerprint was not present in the previous workspace scan (\`vulsdetector.enableFindingBaseline\`).
- **Evidence Ledger**: Inspectable list of deterministic facts with \`file:line\` citations and source provenance.
- **Evidence Contract**: Deterministic evaluators across 6 property packs (\`extent-range\`, \`allocation-arithmetic\`, \`pointer-lifetime\`, \`null-dereference\`, \`format-provenance\`, \`format-argument-type\`).
- **Scanner Cluster**: Lossless grouping of duplicate/overlapping alerts across Semgrep, Cppcheck, and CodeQL.
- **"Analysis coverage incomplete"**: Some files were skipped or partially parsed, or an engine failed/was unavailable; zero findings does not prove the code is bug-free.
- **Semgrep-only fallback**: Scan completed with Semgrep alone because Cppcheck and/or CodeQL were disabled or unavailable.
- **Proof trail**: Cross-file source-to-sink step navigation (\`VulsDetector: Show Finding Proof Trail\`).
- **Verification Certificate**: Version-2 proof record showing a repair passed syntax, originating-rule, full-rules, property, and optional test/witness checks.`;

export function extractPackageCatalog(packageJson: unknown): PackageCatalog {
    const pkg = (packageJson && typeof packageJson === 'object') ? packageJson as Record<string, unknown> : {};
    const contributes = (pkg.contributes && typeof pkg.contributes === 'object')
        ? pkg.contributes as Record<string, unknown>
        : {};

    const rawCommands = Array.isArray(contributes.commands) ? contributes.commands : [];
    const commands: CommandDoc[] = [];
    for (const item of rawCommands) {
        if (!item || typeof item !== 'object') { continue; }
        const rec = item as Record<string, unknown>;
        if (typeof rec.command === 'string' && typeof rec.title === 'string') {
            commands.push({ command: rec.command, title: rec.title });
        }
    }

    const config = (contributes.configuration && typeof contributes.configuration === 'object')
        ? contributes.configuration as Record<string, unknown>
        : {};
    const props = (config.properties && typeof config.properties === 'object')
        ? config.properties as Record<string, unknown>
        : {};

    const settings: SettingDoc[] = [];
    for (const [key, raw] of Object.entries(props)) {
        if (!raw || typeof raw !== 'object') { continue; }
        const rec = raw as Record<string, unknown>;
        const rawDesc = typeof rec.markdownDescription === 'string'
            ? rec.markdownDescription
            : typeof rec.description === 'string'
                ? rec.description
                : '';
        const description = rawDesc.replace(/\s+/g, ' ').trim();
        const defaultValue = rec.default !== undefined ? JSON.stringify(rec.default) : 'undefined';
        const type = typeof rec.type === 'string' ? rec.type : undefined;
        settings.push({ key, description, defaultValue, ...(type ? { type } : {}) });
    }

    return { commands, settings };
}

function tokenizeQuery(query: string): string[] {
    const baseTokens = query
        .toLowerCase()
        .split(/[^a-z0-9._-]+/)
        .map(t => t.trim())
        .filter(t => t.length >= 2);
    const expanded = new Set<string>(baseTokens);
    for (const token of baseTokens) {
        const synonyms = KEYWORD_SYNONYMS[token];
        if (synonyms) {
            for (const syn of synonyms) {
                expanded.add(syn);
            }
        }
    }
    return [...expanded];
}

function scoreText(haystack: string, tokens: string[]): number {
    const lower = haystack.toLowerCase();
    let score = 0;
    for (const token of tokens) {
        if (lower.includes(token)) {
            score += token.length >= 5 ? 2 : 1;
        }
    }
    return score;
}

export function selectRelevantCatalog(
    catalog: PackageCatalog,
    query: string,
    maxCommands = 12,
    maxSettings = 15
): PackageCatalog {
    const tokens = tokenizeQuery(query);
    if (tokens.length === 0) {
        return { commands: [], settings: [] };
    }

    const commands = catalog.commands
        .map(cmd => ({
            cmd,
            score: scoreText(`${cmd.command} ${cmd.title}`, tokens)
        }))
        .filter(entry => entry.score > 0)
        .sort((a, b) => b.score - a.score || a.cmd.command.localeCompare(b.cmd.command))
        .slice(0, maxCommands)
        .map(entry => entry.cmd);

    const settings = catalog.settings
        .map(setting => ({
            setting,
            score: scoreText(`${setting.key} ${setting.description}`, tokens)
        }))
        .filter(entry => entry.score > 0)
        .sort((a, b) => b.score - a.score || a.setting.key.localeCompare(b.setting.key))
        .slice(0, maxSettings)
        .map(entry => entry.setting);

    return { commands, settings };
}

export function buildAssistantSystemPrompt(
    catalog: PackageCatalog,
    userQuestion: string,
    contextSnapshot: string
): string {
    const matched = selectRelevantCatalog(catalog, userQuestion);
    const commandLines = matched.commands.length
        ? matched.commands.map(c => `- \`${c.title}\` (\`${c.command}\`)`).join('\n')
        : '- (No specific command matched; refer only to commands listed in the reference above if needed.)';
    const settingLines = matched.settings.length
        ? matched.settings.map(s => `- \`${s.key}\` (default: \`${s.defaultValue}\`): ${s.description}`).join('\n')
        : '- (No specific setting matched; refer only to settings listed in the reference above if needed.)';

    return `You are the **VulsDetector Assistant**, an in-IDE helper for the VulsDetector VS Code extension.

## Strict Rules & Product Invariants
- You are strictly **advisory**. Never claim any finding or code is safe, fixed, or verified. Never suggest hiding, suppressing, or ignoring findings.
- You **cannot** change settings, apply fixes, or run scans yourself. Only explain and point the user to the exact command name or setting key.
- Be concise, accurate, and grounded in the reference and context below. If you do not know something or a command/setting is not listed, say so plainly instead of inventing one.
- Never ask for or output API keys, tokens, or secrets.

${CURATED_KNOWLEDGE}

## Matched Commands for This Question
${commandLines}

## Matched Settings for This Question
${settingLines}

## Current Workspace & Scan Context (Metadata Only)
${contextSnapshot}`;
}
