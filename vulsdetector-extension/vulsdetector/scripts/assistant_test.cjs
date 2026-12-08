'use strict';

const assert = require('assert');
const fs = require('fs');
const path = require('path');

const {
    extractPackageCatalog,
    selectRelevantCatalog,
    buildAssistantSystemPrompt
} = require('../out/assistant/knowledge.js');
const { buildAssistantContextSnapshot } = require('../out/assistant/contextSnapshot.js');
const { renderSafeMarkdown } = require('../out/assistant/markdown.js');

const packageJson = JSON.parse(
    fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8')
);

let passed = 0;
function check(name, fn) {
    fn();
    passed++;
    console.log(`  ok   ${name}`);
}

console.log('Running assistant tests...');

const catalog = extractPackageCatalog(packageJson);

check('extractPackageCatalog loads commands and settings from package.json', () => {
    assert(catalog.commands.length >= 15, 'expected commands from package.json');
    assert(catalog.settings.length >= 40, 'expected settings from package.json');
    assert(
        catalog.commands.some(c => c.command === 'vulsdetector.openAssistant'),
        'expected vulsdetector.openAssistant command'
    );
    assert(
        catalog.settings.some(s => s.key === 'vulsdetector.privacyMode'),
        'expected vulsdetector.privacyMode setting'
    );
});

check('selectRelevantCatalog keeps prompt compact and matches relevant settings/commands', () => {
    const privacyMatch = selectRelevantCatalog(catalog, 'How does privacy mode work with Ollama or API keys?');
    assert(privacyMatch.settings.length > 0 && privacyMatch.settings.length <= 15);
    assert(privacyMatch.settings.some(s => s.key === 'vulsdetector.privacyMode'));
    assert(privacyMatch.commands.some(c => c.command === 'vulsdetector.setGroqApiKey' || c.command === 'vulsdetector.setGeminiApiKey'));

    const codeqlMatch = selectRelevantCatalog(catalog, 'How do I disable CodeQL or stop askBeforeCodeQL prompts?');
    assert(codeqlMatch.settings.some(s => s.key === 'vulsdetector.enableCodeQL'));
    assert(codeqlMatch.settings.some(s => s.key === 'vulsdetector.askBeforeCodeQL'));
});

check('buildAssistantSystemPrompt includes product invariants and curated label meanings', () => {
    const prompt = buildAssistantSystemPrompt(catalog, 'What does Evidence Unresolved mean?', '- Latest Scan: none');
    assert(prompt.includes('advisory'));
    assert(prompt.includes('Never claim any finding or code is safe, fixed, or verified'));
    assert(prompt.includes('Evidence Unresolved'));
    assert(prompt.includes('Verification Certificate'));
});

check('buildAssistantContextSnapshot includes metadata only and excludes source code and secrets', () => {
    const secretSentinel = 'gsk_super_secret_token_value_12345';
    const sourceSentinel = 'strcpy(secret_buf_xyz, user_input_abc);';
    const fixSentinel = 'strncpy(secret_buf_xyz, user_input_abc, sizeof(secret_buf_xyz) - 1);';

    const scanData = {
        title: 'File Scan: demo.cpp',
        rootPath: 'D:\\repo',
        findings: [
            {
                file: 'D:\\repo\\src\\demo.cpp',
                startLine: 12,
                endLine: 12,
                cwe: 'CWE-120',
                ruleId: 'cpp.strcpy',
                engine: 'semgrep',
                code: sourceSentinel,
                findingCode: sourceSentinel,
                scannerSnippet: sourceSentinel,
                evidenceContract: { outcome: 'violation-supported' },
                explanation: {
                    cwe: 'CWE-120',
                    explanation: 'Buffer overflow in demo.cpp',
                    fix_suggestion: fixSentinel,
                    fix_verification: { status: 'passed', syntaxStatus: 'passed' }
                }
            },
            {
                file: 'D:\\repo\\src\\demo.cpp',
                startLine: 25,
                endLine: 25,
                cwe: 'CWE-476',
                ruleId: 'cpp.null',
                engine: 'cppcheck',
                code: `// ${secretSentinel}`,
                findingCode: `// ${secretSentinel}`,
                evidenceContract: { outcome: 'unresolved' }
            }
        ],
        summary: {
            semgrepCount: 1,
            cppcheckStatus: 'completed',
            cppcheckCount: 1,
            cppcheckAdditionalCount: 0,
            codeqlStatus: 'skipped',
            codeqlCount: 0,
            codeqlAdditionalCount: 0,
            rankingLabel: 'evidence-contract',
            explainerLabel: 'Ollama / vulsdetector-explainer',
            scannedFiles: 1,
            scanTarget: 'D:\\repo\\src\\demo.cpp',
            unanalyzed: []
        }
    };

    const snapshot = buildAssistantContextSnapshot({
        scanData,
        engineHealthRows: [
            {
                id: 'semgrep',
                label: 'Semgrep',
                state: 'ready',
                status: 'Ready · 1.80.0',
                detail: secretSentinel,
                setting: 'vulsdetector.semgrepCommand'
            }
        ],
        providerLabel: 'Ollama / vulsdetector-explainer (Privacy Mode)',
        privacyMode: true
    });

    assert(snapshot.includes('Total Findings: 2'));
    assert(snapshot.includes('Violations=1'));
    assert(snapshot.includes('Unresolved=1'));
    assert(snapshot.includes('Explained=1, Verified/Certified=1'));
    assert(snapshot.includes('Semgrep: Ready'));
    assert(!snapshot.includes(sourceSentinel), 'must not include source code');
    assert(!snapshot.includes(fixSentinel), 'must not include fix code');
    assert(!snapshot.includes(secretSentinel), 'must not include secrets or raw health detail');
});

check('renderSafeMarkdown escapes raw HTML and supports fences, inline code, bold, and lists', () => {
    const html = renderSafeMarkdown(
        'Hello **world** `<script>x</script>`\n\n<img src=x onerror=alert(1)>\n\n- item 1\n- item 2\n\n```cpp\nint a = 1 < 2;\n```'
    );
    assert(!html.includes('<script>'), 'raw <script> must be escaped');
    assert(!html.includes('<img '), 'raw <img> must be escaped');
    assert(html.includes('<strong>world</strong>'));
    assert(html.includes('<ul><li>item 1</li><li>item 2</li></ul>'));
    assert(html.includes('<button class="copy-code" type="button">Copy</button>'));
    assert(html.includes('int a = 1 &lt; 2;'));
});

console.log(`Assistant tests passed (${passed} checks).`);
