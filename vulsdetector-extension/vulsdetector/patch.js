const fs = require('fs');
let raw = fs.readFileSync('package.bak', 'utf8');

// The original file is severely corrupted. We will replace the entire "properties": { ... } block
// from "vulsdetector.semgrepRulesPath" down to "vulsdetector.explainerProvider"
// Since "vulsdetector.explainerProvider" survived, we will look for it.

const replacement = `"vulsdetector.semgrepRulesPath": {
          "type": "string",
          "default": "",
          "description": "Windows path to your Semgrep rules YAML file (e.g. D:\\\\fyp\\\\vulsdetector-semgrep-rules-v2.yaml)"
        },
        "vulsdetector.semgrepCommand": {
          "type": "string",
          "default": "semgrep",
          "description": "Command or Windows path used to run Semgrep."
        },
        "vulsdetector.codeqlCommand": {
          "type": "string",
          "default": "codeql",
          "description": "Command or absolute path used to run the CodeQL CLI."
        },
        "vulsdetector.cCompilerCommand": {
          "type": "string",
          "default": "gcc",
          "description": "Command or Windows path used for C syntax checks and CodeQL database builds."
        },
        "vulsdetector.cppCompilerCommand": {
          "type": "string",
          "default": "g++",
          "description": "Command or Windows path used for C++ syntax checks and CodeQL database builds."
        },
        "vulsdetector.codeqlDbPath": {
          "type": "string",
          "default": "",
          "description": "Optional Windows path to a pre-built CodeQL database. Leave empty to auto-build per-file (recommended)."
        },
        "vulsdetector.enableCodeQL": {
          "type": "boolean",
          "default": true,
          "description": "Enable CodeQL engine (auto-builds database on first scan; ~30s overhead). Disable for Semgrep-only scans."
        },
        "vulsdetector.askBeforeCodeQL": {
          "type": "boolean",
          "default": true,
          "description": "Ask before running CodeQL deep analysis during a scan. Recommended because CodeQL can be slow on single files."
        },
        "vulsdetector.enableRepoCodeQL": {
          "type": "boolean",
          "default": true,
          "description": "Enable CodeQL during repository scans. VulsDetector can use a configured build command, build-codeql.ps1, CMake, Make, or an auto-generated loose-source compile script."
        },
        "vulsdetector.askBeforeRepoCodeQL": {
          "type": "boolean",
          "default": true,
          "description": "Ask before building/analyzing a repository CodeQL database during repo scans."
        },
        "vulsdetector.repoCodeQLBuildCommand": {
          "type": "string",
          "default": "",
          "description": "Build command used for repo-level CodeQL database creation. Leave empty to auto-detect common build systems or generate a simple source-file compile script."
        },
        "vulsdetector.repoCodeQLQuerySuite": {
          "type": "string",
          "default": "",
          "description": "CodeQL query suite or query path used for repository CodeQL analysis. If set, this overrides the scan profile."
        },
        "vulsdetector.codeQLScanProfile": {
          "type": "string",
          "enum": [
            "standard",
            "deep",
            "quality"
          ],
          "default": "standard",
          "description": "CodeQL query profile. Deep mode adds experimental and VulsDetector custom security queries."
        },
        "vulsdetector.enableCustomCodeQLQueries": {
          "type": "boolean",
          "default": true,
          "description": "Run VulsDetector's custom C/C++ security queries."
        },
        "vulsdetector.allocatorModels": {
          "type": "array",
          "default": [],
          "description": "CodeQL custom allocator models. Format: { namespace, type, name, sizeArgument, countArgument }."
        },
        "vulsdetector.deallocatorModels": {
          "type": "array",
          "default": [],
          "description": "CodeQL custom deallocator models. Format: { namespace, type, name, pointerArgument }."
        },
        "vulsdetector.ollamaUrl": {
          "type": "string",
          "default": "http://localhost:11434/api/chat",
          "description": "Ollama API endpoint"
        },
        "vulsdetector.ollamaTimeoutMs": {
          "type": "number",
          "default": 300000,
          "minimum": 1000,
          "description": "Timeout in milliseconds for each Ollama classifier or explainer request. Local CPU inference may need more than 45 seconds."
        },
        "vulsdetector.classifierProvider": {
          "type": "string",
          "enum": [
            "ollama",
            "groq",
            "huggingface"
          ],
          "default": "huggingface",
          "description": "Backend for vulnerability classification. Hugging Face requires a configured local model path; otherwise deterministic fallback triage is used."
        },
        "vulsdetector.hfClassifierPythonPath": {
          "type": "string",
          "default": "python",
          "description": "Python executable used to run the local Hugging Face classifier. Can also be set with VULSDETECTOR_HF_PYTHON."
        },
        "vulsdetector.hfClassifierModelPath": {
          "type": "string",
          "default": "",
          "description": "Local path to the Hugging Face vulnerability classifier model. Can also be set with VULSDETECTOR_HF_MODEL_PATH."
        },
        "vulsdetector.hfClassifierThreshold": {
          "type": "number",
          "default": 0.3,
          "minimum": 0,
          "maximum": 1,
          "description": "Advisory GraphCodeBERT threshold used in model diagnostics. Final alert tiers are assigned by the evidence adjudicator, not this threshold alone."
        },
        "vulsdetector.hfClassifierFilterThreshold": {
          "type": "number",
          "default": 0.15,
          "minimum": 0,
          "maximum": 1,
          "description": "Advisory lower threshold used in model diagnostics. Security alerts are not hidden solely because their model score is below this value."
        },
        "vulsdetector.hfClassifierTimeoutMs": {
          "type": "number",
          "default": 180000,
          "minimum": 1000,
          "description": "Timeout in milliseconds for each batched Hugging Face classifier run."
        },
        "vulsdetector.explainerProvider":`;

const startStr = '"vulsdetector.semgrepRulesPath":';
const endStr = '"vulsdetector.explainerProvider":';

const startIdx = raw.indexOf(startStr);
const endIdx = raw.indexOf(endStr);

if (startIdx !== -1 && endIdx !== -1) {
    const fixed = raw.substring(0, startIdx) + replacement + raw.substring(endIdx + endStr.length);
    fs.writeFileSync('package.json', fixed, 'utf8');
    console.log('Fixed package.json');
} else {
    console.log('Could not find boundaries.');
}
