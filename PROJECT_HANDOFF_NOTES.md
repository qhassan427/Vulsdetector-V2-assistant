# VulsDetector Recovery Notes

This file is meant to survive a laptop reset. If Codex chat history is lost, open this file first and paste it into a new chat.

> **For onboarding a new person to the project, start with [README.md](README.md)
> instead** — it reflects the current setup. Two sections below are stale and
> corrected in place (§6: the classifier default changed from Ollama to a local
> HuggingFace model; §7: this machine has no WSL, Semgrep runs natively on
> Windows). The rest of this document — Ollama model recreation, dataset
> pipeline, backup advice — is still accurate.

## Backup Status

The project folder was backed up from:

```text
D:\FYP
```

to the USB copy:

```text
E:\FYP
```

The final backup check matched by file path and file size:

```text
SourceFiles: 62,923
UsbFiles:    62,923
Missing:     0
Extra:       0
Mismatches:  0
```

The extension also compiled successfully before reset with:

```bat
cmd /c npm run compile
```

## What This Project Is

VulsDetector is a VS Code extension for C/C++ vulnerability detection and repair.

The pipeline is:

```text
Semgrep + optional CodeQL
-> candidate vulnerability findings
-> local/cloud classifier
-> confirmed vulnerabilities
-> explainer model
-> JSON explanation, taint flow, suggested fix
-> deterministic verifier
-> gcc/g++ syntax check
-> Apply Suggested Fix
```

This is a neuro-symbolic design: Semgrep/CodeQL provide grounded static-analysis evidence, and LLMs handle triage, explanation, and fix suggestions.

## Important Project Paths

Main project:

```text
D:\FYP
```

VS Code extension:

```text
D:\FYP\vulsdetector-extension\vulsdetector
```

Main extension source:

```text
D:\FYP\vulsdetector-extension\vulsdetector\src\extension.ts
```

Semgrep rules:

```text
D:\FYP\vulsdetector-semgrep-rules-v2.yaml
```

Training / preprocessing:

```text
D:\FYP\finetune_v2
```

Processed dataset:

```text
D:\FYP\processed_v5
```

Local classifier model:

```text
D:\FYP\models\classifier
```

Local explainer model:

```text
D:\FYP\models\explainer
```

Older/alternate explainer artifact:

```text
D:\FYP\vulsdetector-explainer
```

Test corpus:

```text
D:\FYP\test-corpus
```

Report:

```text
D:\FYP\FYP1-FinalReport-S26-066-R-VulsDetector.pdf
```

## Things To Install After Reset

Install these before trying to run the extension:

```text
VS Code
Node.js LTS
Git
Python 3.12+
Semgrep          (pip install semgrep — no WSL needed, see the §7 correction below)
Cppcheck         (this machine uses the MSYS64 build)
Ollama           (optional — only if using the Ollama classifier/explainer instead of the current default)
CodeQL CLI       (optional — see the §8 correction below)
```

Also restore the project folder from USB:

```text
Copy E:\FYP -> D:\FYP
```

Try to keep the restored path exactly as `D:\FYP`, because the extension and model files currently assume that location.

## How To Get The Extension Working Again

### 1. Restore The Project Folder

After reset, copy the USB backup back to:

```text
D:\FYP
```

Do not place it somewhere else unless you are ready to update hardcoded paths.

### 2. Open The Extension Folder

In VS Code, open:

```text
D:\FYP\vulsdetector-extension\vulsdetector
```

### 3. Install Node Dependencies

If `node_modules` was restored, this may already be present. If not, run:

```bat
npm install
```

If PowerShell blocks scripts, use Command Prompt or run commands through:

```bat
cmd /c npm install
```

### 4. Compile The Extension

Use this command from:

```text
D:\FYP\vulsdetector-extension\vulsdetector
```

Command:

```bat
cmd /c npm run compile
```

Do not use plain `npm run compile` in PowerShell if execution policy blocks it.

Successful compile should run:

```text
tsc --noEmit
eslint src
node esbuild.js
```

### 5. Recreate Ollama Local Models

Start Ollama:

```bat
ollama serve
```

In another terminal, create the local classifier model:

```bat
ollama create vulsdetector-classifier -f D:\FYP\models\classifier\Modelfile
```

Create the local explainer model:

```bat
ollama create vulsdetector-explainer -f D:\FYP\models\explainer\Modelfile
```

Check that they exist:

```bat
ollama list
```

You should see:

```text
vulsdetector-classifier
vulsdetector-explainer
```

The classifier model was fine-tuned from:

```text
Qwen/Qwen2.5-Coder-1.5B-Instruct
```

The classifier Modelfile uses:

```text
temperature 0
num_predict 3
```

It should answer only:

```text
vulnerable
```

or:

```text
clean
```

### 6. Restore VS Code Extension Settings — STALE, see correction

**Correction (2026-08-13): the classifier default is no longer Ollama.**
`.vscode/settings.json` is now committed to git, so it no longer needs manual
restoration — but for reference, the settings this section described are out
of date. The actual current configuration is:

```json
{
  "vulsdetector.semgrepRulesPath": "D:\\FYP\\vulsdetector-semgrep-rules-v2.yaml",
  "vulsdetector.semgrepCommand": "python",
  "vulsdetector.semgrepCommandArgs": ["-c", "from semgrep.console_scripts.pysemgrep import main; main()"],
  "vulsdetector.enableCppcheck": true,
  "vulsdetector.cppcheckCommand": "C:\\msys64\\ucrt64\\bin\\cppcheck.exe",
  "vulsdetector.codeqlCommand": "D:\\FYP\\codeql\\codeql.exe",
  "vulsdetector.classifierProvider": "huggingface",
  "vulsdetector.hfClassifierPythonPath": "D:\\FYP\\vulsdetector-extension\\vulsdetector\\.venv-hf-classifier\\Scripts\\python.exe",
  "vulsdetector.hfClassifierModelPath": "D:\\FYP\\models\\hf-graphcodebert-vuln-classifier",
  "vulsdetector.explainerProvider": "auto",
  "vulsdetector.geminiExplainerModel": "gemini-3.1-flash-lite"
}
```

`classifierProvider` moved from `ollama` to `huggingface` — a local
GraphCodeBERT model run through a dedicated Python venv, not through Ollama.
`explainerProvider` moved from a fixed `groq` to `auto`, which tries Gemini
then Groq. **The Ollama instructions in step 5 above still work** if you'd
rather use that path instead — nothing about Ollama itself changed, only which
provider is the default. See `README.md` → "Set up the classifier" for how to
recreate `.venv-hf-classifier` (its packages are pinned in
`vulsdetector-extension/vulsdetector/hf-classifier-requirements.txt`) and where
the model weights need to come from.

Groq and Gemini API keys are both restored through extension commands:

```text
VulsDetector: Set Groq API Key
VulsDetector: Set Gemini API Key
```

Both store into VS Code SecretStorage. The backed-up text file this section
used to reference (`D:\FYP\iris\groq api key.txt`) does not exist on this
machine — set the key fresh via the command instead.

### 7. Check Semgrep — STALE, this machine has no WSL

**Correction (2026-08-13): there is no WSL installed on this machine, and none
is needed.** Semgrep runs natively on Windows here, installed via `pip install
semgrep` and invoked as a Python module (see the `semgrepCommand` /
`semgrepCommandArgs` pair in the settings block above — that indirection is
intentional, not a workaround to remove). Verify it with:

```bat
python -c "from semgrep.console_scripts.pysemgrep import main; main()" --version
```

If that fails, `pip install semgrep` (or `pip install --upgrade semgrep`) and
re-check. The paragraphs below, describing a WSL-hosted Semgrep at
`/home/faiq/miniconda3/bin/semgrep`, describe a setup this machine no longer
uses. Skip them unless you specifically want to run Semgrep through WSL.

<details>
<summary>Original WSL-based instructions (superseded, kept for reference)</summary>

The extension currently has this hardcoded path:

```text
/home/faiq/miniconda3/bin/semgrep
```

Check it from Windows:

```bat
wsl /home/faiq/miniconda3/bin/semgrep --version
```

If that fails, install Semgrep inside WSL or update `SEMGREP_PATH` in:

```text
D:\FYP\vulsdetector-extension\vulsdetector\src\extension.ts
```

A typical WSL install option is:

```bash
python3 -m pip install semgrep
```

Then find its path:

```bash
which semgrep
```

Update `SEMGREP_PATH` in `extension.ts` if needed, then recompile:

```bat
cmd /c npm run compile
```

</details>

### 8. Check CodeQL — STALE, path corrected

**Correction (2026-08-13):** CodeQL is also run natively on Windows now, not
through WSL. The current setting is:

```json
{ "vulsdetector.codeqlCommand": "D:\\FYP\\codeql\\codeql.exe" }
```

`codeql/` is a ~1.2GB extracted CLI bundle, deliberately not committed to git
(see `README.md` → "What's deliberately not in git"). To restore it: download
the CodeQL CLI bundle for Windows from the CodeQL releases page and extract it
to `D:\FYP\codeql`, or point `vulsdetector.codeqlCommand` at wherever you put
it. Verify with:

```bat
D:\FYP\codeql\codeql.exe version
```

<details>
<summary>Original WSL-based CodeQL path (superseded, kept for reference)</summary>

The extension previously had this hardcoded CodeQL path:

```text
/mnt/d/FYP/iris/codeql/codeql
```

From Windows, test:

```bat
wsl /mnt/d/FYP/iris/codeql/codeql version
```

If CodeQL fails, either restore/fix the `D:\FYP\iris\codeql` folder or disable CodeQL in settings:

```json
{
  "vulsdetector.enableCodeQL": false
}
```

CodeQL is optional for normal Semgrep + LLM scans.

</details>

### 9. Run The Extension

For development mode:

1. Open `D:\FYP\vulsdetector-extension\vulsdetector` in VS Code.
2. Press `F5`.
3. A new Extension Development Host window opens.
4. Open a `.c`, `.cpp`, or `.h` file.
5. Run:

```text
VulsDetector: Scan File
```

For installed mode, try the existing VSIX:

```text
D:\FYP\vulsdetector-extension\vulsdetector\vulsdetector-0.1.0.vsix
```

But for latest source changes, development mode with `F5` is safer unless you repackage the extension.

### 10. Quick Test File

Use this test:

```text
D:\FYP\test-corpus\synthetic\cwe190_int_overflow.cpp
```

Expected behavior:

```text
Semgrep finds CWE-190 issues
Classifier is Ollama / vulsdetector-classifier
Explainer is selected from Groq picker
openai/gpt-oss-120b should explain and generate fixes
```

Compile command still expected to pass:

```bat
cmd /c npm run compile
```

## Current Model Setup

Classifier:

```text
Provider: Ollama
Model: vulsdetector-classifier
Base: Qwen/Qwen2.5-Coder-1.5B-Instruct
Purpose: vulnerable vs clean
```

Explainer:

```text
Provider: Groq by default
Recommended: openai/gpt-oss-120b
Other choices:
- llama-3.3-70b-versatile
- qwen/qwen3-32b
- qwen/qwen3.6-27b
- Ollama / vulsdetector-explainer
```

Current observation:

```text
openai/gpt-oss-120b works best for explanations/fixes.
qwen/qwen3.6-27b was added but may return no parseable JSON.
The extension was updated to show explainer failures separately from classifier filtering.
```

## Recent Extension Changes To Remember

The main changed file is:

```text
D:\FYP\vulsdetector-extension\vulsdetector\src\extension.ts
```

Recent behavior added/fixed:

```text
Groq model picker includes qwen/qwen3.6-27b
Classifier filtering is separated from explainer failure in the UI
Summary now separates confirmed vulnerabilities from explained vulnerabilities
Groq JSON mode has fallback retry without forced JSON mode
Parser strips <think>...</think> blocks
Parser uses balanced-brace JSON extraction
Groq response handling checks content plus reasoning/reasoning_content
Apply Suggested Fix flow exists
Apply Again behavior exists
Verifier and gcc/g++ syntax check exist
```

If Qwen still fails, check the webview error message. It should show whether the model returned empty output, non-parseable JSON, or a Groq error.

## Dataset / Fine-Tuning Summary

Two local models were trained:

```text
vulsdetector-classifier
vulsdetector-explainer
```

Base model:

```text
Qwen/Qwen2.5-Coder-1.5B-Instruct
```

Fine-tuning method:

```text
QLoRA
LoRA r=16
LoRA alpha=32
LoRA dropout=0.05
4-bit NF4 quantization
```

Dataset pipeline:

```text
MegaVul
DiverseVul
hard negatives from test-corpus
NVD enrichment for explainer
deduplication
balanced classifier splits
```

Current processed stats:

```text
D:\FYP\processed_v5\stats.json
```

Important scripts/notebooks:

```text
D:\FYP\finetune_v2\preprocess_v5.py
D:\FYP\finetune_v2\classifier_v2.ipynb
D:\FYP\finetune_v2\explainer_v2.ipynb
D:\FYP\finetune_v2\enrich_explainer_with_nvd.py
```

## Backup / Cloud Advice

Keep at least two copies:

```text
D:\FYP
E:\FYP
Cloud copy of PROJECT_HANDOFF_NOTES.md
```

If cloud storage is limited, upload at least:

```text
PROJECT_HANDOFF_NOTES.md
vulsdetector-extension
finetune_v2
test-corpus
vulsdetector-semgrep-rules-v2.yaml
FYP1-FinalReport-S26-066-R-VulsDetector.pdf
processed_v5\stats.json
models\classifier\Modelfile
models\explainer\Modelfile
```

Large files/folders that may be too big for cloud:

```text
megavul.json
megavul_simple.json
models
processed_v5
iris
node_modules
```

## First Commands After Reset

After copying `E:\FYP` back to `D:\FYP`, run:

```bat
cd /d D:\FYP\vulsdetector-extension\vulsdetector
cmd /c npm install
cmd /c npm run compile
ollama create vulsdetector-classifier -f D:\FYP\models\classifier\Modelfile
ollama create vulsdetector-explainer -f D:\FYP\models\explainer\Modelfile
ollama list
```

Then open VS Code, run the extension with `F5`, open a C/C++ file, and run:

```text
VulsDetector: Scan File
```

## If Something Breaks

If compile fails:

```bat
cd /d D:\FYP\vulsdetector-extension\vulsdetector
cmd /c npm install
cmd /c npm run compile
```

If the HuggingFace classifier fails (the current default — see the §6
correction above):

```bat
D:\FYP\vulsdetector-extension\vulsdetector\.venv-hf-classifier\Scripts\python.exe --version
D:\FYP\vulsdetector-extension\vulsdetector\.venv-hf-classifier\Scripts\pip.exe list
```

If the venv doesn't exist, rebuild it from
`vulsdetector-extension/vulsdetector/hf-classifier-requirements.txt` — see
`README.md`.

If you're using the Ollama classifier instead:

```bat
ollama serve
ollama list
ollama create vulsdetector-classifier -f D:\FYP\models\classifier\Modelfile
```

If Semgrep fails:

```bat
python -c "from semgrep.console_scripts.pysemgrep import main; main()" --version
```

If that fails, `pip install semgrep` (or `--upgrade`). No WSL involved — see
the §7 correction above.

If CodeQL fails:

```bat
D:\FYP\codeql\codeql.exe version
```

Or disable CodeQL temporarily:

```json
{
  "vulsdetector.enableCodeQL": false
}
```

If Groq fails:

```text
Run "VulsDetector: Set Groq API Key"
Use openai/gpt-oss-120b first
Avoid qwen/qwen3.6-27b until JSON output is confirmed stable
```

