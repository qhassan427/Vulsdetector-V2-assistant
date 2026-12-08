param(
    [string[]]$Providers = @("semgrep", "huggingface"),
    [string]$CorpusRoot = "D:\FYP\test-corpus",
    [string]$SemgrepCommand = "C:\Users\sfaiq\AppData\Local\Python\pythoncore-3.14-64\Scripts\semgrep.exe",
    [string]$RulesPath = "D:\FYP\vulsdetector-semgrep-rules-v2.yaml",
    [string]$Python = "D:\FYP\vulsdetector-extension\vulsdetector\.venv-hf-classifier\Scripts\python.exe",
    [string]$HfModelPath = "D:\FYP\models\hf-graphcodebert-vuln-classifier",
    [double]$HfThreshold = 0.3,
    [string]$OllamaUrl = "http://localhost:11434/api/chat",
    [string]$OllamaModel = "vulsdetector-classifier"
)

$ErrorActionPreference = "Stop"

$ScriptPath = Join-Path $PSScriptRoot "evaluate.py"
if (-not (Test-Path $Python)) {
    throw "Python runtime not found: $Python"
}
if (-not (Test-Path $ScriptPath)) {
    throw "Evaluator script not found: $ScriptPath"
}

& $Python -u $ScriptPath `
    --providers ($Providers -join ",") `
    --corpus-root $CorpusRoot `
    --semgrep-command $SemgrepCommand `
    --rules-path $RulesPath `
    --hf-model-path $HfModelPath `
    --hf-threshold $HfThreshold `
    --ollama-url $OllamaUrl `
    --ollama-model $OllamaModel
