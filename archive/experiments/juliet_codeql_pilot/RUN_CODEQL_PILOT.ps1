$ErrorActionPreference = 'Stop'

$Root = 'D:\FYP\juliet_codeql_pilot'
$CodeQL = 'D:\FYP\codeql\codeql.exe'
$Database = Join-Path $Root 'database'
$Source = Join-Path $Root 'source'
$BuildScript = Join-Path $Root 'build_pilot.py'
$Sarif = Join-Path $Root 'codeql-results.sarif'
$Suite = 'D:\FYP\codeql\qlpacks\codeql\cpp-queries\1.6.4\codeql-suites\cpp-security-and-quality.qls'
$Log = Join-Path $Root 'codeql-run.log'

foreach ($required in @($CodeQL, $Source, $BuildScript, $Suite)) {
    if (-not (Test-Path -LiteralPath $required)) {
        throw "Missing required path: $required"
    }
}

Start-Transcript -LiteralPath $Log -Force
try {
    Write-Host '=== Creating CodeQL C/C++ database ==='
    & $CodeQL database create $Database `
        --language=cpp `
        --source-root=$Source `
        --command="python $BuildScript" `
        --overwrite
    if ($LASTEXITCODE -ne 0) {
        throw "CodeQL database create failed with exit code $LASTEXITCODE"
    }

    Write-Host '=== Running CodeQL security-and-quality suite ==='
    & $CodeQL database analyze $Database $Suite `
        --format=sarif-latest `
        --output=$Sarif `
        --threads=0 `
        --rerun
    if ($LASTEXITCODE -ne 0) {
        throw "CodeQL database analyze failed with exit code $LASTEXITCODE"
    }

    Write-Host '=== CodeQL pilot complete ==='
    Write-Host "Build statistics: $(Join-Path $Root 'build_stats.json')"
    Write-Host "SARIF results:    $Sarif"
    Write-Host "Run log:          $Log"
}
finally {
    Stop-Transcript
}
