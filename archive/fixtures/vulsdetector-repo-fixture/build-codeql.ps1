$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$OutDir = Join-Path $Root "build\codeql-objects"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$Sources = Get-ChildItem -Path (Join-Path $Root "src") -Filter "*.cpp" -File | Sort-Object FullName
foreach ($Source in $Sources) {
    $Object = Join-Path $OutDir ($Source.BaseName + ".o")
    & g++ -std=c++17 -I (Join-Path $Root "include") -c $Source.FullName -o $Object
}

Write-Host "Compiled $($Sources.Count) source files for CodeQL extraction."
