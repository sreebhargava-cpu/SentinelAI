param([int]$Port=8765)
$ErrorActionPreference='Stop'
$projectRoot=Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $projectRoot
function Assert-Exit([string]$Step) { if ($LASTEXITCODE -ne 0) { throw "$Step failed (exit $LASTEXITCODE)." } }
if (!(Test-Path -LiteralPath '.venv\Scripts\python.exe')) {
    py -3.14 -m venv .venv
    Assert-Exit 'Python environment setup. Install Python 3.14 if unavailable'
}
$pythonExe=Join-Path $projectRoot '.venv\Scripts\python.exe'
& $pythonExe -m pip install -r requirements.txt
Assert-Exit 'Python dependency installation'
if (!(Test-Path -LiteralPath 'node_modules')) {
    npm.cmd ci
    Assert-Exit 'Frontend dependency installation'
}
npm.cmd run build
Assert-Exit 'Dashboard build'
$env:PYTHONPATH=Join-Path $projectRoot 'backend'
$trainedModel=Join-Path $projectRoot 'models\cic-kaggle-experiment-01.joblib'
if ([string]::IsNullOrWhiteSpace($env:SENTINEL_MODEL) -and (Test-Path -LiteralPath $trainedModel)) {
    $modelRecordPath=[System.IO.Path]::ChangeExtension($trainedModel,'.json')
    $eligible=$false
    if (Test-Path -LiteralPath $modelRecordPath) {
        $modelRecord=Get-Content -LiteralPath $modelRecordPath -Raw | ConvertFrom-Json
        $eligible=($modelRecord.dataset_preparation.format_version -ge 2)
    }
    if ($eligible) {
        $env:SENTINEL_MODEL=$trainedModel
        if ([string]::IsNullOrWhiteSpace($env:SENTINEL_DB)) {
            $env:SENTINEL_DB=Join-Path $projectRoot 'data\cic-kaggle-experiment-01.sqlite3'
        }
        Write-Host 'Using the CIC-IDS2017 Kaggle experiment model.' -ForegroundColor Green
    } else {
        Write-Host 'Experiment 01 uses preparation v1 with a known leakage issue; defaulting to the synthetic demo. See docs/EXPERIMENT_01.md.' -ForegroundColor Yellow
    }
}
Write-Host "`nSentinelAI: http://127.0.0.1:$Port | API docs: http://127.0.0.1:$Port/docs`n" -ForegroundColor Green
& $pythonExe -m uvicorn sentinel.app:app --host 127.0.0.1 --port $Port
Assert-Exit 'API server'

