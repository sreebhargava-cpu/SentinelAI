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
$knownBotModel=Join-Path $projectRoot 'models\sentinel-v5.joblib'
if ([string]::IsNullOrWhiteSpace($env:SENTINEL_MODEL) -and (Test-Path -LiteralPath $knownBotModel)) {
    $knownBotRecordPath=[System.IO.Path]::ChangeExtension($knownBotModel,'.json')
    if (Test-Path -LiteralPath $knownBotRecordPath) {
        $knownBotRecord=Get-Content -LiteralPath $knownBotRecordPath -Raw | ConvertFrom-Json
        if ($knownBotRecord.model_version -eq 5 -and $knownBotRecord.evaluation_stage -eq 'evaluated_once_after_freeze') {
            $env:SENTINEL_MODEL=$knownBotModel
            if ([string]::IsNullOrWhiteSpace($env:SENTINEL_DB)) {
                $env:SENTINEL_DB=Join-Path $projectRoot 'data\sentinel-v5.sqlite3'
            }
            Write-Host 'Using the known-Bot research model. Review its independent 2018 transfer results in Model lab.' -ForegroundColor Green
        }
    }
}
$improvedModel=Join-Path $projectRoot 'models\sentinel-v3.joblib'
if ([string]::IsNullOrWhiteSpace($env:SENTINEL_MODEL) -and (Test-Path -LiteralPath $improvedModel)) {
    $recordPath=[System.IO.Path]::ChangeExtension($improvedModel,'.json')
    if (Test-Path -LiteralPath $recordPath) {
        $improvedRecord=Get-Content -LiteralPath $recordPath -Raw | ConvertFrom-Json
        if ($improvedRecord.engine_type -eq 'research_v3' -and $improvedRecord.evaluation_stage -eq 'evaluated_once_after_freeze') {
            $env:SENTINEL_MODEL=$improvedModel
            if ([string]::IsNullOrWhiteSpace($env:SENTINEL_DB)) {
                $env:SENTINEL_DB=Join-Path $projectRoot 'data\sentinel-v3.sqlite3'
            }
            Write-Host 'Using the frozen capture-experiment model. Review its recorded validation and final metrics.' -ForegroundColor Green
        }
    }
}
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

