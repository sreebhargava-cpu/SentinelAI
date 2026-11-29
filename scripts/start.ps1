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
Write-Host "`nSentinelAI: http://127.0.0.1:$Port | API docs: http://127.0.0.1:$Port/docs`n" -ForegroundColor Green
& $pythonExe -m uvicorn sentinel.app:app --host 127.0.0.1 --port $Port
Assert-Exit 'API server'

