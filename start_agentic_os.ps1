<#
.SYNOPSIS
    Agentic OS — One-Click PowerShell Launcher.
.DESCRIPTION
    Validates Python environment, starts the background ExecutionBridge daemon,
    starts the Vibecraft Visual Office server, and opens the dashboard in the browser.
#>

[CmdletBinding()]
param()

$Host.UI.RawUI.WindowTitle = "Agentic OS — Launcher"

Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host "                AGENTIC OS — ONE-CLICK LAUNCHER (PowerShell)                 " -ForegroundColor Cyan
Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host ""

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RepoRoot

# 1. Validate Virtual Environment
$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"

if (-not (Test-Path $PythonExe)) {
    Write-Host "[ERROR] Virtual environment not found at: $RepoRoot\.venv" -ForegroundColor Red
    Write-Host ""
    Write-Host "Please create the virtual environment before launching:" -ForegroundColor Yellow
    Write-Host "  python -m venv .venv" -ForegroundColor Yellow
    Write-Host "  .venv\Scripts\pip install -r requirements.txt" -ForegroundColor Yellow
    Write-Host ""
    Read-Host "Press Enter to exit..."
    exit 1
}

Write-Host "[OK] Python environment verified: $PythonExe" -ForegroundColor Green
Write-Host ""

# 2. Environment variables
$env:PYTHONPATH = "$RepoRoot;$RepoRoot\core;$env:PYTHONPATH"

# 2b. Start WAHA (WhatsApp HTTP API) via Docker Compose if Docker is running
Write-Host "[*] Checking Docker daemon for WAHA (WhatsApp)..." -ForegroundColor Yellow
$DockerRunning = $false
if (Get-Command docker -ErrorAction SilentlyContinue) {
    $null = & docker info 2>&1
    if ($LASTEXITCODE -eq 0) {
        $DockerRunning = $true
    }
}

if ($DockerRunning) {
    Write-Host "[*] Starting WAHA container on 127.0.0.1:3000..." -ForegroundColor Yellow
    & docker compose -f infra/compose/docker-compose.dev.yml up -d waha
    if ($LASTEXITCODE -eq 0) {
        Write-Host "[OK] WAHA container is running (http://127.0.0.1:3000/dashboard)." -ForegroundColor Green
    } else {
        Write-Host "[WARN] Failed to start WAHA container. Check Docker logs." -ForegroundColor Yellow
    }
} else {
    Write-Host "[WARN] Docker daemon is not running. Please open Docker Desktop to start WhatsApp (WAHA) on port 3000." -ForegroundColor Yellow
}
Write-Host ""

# 3. Start ExecutionBridge Daemon
Write-Host "[*] Starting ExecutionBridge Daemon in background..." -ForegroundColor Yellow
$BridgeScript = Join-Path $RepoRoot "scripts\run_execution_bridge.py"
$BridgeProc = Start-Process -FilePath $PythonExe -ArgumentList "`"$BridgeScript`"" -WindowStyle Minimized -PassThru

# 4. Start Vibecraft Visual Office Server (Port 8080)
Write-Host "[*] Starting Vibecraft Visual Office on http://127.0.0.1:8080..." -ForegroundColor Yellow
$VibecraftScript = Join-Path $RepoRoot "scripts\serve_vibecraft.py"
$VibecraftProc = Start-Process -FilePath $PythonExe -ArgumentList "`"$VibecraftScript`" --host 127.0.0.1 --port 8080" -WindowStyle Minimized -PassThru

Start-Sleep -Seconds 2

# 5. Open Web Browser
Write-Host "[*] Opening Vibecraft Office Dashboard in browser..." -ForegroundColor Yellow
Start-Process "http://127.0.0.1:8080"

Write-Host ""
Write-Host "==============================================================================" -ForegroundColor Green
Write-Host "                 AGENTIC OS SERVICES RUNNING                                  " -ForegroundColor Green
Write-Host "==============================================================================" -ForegroundColor Green
Write-Host "  [1] Vibecraft Visual Office:  http://127.0.0.1:8080" -ForegroundColor White
Write-Host "  [2] Execution Bridge:         Active (PID: $($BridgeProc.Id))" -ForegroundColor White
Write-Host "  [3] WAHA WhatsApp Dashboard:  http://127.0.0.1:3000/dashboard" -ForegroundColor White
Write-Host ""
Write-Host "  * Para emparelhar o WhatsApp (ADR-004):" -ForegroundColor Cyan
Write-Host "    1. Abra http://127.0.0.1:3000/dashboard no navegador." -ForegroundColor Gray
Write-Host "    2. Escaneie o QR Code com o aplicativo WhatsApp." -ForegroundColor Gray
Write-Host "    3. O agente respondera a alertas e comandos HITL (APPROVE / REJECT)." -ForegroundColor Gray
Write-Host ""
Write-Host "  Para encerrar os servicos, execute: .\stop_agentic_os.bat" -ForegroundColor Yellow
Write-Host "==============================================================================" -ForegroundColor Green
Write-Host ""
