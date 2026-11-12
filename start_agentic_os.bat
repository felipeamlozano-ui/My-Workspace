@echo off
setlocal enabledelayedexpansion

title Agentic OS — One-Click Launcher

echo ==============================================================================
echo                 AGENTIC OS — ONE-CLICK LAUNCHER
echo ==============================================================================
echo.

REM 1. Set repository root directory
set "REPO_ROOT=%~dp0"
cd /d "%REPO_ROOT%"

REM 2. Validate Python Virtual Environment
set "PYTHON_EXE=%REPO_ROOT%.venv\Scripts\python.exe"

if not exist "%PYTHON_EXE%" (
    echo [ERROR] Virtual environment not found at:
    echo         %REPO_ROOT%.venv
    echo.
    echo Please create the virtual environment before launching:
    echo   python -m venv .venv
    echo   .venv\Scripts\pip install -r requirements.txt
    echo.
    pause
    exit /b 1
)

echo [OK] Python environment verified: %PYTHON_EXE%
echo.

REM Set PYTHONPATH
set "PYTHONPATH=%REPO_ROOT%;%REPO_ROOT%core;%PYTHONPATH%"

REM 3. Start Background ExecutionBridge Daemon
echo [*] Starting ExecutionBridge Daemon in background...
start "AgenticOS-Bridge" /min "%PYTHON_EXE%" "%REPO_ROOT%scripts\run_execution_bridge.py"
ping 127.0.0.1 -n 2 >nul

REM 4. Start Vibecraft Visual Office & Real-Time Telemetry Server (Port 8080)
echo [*] Starting Vibecraft Visual Office on http://127.0.0.1:8080...
start "AgenticOS-Vibecraft" /min "%PYTHON_EXE%" "%REPO_ROOT%scripts\serve_vibecraft.py" --host 127.0.0.1 --port 8080
ping 127.0.0.1 -n 3 >nul

REM 5. Open Default Web Browser
echo [*] Opening Vibecraft Office Dashboard in browser...
start http://127.0.0.1:8080

echo.
echo ==============================================================================
echo                 AGENTIC OS SERVICES RUNNING
echo ==============================================================================
echo.
echo   [1] Vibecraft Visual Office:  http://127.0.0.1:8080
echo   [2] Execution Bridge:         Active (polling APPROVED tasks)
echo   [3] WAHA WhatsApp Dashboard:  http://127.0.0.1:3000/dashboard
echo.
echo   * Para emparelhar o WhatsApp (ADR-004):
echo     1. Abra http://127.0.0.1:3000/dashboard no navegador.
echo     2. Escaneie o QR Code exibido com o seu aplicativo WhatsApp.
echo     3. O agente respondera a alertas e comandos HITL (APPROVE / REJECT).
echo.
echo   Para encerrar todos os servicos, execute: stop_agentic_os.bat
echo ==============================================================================
echo.
pause
