@echo off
setlocal enabledelayedexpansion

title Agentic OS — Process Shutdown

echo ==============================================================================
echo                 AGENTIC OS — STOP SERVICES
echo ==============================================================================
echo.

echo [*] Stopping ExecutionBridge and Vibecraft background services...

REM Terminate by window title if launched via start
taskkill /FI "WINDOWTITLE eq AgenticOS-Bridge*" /T /F >nul 2>&1
taskkill /FI "WINDOWTITLE eq AgenticOS-Vibecraft*" /T /F >nul 2>&1

REM Terminate by matching command line scripts using wmic / powershell
powershell -Command "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*run_execution_bridge.py*' -or $_.CommandLine -like '*serve_vibecraft.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue; Write-Host ('[OK] Stopped PID ' + $_.ProcessId + ' (' + $_.Name + ')') }"

echo.
echo [OK] All Agentic OS background processes stopped.
echo ==============================================================================
echo.
ping 127.0.0.1 -n 4 >nul
