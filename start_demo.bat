@echo off
echo ==============================================================================
echo VERIFIABLE AI AGENT FRAMEWORK - DEMO LAUNCHER
echo Candidate: Gayathri Vijayakumar (Roll No: CS26E011)
echo Consortium: Hyperledger Besu (4 QBFT Validators, Chain ID 20260)
echo ==============================================================================
echo.

cd /d "%~dp0"

echo [*] Starting FastAPI Backend on http://127.0.0.1:8000 ...
start "Verifiable Agents Backend" cmd /k "cd /d %~dp0\backend && python -m uvicorn main:app --host 127.0.0.1 --port 8000"

echo [*] Waiting 3 seconds for server initialization...
timeout /t 3 /nobreak >nul

echo [*] Opening Demo Dashboard in browser...
start http://127.0.0.1:8000

echo.
echo ==============================================================================
echo [SUCCESS] Demo Dashboard is running at: http://127.0.0.1:8000
echo Keep this window open or close it; the backend runs in its own window.
echo ==============================================================================
pause
