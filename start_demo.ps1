Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host "VERIFIABLE AI AGENT FRAMEWORK - POWERSHELL DEMO LAUNCHER" -ForegroundColor Cyan
Write-Host "Candidate: Gayathri Vijayakumar (Roll No: CS26E011)" -ForegroundColor Cyan
Write-Host "Consortium: Hyperledger Besu (4 QBFT Validators, Chain ID 20260)" -ForegroundColor Cyan
Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host ""

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ScriptDir

$BackendDir = Join-Path $ScriptDir "backend"
Write-Host "[*] Launching FastAPI backend server on http://127.0.0.1:8000 ..." -ForegroundColor Yellow
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$BackendDir'; python -m uvicorn main:app --host 127.0.0.1 --port 8000"

Start-Sleep -Seconds 3

Write-Host "[*] Opening Demo Dashboard in default web browser..." -ForegroundColor Green
Start-Process "http://127.0.0.1:8000"

Write-Host ""
Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host "[SUCCESS] Verifiable AI Agent Framework is active!" -ForegroundColor Green
Write-Host "Dashboard URL: http://127.0.0.1:8000" -ForegroundColor Green
Write-Host "==============================================================================" -ForegroundColor Cyan
