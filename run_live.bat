@echo off
cd /d "%~dp0"
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)
if not exist ".venv" (
    python -m venv .venv
)
call .venv\Scripts\activate.bat
pip install -q -e .
set SCUBA_MODE=live
set SCUBA_ALLOW_LIVE=1
start "" http://127.0.0.1:5000
python web_demo\app.py
