@echo off
cd /d "%~dp0"
if not exist ".venv" (
    python -m venv .venv
)
call .venv\Scripts\activate.bat
pip install -q -e .
set SCUBA_MODE=replay
start "" http://127.0.0.1:5000
python web_demo\app.py
