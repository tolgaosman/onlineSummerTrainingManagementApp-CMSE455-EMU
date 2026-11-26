@echo off
REM Start the STMA client (Student / Evaluator)
cd /d "%~dp0"
start "" pythonw -m stma.client
