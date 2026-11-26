@echo off
REM Start the STMA Sysadmin console
cd /d "%~dp0"
start "" pythonw -m stma.admin
