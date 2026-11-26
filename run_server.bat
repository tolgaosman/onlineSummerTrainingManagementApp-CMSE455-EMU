@echo off
REM Start the STMA server (first start asks for a Sysadmin password)
cd /d "%~dp0"
python -m stma.server %*
pause
