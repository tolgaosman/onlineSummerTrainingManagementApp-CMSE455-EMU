@echo off
REM Install the Python packages required by STMA
cd /d "%~dp0"
python -m pip install pycryptodome psutil
