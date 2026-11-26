@echo off
REM Build stand-alone Windows executables into dist\ (requires: pip install pyinstaller)
cd /d "%~dp0"
python -m PyInstaller --noconfirm --onefile --console  --name STMA_Server  --paths . launchers\server_main.py
python -m PyInstaller --noconfirm --onefile --windowed --name STMA_Client  --paths . launchers\client_main.py
python -m PyInstaller --noconfirm --onefile --windowed --name STMA_Sysadmin --paths . launchers\admin_main.py
echo Executables are in the dist folder.
