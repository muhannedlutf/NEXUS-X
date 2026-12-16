@echo off
setlocal EnableExtensions
cd /d %~dp0

echo ============================================================
echo NEXUS-X - COMPLETE WINDOWS INSTALLATION
 echo ============================================================

where py >nul 2>nul || (
  echo Python Launcher was not found. Install Python 3.11+ and rerun.
  exit /b 1
)

if not exist .venv (
  py -3 -m venv .venv
  if errorlevel 1 exit /b 1
)
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
if errorlevel 1 (
  echo Python dependency installation failed.
  exit /b 1
)

if not exist data mkdir data
if not exist reports mkdir reports

echo.
echo Starting external forensic tool installation.
echo This step may request Administrator permission and may require a Windows reboot for WSL.
echo.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install_external_tools.ps1" -SkipPython

if errorlevel 2 (
  echo.
  echo WSL was enabled or needs a reboot. Reboot Windows, then run install_windows.bat again.
  exit /b 2
)

python scripts\check_external_tools.py

echo.
echo ============================================================
echo NEXUS-X installation finished.
echo Run: run_windows.bat
 echo ============================================================
