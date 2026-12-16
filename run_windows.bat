@echo off
cd /d %~dp0
if not exist .venv\Scripts\python.exe (echo Run install_windows.bat first.& exit /b 1)
call .venv\Scripts\activate.bat
python main.py
