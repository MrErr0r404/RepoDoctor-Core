@echo off
title RepoDoctor Core
cd /d "%~dp0"
rem Already running: only open the page
curl.exe -sf -m 2 -o nul http://127.0.0.1:8770/api/status && (start "" http://127.0.0.1:8770 & exit /b 0)
if not exist .venv\Scripts\python.exe call "%~dp0setup.bat" || exit /b 1
.venv\Scripts\python.exe -m repodoctor_core --open
if errorlevel 1 pause
