@echo off
cd /d "%~dp0"
where git >nul 2>nul || (echo Git is missing. Install it from https://git-scm.com and run this file again. & pause & exit /b 1)
py -3 -c "import sys; sys.exit(sys.version_info < (3, 12))" >nul 2>nul || (echo Python 3.12 or newer is missing. Install it from https://www.python.org and run this file again. & pause & exit /b 1)
echo Installing the Python packages
py -3 -m venv .venv || (pause & exit /b 1)
.venv\Scripts\python.exe -m pip install --disable-pip-version-check -r requirements.txt || (pause & exit /b 1)
where npm >nul 2>nul && (
  echo Installing ESLint, for the JavaScript check
  pushd tools\eslint
  call npm ci --ignore-scripts
  popd
) || echo Node.js is not installed, so JavaScript code cannot be checked. Everything else works.
where gitleaks >nul 2>nul || echo Gitleaks is not installed, so only the most common passwords and keys are found.
echo.
echo Ready. Double-click "Start RepoDoctor.bat".
pause
