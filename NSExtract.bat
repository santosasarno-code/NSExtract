@echo off
cd /d "%~dp0"
set PY=python
where python >nul 2>nul || set PY=py -3
%PY% --version >nul 2>nul
if errorlevel 1 (
  echo Python was not found. Install Python 3.9 or newer from https://www.python.org/downloads/
  echo and tick "Add python.exe to PATH" in the installer, then run this file again.
  pause
  exit /b 1
)
%PY% -c "import cryptography, zstandard" 2>nul || (echo Installing required libraries ^(internet needed, first run only^) ... & %PY% -m pip install cryptography zstandard)
%PY% "%~dp0nsextract_gui.py"
if errorlevel 1 pause
