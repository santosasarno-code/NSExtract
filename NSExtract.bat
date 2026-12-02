@echo off
cd /d "%~dp0"
python -c "import cryptography, zstandard" 2>nul || (echo Installing required libraries ... & python -m pip install cryptography zstandard)
python "%~dp0nsextract_gui.py"
if errorlevel 1 pause
