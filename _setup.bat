@echo off
REM Shared first-run helper (called by the Start_*.bat files). Do not run directly.
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo Python was not found. Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH".
  pause & exit /b 1
)
python -c "import flask, qrcode" >nul 2>nul
if errorlevel 1 (
  echo Installing requirements, one moment...
  python -m pip install -r requirements.txt
  if errorlevel 1 ( echo Install failed. & pause & exit /b 1 )
)
if not exist secrets.bat (
  echo First run: choose an admin password ^(at least 8 characters^).
  set /p PW="Admin password: "
  > secrets.bat echo @echo off
  >> secrets.bat echo REM PRIVATE - do not share this file.
  >> secrets.bat echo set "ADMIN_PASSWORD=%PW%"
  >> secrets.bat echo set "SECRET_KEY=%RANDOM%%RANDOM%%RANDOM%%RANDOM%%RANDOM%%RANDOM%"
  >> secrets.bat echo set REQUIRE_QR_TOKEN=0
  echo Saved to secrets.bat
)
call secrets.bat
exit /b 0
