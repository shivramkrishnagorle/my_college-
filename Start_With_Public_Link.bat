@echo off
cd /d "%~dp0"
call _setup.bat || exit /b 1
title QR Audit Web
echo.
echo Use this when the person is NOT on your Wi-Fi.
echo First run a tunnel in another window, e.g.:   ngrok http 5000
echo Then copy the https address it shows (like https://abcd-12-34.ngrok-free.app)
echo.
set /p URL="Paste the public address here: "
set QR_URL=%URL%/
echo.
echo Starting the server (this window shows its log - keep it open)...
start "QR Audit Web - server" cmd /k python app.py
timeout /t 2 >nul
start http://127.0.0.1:5000/admin
