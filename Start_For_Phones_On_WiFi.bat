@echo off
cd /d "%~dp0"
call _setup.bat || exit /b 1
title QR Audit Web
echo.
echo Run "ipconfig" in another window if you don't know your IPv4 Address yet.
echo.
set /p IP="Enter this computer's IPv4 Address (e.g. 192.168.1.20): "
set QR_URL=http://%IP%:5000/
echo.
echo Starting the server (this window shows its log - keep it open)...
start "QR Audit Web - server" cmd /k python app.py
timeout /t 2 >nul
start http://127.0.0.1:5000/admin
