@echo off
cd /d "%~dp0"
call _setup.bat || exit /b 1
title QR Audit Web
echo Starting the server (this window shows its log - keep it open)...
start "QR Audit Web - server" cmd /k python app.py
timeout /t 2 >nul
start http://127.0.0.1:5000/admin
