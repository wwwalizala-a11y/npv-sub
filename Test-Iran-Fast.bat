@echo off
chcp 65001 >nul
cd /d "%~dp0"
python scripts\iran_tester.py %*
echo.
pause
