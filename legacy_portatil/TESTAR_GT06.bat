@echo off
cd /d "%~dp0"
where py >nul 2>&1
if %errorlevel%==0 (py -3 simulador_gt06.py) else (python simulador_gt06.py)
pause
