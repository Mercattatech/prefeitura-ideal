@echo off
cd /d "%~dp0"
where py >nul 2>&1
if %errorlevel%==0 (py -3 testar_ack.py) else (python testar_ack.py)
pause
