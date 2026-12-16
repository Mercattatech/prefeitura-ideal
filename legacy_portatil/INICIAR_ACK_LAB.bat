@echo off
cd /d "%~dp0"
set BAURUTRAC_ACK_LAB=1
where py >nul 2>&1
if %errorlevel%==0 (py -3 capture.py) else (python capture.py)
pause
