@echo off
cd /d "%~dp0"
where py >nul 2>&1
if %errorlevel%==0 (py -3 test_capture.py) else (python test_capture.py)
pause
