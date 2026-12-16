@echo off
cd /d "%~dp0"
where py >nul 2>&1
if %errorlevel%==0 (py -3 portatil.py diagnostico) else (python portatil.py diagnostico)
if errorlevel 1 echo Falha. Confira Python 3.10+ e a mensagem acima.
pause
