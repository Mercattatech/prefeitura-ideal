@echo off
cd /d "%~dp0"
where py >nul 2>&1
if %errorlevel%==0 (py -3 portatil.py restaurar) else (python portatil.py restaurar)
if errorlevel 1 echo Falha. Confira Python 3.10+ e a mensagem acima.
pause
