@echo off
cd /d "%~dp0"
ipconfig
set /p BAURUTRAC_LAN_IP=Digite o IPv4 do adaptador Wi-Fi: 
if not defined BAURUTRAC_LAN_IP exit /b 1
call INICIAR.bat
