@echo off
echo Diagnostico local - nenhuma configuracao sera alterada
ipconfig
netstat -ano | findstr ":8788 :8791"
pause
