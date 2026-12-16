@echo off
cd /d "%~dp0"
set /p "entrada=Caminho completo do CSV de captura (sem aspas): "
set /p "saida=Caminho completo do novo CSV de analise (sem aspas): "
python gt06_lab.py "%entrada%" "%saida%"
pause
