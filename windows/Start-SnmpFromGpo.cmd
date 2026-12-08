@echo off
rem ---------------------------------------------------------------------------
rem Обёртка для GPO Startup Script. Запускается от SYSTEM при загрузке ОС.
rem %~dp0 = каталог скрипта в SYSVOL (UNC). ExecutionPolicy Bypass нужен, т.к.
rem файлы с UNC считаются "удалённой зоной" и могут блокироваться политикой.
rem ---------------------------------------------------------------------------
setlocal
set SD=%~dp0
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass ^
  -File "%SD%Enable-SnmpAgent.Windows.ps1" -ConfigPath "%SD%snmp-config.json"
exit /b %ERRORLEVEL%
