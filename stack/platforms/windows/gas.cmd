@echo off
rem Runs gas.ps1 whatever the machine's PowerShell script policy is.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0gas.ps1" %*
exit /b %ERRORLEVEL%
