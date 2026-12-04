@echo off
rem Copyright (c) Advanced Micro Devices, Inc., or its affiliates.
rem
rem SPDX-License-Identifier: MIT
rem Runs gas.ps1 whatever the machine's PowerShell script policy is.
rem Started from PowerShell 7, Windows PowerShell 5.1 would inherit 7's
rem PSModulePath and fail to load its own modules (Get-FileHash); without
rem one it builds its default.
setlocal
set PSModulePath=
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0gas.ps1" %*
exit /b %ERRORLEVEL%
