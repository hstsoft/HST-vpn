@echo off
rem Installs the 'vpn' command for the current Windows user - no admin rights needed.
rem Double-click it, or run:  install.cmd [-Dir <folder>] [-NoPath] [-Yes] [-Uninstall]
rem
rem "-ExecutionPolicy Bypass" applies to this single installer process only: on a fresh
rem Windows install PowerShell refuses every script, including install.ps1 itself.
powershell.exe -NoProfile -NoLogo -ExecutionPolicy Bypass -File "%~dp0powershell\install.ps1" %*
exit /b %ERRORLEVEL%
