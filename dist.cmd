@echo off
rem Builds the release exes into dist\ for the share or a USB stick, with their SHA256 hashes.
cd /d "%~dp0"
cargo build --release || exit /b 1
if not exist dist mkdir dist
copy /y target\release\vpn.exe dist\ >nul || exit /b 1
copy /y target\release\vpn-gui.exe dist\ >nul || exit /b 1
powershell.exe -NoProfile -Command "Get-FileHash dist\*.exe | ForEach-Object { $_.Hash + '  ' + (Split-Path $_.Path -Leaf) } | Set-Content -Encoding ASCII dist\SHA256.txt"
type dist\SHA256.txt
