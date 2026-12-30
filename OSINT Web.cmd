@echo off
title OSINT Web
cd /d "%~dp0launcher"
start "" /min powershell -NoProfile -Command "foreach ($i in 1..60) { try { $null = Invoke-WebRequest -UseBasicParsing -TimeoutSec 3 http://localhost:8765; Start-Process http://localhost:8765; break } catch { Start-Sleep 1 } }"
wsl.exe -d Ubuntu -- python3 server.py
pause
