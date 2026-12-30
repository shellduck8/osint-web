@echo off
title OSINT Web - connect accounts
cd /d "%~dp0launcher"
wsl.exe -d Ubuntu -- python3 connect.py
pause
