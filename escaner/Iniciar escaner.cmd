@echo off
title Escaner local
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0escaner.ps1"
echo.
pause
