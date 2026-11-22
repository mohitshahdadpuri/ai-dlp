@echo off
rem Double-click to register the AI DLP native host for this user (Chrome + Edge).
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
pause
