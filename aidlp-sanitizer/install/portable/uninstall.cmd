@echo off
rem Unregisters the AI DLP native host for this user. Delete the folder afterwards.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" -Remove
pause
