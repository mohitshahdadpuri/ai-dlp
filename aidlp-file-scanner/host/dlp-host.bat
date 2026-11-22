@echo off
REM Chrome launches this. It must print NOTHING to stdout except the framed
REM messages node emits, so keep @echo off and never add an echo here.
setlocal
if defined DLP_NODE (
  "%DLP_NODE%" "%~dp0dlp-host.js"
  exit /b %errorlevel%
)
node "%~dp0dlp-host.js"
exit /b %errorlevel%
