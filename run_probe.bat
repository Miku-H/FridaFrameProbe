@echo off
setlocal
title frida_frame_probe - MANUAL STOP (HOOK-FREE, NO AUTO-STOP)
rem Minimal launcher for frida_frame_probe (uses pcrtool's bundled node.exe)
set "NODE=E:\PCR\ATL\pcrtool\assets\node\node.exe"
set "SCRIPT=%~dp0frida_frame_probe.mjs"

if not exist "%NODE%" (
  echo [ERROR] node.exe not found: %NODE%
  echo         edit NODE in this .bat to point at your node.exe
  pause
  exit /b 1
)
if not exist "%SCRIPT%" (
  echo [ERROR] script not found: %SCRIPT%
  pause
  exit /b 1
)

echo.
echo ================================================================
echo  v3.4 HOOK-FREE: no long-lived inline hook is installed.
echo  NO AUTO-STOP: the probe keeps running until YOU stop it.
echo  Press  Q  in this window (or Ctrl+C) to stop gracefully.
echo  Wait for "done." / "SAFE TO CLOSE THIS WINDOW NOW".
echo  After "done." the frida session is fully detached, so closing
echo  the window - even by clicking X - is safe.
echo ================================================================
echo.

"%NODE%" "%SCRIPT%" %*
set "RC=%ERRORLEVEL%"
echo.
echo [exit code] %RC%
echo The probe has exited. It is now safe to close this window.
pause
