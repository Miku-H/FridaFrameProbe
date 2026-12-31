@echo off
setlocal
title frida_frame_probe host - MANUAL STOP (NO AUTO-STOP)
rem Dev launcher (0.5.0): Python host + frida pip binding (no node.exe / node_modules).
cd /d "%~dp0"
if not exist "frida_frame_probe_host.py" (
  echo [ERROR] frida_frame_probe_host.py not found in %~dp0
  pause
  exit /b 1
)
echo.
echo ================================================================
echo  NO AUTO-STOP: the probe keeps running until YOU stop it.
echo  Press  Q  in this window (or Ctrl+C) to stop gracefully.
echo  Wait for "done." / "SAFE TO CLOSE THIS WINDOW NOW".
echo ================================================================
echo.
py -3.14 "frida_frame_probe_host.py" %*
set "RC=%ERRORLEVEL%"
echo.
echo [exit code] %RC%
echo The probe has exited. It is now safe to close this window.
pause
