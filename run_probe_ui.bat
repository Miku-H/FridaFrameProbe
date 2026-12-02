@echo off
setlocal
title frida_frame_probe UI - decFrame / actFrame / restTime
cd /d "%~dp0"

rem ------------------------------------------------------------------
rem IMPORTANT: keep this file ASCII-only with CRLF line endings.
rem cmd.exe parses .bat using the OEM code page (GBK/936 on CN Windows),
rem so UTF-8 Chinese here becomes mojibake and can break command lines.
rem All Chinese messages are shown in the Python UI instead.
rem py -3.14 is required: the bundled portable python has no tkinter.
rem ------------------------------------------------------------------

py -3.14 -c "import tkinter" >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Python 3.14 with tkinter was not found.
  echo         Check it with: py -3.14 -c "import tkinter"
  echo         Enable Debug mode in the UI for details, or launch this
  echo         .bat from a console window to see the traceback.
  pause
  exit /b 1
)

rem pyw starts the GUI without an extra console window.
rem If it fails, retry with py so the traceback stays visible.
pyw -3.14 "frida_frame_probe_ui.py"
if errorlevel 1 (
  echo [fallback] pyw failed, retry with py -3.14 ...
  py -3.14 "frida_frame_probe_ui.py"
  if errorlevel 1 (
    echo.
    echo [ERROR] UI failed to start. Enable Debug mode and see probe_ui_error.log
    pause
  )
)
