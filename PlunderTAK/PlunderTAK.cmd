@echo off
rem PlunderTAK for Windows. Starts plundertak.py as administrator, which it needs to mute the
rem Plunder Bug (Hak5's way: IPv4 and IPv6 unbound from the bug adapter) and to listen with Npcap.
rem   PlunderTAK.cmd            run PlunderTAK (web console on port 8484)
rem   PlunderTAK.cmd --find     show the Plunder Bug adapter
rem   PlunderTAK.cmd --unmute   give the bug its network back and exit
setlocal
title PlunderTAK
net session >nul 2>&1
if errorlevel 1 (
  echo Asking for administrator rights...
  if "%~1"=="" (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  ) else (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
  )
  exit /b
)
cd /d "%~dp0"
set "PY="
py -3 --version >nul 2>&1 && set "PY=py -3"
if not defined PY python --version >nul 2>&1 && set "PY=python"
if not defined PY (
  echo Python 3 is not installed. In PowerShell run:  winget install Python.Python.3.12
  echo Then close this window and start PlunderTAK.cmd again.
  pause
  exit /b 1
)
if not exist "%SystemRoot%\System32\Npcap\wpcap.dll" (
  echo Npcap is not installed, so PlunderTAK cannot listen to the Plunder Bug.
  echo Get it from https://npcap.com and keep "WinPcap API-compatible Mode" ticked.
  pause
  exit /b 1
)
%PY% -u plundertak.py %*
echo.
echo PlunderTAK stopped.
pause
