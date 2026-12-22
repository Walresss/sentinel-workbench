@echo off
rem Double-click: installs Sentinel for the current user. What it does is described in scripts\Install-Sentinel.ps1.
title Install Sentinel
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\Install-Sentinel.ps1" %*
pause
