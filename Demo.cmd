@echo off
rem Double-click: fetches the sandbox tools once, turns the sandbox on and shows it at work.
title Sentinel sandbox demo
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\Enable-Sandbox.ps1" %*
pause
