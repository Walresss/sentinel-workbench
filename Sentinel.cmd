@echo off
rem Double-click: starts everything Sentinel needs and opens it in the browser.
title Sentinel
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\Start-Sentinel.ps1" %*
if errorlevel 1 pause
