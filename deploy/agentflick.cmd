@echo off
rem AgentFlick installer (Windows): double-click or run  deploy\agentflick.cmd [lab^|production]
rem Starts the PowerShell script without hitting the execution policy (for this run only).
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0agentflick.ps1" %*
echo.
pause
