@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Erreur : installer l'environnement .venv avec python -m venv .venv
  pause
  exit /b 1
)
set SERVICEPARTAGE_MODE=vulnerable
.venv\Scripts\python.exe app.py
pause
