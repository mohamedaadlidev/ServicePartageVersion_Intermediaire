@echo off
cd /d "%~dp0"
python -m venv .venv
if errorlevel 1 (
 echo Installation Python introuvable. Installer Python 3.11 ou plus.
 pause
 exit /b 1
)
.venv\Scripts\python.exe -m pip install --upgrade pip
.venv\Scripts\python.exe -m pip install -r requirements.txt
if errorlevel 1 (
 echo Echec d'installation. Verifier la connexion Internet et requirements.txt.
 pause
 exit /b 1
)
echo Installation terminee. Lancer lancer_servicepartage.bat.
pause
