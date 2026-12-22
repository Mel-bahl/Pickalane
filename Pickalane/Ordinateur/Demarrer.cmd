@echo off
setlocal
title Priorite
pushd "%~dp0"
where.exe node.exe >nul 2>nul
if errorlevel 1 (
  echo Installez Node.js 22 ou une version LTS plus recente depuis https://nodejs.org/fr
  echo Relancez ensuite ce fichier.
  pause
  exit /b 1
)
node.exe ".\Priorite.mjs"
if errorlevel 1 pause
popd
endlocal
