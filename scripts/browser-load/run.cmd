@echo off
setlocal
chcp 65001 >nul
set "NODE=%LOCALAPPDATA%\Author Software\nvm\installs\v24.21.0\node.exe"
if not exist "%NODE%" set "NODE=node.exe"
"%NODE%" "%~dp0browser-load.cjs"
echo.
pause
