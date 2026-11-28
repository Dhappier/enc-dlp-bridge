@echo off
setlocal
cd /d "%~dp0"
where pythonw >nul 2>nul
if not errorlevel 1 (
    start "" pythonw "%~dp0stage-gui.pyw"
    exit /b 0
)
where python >nul 2>nul
if not errorlevel 1 (
    start "" python "%~dp0stage-gui.pyw"
    exit /b 0
)
echo Python not found.
pause
