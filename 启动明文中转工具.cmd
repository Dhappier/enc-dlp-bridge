@echo off
rem ---------------------------------------------------------------
rem  enc-dlp-bridge launcher
rem  ASCII only on purpose: the console code page differs between
rem  machines, and non-ASCII text would show up as garbage and hide
rem  the real error message.
rem
rem  Run this file. It finds a Python 3 and opens the GUI.
rem  For diagnostics run:   this-file.cmd --selftest
rem ---------------------------------------------------------------
setlocal
cd /d "%~dp0"

if not exist "stage-gui.pyw" (
  echo [ERROR] stage-gui.pyw is missing in this folder.
  echo.
  echo         Unzip the whole package first, then run this file
  echo         from the unzipped folder.
  echo.
  pause
  exit /b 1
)

set "EXE="
for /f "delims=" %%P in ('where pyw.exe 2^>nul') do if not defined EXE set "EXE=%%P"
if not defined EXE for /f "delims=" %%P in ('where pythonw.exe 2^>nul') do if not defined EXE set "EXE=%%P"
if not defined EXE for /f "delims=" %%P in ('where py.exe 2^>nul') do if not defined EXE set "EXE=%%P"
if not defined EXE for /f "delims=" %%P in ('where python.exe 2^>nul') do if not defined EXE set "EXE=%%P"

if not defined EXE goto :nopython

>>"%TEMP%\enc-dlp-bridge-launcher.log" echo [%DATE% %TIME%] exe="%EXE%" args="%*"

if /i "%~1"=="--console" goto :console
if /i "%~1"=="--selftest" goto :console

start "" "%EXE%" "stage-gui.pyw"
exit /b 0

:console
set "CONEXE="
for /f "delims=" %%P in ('where python.exe 2^>nul') do if not defined CONEXE set "CONEXE=%%P"
if not defined CONEXE for /f "delims=" %%P in ('where py.exe 2^>nul') do if not defined CONEXE set "CONEXE=%%P"
if not defined CONEXE set "CONEXE=%EXE%"
"%CONEXE%" "stage-gui.pyw" %*
echo.
echo [exit code %ERRORLEVEL%]
pause
exit /b %ERRORLEVEL%

:nopython
echo [ERROR] Python 3 was not found on this computer.
echo.
echo         This tool needs Python 3.8 or newer, with tkinter.
echo.
echo         1. Download it from  https://www.python.org/downloads/
echo         2. During setup tick BOTH:
echo              [x] Add python.exe to PATH
echo              [x] tcl/tk and IDLE
echo         3. Close this window, then run this file again.
echo.
echo         To check from a cmd window, run:   python --version
echo.
pause
exit /b 1
