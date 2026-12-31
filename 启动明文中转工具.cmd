@echo off
rem ---------------------------------------------------------------
rem  enc-dlp-bridge launcher v1.4.1
rem  ASCII only on purpose: console code pages differ between
rem  machines, and non-ASCII text would turn into garbage and hide
rem  the real error message.
rem
rem  Interpreter order:
rem    1. python\pythonw.exe  - shipped with the package. On machines
rem       with a document-encryption client this is usually the only
rem       interpreter allowed to read the encrypted sources.
rem    2. *.exe in this folder - the standalone build.
rem    3. a system Python 3 (pyw / pythonw / py / python).
rem
rem  Console flags (output stays visible): --console --selftest
rem    --convert --delegate --probe --diag --head
rem  Diagnostics:  <this file> --selftest
rem ---------------------------------------------------------------
setlocal
cd /d "%~dp0"

if not exist "stage-gui.pyw" (
  echo [ERROR] stage-gui.pyw is missing in this folder.
  echo.
  echo         Unzip the WHOLE package first, then run this file
  echo         from the unzipped folder.
  echo.
  pause
  exit /b 1
)

set "PYW="
set "PYC="
if exist "python\pythonw.exe" set "PYW=%~dp0python\pythonw.exe"
if exist "python\python.exe" set "PYC=%~dp0python\python.exe"

if defined PYC (
  "%PYC%" -c "import tkinter" >nul 2>&1
  if errorlevel 1 (
    echo [WARN] bundled python cannot import tkinter - the GUI will not start.
    echo        Console mode still works: run the .cmd converter or --convert.
    rem  Only the GUI interpreter is dropped; PYC is kept for console mode.
    set "PYW="
  )
)

set "EXE="
for %%P in (*.exe) do if not defined EXE set "EXE=%%~fP"

set "SYSPYW="
set "SYSPYC="
if not defined PYW for /f "delims=" %%P in ('where pyw.exe 2^>nul') do if not defined SYSPYW set "SYSPYW=%%P"
if not defined PYW if not defined SYSPYW for /f "delims=" %%P in ('where pythonw.exe 2^>nul') do if not defined SYSPYW set "SYSPYW=%%P"
if not defined PYC for /f "delims=" %%P in ('where python.exe 2^>nul') do if not defined SYSPYC set "SYSPYC=%%P"
if not defined PYC if not defined SYSPYC for /f "delims=" %%P in ('where py.exe 2^>nul') do if not defined SYSPYC set "SYSPYC=%%P"

>>"%TEMP%\enc-dlp-bridge-launcher.log" echo [%DATE% %TIME%] pyw="%PYW%" pyc="%PYC%" exe="%EXE%" syspyw="%SYSPYW%" args="%*"

if /i "%~1"=="--console" goto :console
if /i "%~1"=="--selftest" goto :console
if /i "%~1"=="--convert" goto :console
if /i "%~1"=="--delegate" goto :console
if /i "%~1"=="--probe" goto :console
if /i "%~1"=="--diag" goto :console
if /i "%~1"=="--head" goto :console

if defined PYW (
  start "" "%PYW%" "stage-gui.pyw" %*
  exit /b 0
)
if defined EXE (
  start "" "%EXE%" %*
  exit /b 0
)
if defined SYSPYW (
  start "" "%SYSPYW%" "stage-gui.pyw" %*
  exit /b 0
)
goto :nopython

:console
set "CON="
if defined PYC set "CON=%PYC%"
if not defined CON if defined SYSPYC set "CON=%SYSPYC%"
if not defined CON if defined EXE set "CON=%EXE%"
if not defined CON goto :nopython
if defined EXE if /i "%CON%"=="%EXE%" (
  "%CON%" %*
) else (
  "%CON%" "stage-gui.pyw" %*
)
echo.
echo [exit code %ERRORLEVEL%]
pause
exit /b %ERRORLEVEL%

:nopython
echo [ERROR] No usable Python 3 and no .exe found in this folder.
echo.
echo         The package should contain:
echo           python\pythonw.exe   (portable Python 3.14, with tkinter)
echo           stage-gui.pyw
echo           a .exe
echo.
echo         1. Unzip the WHOLE package again (do not copy single files).
echo         2. If python\ is missing, download the full zip from the release page.
echo         3. Or install Python 3.8+ from https://www.python.org/downloads/
echo            and tick BOTH "Add python.exe to PATH" and "tcl/tk and IDLE".
echo.
pause
exit /b 1
