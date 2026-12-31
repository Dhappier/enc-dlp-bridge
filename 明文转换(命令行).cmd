@echo off
rem ---------------------------------------------------------------
rem  enc-dlp-bridge console converter v1.4.1
rem  ASCII only on purpose (see launcher notes).
rem  Runs the conversion without any GUI, so it also works on
rem  machines where tkinter is missing or broken.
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

set "PYC="
if exist "python\python.exe" set "PYC=%~dp0python\python.exe"
if not defined PYC for /f "delims=" %%P in ('where py.exe 2^>nul') do if not defined PYC set "PYC=%%P"
if not defined PYC for /f "delims=" %%P in ('where python.exe 2^>nul') do if not defined PYC set "PYC=%%P"
if not defined PYC (
  echo [ERROR] No Python 3 found.
  echo         The package should contain python\python.exe.
  echo         Unzip the WHOLE package again, or install Python 3.8+.
  echo.
  pause
  exit /b 1
)

echo.
echo  Plaintext relay - console mode (no GUI needed)
echo  ---------------------------------------------
echo.
set /p "SRC=Source folder (the workspace to convert): "
set /p "DST=Target folder (will be created if missing): "
if not defined SRC goto :usage
if not defined DST goto :usage
if not exist "%SRC%" (
  echo [ERROR] Source folder does not exist: %SRC%
  echo.
  pause
  exit /b 1
)

echo.
echo Converting %SRC%  to  %DST%
echo.
"%PYC%" "stage-gui.pyw" --convert "%SRC%" "%DST%"
set "RC=%ERRORLEVEL%"
echo.
if "%RC%"=="2" (
  echo [PARTIAL] Some files were skipped. See the report and the skipped list.
  echo           The copy is INCOMPLETE - re-run with the bundled Python,
  echo           or ask IT to whitelist this tool.
  echo.
  pause
  exit /b 2
)
if not "%RC%"=="0" (
  echo [FAILED] exit code %RC%
  echo.
  echo   If the message above says the sources cannot be read, the
  echo   encryption client did not allow this Python to read them.
  echo   In that case run the GUI exe and answer YES when it offers
  echo   to switch to another Python.
  echo.
  pause
  exit /b %RC%
)
echo [DONE] See the report above for the verdict.
pause
exit /b 0

:usage
echo [ERROR] Both a source folder and a target folder are required.
echo.
pause
exit /b 1
