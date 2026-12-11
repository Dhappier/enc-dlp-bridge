@echo off
setlocal
cd /d "%~dp0"
title 明文中转工具

rem 优先用 pythonw（无控制台窗口），其次 python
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

rem 再试 py 启动器（Windows 常见）
where py >nul 2>nul
if not errorlevel 1 (
    start "" pyw "%~dp0stage-gui.pyw"
    exit /b 0
)

echo.
echo  ============================================
echo   没有找到 Python
echo  ============================================
echo.
echo   本工具需要 Python 3.8 或更高版本（无需安装任何第三方库）。
echo.
echo   1. 打开 https://www.python.org/downloads/windows/
echo   2. 下载 Windows installer 并运行
echo   3. 安装第一屏务必勾选 "Add Python to PATH"
echo   4. 装完后重新双击本文件
echo.
pause
