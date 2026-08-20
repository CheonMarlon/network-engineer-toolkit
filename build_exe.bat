@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title Network Engineer Toolkit - EXE Builder

echo ================================================================
echo        NETWORK ENGINEER TOOLKIT - EXE BUILDER
echo ================================================================
echo.

set "PYTHON="

for %%P in (
    "%LocalAppData%\Programs\Python\Python313\python.exe"
    "%LocalAppData%\Programs\Python\Python312\python.exe"
    "%LocalAppData%\Programs\Python\Python311\python.exe"
    "C:\Python313\python.exe"
    "C:\Python312\python.exe"
    "C:\Python311\python.exe"
) do (
    if exist %%~P (
        "%%~P" -c "import sys; raise SystemExit(0 if sys.version_info >= (3,11) else 1)" >nul 2>&1
        if not errorlevel 1 if not defined PYTHON set "PYTHON=%%~P"
    )
)

if not defined PYTHON (
    for /f "delims=" %%P in ('where python 2^>nul') do (
        "%%P" -c "import sys; raise SystemExit(0 if sys.version_info >= (3,11) else 1)" >nul 2>&1
        if not errorlevel 1 if not defined PYTHON set "PYTHON=%%P"
    )
)

if not defined PYTHON (
    echo [FAIL] Python 3.11+ not found.
    pause
    exit /b 1
)

echo [OK] Python:
"%PYTHON%" --version

echo.
echo [1/3] Checking PyInstaller...
"%PYTHON%" -m PyInstaller --version >nul 2>&1
if errorlevel 1 (
    echo [INFO] Installing PyInstaller...
    "%PYTHON%" -m pip install --user pyinstaller
    if errorlevel 1 (
        echo [FAIL] PyInstaller installation failed.
        pause
        exit /b 1
    )
)

echo [2/3] Validating source and regression tests...
"%PYTHON%" -m compileall -q src
if errorlevel 1 (
    echo [FAIL] Source validation failed.
    pause
    exit /b 1
)
"%PYTHON%" src\main.py --self-test
if errorlevel 1 (
    echo [FAIL] Regression tests failed.
    pause
    exit /b 1
)
echo [OK] Source validation and regression tests passed.

echo.
echo [3/3] Building console EXE...
if exist build rmdir /s /q build
if exist dist rmdir /s /q dist

"%PYTHON%" -m PyInstaller --clean --noconfirm --onefile --console --name Network-Engineer-Toolkit src\main.py
if errorlevel 1 (
    echo [FAIL] PyInstaller failed.
    pause
    exit /b 1
)

if not exist "dist\Network-Engineer-Toolkit.exe" (
    echo [FAIL] EXE was not produced.
    pause
    exit /b 1
)

echo.
echo ================================================================
echo BUILD SUCCESSFUL
echo ================================================================
echo.
echo EXE:
echo %cd%\dist\Network-Engineer-Toolkit.exe
echo.
echo Copy that EXE to your technician USB.
echo.
pause
endlocal
