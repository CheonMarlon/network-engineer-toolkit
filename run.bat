@echo off
setlocal
cd /d "%~dp0"
title Network Engineer Toolkit
where py >nul 2>&1
if %errorlevel%==0 (
    py -3.11 -m src.main
    if not errorlevel 1 goto :end
)
where python >nul 2>&1
if %errorlevel%==0 (
    python -m src.main
    goto :end
)
echo [FAIL] Python 3.11+ was not found.
echo Install Python 3.11+ or run the compiled EXE.
pause
:end
endlocal
