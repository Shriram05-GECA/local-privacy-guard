@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [local-privacy-guard] Creating virtual environment in .venv...
    where py >nul 2>&1
    if %errorlevel%==0 (
        py -3 -m venv .venv
    ) else (
        python -m venv .venv
    )
    if errorlevel 1 (
        echo [local-privacy-guard] Failed to create .venv. Ensure Python 3.11+ is installed.
        exit /b 1
    )

    echo [local-privacy-guard] Upgrading pip and installing local-privacy-guard...
    ".venv\Scripts\python.exe" -m pip install --upgrade pip
    ".venv\Scripts\python.exe" -m pip install -e .
    if errorlevel 1 (
        echo [local-privacy-guard] Installation failed.
        exit /b 1
    )
)

if "%~1"=="" (
    ".venv\Scripts\local-privacy-guard.exe" --help
) else (
    ".venv\Scripts\local-privacy-guard.exe" %*
)
exit /b %errorlevel%
