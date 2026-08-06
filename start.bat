@echo off
echo ===================================================
echo AI-Assisted Forensic Investigation System
echo ===================================================
echo.

REM Check if Python is installed
python --version >nul 2>&1
if errorlevel 1 (
    echo Error: Python is not installed
    pause
    exit /b 1
)

echo [OK] Python found

REM Check if virtual environment exists
if not exist "venv\" (
    echo Creating virtual environment...
    python -m venv venv
    call venv\Scripts\activate.bat
    echo Installing dependencies...
    pip install -r requirements.txt
) else (
    call venv\Scripts\activate.bat
)

echo [OK] Virtual environment activated

REM Check for API key
if "%ANTHROPIC_API_KEY%"=="" (
    echo.
    echo [WARNING] ANTHROPIC_API_KEY not set
    echo    AI analysis will use basic mode
    echo    To enable AI: set ANTHROPIC_API_KEY=your-key
    echo.
)

echo.
echo Starting application...
echo Access the system at: http://localhost:5000
echo.
echo Press Ctrl+C to stop the server
echo ===================================================
echo.

python app.py
pause
