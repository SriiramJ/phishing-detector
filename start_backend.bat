@echo off
:: ================================================================
:: start_backend.bat  -  AI Phishing Detector
:: Starts the FastAPI backend server on http://localhost:5000
:: ================================================================

title AI Phishing Detector - Backend Server

echo.
echo  ============================================
echo   AI Phishing Detector - Backend Server
echo  ============================================
echo.
echo  Starting FastAPI on http://localhost:5000
echo  Press Ctrl+C to stop the server.
echo.

cd /d "%~dp0backend"

:: Check Python is available
py -3.14 --version >nul 2>&1
if errorlevel 1 (
    echo  [ERROR] Python 3.14 not found. Please install Python first.
    pause
    exit /b 1
)

:: Install dependencies if needed
echo  Checking dependencies...
py -3.14 -m pip install -r requirements.txt --quiet

echo.
echo  Launching server...
echo.

py -3.14 -m uvicorn main:app --host 0.0.0.0 --port 5000 --reload

pause
